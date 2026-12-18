//! Read-only service inspection. Parsers are pure functions over bytes; only [`inspect_port`]
//! and [`read_capped`] touch the network. The only bytes ever sent are the HTTP `GET`, the SMB
//! negotiate requests, the RDP connection request and Redis `PING`, and never any of them to
//! a [`CONNECT_ONLY_PORTS`] port.

pub mod banner;
pub mod http;
pub mod rdp;
pub mod redis;
pub mod smb;
pub mod text;
pub mod tls;

use std::net::IpAddr;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout, timeout_at};

pub use banner::{identify_banner, identify_banner_for_port};
pub use http::{HttpInfo, http_request, parse_http};
pub use rdp::{RdpProto, parse_rdp, rdp_request};
pub use redis::{RedisAuth, parse_redis, redis_request};
pub use smb::{
    SmbInfo, parse_smb2_negotiate, smb1_accepted, smb1_negotiate_request, smb2_negotiate_request,
};
pub use text::sanitize;
pub use tls::TlsInfo;

/// Wait for server-first data (banner).
const BANNER_WAIT: Duration = Duration::from_secs(2);
/// Deadline for any other probe, connect included.
const PROBE_DEADLINE: Duration = Duration::from_secs(3);
/// After the first bytes of a reply, stop when the server goes quiet for this long.
const IDLE: Duration = Duration::from_millis(500);
/// Most bytes read by one probe.
const MAX_READ: usize = 64 * 1024;
/// Stored banner size.
const BANNER_MAX: usize = 1024;
const HTTP_PORTS: [u16; 6] = [80, 8000, 8008, 8080, 8081, 8888];
const TLS_PORTS: [u16; 9] = [443, 465, 636, 853, 993, 995, 5986, 8443, 9443];

/// Ports that are only connect-scanned: no bytes are sent, no banner is read and no HTTP
/// fallback runs. A printer prints whatever arrives on its raw ports, so even an HTTP `GET` to
/// one would waste a page:
/// - 9100-9107: raw printing (HP JetDirect / AppSocket), one port per printer queue.
/// - 515: LPD (line printer daemon).
pub const CONNECT_ONLY_PORTS: [u16; 9] = [9100, 9101, 9102, 9103, 9104, 9105, 9106, 9107, 515];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Service {
    Ssh,
    Ftp,
    Smtp,
    Pop3,
    Imap,
    Mysql,
    Vnc,
    Http,
    Https,
    Smb,
    Rdp,
    Redis,
    Telnet,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PortInfo {
    pub port: u16,
    pub service: Service,
    pub version: Option<String>,
    pub banner: Option<String>,
    pub http: Option<HttpInfo>,
    pub tls: Option<TlsInfo>,
    pub smb: Option<SmbInfo>,
    pub rdp: Option<RdpProto>,
    pub redis: Option<RedisAuth>,
}

impl PortInfo {
    fn new(port: u16) -> Self {
        Self {
            port,
            service: Service::Unknown,
            version: None,
            banner: None,
            http: None,
            tls: None,
            smb: None,
            rdp: None,
            redis: None,
        }
    }
}

/// Read until `max` bytes, EOF, an error, or `deadline`, whichever comes first. Whatever was
/// read so far is returned; never more than `max` bytes.
pub async fn read_capped<R: AsyncRead + Unpin>(
    stream: &mut R,
    max: usize,
    deadline: Duration,
) -> Vec<u8> {
    read_until(stream, max, deadline, None).await
}

/// [`read_capped`] that also stops once `idle` has passed with no new data after the first bytes.
async fn read_until<R: AsyncRead + Unpin>(
    stream: &mut R,
    max: usize,
    deadline: Duration,
    idle: Option<Duration>,
) -> Vec<u8> {
    let end = Instant::now() + deadline;
    let mut out = Vec::with_capacity(max.min(8192));
    let mut chunk = [0u8; 8192];
    while out.len() < max {
        let want = (max - out.len()).min(chunk.len());
        let limit = match idle {
            Some(i) if !out.is_empty() => end.min(Instant::now() + i),
            _ => end,
        };
        match timeout_at(limit, stream.read(&mut chunk[..want])).await {
            Ok(Ok(n)) if n > 0 => out.extend_from_slice(&chunk[..n]),
            _ => break,
        }
    }
    out
}

async fn connect(ip: IpAddr, port: u16, within: Duration) -> Option<TcpStream> {
    timeout(within, TcpStream::connect((ip, port)))
        .await
        .ok()?
        .ok()
}

/// One request/response exchange on a fresh connection, all within [`PROBE_DEADLINE`].
async fn exchange(ip: IpAddr, port: u16, request: &[u8]) -> Vec<u8> {
    let end = Instant::now() + PROBE_DEADLINE;
    let left = || end.saturating_duration_since(Instant::now());
    let Some(mut s) = connect(ip, port, left()).await else {
        return Vec::new();
    };
    if !matches!(timeout(left(), s.write_all(request)).await, Ok(Ok(()))) {
        return Vec::new();
    }
    read_until(&mut s, MAX_READ, left(), Some(IDLE)).await
}

/// Which probes a port gets. Client-first protocols (SMB, RDP, Redis) get exactly their own
/// request and nothing else: no banner wait, no HTTP `GET`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Plan {
    pub banner: bool,
    /// Allowed to send the HTTP `GET` (when the banner rules say so).
    pub http: bool,
    pub smb: bool,
    pub rdp: bool,
    pub redis: bool,
    pub tls: bool,
}

pub(crate) fn plan(port: u16) -> Plan {
    let none = Plan {
        banner: false,
        http: false,
        smb: false,
        rdp: false,
        redis: false,
        tls: false,
    };
    match port {
        p if CONNECT_ONLY_PORTS.contains(&p) => none,
        445 => Plan { smb: true, ..none },
        3389 => Plan { rdp: true, ..none },
        6379 => Plan {
            redis: true,
            ..none
        },
        p if TLS_PORTS.contains(&p) => Plan { tls: true, ..none },
        _ => Plan {
            banner: true,
            http: true,
            ..none
        },
    }
}

async fn probe_smb(ip: IpAddr, port: u16) -> Option<SmbInfo> {
    let v2 = parse_smb2_negotiate(&exchange(ip, port, &smb2_negotiate_request()).await);
    let v1 = smb1_accepted(&exchange(ip, port, &smb1_negotiate_request()).await);
    if v2.is_none() && !v1 {
        return None;
    }
    let mut smb = v2.unwrap_or(SmbInfo {
        dialects: Vec::new(),
        smb1: false,
        signing_required: false,
        guid: None,
    });
    smb.smb1 = v1;
    Some(smb)
}

/// RDP negotiation. When the server selects TLS or NLA the same connection carries on with the
/// TLS handshake, so the certificate is recorded too.
async fn probe_rdp(ip: IpAddr, port: u16) -> Option<(RdpProto, Option<TlsInfo>)> {
    let end = Instant::now() + PROBE_DEADLINE;
    let left = || end.saturating_duration_since(Instant::now());
    let mut s = connect(ip, port, left()).await?;
    if !matches!(
        timeout(left(), s.write_all(&rdp_request())).await,
        Ok(Ok(()))
    ) {
        return None;
    }
    let resp = read_until(&mut s, MAX_READ, left(), Some(IDLE)).await;
    let proto = parse_rdp(&resp)?;
    let tls = match proto {
        // Same connection, same deadline.
        RdpProto::Tls | RdpProto::Nla => tls::probe(s, None, end).await.map(|(info, _)| info),
        RdpProto::Standard => None,
    };
    Some((proto, tls))
}

/// A TLS record header: alert (0x15) or handshake (0x16), version major 3.
fn looks_like_tls(resp: &[u8]) -> bool {
    matches!(resp, [0x15 | 0x16, 3, ..])
}

/// The HTTP `GET` over an established TLS stream, finishing by `end`.
async fn https_get<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    ip: IpAddr,
    end: Instant,
) -> Option<HttpInfo> {
    let left = || end.saturating_duration_since(Instant::now());
    if !matches!(
        timeout(left(), s.write_all(&http_request(ip))).await,
        Ok(Ok(()))
    ) {
        return None;
    }
    parse_http(&read_until(s, MAX_READ, left(), Some(IDLE)).await)
}

/// A fresh connection: TLS handshake (certificate recorded, no SNI), then optionally the HTTP
/// `GET` over TLS. Connect, handshake and `GET` share one [`PROBE_DEADLINE`].
async fn probe_tls(ip: IpAddr, port: u16, get: bool) -> (Option<TlsInfo>, Option<HttpInfo>) {
    let end = Instant::now() + PROBE_DEADLINE;
    let Some(s) = connect(ip, port, PROBE_DEADLINE).await else {
        return (None, None);
    };
    let Some((info, mut stream)) = tls::probe(s, None, end).await else {
        return (None, None);
    };
    let http = if get {
        https_get(&mut stream, ip, end).await
    } else {
        None
    };
    (Some(info), http)
}

async fn probe_redis(ip: IpAddr, port: u16) -> Option<RedisAuth> {
    parse_redis(&exchange(ip, port, &redis_request()).await)
}

/// Read-only re-probe for the assessment checks: send `request` on a fresh connection and
/// return the (capped, deadline-bounded) reply. Empty on any failure.
pub async fn reprobe_exchange(ip: IpAddr, port: u16, request: &[u8]) -> Vec<u8> {
    exchange(ip, port, request).await
}

/// As [`reprobe_exchange`], over TLS: handshake as in the Devices scan (certificate not
/// validated, no SNI), then `request`. Connect, handshake and exchange share one deadline.
pub async fn reprobe_exchange_tls(ip: IpAddr, port: u16, request: &[u8]) -> Vec<u8> {
    let end = Instant::now() + PROBE_DEADLINE;
    let left = || end.saturating_duration_since(Instant::now());
    let Some(s) = connect(ip, port, left()).await else {
        return Vec::new();
    };
    let Some((_, mut stream)) = tls::probe(s, None, end).await else {
        return Vec::new();
    };
    if !matches!(timeout(left(), stream.write_all(request)).await, Ok(Ok(()))) {
        return Vec::new();
    }
    read_until(&mut stream, MAX_READ, left(), Some(IDLE)).await
}

/// Read-only re-probe: connect, send nothing, read the server-first banner (same deadlines
/// and caps as [`inspect_port`]). Empty on any failure.
pub async fn reprobe_banner(ip: IpAddr, port: u16) -> Vec<u8> {
    let Some(mut s) = connect(ip, port, PROBE_DEADLINE).await else {
        return Vec::new();
    };
    read_until(&mut s, BANNER_MAX, BANNER_WAIT, Some(IDLE)).await
}

/// Inspect one open TCP port, read-only (spec 7.3), following [`plan`].
pub async fn inspect_port(ip: IpAddr, port: u16) -> PortInfo {
    inspect(ip, port, port).await
}

/// Test seam: inspect `port` as if it were the well-known port `role` (which probes it gets,
/// how its banner is read). Lets job tests run a fake Redis on an ephemeral loopback port.
#[cfg(test)]
pub(crate) async fn inspect_port_as(ip: IpAddr, port: u16, role: u16) -> PortInfo {
    inspect(ip, port, role).await
}

/// Connections go to `port`; the probe choice follows `role`.
async fn inspect(ip: IpAddr, port: u16, role: u16) -> PortInfo {
    let plan = plan(role);
    let mut info = PortInfo::new(port);
    if plan.tls {
        // No plaintext bytes are sent to these ports: handshake first, and on the HTTPS ports
        // the HTTP `GET` goes over the TLS stream.
        let https = matches!(role, 443 | 8443 | 9443);
        let (tls, http) = probe_tls(ip, port, https).await;
        info.tls = tls;
        info.http = http;
        if https && info.tls.is_some() {
            info.service = Service::Https;
        }
        return info;
    }
    if plan.smb {
        if let Some(smb) = probe_smb(ip, port).await {
            info.service = Service::Smb;
            info.smb = Some(smb);
        }
        return info;
    }
    if plan.rdp {
        if let Some((p, tls)) = probe_rdp(ip, port).await {
            info.service = Service::Rdp;
            info.rdp = Some(p);
            info.tls = tls;
        }
        return info;
    }
    if plan.redis {
        if let Some(a) = probe_redis(ip, port).await {
            info.service = Service::Redis;
            info.redis = Some(a);
        }
        return info;
    }

    // One 3 s deadline for connect plus banner read.
    let end = Instant::now() + PROBE_DEADLINE;
    let mut banner = Vec::new();
    if plan.banner {
        let Some(mut s) = connect(ip, port, PROBE_DEADLINE).await else {
            return info;
        };
        let wait = BANNER_WAIT.min(end.saturating_duration_since(Instant::now()));
        banner = read_until(&mut s, BANNER_MAX, wait, Some(IDLE)).await;
    }
    let (service, version) = identify_banner_for_port(role, &banner);
    info.service = service;
    info.version = version;
    if !banner.is_empty() {
        info.banner = Some(sanitize(banner.trim_ascii_end(), BANNER_MAX));
    }

    // GET only when nothing was said first, or (known web ports) the banner was not recognised.
    let want_http = plan.http
        && (banner.is_empty() || (service == Service::Unknown && HTTP_PORTS.contains(&role)));
    if want_http {
        let resp = exchange(ip, port, &http_request(ip)).await;
        if looks_like_tls(&resp) {
            // A TLS alert or handshake answered the plaintext GET: HTTPS on an unusual port.
            let (tls, http) = probe_tls(ip, port, true).await;
            info.service = Service::Https;
            info.tls = tls;
            info.http = http;
        } else if let Some(h) = parse_http(&resp) {
            if info.service == Service::Unknown {
                info.service = Service::Http;
            }
            info.http = Some(h);
        }
    }
    info
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::time::Instant;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    const LO: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    #[tokio::test]
    async fn endless_stream_is_capped() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let chunk = vec![b'A'; 8192];
            // 1 MB, written in a loop; stops when the reader goes away.
            for _ in 0..128 {
                if s.write_all(&chunk).await.is_err() {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        let mut c = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let t = Instant::now();
        let got = read_capped(&mut c, 65536, Duration::from_secs(3)).await;
        assert_eq!(got.len(), 65536);
        assert!(
            t.elapsed() < Duration::from_millis(3500),
            "{:?}",
            t.elapsed()
        );
    }

    #[tokio::test]
    async fn trickling_stream_stops_at_deadline_with_partial_data() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            loop {
                if s.write_all(b"x").await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
        let mut c = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let t = Instant::now();
        let got = read_capped(&mut c, 65536, Duration::from_millis(400)).await;
        assert!(
            t.elapsed() < Duration::from_millis(900),
            "{:?}",
            t.elapsed()
        );
        assert!(!got.is_empty() && got.len() < 20, "{}", got.len());
    }

    #[tokio::test]
    async fn read_capped_returns_at_eof() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            s.write_all(b"hello").await.unwrap();
        });
        let mut c = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let t = Instant::now();
        assert_eq!(
            read_capped(&mut c, 100, Duration::from_secs(3)).await,
            b"hello"
        );
        assert!(t.elapsed() < Duration::from_secs(1));
    }

    #[tokio::test]
    async fn inspect_port_reads_ssh_banner() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            s.write_all(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n")
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        let t = Instant::now();
        let info = inspect_port(LO, port).await;
        assert!(
            t.elapsed() < Duration::from_millis(1800),
            "{:?}",
            t.elapsed()
        );
        assert_eq!(info.port, port);
        assert_eq!(info.service, Service::Ssh);
        assert_eq!(
            info.version.as_deref(),
            Some("OpenSSH_9.6p1 Ubuntu-3ubuntu13")
        );
        assert!(info.banner.unwrap().starts_with("SSH-2.0-OpenSSH"));
        assert!(info.http.is_none() && info.tls.is_none() && info.smb.is_none());
    }

    #[tokio::test]
    async fn inspect_port_sends_exact_get_when_banner_is_empty() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            // Silent for the banner window; the first connection is the banner read.
            let (_first, _) = l.accept().await.unwrap();
            let (mut s, _) = l.accept().await.unwrap();
            let mut req = Vec::new();
            let mut buf = [0u8; 512];
            while !req.ends_with(b"\r\n\r\n") {
                let n = s.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                req.extend_from_slice(&buf[..n]);
            }
            let _ = tx.send(req);
            s.write_all(
                b"HTTP/1.1 302 Found\r\nServer: tiny\r\nLocation: /x\r\n\r\n<title>Hi</title>",
            )
            .await
            .unwrap();
        });
        let info = inspect_port(LO, port).await;
        assert_eq!(
            rx.await.unwrap(),
            b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nUser-Agent: netsec\r\nConnection: close\r\n\r\n"
        );
        assert_eq!(info.service, Service::Http);
        let h = info.http.unwrap();
        assert_eq!(
            (h.status, h.title.as_deref(), h.location.as_deref()),
            (302, Some("Hi"), Some("/x"))
        );
    }

    #[tokio::test]
    async fn inspect_closed_port_is_unknown() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        let info = inspect_port(LO, port).await;
        assert_eq!(info.service, Service::Unknown);
        assert!(info.banner.is_none() && info.http.is_none());
    }

    #[test]
    fn plans_per_port() {
        let only = |p: Plan| {
            [p.banner, p.http, p.smb, p.rdp, p.redis, p.tls]
                .iter()
                .filter(|x| **x)
                .count()
        };
        let r = plan(6379);
        assert!(r.redis && only(r) == 1);
        let s = plan(445);
        assert!(s.smb && only(s) == 1);
        let d = plan(3389);
        assert!(d.rdp && only(d) == 1);
        let w = plan(80);
        assert!(w.banner && w.http && only(w) == 2);
        let u = plan(12345);
        assert!(u.banner && u.http && only(u) == 2);
        let t = plan(443);
        assert!(t.tls && only(t) == 1);
    }

    #[test]
    fn printer_ports_are_connect_only() {
        for port in [9100, 9101, 9102, 9103, 9104, 9105, 9106, 9107, 515] {
            let p = plan(port);
            assert!(
                !(p.banner || p.http || p.smb || p.rdp || p.redis || p.tls),
                "port {port} must get no probe: {p:?}"
            );
        }
        // Neighbours keep the default plan.
        assert!(plan(9108).http && plan(514).http);
    }

    #[tokio::test]
    async fn raw_printer_port_receives_nothing() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let got = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let g = std::sync::Arc::clone(&got);
        tokio::spawn(async move {
            // A silent JetDirect-like server: never speaks, counts every byte received.
            while let Ok((mut s, _)) = l.accept().await {
                let g = std::sync::Arc::clone(&g);
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        g.fetch_add(n, std::sync::atomic::Ordering::SeqCst);
                    }
                });
            }
        });
        let info = inspect_port_as(LO, port, 9100).await;
        // Anything sent late would still arrive within this window.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(got.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(info.http.is_none() && info.tls.is_none());
    }

    #[tokio::test]
    async fn redis_probe_sends_exactly_ping() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut got = Vec::new();
            let mut buf = [0u8; 256];
            while !got.ends_with(b"\r\n") {
                let n = s.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            s.write_all(b"+PONG\r\n").await.unwrap();
            // Anything else sent afterwards would show up here.
            let mut rest = Vec::new();
            let _ =
                tokio::time::timeout(Duration::from_millis(700), s.read_to_end(&mut rest)).await;
            let _ = tx.send((got, rest));
        });
        assert_eq!(probe_redis(LO, port).await, Some(RedisAuth::Open));
        let (got, rest) = rx.await.unwrap();
        assert_eq!(got, b"PING\r\n");
        assert!(rest.is_empty());
    }

    /// TLS server on loopback: answers every request with a small HTTP page. `rdp` makes it
    /// speak the X.224 negotiation first, selecting TLS.
    async fn tls_web_server(rdp: bool) -> (u16, tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let acc = tls::tests::acceptor();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = l.accept().await.unwrap();
                let acc = acc.clone();
                let tx = tx.clone();
                tokio::spawn(async move {
                    if rdp {
                        let mut req = [0u8; 19];
                        s.read_exact(&mut req).await.unwrap();
                        s.write_all(&[
                            3, 0, 0, 0x13, 0x0e, 0xd0, 0, 0, 0x12, 0x34, 0, 2, 0, 8, 0, 1, 0, 0, 0,
                        ])
                        .await
                        .unwrap();
                    }
                    let Ok(mut t) = acc.accept(s).await else {
                        return;
                    };
                    let mut req = Vec::new();
                    let mut buf = [0u8; 512];
                    while !req.ends_with(b"\r\n\r\n") {
                        match t.read(&mut buf).await {
                            Ok(n) if n > 0 => req.extend_from_slice(&buf[..n]),
                            _ => return,
                        }
                    }
                    let _ = tx.send(req);
                    let _ = t
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nServer: tls-tiny\r\n\r\n<title>Secure</title>",
                        )
                        .await;
                    let _ = t.shutdown().await;
                });
            }
        });
        (port, rx)
    }

    #[tokio::test]
    async fn https_probe_sends_get_over_tls() {
        let (port, mut rx) = tls_web_server(false).await;
        let (tls, http) = probe_tls(LO, port, true).await;
        let tls = tls.unwrap();
        assert_eq!(tls.version, "TLSv1_3");
        assert_eq!(tls.subject, "CN=netsec-test");
        assert_eq!(
            rx.recv().await.unwrap(),
            b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nUser-Agent: netsec\r\nConnection: close\r\n\r\n"
        );
        let h = http.unwrap();
        assert_eq!((h.status, h.title.as_deref()), (200, Some("Secure")));
    }

    #[tokio::test]
    async fn tls_without_get_sends_no_request() {
        let (port, mut rx) = tls_web_server(false).await;
        let (tls, http) = probe_tls(LO, port, false).await;
        assert!(tls.is_some() && http.is_none());
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn http_port_that_speaks_tls_becomes_https() {
        let (port, _rx) = tls_web_server(false).await;
        // A random loopback port gets the default plan: banner wait, plaintext GET, then TLS.
        let info = inspect_port(LO, port).await;
        assert_eq!(info.service, Service::Https);
        assert_eq!(info.tls.unwrap().sha256.len(), 64);
        assert_eq!(info.http.unwrap().title.as_deref(), Some("Secure"));
    }

    #[tokio::test]
    async fn rdp_tls_records_certificate() {
        let (port, _rx) = tls_web_server(true).await;
        let (proto, tls) = probe_rdp(LO, port).await.unwrap();
        assert_eq!(proto, RdpProto::Tls);
        assert_eq!(tls.unwrap().subject, "CN=netsec-test");
    }

    #[tokio::test]
    async fn is_tls_record_detection() {
        assert!(looks_like_tls(&[0x15, 3, 3, 0, 2, 2, 40]));
        assert!(looks_like_tls(&[0x16, 3, 1]));
        assert!(!looks_like_tls(b"HTTP/1.1 200"));
        assert!(!looks_like_tls(&[0x15]));
        assert!(!looks_like_tls(&[0x15, 2]));
    }

    #[tokio::test]
    async fn rdp_tls_stall_shares_one_deadline() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut req = [0u8; 19];
            s.read_exact(&mut req).await.unwrap();
            s.write_all(&[
                3, 0, 0, 0x13, 0x0e, 0xd0, 0, 0, 0x12, 0x34, 0, 2, 0, 8, 0, 1, 0, 0, 0,
            ])
            .await
            .unwrap();
            tokio::time::sleep(Duration::from_secs(8)).await;
        });
        let t = Instant::now();
        let r = probe_rdp(LO, port).await.unwrap();
        assert_eq!(r, (RdpProto::Tls, None));
        assert!(
            t.elapsed() < Duration::from_millis(3300),
            "{:?}",
            t.elapsed()
        );
    }

    #[tokio::test]
    async fn https_stalled_get_shares_one_deadline() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let acc = tls::tests::acceptor();
        tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            tokio::time::sleep(Duration::from_millis(1500)).await;
            let _t = acc.accept(s).await;
            tokio::time::sleep(Duration::from_secs(8)).await;
        });
        let t = Instant::now();
        let (tls, http) = probe_tls(LO, port, true).await;
        assert!(tls.is_some() && http.is_none());
        assert!(
            t.elapsed() < Duration::from_millis(3300),
            "{:?}",
            t.elapsed()
        );
    }

    #[tokio::test]
    async fn reprobe_exchange_tls_sends_the_request_inside_tls() {
        let (port, mut rx) = tls_web_server(false).await;
        let got = reprobe_exchange_tls(LO, port, b"GET /x HTTP/1.1\r\nHost: h\r\n\r\n").await;
        assert!(
            got.starts_with(b"HTTP/1.1 "),
            "{:?}",
            String::from_utf8_lossy(&got)
        );
        let req = rx.recv().await.unwrap();
        assert!(req.starts_with(b"GET /x HTTP/1.1\r\n"));
    }

    #[tokio::test]
    async fn reprobe_exchange_tls_is_empty_on_a_closed_or_plain_port() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        assert!(reprobe_exchange_tls(LO, port, b"x").await.is_empty());
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
        });
        assert!(reprobe_exchange_tls(LO, port, b"x").await.is_empty());
    }
}
