//! Read-only service inspection. Parsers are pure functions over bytes; only [`inspect_port`]
//! and [`read_capped`] touch the network. The only bytes ever sent are the HTTP `GET`, the SMB
//! negotiate requests, the RDP connection request and Redis `PING`.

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
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout, timeout_at};

pub use banner::identify_banner;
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

/// Inspect one open TCP port, read-only (spec 7.3).
pub async fn inspect_port(ip: IpAddr, port: u16) -> PortInfo {
    let mut info = PortInfo::new(port);
    if TLS_PORTS.contains(&port) {
        // Task 6: tls::probe(ip, port) fills `info.tls`; HTTPS then gets the HTTP probe over TLS.
        // No plaintext bytes are sent to these ports here.
        if matches!(port, 443 | 8443 | 9443) {
            info.service = Service::Https;
        }
        return info;
    }

    let Some(mut s) = connect(ip, port, PROBE_DEADLINE).await else {
        return info;
    };
    let banner = read_until(&mut s, BANNER_MAX, BANNER_WAIT, Some(IDLE)).await;
    drop(s);
    let (service, version) = identify_banner(&banner);
    info.service = service;
    info.version = version;
    if !banner.is_empty() {
        info.banner = Some(sanitize(banner.trim_ascii_end(), BANNER_MAX));
    }

    let want_http =
        banner.is_empty() || (service == Service::Unknown && HTTP_PORTS.contains(&port));
    if want_http {
        let resp = exchange(ip, port, &http_request(ip)).await;
        if let Some(h) = parse_http(&resp) {
            if info.service == Service::Unknown {
                info.service = Service::Http;
            }
            info.http = Some(h);
        }
        // Task 6: a TLS alert here means an HTTPS port on a non-standard number; run tls::probe.
    }

    match port {
        445 => {
            let v2 = parse_smb2_negotiate(&exchange(ip, port, &smb2_negotiate_request()).await);
            let v1 = smb1_accepted(&exchange(ip, port, &smb1_negotiate_request()).await);
            if v2.is_some() || v1 {
                let mut smb = v2.unwrap_or(SmbInfo {
                    dialects: Vec::new(),
                    smb1: false,
                    signing_required: false,
                    guid: None,
                });
                smb.smb1 = v1;
                info.service = Service::Smb;
                info.smb = Some(smb);
            }
        }
        3389 => {
            // Task 6: when the selected protocol is TLS or NLA, record the certificate too.
            if let Some(p) = parse_rdp(&exchange(ip, port, &rdp_request()).await) {
                info.service = Service::Rdp;
                info.rdp = Some(p);
            }
        }
        6379 => {
            if let Some(a) = parse_redis(&exchange(ip, port, &redis_request()).await) {
                info.service = Service::Redis;
                info.redis = Some(a);
            }
        }
        _ => {}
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
}
