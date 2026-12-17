//! Loopback CONNECT proxy. Per connection it either tunnels (bytes relayed
//! unchanged, the client sees the origin's own certificate) or intercepts
//! (client TLS terminated with a minted leaf, verified upstream TLS, HTTP/1.1
//! exchanges observed from copies of the relayed plaintext).
//!
//! Nothing decrypted is logged: tracing carries host, decision and error kinds.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::panic::AssertUnwindSafe;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use netsec_core::parse::tls::{Extract, MAX_HELLO_STREAM, extract_handshake, parse_client_hello};
use rustls::pki_types::ServerName;
use rustls::server::{ClientHello, NoServerSessionStorage, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::decide::{
    ClientInfo, ClientResolver, Decision, PinSet, Policy, TunnelReason, decide, decide_pre,
    norm_host,
};
use crate::upstream::ring_provider;
use crate::{Exchange, Http1Observer, LeafCache, TlsiError};

const HEAD_CAP: usize = 8 * 1024;
const HEAD_TIMEOUT: Duration = Duration::from_secs(10);
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const EVENT_TIMEOUT: Duration = Duration::from_secs(1);
const RELAY_BUF: usize = 16 * 1024;

const RESP_200: &[u8] = b"HTTP/1.1 200 Connection established\r\n\r\n";
const RESP_400: &[u8] =
    b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
const RESP_431: &[u8] =
    b"HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
const RESP_502: &[u8] =
    b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

#[derive(Debug, Clone)]
pub enum ProxyEvent {
    /// Emitted once the upstream socket is connected and the decision made.
    Connection {
        client: Option<ClientInfo>,
        host: String,
        port: u16,
        decision: Decision,
        /// The client's own address (our accepted peer address).
        client_local: SocketAddr,
        upstream_local: Option<SocketAddr>,
        upstream_remote: Option<SocketAddr>,
        /// Raw ClientHello handshake message (no record headers).
        client_hello: Option<Vec<u8>>,
    },
    Exchange(Exchange),
    Pinned {
        app_key: String,
        host: String,
    },
    UpstreamCertInvalid {
        app_key: String,
        host: String,
        reason: String,
    },
    Closed {
        client_local: SocketAddr,
    },
}

pub struct ProxyDeps {
    pub leaves: Arc<LeafCache>,
    pub resolver: Arc<dyn ClientResolver>,
    /// Upstream client config (verifier from `upstream_verifier`; tests inject
    /// one trusting a test CA). ALPN is forced to `http/1.1`.
    pub upstream: Arc<rustls::ClientConfig>,
    pub pins: Arc<PinSet>,
    pub max_conns: usize,
    pub idle_timeout: Duration,
    /// Events dropped because the channel was full (exchanges) or stuck.
    pub dropped_events: Arc<AtomicU64>,
}

pub struct Proxy {
    listeners: Vec<TcpListener>,
    port: u16,
}

fn allowed_ip(ip: IpAddr) -> bool {
    ip == IpAddr::V4(Ipv4Addr::LOCALHOST) || ip == IpAddr::V6(Ipv6Addr::LOCALHOST)
}

impl Proxy {
    /// `127.0.0.1:port` and `[::1]:port`.
    pub fn loopback_addrs(port: u16) -> [SocketAddr; 2] {
        [
            SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            SocketAddr::from((Ipv6Addr::LOCALHOST, port)),
        ]
    }

    /// Binds every address; only `127.0.0.1` and `::1` are accepted. A port of
    /// 0 after the first bound address reuses that address's port. An IPv6
    /// address that fails to bind is tolerated when something else bound.
    pub async fn bind(addrs: &[SocketAddr]) -> Result<Proxy, TlsiError> {
        if addrs.is_empty() {
            return Err(TlsiError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "no listen address",
            )));
        }
        if let Some(a) = addrs.iter().find(|a| !allowed_ip(a.ip())) {
            return Err(TlsiError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("refusing to listen on non-loopback address {a}"),
            )));
        }
        let mut listeners = Vec::new();
        let mut port = 0;
        for a in addrs {
            let mut a = *a;
            if a.port() == 0 && port != 0 {
                a.set_port(port);
            }
            match TcpListener::bind(a).await {
                Ok(l) => {
                    if port == 0 {
                        port = l.local_addr()?.port();
                    }
                    listeners.push(l);
                }
                Err(e) if a.is_ipv6() => {
                    warn!(addr = %a, error = %e, "tlsi: cannot listen on IPv6 loopback")
                }
                Err(e) => return Err(e.into()),
            }
        }
        if listeners.is_empty() {
            return Err(TlsiError::Io(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "no loopback listener could be bound",
            )));
        }
        Ok(Proxy { listeners, port })
    }

    pub fn local_port(&self) -> u16 {
        self.port
    }

    pub fn local_addrs(&self) -> Vec<SocketAddr> {
        self.listeners
            .iter()
            .filter_map(|l| l.local_addr().ok())
            .collect()
    }

    /// Accepts until `cancel`; then stops listening, cancels every connection
    /// and returns when they are gone.
    pub async fn run(
        self,
        deps: ProxyDeps,
        events: mpsc::Sender<ProxyEvent>,
        policy: watch::Receiver<Arc<Policy>>,
        cancel: CancellationToken,
    ) {
        let mut upstream = (*deps.upstream).clone();
        upstream.alpn_protocols = vec![b"http/1.1".to_vec()];
        let sh = Arc::new(Shared {
            leaves: deps.leaves,
            resolver: deps.resolver,
            upstream: Arc::new(upstream),
            pins: deps.pins,
            idle: deps.idle_timeout,
            dropped: deps.dropped_events,
            events,
        });
        let sem = Arc::new(Semaphore::new(deps.max_conns.max(1)));
        let mut tasks = JoinSet::new();
        let listeners = self.listeners;
        loop {
            let accepted = tokio::select! {
                _ = cancel.cancelled() => break,
                r = std::future::poll_fn(|cx| poll_accept_any(&listeners, cx)) => r,
            };
            while tasks.try_join_next().is_some() {}
            let (stream, peer) = match accepted {
                Ok(x) => x,
                Err(e) => {
                    warn!(error = %e, "tlsi: accept failed");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let Ok(permit) = sem.clone().try_acquire_owned() else {
                debug!(%peer, "tlsi: connection limit reached, closing");
                drop(stream);
                continue;
            };
            let pol = policy.borrow().clone();
            let sh = sh.clone();
            let child = cancel.child_token();
            tasks.spawn(async move {
                let _permit = permit;
                tokio::select! {
                    _ = child.cancelled() => {}
                    _ = serve(&sh, stream, peer, pol) => {}
                }
            });
        }
        drop(listeners);
        while tasks.join_next().await.is_some() {}
    }
}

fn poll_accept_any(
    ls: &[TcpListener],
    cx: &mut Context<'_>,
) -> Poll<io::Result<(TcpStream, SocketAddr)>> {
    for l in ls {
        if let Poll::Ready(r) = l.poll_accept(cx) {
            return Poll::Ready(r);
        }
    }
    Poll::Pending
}

struct Shared {
    leaves: Arc<LeafCache>,
    resolver: Arc<dyn ClientResolver>,
    upstream: Arc<rustls::ClientConfig>,
    pins: Arc<PinSet>,
    idle: Duration,
    dropped: Arc<AtomicU64>,
    events: mpsc::Sender<ProxyEvent>,
}

impl Shared {
    /// Control events: wait briefly for room, then drop and count.
    async fn send(&self, ev: ProxyEvent) {
        match timeout(EVENT_TIMEOUT, self.events.send(ev)).await {
            Ok(Ok(())) => {}
            _ => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Exchanges: never wait (the relay must not block on the consumer).
    fn try_send(&self, ev: ProxyEvent) {
        if self.events.try_send(ev).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Sends `Closed` however the connection ends (including cancellation).
struct ClosedGuard<'a> {
    sh: &'a Shared,
    client_local: SocketAddr,
}

impl Drop for ClosedGuard<'_> {
    fn drop(&mut self) {
        self.sh.try_send(ProxyEvent::Closed {
            client_local: self.client_local,
        });
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

// ---------------------------------------------------------------- request head

#[derive(Debug, PartialEq, Eq)]
enum Request {
    Connect {
        host: String,
        port: u16,
    },
    /// Plain HTTP, absolute-form target; `head` is the rewritten head.
    Http {
        host: String,
        port: u16,
        head: Vec<u8>,
    },
}

enum HeadError {
    TooLarge,
    Closed,
}

async fn read_head(s: &mut TcpStream) -> Result<(Vec<u8>, Vec<u8>), HeadError> {
    let fut = async {
        let mut buf = Vec::with_capacity(1024);
        let mut tmp = [0u8; 2048];
        loop {
            if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let rest = buf.split_off(i + 4);
                return Ok((buf, rest));
            }
            if buf.len() >= HEAD_CAP {
                return Err(HeadError::TooLarge);
            }
            let want = tmp.len().min(HEAD_CAP - buf.len());
            match s.read(&mut tmp[..want]).await {
                Ok(0) | Err(_) => return Err(HeadError::Closed),
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
            }
        }
    };
    timeout(HEAD_TIMEOUT, fut)
        .await
        .unwrap_or(Err(HeadError::Closed))
}

/// `host[:port]` or `[v6]:port`; returns the normalized host (no brackets,
/// lower-case, no trailing dot).
fn parse_authority(a: &str, default_port: Option<u16>) -> Option<(String, u16)> {
    let (host, port) = if let Some(r) = a.strip_prefix('[') {
        let (h, rest) = r.split_once(']')?;
        h.parse::<Ipv6Addr>().ok()?;
        let port = match rest.strip_prefix(':') {
            Some(p) => p,
            None if rest.is_empty() => "",
            None => return None,
        };
        (h, port)
    } else {
        match a.rsplit_once(':') {
            Some((h, p)) => (h, p),
            None => (a, ""),
        }
    };
    let port = if port.is_empty() {
        default_port?
    } else {
        port.parse::<u16>().ok().filter(|p| *p != 0)?
    };
    let ok = !host.is_empty()
        && host.len() <= 253
        && (host.parse::<IpAddr>().is_ok()
            || host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')));
    ok.then(|| (norm_host(host), port))
}

fn parse_request(head: &[u8]) -> Option<Request> {
    let text = std::str::from_utf8(head).ok()?;
    let mut lines = text.split("\r\n");
    let first = lines.next()?;
    let mut parts = first.split(' ');
    let (method, target, version) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some()
        || !version.starts_with("HTTP/1.")
        || method.is_empty()
        || !method.bytes().all(|b| b.is_ascii_uppercase())
    {
        return None;
    }
    if method == "CONNECT" {
        let (host, port) = parse_authority(target, None)?;
        return Some(Request::Connect { host, port });
    }
    let lower = target.get(..7)?.to_ascii_lowercase();
    if lower != "http://" {
        return None;
    }
    let rest = &target[7..];
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..end];
    if authority.contains('@') {
        return None;
    }
    let (host, port) = parse_authority(authority, Some(80))?;
    let path = match &rest[end..] {
        "" => "/".to_string(),
        p if p.starts_with('?') => format!("/{p}"),
        p => p.to_string(),
    };
    let mut out = format!("{method} {path} {version}\r\n");
    let mut has_host = false;
    for line in lines.filter(|l| !l.is_empty()) {
        let name = line.split(':').next().unwrap_or("").trim();
        if [
            "proxy-connection",
            "proxy-authorization",
            "connection",
            "keep-alive",
        ]
        .iter()
        .any(|h| name.eq_ignore_ascii_case(h))
        {
            continue;
        }
        has_host |= name.eq_ignore_ascii_case("host");
        out.push_str(line);
        out.push_str("\r\n");
    }
    if !has_host {
        out.push_str(&format!("Host: {authority}\r\n"));
    }
    out.push_str("Connection: close\r\n\r\n");
    Some(Request::Http {
        host,
        port,
        head: out.into_bytes(),
    })
}

async fn connect_upstream(host: &str, port: u16) -> Option<TcpStream> {
    let s = timeout(CONNECT_TIMEOUT, TcpStream::connect((host, port)))
        .await
        .ok()?
        .ok()?;
    let _ = s.set_nodelay(true);
    Some(s)
}

// ---------------------------------------------------------------- connection

async fn serve(sh: &Shared, mut client: TcpStream, peer: SocketAddr, policy: Arc<Policy>) {
    let _ = client.set_nodelay(true);
    let Ok(local) = client.local_addr() else {
        return;
    };
    let (head, rest) = match read_head(&mut client).await {
        Ok(x) => x,
        Err(HeadError::TooLarge) => {
            let _ = client.write_all(RESP_431).await;
            return;
        }
        Err(HeadError::Closed) => return,
    };
    let Some(req) = parse_request(&head) else {
        let _ = client.write_all(RESP_400).await;
        return;
    };
    let resolver = sh.resolver.clone();
    let info = tokio::task::spawn_blocking(move || resolver.resolve(peer, local))
        .await
        .ok()
        .flatten();
    match req {
        Request::Http { host, port, head } => {
            plain_http(sh, client, peer, info, host, port, head, rest).await;
        }
        Request::Connect { host, port } => {
            connect(sh, client, peer, info, host, port, rest, &policy).await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn plain_http(
    sh: &Shared,
    mut client: TcpStream,
    peer: SocketAddr,
    info: Option<ClientInfo>,
    host: String,
    port: u16,
    head: Vec<u8>,
    rest: Vec<u8>,
) {
    let Some(mut up) = connect_upstream(&host, port).await else {
        let _ = client.write_all(RESP_502).await;
        return;
    };
    let decision = Decision::Tunnel(TunnelReason::PlainHttp);
    debug!(%host, port, ?decision, "tlsi: connection");
    emit_connection(sh, info, &host, port, decision, peer, &up, None).await;
    let _closed = ClosedGuard {
        sh,
        client_local: peer,
    };
    if up.write_all(&head).await.is_err() || up.write_all(&rest).await.is_err() {
        return;
    }
    relay(client, up, sh.idle, |_| {}, |_| {}).await;
}

#[allow(clippy::too_many_arguments)]
async fn emit_connection(
    sh: &Shared,
    client: Option<ClientInfo>,
    host: &str,
    port: u16,
    decision: Decision,
    client_local: SocketAddr,
    up: &TcpStream,
    client_hello: Option<Vec<u8>>,
) {
    sh.send(ProxyEvent::Connection {
        client,
        host: host.to_string(),
        port,
        decision,
        client_local,
        upstream_local: up.local_addr().ok(),
        upstream_remote: up.peer_addr().ok(),
        client_hello,
    })
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn connect(
    sh: &Shared,
    mut client: TcpStream,
    peer: SocketAddr,
    info: Option<ClientInfo>,
    host: String,
    port: u16,
    mut buf: Vec<u8>,
    policy: &Policy,
) {
    let Some(mut up) = connect_upstream(&host, port).await else {
        debug!(%host, port, "tlsi: upstream connect failed");
        let _ = client.write_all(RESP_502).await;
        return;
    };
    if client.write_all(RESP_200).await.is_err() {
        return;
    }

    if let Some(reason) = decide_pre(info.as_ref(), &host, policy, &sh.pins) {
        // Tunnel regardless of the hello: forward bytes as they arrive and
        // only watch them for a ClientHello (no added latency, no stall for
        // protocols where the server speaks first).
        let decision = Decision::Tunnel(reason);
        let Ok(hello) = sniff_forward(&mut client, &mut up, buf).await else {
            return;
        };
        debug!(%host, port, ?decision, "tlsi: connection");
        emit_connection(sh, info, &host, port, decision, peer, &up, hello).await;
        let _closed = ClosedGuard {
            sh,
            client_local: peer,
        };
        relay(client, up, sh.idle, |_| {}, |_| {}).await;
        return;
    }

    // Candidate for interception: hold the hello until the decision is made.
    let hello = read_hello(&mut client, &mut buf).await;
    let parsed = hello.as_deref().and_then(parse_client_hello);
    let decision = match &parsed {
        None => Decision::Tunnel(TunnelReason::NoClientHello),
        Some(ch) => {
            let alpn: Vec<Vec<u8>> = ch.alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
            let d = decide(info.as_ref(), &host, &alpn, policy, &sh.pins);
            let sni_present = ch.extensions.contains(&0);
            if d == Decision::Intercept && sni_present && ch.sni.as_deref() != Some(host.as_str()) {
                Decision::Tunnel(TunnelReason::SniMismatch)
            } else {
                d
            }
        }
    };
    debug!(%host, port, ?decision, "tlsi: connection");
    emit_connection(sh, info.clone(), &host, port, decision, peer, &up, hello).await;
    let _closed = ClosedGuard {
        sh,
        client_local: peer,
    };
    match (decision, info) {
        (Decision::Intercept, Some(info)) => {
            intercept(sh, client, up, buf, &info, &host, port).await;
        }
        _ => {
            if up.write_all(&buf).await.is_ok() {
                relay(client, up, sh.idle, |_| {}, |_| {}).await;
            }
        }
    }
}

/// Buffers (without forwarding) until the first handshake message is complete.
async fn read_hello(client: &mut TcpStream, buf: &mut Vec<u8>) -> Option<Vec<u8>> {
    let deadline = tokio::time::Instant::now() + HELLO_TIMEOUT;
    let mut tmp = [0u8; 4096];
    loop {
        match extract_handshake(buf) {
            Extract::Done(m) => return Some(m.into_owned()),
            Extract::NotTls => return None,
            Extract::NeedMore => {}
        }
        if buf.len() >= MAX_HELLO_STREAM {
            return None;
        }
        let want = tmp.len().min(MAX_HELLO_STREAM - buf.len());
        match tokio::time::timeout_at(deadline, client.read(&mut tmp[..want])).await {
            Ok(Ok(n)) if n > 0 => buf.extend_from_slice(&tmp[..n]),
            _ => return None,
        }
    }
}

/// Forwards client bytes upstream as they arrive while looking for the
/// ClientHello. Stops looking when it is found, the stream is not TLS, the
/// server speaks first, the client closes, or the hello timeout passes.
async fn sniff_forward(
    client: &mut TcpStream,
    up: &mut TcpStream,
    mut seen: Vec<u8>,
) -> io::Result<Option<Vec<u8>>> {
    up.write_all(&seen).await?;
    let deadline = tokio::time::Instant::now() + HELLO_TIMEOUT;
    let mut tmp = vec![0u8; 4096];
    let mut pb = [0u8; 1];
    loop {
        match extract_handshake(&seen) {
            Extract::Done(m) => return Ok(Some(m.into_owned())),
            Extract::NotTls => return Ok(None),
            Extract::NeedMore => {}
        }
        if seen.len() >= MAX_HELLO_STREAM {
            return Ok(None);
        }
        let n = tokio::select! {
            r = client.read(&mut tmp) => r?,
            _ = up.peek(&mut pb) => return Ok(None),
            _ = tokio::time::sleep_until(deadline) => return Ok(None),
        };
        if n == 0 {
            return Ok(None);
        }
        up.write_all(&tmp[..n]).await?;
        seen.extend_from_slice(&tmp[..n]);
    }
}

#[derive(Debug)]
struct OneCert(Arc<CertifiedKey>);

impl ResolvesServerCert for OneCert {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

fn server_config(leaf: Arc<CertifiedKey>) -> Result<Arc<rustls::ServerConfig>, rustls::Error> {
    let mut cfg = rustls::ServerConfig::builder_with_provider(ring_provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(OneCert(leaf)));
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    cfg.session_storage = Arc::new(NoServerSessionStorage {});
    cfg.send_tls13_tickets = 0;
    Ok(Arc::new(cfg))
}

fn rustls_error(e: &io::Error) -> Option<&rustls::Error> {
    e.get_ref().and_then(|i| i.downcast_ref::<rustls::Error>())
}

/// Reason string if the upstream handshake failed on certificate validation.
fn upstream_cert_reason(e: &io::Error) -> Option<String> {
    match rustls_error(e)? {
        rustls::Error::InvalidCertificate(rustls::CertificateError::Other(o)) => {
            Some(o.0.to_string())
        }
        rustls::Error::InvalidCertificate(ce) => Some(format!("{ce:?}")),
        _ => None,
    }
}

/// The client gave up on our handshake after seeing our certificate: it sent
/// an alert, or closed/reset the connection mid-handshake.
fn is_client_abort(e: &io::Error) -> bool {
    if let Some(r) = rustls_error(e) {
        return matches!(r, rustls::Error::AlertReceived(_));
    }
    matches!(
        e.kind(),
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
    )
}

async fn intercept(
    sh: &Shared,
    client: TcpStream,
    up: TcpStream,
    hello_bytes: Vec<u8>,
    info: &ClientInfo,
    host: &str,
    port: u16,
) {
    let name = match host.parse::<IpAddr>() {
        Ok(ip) => ServerName::IpAddress(ip.into()),
        Err(_) => match ServerName::try_from(host.to_string()) {
            Ok(n) => n,
            Err(_) => return,
        },
    };
    let up_tls = match timeout(
        HANDSHAKE_TIMEOUT,
        TlsConnector::from(sh.upstream.clone()).connect(name, up),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            if let Some(reason) = upstream_cert_reason(&e) {
                warn!(%host, port, %reason, "tlsi: upstream certificate rejected");
                sh.send(ProxyEvent::UpstreamCertInvalid {
                    app_key: info.app_key.clone(),
                    host: host.to_string(),
                    reason,
                })
                .await;
            } else {
                debug!(%host, port, kind = ?e.kind(), "tlsi: upstream handshake failed");
            }
            return;
        }
        Err(_) => {
            debug!(%host, port, "tlsi: upstream handshake timed out");
            return;
        }
    };

    let leaves = sh.leaves.clone();
    let h = host.to_string();
    let leaf = match tokio::task::spawn_blocking(move || leaves.get(&h, SystemTime::now())).await {
        Ok(Ok(l)) => l,
        _ => {
            debug!(%host, "tlsi: no leaf for host");
            return;
        }
    };
    let Ok(cfg) = server_config(leaf) else {
        return;
    };
    let client_tls = match timeout(
        HANDSHAKE_TIMEOUT,
        TlsAcceptor::from(cfg).accept(Rewind::new(hello_bytes, client)),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            if is_client_abort(&e) {
                debug!(%host, port, "tlsi: client rejected our certificate; pinning");
                if sh.pins.mark(&info.app_key, host) {
                    sh.send(ProxyEvent::Pinned {
                        app_key: info.app_key.clone(),
                        host: host.to_string(),
                    })
                    .await;
                }
            } else {
                debug!(%host, port, kind = ?e.kind(), "tlsi: client handshake failed");
            }
            return;
        }
        Err(_) => return,
    };

    let obs = Mutex::new(Some(Http1Observer::new(host.to_string(), port)));
    let feed = |f: &dyn Fn(&mut Http1Observer)| {
        let mut g = obs.lock().unwrap_or_else(|p| p.into_inner());
        let Some(o) = g.as_mut() else { return };
        let ok = std::panic::catch_unwind(AssertUnwindSafe(|| {
            f(o);
            o.take_completed()
        }));
        match ok {
            Ok(done) => {
                for mut ex in done {
                    ex.app_key = info.app_key.clone();
                    ex.app_name = info.app_name.clone();
                    ex.pid = info.pid;
                    sh.try_send(ProxyEvent::Exchange(ex));
                }
            }
            // Never let the parser affect the relay: stop observing.
            Err(_) => *g = None,
        }
    };
    relay(
        client_tls,
        up_tls,
        sh.idle,
        |b| feed(&|o| o.client_bytes(b, now_ms())),
        |b| feed(&|o| o.server_bytes(b, now_ms())),
    )
    .await;
    feed(&|o| o.finish(now_ms()));
}

// ---------------------------------------------------------------- relay

/// Replays `pre` before reading from `inner`; writes go straight through.
struct Rewind<S> {
    pre: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> Rewind<S> {
    fn new(pre: Vec<u8>, inner: S) -> Self {
        Rewind { pre, pos: 0, inner }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Rewind<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.pos < this.pre.len() {
            let n = (this.pre.len() - this.pos).min(buf.remaining());
            buf.put_slice(&this.pre[this.pos..this.pos + n]);
            this.pos += n;
            if this.pos == this.pre.len() {
                this.pre = Vec::new();
                this.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Rewind<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

struct Activity {
    start: Instant,
    last_ms: AtomicU64,
}

impl Activity {
    fn touch(&self) {
        let ms = u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last_ms.store(ms, Ordering::Relaxed);
    }

    fn idle_for(&self) -> Duration {
        let last = Duration::from_millis(self.last_ms.load(Ordering::Relaxed));
        self.start.elapsed().saturating_sub(last)
    }
}

/// Reads; fails with `TimedOut` only when neither direction moved for `idle`.
async fn read_idle<R: AsyncRead + Unpin>(
    r: &mut R,
    buf: &mut [u8],
    idle: Duration,
    act: &Activity,
) -> io::Result<usize> {
    loop {
        let since = act.idle_for();
        if since >= idle {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if let Ok(res) = timeout(idle - since, r.read(buf)).await {
            return res;
        }
    }
}

async fn pump<R, W, F>(
    mut r: R,
    mut w: W,
    mut observe: F,
    idle: Duration,
    act: &Activity,
    stop: &CancellationToken,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    F: FnMut(&[u8]),
{
    let mut buf = vec![0u8; RELAY_BUF];
    loop {
        let res = tokio::select! {
            _ = stop.cancelled() => return,
            r = read_idle(&mut r, &mut buf, idle, act) => r,
        };
        let n = match res {
            Ok(0) => break,
            Ok(n) => n,
            // A TLS peer that closes without close_notify is still an end of stream.
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(_) => {
                stop.cancel();
                return;
            }
        };
        act.touch();
        // Observe before forwarding, so a response is never seen before its request.
        observe(&buf[..n]);
        let wr = tokio::select! {
            _ = stop.cancelled() => return,
            r = timeout(idle, w.write_all(&buf[..n])) => r,
        };
        if !matches!(wr, Ok(Ok(()))) {
            stop.cancel();
            return;
        }
    }
    tokio::select! {
        _ = stop.cancelled() => {}
        _ = timeout(idle, w.shutdown()) => {}
    }
}

/// Bidirectional relay with half-close and a shared idle timeout. `a_to_b`
/// and `b_to_a` see copies of each chunk before it is forwarded.
async fn relay<A, B, FA, FB>(a: A, b: B, idle: Duration, a_to_b: FA, b_to_a: FB)
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
    FA: FnMut(&[u8]),
    FB: FnMut(&[u8]),
{
    let (ar, aw) = tokio::io::split(a);
    let (br, bw) = tokio::io::split(b);
    let act = Activity {
        start: Instant::now(),
        last_ms: AtomicU64::new(0),
    };
    let stop = CancellationToken::new();
    tokio::join!(
        pump(ar, bw, a_to_b, idle, &act, &stop),
        pump(br, aw, b_to_a, idle, &act, &stop),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bind_rejects_non_loopback() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            for a in [
                "0.0.0.0:0",
                "[::]:0",
                "192.168.1.10:0",
                "127.0.0.2:0",
                "[::ffff:127.0.0.1]:0",
            ] {
                let a: SocketAddr = a.parse().unwrap();
                assert!(Proxy::bind(&[a]).await.is_err(), "{a}");
                // Mixed with a good address: still refused.
                let good: SocketAddr = "127.0.0.1:0".parse().unwrap();
                assert!(Proxy::bind(&[good, a]).await.is_err(), "{a}");
            }
            assert!(Proxy::bind(&[]).await.is_err());
            let p = Proxy::bind(&Proxy::loopback_addrs(0)).await.unwrap();
            assert_ne!(p.local_port(), 0);
            for a in p.local_addrs() {
                assert!(a.ip().is_loopback());
                assert_eq!(a.port(), p.local_port());
            }
        });
    }

    #[test]
    fn parse_connect() {
        assert_eq!(
            parse_request(b"CONNECT Example.COM.:443 HTTP/1.1\r\nHost: x\r\n\r\n"),
            Some(Request::Connect {
                host: "example.com".into(),
                port: 443
            })
        );
        assert_eq!(
            parse_request(b"CONNECT [::1]:8443 HTTP/1.1\r\n\r\n"),
            Some(Request::Connect {
                host: "::1".into(),
                port: 8443
            })
        );
        for bad in [
            &b"CONNECT example.com HTTP/1.1\r\n\r\n"[..],
            b"CONNECT example.com:0 HTTP/1.1\r\n\r\n",
            b"CONNECT exa mple.com:443 HTTP/1.1\r\n\r\n",
            b"CONNECT a/b:443 HTTP/1.1\r\n\r\n",
            b"CONNECT [nope]:443 HTTP/1.1\r\n\r\n",
            b"GET /relative HTTP/1.1\r\n\r\n",
            b"GET https://x/ HTTP/1.1\r\n\r\n",
            b"GET http://user@x/ HTTP/1.1\r\n\r\n",
            b"\xff\xfe\r\n\r\n",
        ] {
            assert_eq!(
                parse_request(bad),
                None,
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn parse_plain_http_rewrites_head() {
        let req = parse_request(
            b"GET http://Example.com:8080/a?b=1 HTTP/1.1\r\nHost: example.com:8080\r\nProxy-Connection: keep-alive\r\nProxy-Authorization: Basic xx\r\nConnection: keep-alive\r\nAccept: */*\r\n\r\n",
        )
        .unwrap();
        let Request::Http { host, port, head } = req else {
            panic!()
        };
        assert_eq!((host.as_str(), port), ("example.com", 8080));
        assert_eq!(
            String::from_utf8(head).unwrap(),
            "GET /a?b=1 HTTP/1.1\r\nHost: example.com:8080\r\nAccept: */*\r\nConnection: close\r\n\r\n"
        );
        let Some(Request::Http { port, head, .. }) =
            parse_request(b"POST http://x.test HTTP/1.0\r\n\r\n")
        else {
            panic!()
        };
        assert_eq!(port, 80);
        assert_eq!(
            String::from_utf8(head).unwrap(),
            "POST / HTTP/1.0\r\nHost: x.test\r\nConnection: close\r\n\r\n"
        );
    }

    #[tokio::test]
    async fn rewind_replays_then_reads() {
        let (a, mut b) = tokio::io::duplex(64);
        let mut r = Rewind::new(b"hello ".to_vec(), a);
        b.write_all(b"world").await.unwrap();
        drop(b);
        let mut out = Vec::new();
        r.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"hello world");
    }
}
