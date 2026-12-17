//! Loopback CONNECT proxy. Per connection it either tunnels (bytes relayed
//! unchanged, the client sees the origin's own certificate) or intercepts
//! (client TLS terminated with a minted leaf, verified upstream TLS, HTTP/1.1
//! exchanges observed from copies of the relayed plaintext).
//!
//! Nothing decrypted is logged: tracing carries host, decision and error kinds.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::panic::AssertUnwindSafe;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use lru::LruCache;
use netsec_core::parse::tls::{Extract, MAX_HELLO_STREAM, extract_handshake, parse_client_hello};
use rustls::pki_types::ServerName;
use rustls::server::{ClientHello, NoServerSessionStorage, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::decide::{
    ClientInfo, ClientResolver, Decision, PinSet, Policy, TunnelReason, decide, decide_pre,
    norm_host, still_intercepts,
};
use crate::upstream::ring_provider;
use crate::{Exchange, Http1Observer, LeafCache, TlsiError, UpstreamTls};

const HEAD_CAP: usize = 8 * 1024;
const HEAD_TIMEOUT: Duration = Duration::from_secs(10);
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const EVENT_TIMEOUT: Duration = Duration::from_secs(1);
/// Longest wait for the client resolver (`ProxyDeps::resolve_timeout` in
/// the daemon): past it the client is unknown and the connection tunnelled.
pub const RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);
const RELAY_BUF: usize = 16 * 1024;
const LISTEN_BACKLOG: u32 = 1024;
/// A second bare EOF/reset during our handshake within this window pins.
const EOF_STRIKE_WINDOW: Duration = Duration::from_secs(5 * 60);
const STRIKE_CAP: usize = 4096;

const RESP_200: &[u8] = b"HTTP/1.1 200 Connection established\r\n\r\n";
const RESP_400: &[u8] =
    b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
const RESP_431: &[u8] =
    b"HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
const RESP_403: &[u8] = b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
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
    /// Upstream TLS failed for a non-certificate reason; the connection was
    /// tunnelled instead and the pair is remembered for this session.
    UpstreamTlsFailed {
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
    /// From `upstream_client_config` (tests: `UpstreamTls::for_tests`).
    pub upstream: UpstreamTls,
    /// Pairs whose client rejected our leaf.
    pub pins: Arc<PinSet>,
    /// Pairs whose upstream TLS handshake failed (not on certificates).
    pub tls_failed: Arc<PinSet>,
    /// Intercepted connections at once. A connection that would be
    /// intercepted beyond this is tunnelled instead (never dropped).
    pub max_conns: usize,
    /// Every other connection at once: tunnelled ones and those still
    /// reading their request head or ClientHello. Beyond this, new
    /// connections are closed.
    pub max_tunnels: usize,
    /// Idle timeout of intercepted relays only. Tunnelled relays have none
    /// (TCP keepalive on both legs reclaims dead peers).
    pub idle_timeout: Duration,
    /// Longest wait for `resolver` per connection ([`RESOLVE_TIMEOUT`]).
    /// Past it the client counts as unknown (the connection is tunnelled).
    pub resolve_timeout: Duration,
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
    /// `SO_REUSEADDR` is off, so a port already in use (on that address or a
    /// wildcard) fails; `SO_KEEPALIVE` is on and accepted sockets inherit it.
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
            match listen_on(a) {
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
        let mut upstream = (*deps.upstream.config).clone();
        upstream.alpn_protocols = vec![b"http/1.1".to_vec()];
        let listeners = self.listeners;
        let listen = listeners
            .iter()
            .filter_map(|l| l.local_addr().ok())
            .map(canonical)
            .collect();
        let sh = Arc::new(Shared {
            allow_local: deps.upstream.allow_local,
            listen,
            strikes: strike_map(),
            up_strikes: strike_map(),
            leaves: deps.leaves,
            resolver: deps.resolver,
            upstream: Arc::new(upstream),
            pins: deps.pins,
            tls_failed: deps.tls_failed,
            idle: deps.idle_timeout,
            resolve_timeout: deps.resolve_timeout,
            tunnels: Arc::new(Semaphore::new(deps.max_tunnels.max(1))),
            intercepts: Arc::new(Semaphore::new(deps.max_conns.max(1))),
            dropped: deps.dropped_events,
            events,
        });
        let mut tasks = JoinSet::new();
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
            let Ok(permit) = sh.tunnels.clone().try_acquire_owned() else {
                debug!(%peer, "tlsi: connection limit reached, closing");
                drop(stream);
                continue;
            };
            let pol = policy.clone();
            let sh = sh.clone();
            let child = cancel.child_token();
            tasks.spawn(async move {
                let slot = Slot(permit);
                tokio::select! {
                    _ = child.cancelled() => {}
                    _ = serve(&sh, stream, peer, pol, slot) => {}
                }
            });
        }
        drop(listeners);
        while tasks.join_next().await.is_some() {}
    }
}

fn listen_on(a: SocketAddr) -> io::Result<TcpListener> {
    let s = if a.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    s.set_reuseaddr(false)?;
    s.set_keepalive(true)?;
    s.bind(a)?;
    s.listen(LISTEN_BACKLOG)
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

type StrikeMap = Mutex<LruCache<(String, String), Instant>>;

fn strike_map() -> StrikeMap {
    Mutex::new(LruCache::new(
        NonZeroUsize::new(STRIKE_CAP).unwrap_or(NonZeroUsize::MIN),
    ))
}

/// Two strikes for the same (app, normalized host) within the window: true.
fn strike(map: &StrikeMap, app_key: &str, host: &str) -> bool {
    let key = (app_key.to_string(), norm_host(host));
    let mut s = map.lock().unwrap_or_else(|p| p.into_inner());
    match s.get(&key) {
        Some(t) if t.elapsed() < EOF_STRIKE_WINDOW => {
            s.pop(&key);
            true
        }
        _ => {
            s.put(key, Instant::now());
            false
        }
    }
}

struct Shared {
    /// Loopback/unspecified destinations allowed (tests only).
    allow_local: bool,
    /// Our own listener addresses (canonical), always refused as destinations.
    listen: Vec<SocketAddr>,
    /// First bare EOF/reset during our client handshake, per (app_key, host).
    strikes: StrikeMap,
    /// First transient upstream TLS failure, per (app_key, host).
    up_strikes: StrikeMap,
    leaves: Arc<LeafCache>,
    resolver: Arc<dyn ClientResolver>,
    upstream: Arc<rustls::ClientConfig>,
    pins: Arc<PinSet>,
    tls_failed: Arc<PinSet>,
    /// Idle timeout of intercepted relays.
    idle: Duration,
    resolve_timeout: Duration,
    /// `max_tunnels`: taken at accept, kept by tunnelled connections.
    tunnels: Arc<Semaphore>,
    /// `max_conns`: taken in exchange for the accept slot when intercepting.
    intercepts: Arc<Semaphore>,
    dropped: Arc<AtomicU64>,
    events: mpsc::Sender<ProxyEvent>,
}

/// The connection-limit slot a connection holds: a tunnel slot from accept
/// until it is intercepted, then an intercept slot.
struct Slot(OwnedSemaphorePermit);

impl Slot {
    /// Swaps the tunnel slot for an intercept slot; false (slot unchanged)
    /// when `max_conns` intercepted connections are open.
    fn take_intercept(&mut self, sh: &Shared) -> bool {
        match sh.intercepts.clone().try_acquire_owned() {
            Ok(p) => {
                self.0 = p;
                true
            }
            Err(_) => false,
        }
    }

    /// Back to a tunnel slot when one is free (intercept fell back to a
    /// tunnel); otherwise keeps the intercept slot.
    fn back_to_tunnel(&mut self, sh: &Shared) {
        if let Ok(p) = sh.tunnels.clone().try_acquire_owned() {
            self.0 = p;
        }
    }
}

impl Shared {
    /// Records a bare EOF/reset during our client handshake; true on the
    /// second one for the same pair within the window.
    fn eof_strike(&self, app_key: &str, host: &str) -> bool {
        strike(&self.strikes, app_key, host)
    }

    /// Records a transient upstream failure; true on the second within the window.
    fn upstream_strike(&self, app_key: &str, host: &str) -> bool {
        strike(&self.up_strikes, app_key, host)
    }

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
        let (h, p) = match a.rsplit_once(':') {
            Some((h, p)) => (h, p),
            None => (a, ""),
        };
        // IPv6 literals must be bracketed.
        if h.contains(':') {
            return None;
        }
        (h, p)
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

fn canonical(a: SocketAddr) -> SocketAddr {
    SocketAddr::new(a.ip().to_canonical(), a.port())
}

/// Loopback or unspecified, including IPv4-mapped/compatible IPv6 forms and
/// the whole 0.0.0.0/8 "this network" block.
fn is_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified() || v4.octets()[0] == 0,
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.to_ipv4().is_some_and(|v4| is_local(IpAddr::V4(v4)))
        }
    }
}

enum DestError {
    /// Local destination or one of our own listeners: 403.
    Refused,
    /// Resolution or connection failed: 502.
    Failed,
}

/// Resolves once and checks every address; callers connect only to these
/// checked addresses, so DNS cannot rebind between check and connect.
async fn resolve_checked(sh: &Shared, host: &str, port: u16) -> Result<Vec<SocketAddr>, DestError> {
    let addrs: Vec<SocketAddr> =
        match timeout(CONNECT_TIMEOUT, tokio::net::lookup_host((host, port))).await {
            Ok(Ok(it)) => it.collect(),
            _ => return Err(DestError::Failed),
        };
    if addrs.is_empty() {
        return Err(DestError::Failed);
    }
    let refused = addrs.iter().any(|a| {
        let a = canonical(*a);
        sh.listen.contains(&a) || (!sh.allow_local && is_local(a.ip()))
    });
    if refused {
        debug!(%host, port, "tlsi: refused: local destination");
        return Err(DestError::Refused);
    }
    Ok(addrs)
}

/// Connects with `SO_KEEPALIVE` on (tunnels have no idle timeout).
async fn connect_one(a: SocketAddr) -> io::Result<TcpStream> {
    let s = if a.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    s.set_keepalive(true)?;
    s.connect(a).await
}

async fn connect_addrs(addrs: &[SocketAddr]) -> Option<TcpStream> {
    let deadline = tokio::time::Instant::now() + CONNECT_TIMEOUT;
    for a in addrs {
        if let Ok(Ok(s)) = tokio::time::timeout_at(deadline, connect_one(*a)).await {
            let _ = s.set_nodelay(true);
            return Some(s);
        }
    }
    None
}

/// Resolve, check, connect; on failure answers the client (403/502).
async fn open_upstream(
    sh: &Shared,
    client: &mut TcpStream,
    host: &str,
    port: u16,
) -> Option<(TcpStream, Vec<SocketAddr>)> {
    let res = match resolve_checked(sh, host, port).await {
        Ok(addrs) => match connect_addrs(&addrs).await {
            Some(up) => return Some((up, addrs)),
            None => RESP_502,
        },
        Err(DestError::Refused) => RESP_403,
        Err(DestError::Failed) => RESP_502,
    };
    if res == RESP_502 {
        debug!(%host, port, "tlsi: upstream connect failed");
    }
    let _ = client.write_all(res).await;
    None
}

fn sock_addrs(s: &TcpStream) -> (Option<SocketAddr>, Option<SocketAddr>) {
    (s.local_addr().ok(), s.peer_addr().ok())
}

// ---------------------------------------------------------------- connection

async fn serve(
    sh: &Shared,
    mut client: TcpStream,
    peer: SocketAddr,
    policy: watch::Receiver<Arc<Policy>>,
    slot: Slot,
) {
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
    // Blocking pool: under a burst of new connections resolution may queue
    // (slower decisions), but the relays themselves never wait on it. A
    // resolution that takes too long leaves the client unknown (tunnelled);
    // the blocking call itself finishes in the background.
    let resolver = sh.resolver.clone();
    let info = match tokio::time::timeout(
        sh.resolve_timeout,
        tokio::task::spawn_blocking(move || resolver.resolve(peer, local)),
    )
    .await
    {
        Ok(joined) => joined.ok().flatten(),
        Err(_) => {
            debug!(%peer, "tlsi: client resolution timed out; client unknown");
            None
        }
    };
    match req {
        Request::Http { host, port, head } => {
            plain_http(sh, client, peer, info, host, port, head, rest).await;
        }
        Request::Connect { host, port } => {
            connect(sh, client, peer, info, host, port, rest, policy, slot).await;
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
    let Some((mut up, _)) = open_upstream(sh, &mut client, &host, port).await else {
        return;
    };
    let decision = Decision::Tunnel(TunnelReason::PlainHttp);
    debug!(%host, port, ?decision, "tlsi: connection");
    emit_connection(sh, info, &host, port, decision, peer, sock_addrs(&up), None).await;
    let _closed = ClosedGuard {
        sh,
        client_local: peer,
    };
    if up.write_all(&head).await.is_err() || up.write_all(&rest).await.is_err() {
        return;
    }
    relay(client, up, None, |_| {}, |_| {}).await;
}

#[allow(clippy::too_many_arguments)]
async fn emit_connection(
    sh: &Shared,
    client: Option<ClientInfo>,
    host: &str,
    port: u16,
    decision: Decision,
    client_local: SocketAddr,
    (upstream_local, upstream_remote): (Option<SocketAddr>, Option<SocketAddr>),
    client_hello: Option<Vec<u8>>,
) {
    sh.send(ProxyEvent::Connection {
        client,
        host: host.to_string(),
        port,
        decision,
        client_local,
        upstream_local,
        upstream_remote,
        client_hello,
    })
    .await;
}

/// SNI present and naming another host than the CONNECT line (both compared
/// normalized: case, trailing dot).
fn sni_mismatch(sni: Option<&str>, host: &str) -> bool {
    sni.map(norm_host).as_deref() != Some(norm_host(host).as_str())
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
    mut policy: watch::Receiver<Arc<Policy>>,
    mut slot: Slot,
) {
    let Some((mut up, addrs)) = open_upstream(sh, &mut client, &host, port).await else {
        return;
    };
    if client.write_all(RESP_200).await.is_err() {
        return;
    }

    // Policy is read right before each decision (it can change while we wait).
    let pol = policy.borrow().clone();
    if let Some(reason) = decide_pre(info.as_ref(), &host, &pol, &sh.pins, &sh.tls_failed) {
        // Tunnel regardless of the hello: forward bytes as they arrive and
        // only watch them for a ClientHello (no added latency, no stall for
        // protocols where the server speaks first).
        let decision = Decision::Tunnel(reason);
        let Ok(hello) = sniff_forward(&mut client, &mut up, buf).await else {
            return;
        };
        debug!(%host, port, ?decision, "tlsi: connection");
        emit_connection(
            sh,
            info,
            &host,
            port,
            decision,
            peer,
            sock_addrs(&up),
            hello,
        )
        .await;
        let _closed = ClosedGuard {
            sh,
            client_local: peer,
        };
        relay(client, up, None, |_| {}, |_| {}).await;
        return;
    }

    // Candidate for interception: hold the hello until the decision is made.
    let hello = read_hello(&mut client, &mut buf).await;
    let parsed = hello.as_deref().and_then(parse_client_hello);
    // Marks this policy version seen: a later change wakes the intercept path.
    let pol = policy.borrow_and_update().clone();
    let mut decision = match &parsed {
        None => Decision::Tunnel(TunnelReason::NoClientHello),
        Some(ch) => {
            let alpn: Vec<Vec<u8>> = ch.alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
            let d = decide(info.as_ref(), &host, &alpn, &pol, &sh.pins, &sh.tls_failed);
            let sni_present = ch.extensions.contains(&0);
            if d == Decision::Intercept && sni_present && sni_mismatch(ch.sni.as_deref(), &host) {
                Decision::Tunnel(TunnelReason::SniMismatch)
            } else {
                d
            }
        }
    };
    if decision == Decision::Intercept && !slot.take_intercept(sh) {
        debug!(%host, port, "tlsi: intercept limit reached; tunnelling");
        decision = Decision::Tunnel(TunnelReason::Busy);
    }
    let matched = info.as_ref().and_then(|i| {
        i.matched_app(&pol)
            .map(|(k, n)| (k.to_string(), n.to_string()))
    });
    match (decision, info, matched) {
        (Decision::Intercept, Some(info), Some((app_key, app_name))) => {
            let c = Conn {
                sh,
                info: &info,
                app_key: &app_key,
                app_name: &app_name,
                host: &host,
                port,
                peer,
                addrs: &addrs,
            };
            intercept(c, client, up, buf, hello, policy, slot).await;
        }
        (decision, info, _) => {
            debug!(%host, port, ?decision, "tlsi: connection");
            emit_connection(
                sh,
                info,
                &host,
                port,
                decision,
                peer,
                sock_addrs(&up),
                hello,
            )
            .await;
            let _closed = ClosedGuard {
                sh,
                client_local: peer,
            };
            if up.write_all(&buf).await.is_ok() {
                relay(client, up, None, |_| {}, |_| {}).await;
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

/// Is this upstream handshake failure about certificate verification?
/// Those never fall back to a tunnel.
fn is_cert_failure(e: &io::Error) -> bool {
    matches!(
        rustls_error(e),
        Some(
            rustls::Error::InvalidCertificate(_)
                | rustls::Error::InvalidCertRevocationList(_)
                | rustls::Error::NoCertificatesPresented
        )
    )
}

/// Upstream TLS is incompatible with how we connect (ALPN `http/1.1` only,
/// our versions/ciphers): remembered at once. Anything else non-certificate
/// (resets, EOF, odd errors) may be transient: remembered on a second strike.
fn is_tls_incompatible(e: &io::Error) -> bool {
    use rustls::AlertDescription as A;
    matches!(
        rustls_error(e),
        Some(
            rustls::Error::AlertReceived(
                A::NoApplicationProtocol
                    | A::ProtocolVersion
                    | A::HandshakeFailure
                    | A::InsufficientSecurity
                    | A::IllegalParameter
            ) | rustls::Error::PeerIncompatible(_)
                | rustls::Error::NoApplicationProtocol
        )
    )
}

enum ClientAbort {
    /// The client sent a certificate-type alert: pin now.
    CertAlert,
    /// Bare EOF/reset mid-handshake: pin on the second within the window.
    Eof,
    Other,
}

fn client_abort(e: &io::Error) -> ClientAbort {
    use rustls::AlertDescription as A;
    if let Some(r) = rustls_error(e) {
        return match r {
            rustls::Error::AlertReceived(
                A::BadCertificate
                | A::UnknownCA
                | A::CertificateUnknown
                | A::UnsupportedCertificate
                | A::AccessDenied,
            ) => ClientAbort::CertAlert,
            _ => ClientAbort::Other,
        };
    }
    match e.kind() {
        io::ErrorKind::UnexpectedEof
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::BrokenPipe => ClientAbort::Eof,
        _ => ClientAbort::Other,
    }
}

/// Per-connection context for the intercept path.
struct Conn<'a> {
    sh: &'a Shared,
    info: &'a ClientInfo,
    /// The selected app this connection is inspected for
    /// ([`ClientInfo::matched_app`]): exchanges, pins and upstream failures
    /// are recorded under it.
    app_key: &'a str,
    app_name: &'a str,
    host: &'a str,
    port: u16,
    peer: SocketAddr,
    /// Checked upstream addresses (for the tunnel fallback).
    addrs: &'a [SocketAddr],
}

impl Conn<'_> {
    async fn emit(
        &self,
        decision: Decision,
        up: (Option<SocketAddr>, Option<SocketAddr>),
        hello: Option<Vec<u8>>,
    ) {
        debug!(host = %self.host, port = self.port, ?decision, "tlsi: connection");
        emit_connection(
            self.sh,
            Some(self.info.clone()),
            self.host,
            self.port,
            decision,
            self.peer,
            up,
            hello,
        )
        .await;
    }
}

/// Resolves once the policy no longer lets this connection be intercepted
/// (app deselected, host bypassed, uid changed). Checks the current policy
/// first, then every change. Never resolves once the policy sender is gone
/// (the proxy is stopping and cancels the connection itself).
async fn revoked(
    policy: &mut watch::Receiver<Arc<Policy>>,
    info: &ClientInfo,
    key: &str,
    host: &str,
) {
    loop {
        let ok = still_intercepts(info, key, host, &policy.borrow_and_update());
        if !ok {
            return;
        }
        if policy.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn intercept(
    c: Conn<'_>,
    client: TcpStream,
    up: TcpStream,
    hello_bytes: Vec<u8>,
    hello: Option<Vec<u8>>,
    mut policy: watch::Receiver<Arc<Policy>>,
    mut slot: Slot,
) {
    let Conn {
        sh,
        info,
        app_key,
        app_name,
        host,
        port,
        peer,
        ..
    } = c;
    let name = match host.parse::<IpAddr>() {
        Ok(ip) => ServerName::IpAddress(ip.into()),
        Err(_) => match ServerName::try_from(host.to_string()) {
            Ok(n) => n,
            Err(_) => return,
        },
    };
    let up_addrs = sock_addrs(&up);
    let up_tls = match timeout(
        HANDSHAKE_TIMEOUT,
        TlsConnector::from(sh.upstream.clone()).connect(name, up),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) if is_cert_failure(&e) => {
            c.emit(Decision::Intercept, up_addrs, hello).await;
            let _closed = ClosedGuard {
                sh,
                client_local: peer,
            };
            let reason = upstream_cert_reason(&e).unwrap_or_else(|| e.to_string());
            warn!(%host, port, %reason, "tlsi: upstream certificate rejected");
            sh.send(ProxyEvent::UpstreamCertInvalid {
                app_key: app_key.to_string(),
                host: host.to_string(),
                reason,
            })
            .await;
            return;
        }
        Ok(Err(e)) => {
            // Not about certificates, and the client has seen nothing yet
            // (its hello is still buffered): tunnel to the origin instead.
            let reason = match rustls_error(&e) {
                Some(r) => r.to_string(),
                None => format!("{:?}", e.kind()),
            };
            debug!(%host, port, %reason, "tlsi: upstream TLS failed; tunnelling");
            let remember = is_tls_incompatible(&e) || sh.upstream_strike(app_key, host);
            if remember {
                sh.tls_failed.mark(app_key, host);
                sh.send(ProxyEvent::UpstreamTlsFailed {
                    app_key: app_key.to_string(),
                    host: host.to_string(),
                    reason,
                })
                .await;
            }
            slot.back_to_tunnel(sh);
            let Some(mut up) = connect_addrs(c.addrs).await else {
                return;
            };
            let decision = Decision::Tunnel(TunnelReason::UpstreamTlsFailed);
            c.emit(decision, sock_addrs(&up), hello).await;
            let _closed = ClosedGuard {
                sh,
                client_local: peer,
            };
            if up.write_all(&hello_bytes).await.is_ok() {
                relay(client, up, None, |_| {}, |_| {}).await;
            }
            return;
        }
        Err(_) => {
            c.emit(Decision::Intercept, up_addrs, hello).await;
            let _closed = ClosedGuard {
                sh,
                client_local: peer,
            };
            debug!(%host, port, "tlsi: upstream handshake timed out");
            return;
        }
    };
    c.emit(Decision::Intercept, up_addrs, hello).await;
    let _closed = ClosedGuard {
        sh,
        client_local: peer,
    };

    let work = async {
        let leaves = sh.leaves.clone();
        let h = host.to_string();
        let leaf =
            match tokio::task::spawn_blocking(move || leaves.get(&h, SystemTime::now())).await {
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
                let pin = match client_abort(&e) {
                    ClientAbort::CertAlert => true,
                    ClientAbort::Eof => sh.eof_strike(app_key, host),
                    ClientAbort::Other => false,
                };
                if pin {
                    debug!(%host, port, "tlsi: client rejected our certificate; pinning");
                    if sh.pins.mark(app_key, host) {
                        sh.send(ProxyEvent::Pinned {
                            app_key: app_key.to_string(),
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
                        ex.app_key = app_key.to_string();
                        ex.app_name = app_name.to_string();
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
            Some(sh.idle),
            |b| feed(&|o| o.client_bytes(b, now_ms())),
            |b| feed(&|o| o.server_bytes(b, now_ms())),
        )
        .await;
        feed(&|o| o.finish(now_ms()));
    };
    // Deselecting the app or bypassing the host ends decryption at once:
    // both legs are dropped without close_notify (the client sees an
    // abrupt close and reconnects; the new connection is tunnelled).
    // Biased, revoke first: once the policy changed, no exchange still
    // buffered in `work` is emitted under it.
    tokio::select! {
        biased;
        _ = revoked(&mut policy, info, app_key, host) => {
            debug!(%host, port, "tlsi: no longer selected or bypassed; closing");
        }
        _ = work => {}
    }
    drop(slot);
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
/// No idle limit when `idle` is `None`.
async fn read_idle<R: AsyncRead + Unpin>(
    r: &mut R,
    buf: &mut [u8],
    idle: Option<Duration>,
    act: &Activity,
) -> io::Result<usize> {
    let Some(idle) = idle else {
        return r.read(buf).await;
    };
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

/// `fut` bounded by `idle` when there is one.
async fn bounded<T>(idle: Option<Duration>, fut: impl Future<Output = T>) -> Option<T> {
    match idle {
        Some(d) => timeout(d, fut).await.ok(),
        None => Some(fut.await),
    }
}

async fn pump<R, W, F>(
    mut r: R,
    mut w: W,
    mut observe: F,
    idle: Option<Duration>,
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
            // Includes a TLS peer closing without close_notify: that truncation
            // must not become a clean close_notify on the other leg, so both
            // legs are dropped without one. (Plain TCP reports EOF as Ok(0).)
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
            r = bounded(idle, w.write_all(&buf[..n])) => r,
        };
        if !matches!(wr, Some(Ok(()))) {
            stop.cancel();
            return;
        }
    }
    tokio::select! {
        _ = stop.cancelled() => {}
        _ = bounded(idle, w.shutdown()) => {}
    }
}

/// Bidirectional relay with half-close and, when `idle` is set, a shared idle
/// timeout (intercepted relays; tunnels pass `None`). `a_to_b` and `b_to_a`
/// see copies of each chunk before it is forwarded.
async fn relay<A, B, FA, FB>(a: A, b: B, idle: Option<Duration>, a_to_b: FA, b_to_a: FB)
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
            b"CONNECT ::1:443 HTTP/1.1\r\n\r\n",
            b"CONNECT fe80::1:443 HTTP/1.1\r\n\r\n",
            b"GET http://::1:80/ HTTP/1.1\r\n\r\n",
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

    #[test]
    fn strikes_use_normalized_host() {
        let m = strike_map();
        assert!(!strike(&m, "app", "Example.COM."));
        assert!(strike(&m, "app", "example.com"));
        // A pin consumes the strikes; other apps are separate.
        assert!(!strike(&m, "app", "example.com"));
        assert!(!strike(&m, "other", "example.com"));
    }

    #[test]
    fn sni_compared_normalized() {
        assert!(!sni_mismatch(Some("LocalHost"), "localhost"));
        assert!(!sni_mismatch(Some("Example.COM."), "example.com"));
        assert!(sni_mismatch(Some("other.test"), "example.com"));
        assert!(sni_mismatch(None, "example.com"));
    }

    fn keepalive(s: TcpStream) -> bool {
        TcpSocket::from_std_stream(s.into_std().unwrap())
            .keepalive()
            .unwrap()
    }

    #[tokio::test]
    async fn keepalive_on_both_legs() {
        let p = Proxy::bind(&["127.0.0.1:0".parse().unwrap()])
            .await
            .unwrap();
        let addr = p.local_addrs()[0];
        let _c = TcpStream::connect(addr).await.unwrap();
        let (accepted, _) = p.listeners[0].accept().await.unwrap();
        assert!(
            keepalive(accepted),
            "accepted client leg inherits SO_KEEPALIVE"
        );
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up = connect_addrs(&[l.local_addr().unwrap()]).await.unwrap();
        assert!(keepalive(up), "upstream leg has SO_KEEPALIVE");
    }

    #[tokio::test]
    async fn bind_fails_when_port_in_use() {
        // Another listener on the same loopback port, or on the wildcard.
        let busy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = busy.local_addr().unwrap().port();
        assert!(
            Proxy::bind(&[SocketAddr::from((Ipv4Addr::LOCALHOST, port))])
                .await
                .is_err()
        );
        let any = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        let port = any.local_addr().unwrap().port();
        assert!(
            Proxy::bind(&[SocketAddr::from((Ipv4Addr::LOCALHOST, port))])
                .await
                .is_err()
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
