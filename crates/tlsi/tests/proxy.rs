//! Proxy integration tests over loopback only: test CAs are minted at test
//! time, the "origin" is a local tokio-rustls server, the client resolver is
//! fake. No live network, no trust-store changes.

use std::net::SocketAddr;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use netsec_tlsi::{
    ClientInfo, ClientResolver, Decision, ExchangeState, LeafCache, LocalCa, PinSet, Policy, Proxy,
    ProxyDeps, ProxyEvent, TunnelReason, UpstreamTls, reject_own_ca,
};
use rustls::RootCertStore;
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::sync::CancellationToken;

const UID: u32 = 501;
const APP: &str = "com.test.app";
const WAIT: Duration = Duration::from_secs(5);

#[allow(deprecated)]
fn ring() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn ca(name: &str) -> Arc<LocalCa> {
    Arc::new(LocalCa::create(name, SystemTime::now()).unwrap())
}

fn roots(ca: &LocalCa) -> Arc<RootCertStore> {
    let mut r = RootCertStore::empty();
    r.add(CertificateDer::from(ca.cert_der().to_vec())).unwrap();
    Arc::new(r)
}

fn info() -> ClientInfo {
    ClientInfo {
        pid: 4242,
        uid: UID,
        app_key: "com.test.app.helper".into(),
        app_keys: vec!["com.test.app.helper".into(), APP.into()],
        app_name: "Test Helper".into(),
        app_names: vec!["Test Helper".into(), "Test App".into()],
    }
}

struct FakeResolver(Option<ClientInfo>);

impl ClientResolver for FakeResolver {
    fn resolve(&self, _peer: SocketAddr, _local: SocketAddr) -> Option<ClientInfo> {
        self.0.clone()
    }
}

#[derive(Debug)]
struct OneCert(Arc<CertifiedKey>);

impl ResolvesServerCert for OneCert {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

#[derive(Clone, Copy)]
enum Mode {
    Echo,
    Http,
    /// Answers the first request with a cut-off response, then drops the TCP
    /// connection without close_notify.
    Truncate,
}

type Rec = Arc<Mutex<Vec<u8>>>;

/// Local TLS origin for `localhost`, certificate from `ca`.
async fn origin(ca: &Arc<LocalCa>, alpn: &[&str], mode: Mode) -> (u16, CertificateDer<'static>) {
    let (port, der, _, _) = origin_rec(ca, alpn, mode).await;
    (port, der)
}

const TRUNCATED: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial";

/// Like `origin`, also recording every byte the origin received and sent.
async fn origin_rec(
    ca: &Arc<LocalCa>,
    alpn: &[&str],
    mode: Mode,
) -> (u16, CertificateDer<'static>, Rec, Rec) {
    let got: Rec = Arc::default();
    let sent: Rec = Arc::default();
    let (got2, sent2) = (got.clone(), sent.clone());
    let leaf = LeafCache::new(ca.clone(), 4)
        .get("localhost", SystemTime::now())
        .unwrap();
    let der = leaf.cert[0].clone();
    let mut cfg = rustls::ServerConfig::builder_with_provider(ring())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(OneCert(leaf)));
    cfg.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
    let acc = TlsAcceptor::from(Arc::new(cfg));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = l.accept().await else { return };
            let acc = acc.clone();
            let (got, sent) = (got2.clone(), sent2.clone());
            tokio::spawn(async move {
                let Ok(mut t) = acc.accept(s).await else {
                    return;
                };
                let mut buf = vec![0u8; 8192];
                let mut head = Vec::new();
                loop {
                    let n = match t.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    got.lock().unwrap().extend_from_slice(&buf[..n]);
                    match mode {
                        Mode::Echo => {
                            if t.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                            sent.lock().unwrap().extend_from_slice(&buf[..n]);
                        }
                        Mode::Truncate => {
                            t.write_all(TRUNCATED).await.unwrap();
                            t.flush().await.unwrap();
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            // Drop TCP without close_notify.
                            let (tcp, _) = t.into_inner();
                            drop(tcp);
                            return;
                        }
                        Mode::Http => {
                            head.extend_from_slice(&buf[..n]);
                            while let Some(i) = head.windows(4).position(|w| w == b"\r\n\r\n") {
                                head.drain(..i + 4);
                                let _ = t.write_all(HTTP_RESP).await;
                            }
                        }
                    }
                }
                let _ = t.shutdown().await;
            });
        }
    });
    (port, der, got, sent)
}

const HTTP_RESP: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello";

struct Opts {
    client: Option<ClientInfo>,
    selected: bool,
    bypass: Vec<String>,
    /// CA the proxy's upstream verifier trusts (as the "system store").
    upstream_trusts: Option<Arc<LocalCa>>,
    max_conns: usize,
    max_tunnels: usize,
    /// Idle timeout of intercepted relays.
    idle: Duration,
    event_cap: usize,
    /// Allow loopback origins (all tests use them) — the listener itself stays refused.
    allow_local: bool,
    /// Replaces the `FakeResolver(client)`.
    resolver: Option<Arc<dyn ClientResolver>>,
    resolve_timeout: Duration,
}

impl Default for Opts {
    fn default() -> Self {
        Opts {
            client: Some(info()),
            selected: true,
            bypass: vec![],
            upstream_trusts: None,
            max_conns: 64,
            max_tunnels: 64,
            idle: Duration::from_secs(10),
            event_cap: 256,
            allow_local: true,
            resolver: None,
            resolve_timeout: netsec_tlsi::RESOLVE_TIMEOUT,
        }
    }
}

struct H {
    port: u16,
    proxy_ca: Arc<LocalCa>,
    origin_ca: Arc<LocalCa>,
    events: mpsc::Receiver<ProxyEvent>,
    pins: Arc<PinSet>,
    tls_failed: Arc<PinSet>,
    dropped: Arc<AtomicU64>,
    cancel: CancellationToken,
    policy: watch::Sender<Arc<Policy>>,
}

impl Drop for H {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

async fn proxy(o: Opts) -> H {
    let proxy_ca = ca("proxy-test");
    let origin_ca = ca("origin-test");
    let trusted = o.upstream_trusts.unwrap_or_else(|| origin_ca.clone());
    let inner = WebPkiServerVerifier::builder_with_provider(roots(&trusted), ring())
        .build()
        .unwrap();
    let upstream =
        UpstreamTls::for_tests(reject_own_ca(inner, proxy_ca.cert_der()), o.allow_local).unwrap();
    let pins = Arc::new(PinSet::new());
    let tls_failed = Arc::new(PinSet::new());
    let dropped = Arc::new(AtomicU64::new(0));
    let deps = ProxyDeps {
        leaves: Arc::new(LeafCache::new(proxy_ca.clone(), 16)),
        resolver: o
            .resolver
            .unwrap_or_else(|| Arc::new(FakeResolver(o.client))),
        upstream,
        pins: pins.clone(),
        tls_failed: tls_failed.clone(),
        max_conns: o.max_conns,
        max_tunnels: o.max_tunnels,
        idle_timeout: o.idle,
        resolve_timeout: o.resolve_timeout,
        dropped_events: dropped.clone(),
    };
    let policy = Policy {
        allowed_uid: UID,
        selected: if o.selected {
            [APP.to_string()].into_iter().collect()
        } else {
            Default::default()
        },
        bypass: o.bypass,
    };
    let (ptx, prx) = watch::channel(Arc::new(policy));
    let (tx, rx) = mpsc::channel(o.event_cap);
    let p = Proxy::bind(&["127.0.0.1:0".parse().unwrap()])
        .await
        .unwrap();
    let port = p.local_port();
    let cancel = CancellationToken::new();
    tokio::spawn(p.run(deps, tx, prx, cancel.clone()));
    H {
        port,
        proxy_ca,
        origin_ca,
        events: rx,
        pins,
        tls_failed,
        dropped,
        cancel,
        policy: ptx,
    }
}

async fn read_head(s: &mut TcpStream) -> Vec<u8> {
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        let n = timeout(WAIT, s.read(&mut b)).await.unwrap().unwrap();
        assert!(n > 0, "proxy closed before a response head");
        head.push(b[0]);
    }
    head
}

/// Sends `CONNECT target` and returns the stream and the response head.
async fn connect_raw(proxy_port: u16, target: &str) -> (TcpStream, Vec<u8>) {
    let mut s = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
    s.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let head = read_head(&mut s).await;
    (s, head)
}

async fn connect_via(proxy_port: u16, port: u16) -> TcpStream {
    let (s, head) = connect_raw(proxy_port, &format!("localhost:{port}")).await;
    assert!(
        head.starts_with(b"HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&head)
    );
    s
}

async fn tls(
    s: TcpStream,
    trust: &LocalCa,
    sni: &str,
    alpn: &[&str],
) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let mut cfg = rustls::ClientConfig::builder_with_provider(ring())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots(trust))
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
    let name = ServerName::try_from(sni.to_string()).unwrap();
    timeout(WAIT, TlsConnector::from(Arc::new(cfg)).connect(name, s))
        .await
        .unwrap()
}

/// Next event matching `f`, skipping others.
async fn wait_for(
    rx: &mut mpsc::Receiver<ProxyEvent>,
    f: impl Fn(&ProxyEvent) -> bool,
) -> ProxyEvent {
    timeout(WAIT, async {
        loop {
            let ev = rx.recv().await.expect("event channel closed");
            if f(&ev) {
                return ev;
            }
        }
    })
    .await
    .expect("timed out waiting for event")
}

async fn decision(rx: &mut mpsc::Receiver<ProxyEvent>) -> Decision {
    match wait_for(rx, |e| matches!(e, ProxyEvent::Connection { .. })).await {
        ProxyEvent::Connection { decision, .. } => decision,
        _ => unreachable!(),
    }
}

/// Sends 200 KB, reads the echo; returns (sent, received).
async fn echo_roundtrip<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    t: &mut S,
) -> (Vec<u8>, Vec<u8>) {
    let data: Vec<u8> = (0..200_000u32)
        .map(|i| (i.wrapping_mul(2654435761) >> 13) as u8)
        .collect();
    let (mut r, mut w) = tokio::io::split(t);
    let send = async {
        w.write_all(&data).await.unwrap();
        w.flush().await.unwrap();
    };
    let recv = async {
        let mut got = vec![0u8; data.len()];
        r.read_exact(&mut got).await.unwrap();
        got
    };
    let ((), got) = timeout(WAIT, async { tokio::join!(send, recv) })
        .await
        .unwrap();
    assert!(got == data, "echoed bytes differ");
    (data, got)
}

fn peer_cert(t: &tokio_rustls::client::TlsStream<TcpStream>) -> Vec<u8> {
    t.get_ref().1.peer_certificates().unwrap()[0].to_vec()
}

#[tokio::test]
async fn tunnel_is_byte_identical() {
    let mut h = proxy(Opts {
        selected: false,
        ..Default::default()
    })
    .await;
    let (port, der, origin_got, origin_sent) =
        origin_rec(&h.origin_ca, &["http/1.1"], Mode::Echo).await;
    let s = connect_via(h.port, port).await;
    let mut t = tls(s, &h.origin_ca, "localhost", &["http/1.1"])
        .await
        .unwrap();
    // The client sees the origin's own certificate.
    assert_eq!(peer_cert(&t), der.to_vec());
    let (client_sent, client_got) = echo_roundtrip(&mut t).await;
    // Per direction: what one end sent is exactly what the other received.
    assert!(
        *origin_got.lock().unwrap() == client_sent,
        "client -> origin differs"
    );
    assert!(
        *origin_sent.lock().unwrap() == client_got,
        "origin -> client differs"
    );
    assert_eq!(
        decision(&mut h.events).await,
        Decision::Tunnel(TunnelReason::NotSelected)
    );

    // Raw, non-TLS bytes pass through unchanged as well (plain TCP echo origin).
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let raw_port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let (mut r, mut w) = s.split();
        let _ = tokio::io::copy(&mut r, &mut w).await;
    });
    let mut s = connect_via(h.port, raw_port).await;
    echo_roundtrip(&mut s).await;
}

#[tokio::test]
async fn intercept_records_exchange() {
    let mut h = proxy(Opts::default()).await;
    let (port, der) = origin(&h.origin_ca, &["http/1.1"], Mode::Http).await;
    let s = connect_via(h.port, port).await;
    let mut t = tls(s, &h.proxy_ca, "localhost", &["h2", "http/1.1"])
        .await
        .unwrap();
    assert_ne!(
        peer_cert(&t),
        der.to_vec(),
        "client must see our minted leaf"
    );
    assert_eq!(t.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));
    t.write_all(
        b"GET /path?q=1 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret\r\n\r\n",
    )
    .await
    .unwrap();
    let mut got = vec![0u8; HTTP_RESP.len()];
    timeout(WAIT, t.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, HTTP_RESP, "response reaches the client unchanged");

    assert_eq!(decision(&mut h.events).await, Decision::Intercept);
    let ProxyEvent::Exchange(ex) =
        wait_for(&mut h.events, |e| matches!(e, ProxyEvent::Exchange(_))).await
    else {
        unreachable!()
    };
    assert_eq!(ex.method, "GET");
    assert_eq!(ex.target, "/path?q=1");
    assert_eq!(ex.status, Some(200));
    assert_eq!(ex.host, "localhost");
    assert_eq!(ex.port, port);
    // Recorded under the selected app (not the connecting helper), named
    // after it: the key the hub shows the flow under.
    assert_eq!(ex.app_key, APP);
    assert_eq!(ex.app_name, "Test App");
    assert_eq!(ex.pid, 4242);
    assert_eq!(ex.state, ExchangeState::Complete);
    // Redacting Debug: no header values.
    assert!(!format!("{ex:?}").contains("secret"));
}

#[tokio::test]
async fn upstream_invalid_fails_client() {
    let stranger = ca("stranger");
    let mut h = proxy(Opts {
        upstream_trusts: Some(stranger),
        ..Default::default()
    })
    .await;
    let (port, _) = origin(&h.origin_ca, &["http/1.1"], Mode::Http).await;
    let s = connect_via(h.port, port).await;
    let res = tls(s, &h.proxy_ca, "localhost", &["http/1.1"]).await;
    assert!(res.is_err(), "client must not get a session");
    let ev = wait_for(&mut h.events, |e| {
        matches!(e, ProxyEvent::UpstreamCertInvalid { .. })
    })
    .await;
    let ProxyEvent::UpstreamCertInvalid { app_key, host, .. } = ev else {
        unreachable!()
    };
    assert_eq!((app_key.as_str(), host.as_str()), (APP, "localhost"));
    assert!(h.pins.list().is_empty(), "an upstream failure is not a pin");
}

#[tokio::test]
async fn upstream_chain_to_own_ca_rejected() {
    // The origin presents a leaf from netsec's own CA, and the upstream
    // verifier's store trusts that CA: the chain must still be refused.
    let own = ca("own");
    let inner = WebPkiServerVerifier::builder_with_provider(roots(&own), ring())
        .build()
        .unwrap();
    let upstream = UpstreamTls::for_tests(reject_own_ca(inner, own.cert_der()), true).unwrap();
    let (tx, mut rx) = mpsc::channel(64);
    let (_ptx, prx) = watch::channel(Arc::new(Policy {
        allowed_uid: UID,
        selected: [APP.to_string()].into_iter().collect(),
        bypass: vec![],
    }));
    let p = Proxy::bind(&["127.0.0.1:0".parse().unwrap()])
        .await
        .unwrap();
    let pport = p.local_port();
    let cancel = CancellationToken::new();
    tokio::spawn(p.run(
        ProxyDeps {
            leaves: Arc::new(LeafCache::new(own.clone(), 4)),
            resolver: Arc::new(FakeResolver(Some(info()))),
            upstream,
            pins: Arc::new(PinSet::new()),
            tls_failed: Arc::new(PinSet::new()),
            max_conns: 8,
            max_tunnels: 8,
            idle_timeout: Duration::from_secs(10),
            resolve_timeout: netsec_tlsi::RESOLVE_TIMEOUT,
            dropped_events: Arc::new(AtomicU64::new(0)),
        },
        tx,
        prx,
        cancel.clone(),
    ));
    let (port, _) = origin(&own, &["http/1.1"], Mode::Http).await;
    let s = connect_via(pport, port).await;
    assert!(tls(s, &own, "localhost", &["http/1.1"]).await.is_err());
    let ev = wait_for(&mut rx, |e| {
        matches!(e, ProxyEvent::UpstreamCertInvalid { .. })
    })
    .await;
    let ProxyEvent::UpstreamCertInvalid { reason, .. } = ev else {
        unreachable!()
    };
    assert!(reason.contains("own inspection CA"), "{reason}");
    cancel.cancel();
}

#[tokio::test]
async fn cert_alert_pins_immediately() {
    let mut h = proxy(Opts::default()).await;
    let (port, der) = origin(&h.origin_ca, &["http/1.1"], Mode::Echo).await;
    // The client only trusts the origin's CA: it rejects our leaf with an alert.
    let s = connect_via(h.port, port).await;
    assert!(
        tls(s, &h.origin_ca, "localhost", &["http/1.1"])
            .await
            .is_err()
    );
    let ev = wait_for(&mut h.events, |e| matches!(e, ProxyEvent::Pinned { .. })).await;
    let ProxyEvent::Pinned { app_key, host } = ev else {
        unreachable!()
    };
    assert_eq!((app_key.as_str(), host.as_str()), (APP, "localhost"));
    assert!(h.pins.contains(APP, "localhost"));

    // Next time the pair is tunnelled and the client gets the origin itself.
    let s = connect_via(h.port, port).await;
    let mut t = tls(s, &h.origin_ca, "localhost", &["http/1.1"])
        .await
        .unwrap();
    assert_eq!(peer_cert(&t), der.to_vec());
    echo_roundtrip(&mut t).await;
    assert_eq!(
        decision(&mut h.events).await,
        Decision::Tunnel(TunnelReason::Pinned)
    );
}

#[tokio::test]
async fn no_http1_alpn_tunnels() {
    let mut h = proxy(Opts::default()).await;
    let (port, der) = origin(&h.origin_ca, &["h2", "http/1.1"], Mode::Echo).await;
    let s = connect_via(h.port, port).await;
    let mut t = tls(s, &h.origin_ca, "localhost", &["h2"]).await.unwrap();
    assert_eq!(peer_cert(&t), der.to_vec());
    assert_eq!(t.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    echo_roundtrip(&mut t).await;
    assert_eq!(
        decision(&mut h.events).await,
        Decision::Tunnel(TunnelReason::NoHttp1Alpn)
    );
}

#[tokio::test]
async fn bypass_suffix_tunnels() {
    let mut h = proxy(Opts {
        bypass: vec!["*.example.org".into(), "*.localhost".into()],
        ..Default::default()
    })
    .await;
    let (port, der) = origin(&h.origin_ca, &["http/1.1"], Mode::Echo).await;
    let s = connect_via(h.port, port).await;
    let mut t = tls(s, &h.origin_ca, "localhost", &["http/1.1"])
        .await
        .unwrap();
    assert_eq!(peer_cert(&t), der.to_vec());
    echo_roundtrip(&mut t).await;
    assert_eq!(
        decision(&mut h.events).await,
        Decision::Tunnel(TunnelReason::Bypassed)
    );
}

#[tokio::test]
async fn unknown_client_tunnels() {
    let mut h = proxy(Opts {
        client: None,
        ..Default::default()
    })
    .await;
    let (port, der) = origin(&h.origin_ca, &["http/1.1"], Mode::Echo).await;
    let s = connect_via(h.port, port).await;
    let t = tls(s, &h.origin_ca, "localhost", &["http/1.1"])
        .await
        .unwrap();
    assert_eq!(peer_cert(&t), der.to_vec());
    assert_eq!(
        decision(&mut h.events).await,
        Decision::Tunnel(TunnelReason::UnknownClient)
    );
}

/// Knows the client (a selected app), but only after `0`.
struct SlowResolver(Duration);

impl ClientResolver for SlowResolver {
    fn resolve(&self, _peer: SocketAddr, _local: SocketAddr) -> Option<ClientInfo> {
        std::thread::sleep(self.0);
        Some(info())
    }
}

#[tokio::test]
async fn slow_resolver_times_out_as_unknown_client() {
    let mut h = proxy(Opts {
        resolver: Some(Arc::new(SlowResolver(Duration::from_secs(1)))),
        resolve_timeout: Duration::from_millis(100),
        ..Default::default()
    })
    .await;
    let (port, der) = origin(&h.origin_ca, &["http/1.1"], Mode::Echo).await;
    let s = connect_via(h.port, port).await;
    let t = tls(s, &h.origin_ca, "localhost", &["http/1.1"])
        .await
        .unwrap();
    // Tunnelled: the client sees the origin's own certificate, not a leaf.
    assert_eq!(peer_cert(&t), der.to_vec());
    assert_eq!(
        decision(&mut h.events).await,
        Decision::Tunnel(TunnelReason::UnknownClient)
    );
}

#[tokio::test]
async fn other_uid_tunnels_even_if_selected() {
    let mut c = info();
    c.uid = 0;
    let mut h = proxy(Opts {
        client: Some(c),
        ..Default::default()
    })
    .await;
    let (port, der) = origin(&h.origin_ca, &["http/1.1"], Mode::Echo).await;
    let s = connect_via(h.port, port).await;
    let t = tls(s, &h.origin_ca, "localhost", &["http/1.1"])
        .await
        .unwrap();
    assert_eq!(peer_cert(&t), der.to_vec());
    assert_eq!(
        decision(&mut h.events).await,
        Decision::Tunnel(TunnelReason::OtherUser)
    );
}

#[tokio::test]
async fn sni_mismatch_tunnels() {
    let mut h = proxy(Opts::default()).await;
    let (port, _) = origin(&h.origin_ca, &["http/1.1"], Mode::Echo).await;
    let s = connect_via(h.port, port).await;
    // SNI names another host than CONNECT; the origin's cert does not match it,
    // so the client fails on its own, but we must not have intercepted.
    let _ = tls(s, &h.origin_ca, "other.test", &["http/1.1"]).await;
    assert_eq!(
        decision(&mut h.events).await,
        Decision::Tunnel(TunnelReason::SniMismatch)
    );
    assert!(h.pins.list().is_empty());
}

#[tokio::test]
async fn parse_failure_does_not_break_relay() {
    let mut h = proxy(Opts::default()).await;
    let (port, _) = origin(&h.origin_ca, &["http/1.1"], Mode::Echo).await;
    let s = connect_via(h.port, port).await;
    let mut t = tls(s, &h.proxy_ca, "localhost", &["http/1.1"])
        .await
        .unwrap();
    assert_eq!(decision(&mut h.events).await, Decision::Intercept);
    // Not HTTP at all, then 200 KB of binary: the parser gives up, the relay doesn't.
    t.write_all(b"\x00\x01\x02 NOT HTTP \xff\r\n\r\n")
        .await
        .unwrap();
    let mut got = vec![0u8; 18];
    timeout(WAIT, t.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, b"\x00\x01\x02 NOT HTTP \xff\r\n\r\n");
    echo_roundtrip(&mut t).await;
    t.shutdown().await.unwrap();
    drop(t);
    // Anything recorded is marked unparsed, and the connection closes normally.
    let is_ex_or_closed =
        |e: &ProxyEvent| matches!(e, ProxyEvent::Exchange(_) | ProxyEvent::Closed { .. });
    while let ProxyEvent::Exchange(ex) = wait_for(&mut h.events, is_ex_or_closed).await {
        assert_ne!(ex.state, ExchangeState::Complete);
    }
}

#[tokio::test]
async fn connection_event_carries_client_hello_and_ports() {
    for selected in [true, false] {
        let mut h = proxy(Opts {
            selected,
            ..Default::default()
        })
        .await;
        let (port, _) = origin(&h.origin_ca, &["http/1.1"], Mode::Echo).await;
        let s = connect_via(h.port, port).await;
        let my_addr = s.local_addr().unwrap();
        let trust = if selected { &h.proxy_ca } else { &h.origin_ca };
        let mut t = tls(s, trust, "localhost", &["http/1.1"]).await.unwrap();
        echo_roundtrip(&mut t).await;
        let ev = wait_for(&mut h.events, |e| {
            matches!(e, ProxyEvent::Connection { .. })
        })
        .await;
        let ProxyEvent::Connection {
            client,
            host,
            port: p,
            client_local,
            upstream_local,
            upstream_remote,
            client_hello,
            ..
        } = ev
        else {
            unreachable!()
        };
        assert_eq!(client, Some(info()));
        assert_eq!((host.as_str(), p), ("localhost", port));
        assert_eq!(client_local, my_addr);
        let ul = upstream_local.unwrap();
        let ur = upstream_remote.unwrap();
        assert!(ul.ip().is_loopback() && ur.ip().is_loopback());
        assert_eq!(ur.port(), port);
        let hello = client_hello.expect("raw ClientHello");
        assert_eq!(hello[0], 1, "handshake message, not a record");
        let ch = netsec_core::parse::tls::parse_client_hello(&hello).unwrap();
        assert_eq!(ch.sni.as_deref(), Some("localhost"));
        assert_eq!(ch.alpn.as_slice(), ["http/1.1".to_string()]);
        drop(t);
        let ev = wait_for(&mut h.events, |e| matches!(e, ProxyEvent::Closed { .. })).await;
        assert!(matches!(ev, ProxyEvent::Closed { client_local } if client_local == my_addr));
    }
}

#[tokio::test]
async fn plain_http_forwarded_without_inspection() {
    let mut h = proxy(Opts::default()).await;
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let (htx, hrx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let head = read_head(&mut s).await;
        s.write_all(HTTP_RESP).await.unwrap();
        let _ = htx.send(head);
    });
    let mut c = TcpStream::connect(("127.0.0.1", h.port)).await.unwrap();
    c.write_all(
        format!("GET http://127.0.0.1:{port}/x?y HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nProxy-Connection: keep-alive\r\n\r\n")
            .as_bytes(),
    )
    .await
    .unwrap();
    let mut got = Vec::new();
    timeout(WAIT, c.read_to_end(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, HTTP_RESP);
    let head = String::from_utf8(hrx.await.unwrap()).unwrap();
    assert_eq!(
        head,
        format!("GET /x?y HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n")
    );
    assert_eq!(
        decision(&mut h.events).await,
        Decision::Tunnel(TunnelReason::PlainHttp)
    );
}

#[tokio::test]
async fn max_tunnels_enforced() {
    let h = proxy(Opts {
        max_tunnels: 1,
        ..Default::default()
    })
    .await;
    let (port, _) = origin(&h.origin_ca, &["http/1.1"], Mode::Echo).await;
    // First connection holds the only slot (idle in its CONNECT head).
    let first = TcpStream::connect(("127.0.0.1", h.port)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut second = TcpStream::connect(("127.0.0.1", h.port)).await.unwrap();
    let mut b = [0u8; 1];
    let n = timeout(WAIT, second.read(&mut b))
        .await
        .unwrap()
        .unwrap_or(0);
    assert_eq!(n, 0, "over-limit connection is closed at once");
    // Freeing the slot lets the next one through.
    drop(first);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let _ok = connect_via(h.port, port).await;
}

#[tokio::test]
async fn full_event_channel_drops_exchanges_not_relay() {
    let h = proxy(Opts {
        event_cap: 1,
        ..Default::default()
    })
    .await;
    let (port, _) = origin(&h.origin_ca, &["http/1.1"], Mode::Http).await;
    let s = connect_via(h.port, port).await;
    let mut t = tls(s, &h.proxy_ca, "localhost", &["http/1.1"])
        .await
        .unwrap();
    // Nobody reads events; many exchanges must not stall the relay.
    for _ in 0..20 {
        t.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut got = vec![0u8; HTTP_RESP.len()];
        timeout(WAIT, t.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, HTTP_RESP);
    }
    assert!(h.dropped.load(std::sync::atomic::Ordering::Relaxed) > 0);
}

fn raw_client_hello() -> Vec<u8> {
    let any = LocalCa::create("any", SystemTime::now()).unwrap();
    let mut cfg = rustls::ClientConfig::builder_with_provider(ring())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots(&any))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let name = ServerName::try_from("localhost").unwrap();
    let mut c = rustls::ClientConnection::new(Arc::new(cfg), name).unwrap();
    let mut out = Vec::new();
    c.write_tls(&mut out).unwrap();
    out
}

/// Sends a ClientHello, waits for our server flight, then closes the TCP
/// connection without any alert. Returns the events seen up to `Closed`.
async fn hello_then_eof(h: &mut H, port: u16) -> Vec<ProxyEvent> {
    let mut s = connect_via(h.port, port).await;
    s.write_all(&raw_client_hello()).await.unwrap();
    let mut b = [0u8; 4096];
    let n = timeout(WAIT, s.read(&mut b)).await.unwrap().unwrap();
    assert!(n > 0, "expected our ServerHello flight");
    drop(s);
    let mut seen = Vec::new();
    loop {
        let ev = wait_for(&mut h.events, |_| true).await;
        let done = matches!(ev, ProxyEvent::Closed { .. });
        seen.push(ev);
        if done {
            return seen;
        }
    }
}

#[tokio::test]
async fn single_eof_does_not_pin() {
    let mut h = proxy(Opts::default()).await;
    let (port, _) = origin(&h.origin_ca, &["http/1.1"], Mode::Echo).await;
    let seen = hello_then_eof(&mut h, port).await;
    assert!(!seen.iter().any(|e| matches!(e, ProxyEvent::Pinned { .. })));
    assert!(h.pins.list().is_empty());
}

#[tokio::test]
async fn second_eof_within_window_pins() {
    let mut h = proxy(Opts::default()).await;
    let (port, _) = origin(&h.origin_ca, &["http/1.1"], Mode::Echo).await;
    hello_then_eof(&mut h, port).await;
    assert!(h.pins.list().is_empty());
    let seen = hello_then_eof(&mut h, port).await;
    assert!(seen.iter().any(|e| matches!(e, ProxyEvent::Pinned { .. })));
    assert!(h.pins.contains(APP, "localhost"));
}

#[tokio::test]
async fn policy_change_before_hello_tunnels() {
    let mut h = proxy(Opts::default()).await;
    let (port, der) = origin(&h.origin_ca, &["http/1.1"], Mode::Echo).await;
    // Selected at accept time; the proxy now waits for the ClientHello.
    let s = connect_via(h.port, port).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    h.policy.send_modify(|p| {
        let mut np = (**p).clone();
        np.selected.clear();
        *p = Arc::new(np);
    });
    let t = tls(s, &h.origin_ca, "localhost", &["http/1.1"])
        .await
        .unwrap();
    assert_eq!(peer_cert(&t), der.to_vec());
    assert_eq!(
        decision(&mut h.events).await,
        Decision::Tunnel(TunnelReason::NotSelected)
    );
}

#[tokio::test]
async fn intercepted_truncation_is_abrupt() {
    let mut h = proxy(Opts::default()).await;
    let (port, _) = origin(&h.origin_ca, &["http/1.1"], Mode::Truncate).await;
    let s = connect_via(h.port, port).await;
    let mut t = tls(s, &h.proxy_ca, "localhost", &["http/1.1"])
        .await
        .unwrap();
    assert_eq!(decision(&mut h.events).await, Decision::Intercept);
    t.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut got = Vec::new();
    let mut b = [0u8; 1024];
    let end = timeout(WAIT, async {
        loop {
            match t.read(&mut b).await {
                Ok(0) => return Ok(()),
                Ok(n) => got.extend_from_slice(&b[..n]),
                Err(e) => return Err(e),
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(got, TRUNCATED);
    // The origin never sent close_notify, so neither may we.
    let err = end.expect_err("client must see an abrupt close, not close_notify");
    assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
}

#[tokio::test]
async fn connect_to_loopback_refused() {
    let mut h = proxy(Opts {
        allow_local: false,
        ..Default::default()
    })
    .await;
    let (port, _) = origin(&h.origin_ca, &["http/1.1"], Mode::Echo).await;
    for target in [
        format!("localhost:{port}"),
        format!("127.0.0.1:{port}"),
        format!("127.1.2.3:{port}"),
        format!("[::1]:{port}"),
        format!("[::ffff:127.0.0.1]:{port}"),
        format!("0.0.0.0:{port}"),
        format!("[::]:{port}"),
    ] {
        let (_s, head) = connect_raw(h.port, &target).await;
        assert!(
            head.starts_with(b"HTTP/1.1 403"),
            "{target}: {}",
            String::from_utf8_lossy(&head)
        );
    }
    // Plain HTTP as well.
    let mut c = TcpStream::connect(("127.0.0.1", h.port)).await.unwrap();
    c.write_all(format!("GET http://127.0.0.1:{port}/ HTTP/1.1\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let head = read_head(&mut c).await;
    assert!(head.starts_with(b"HTTP/1.1 403"));
    // No Connection event for refused destinations.
    assert!(h.events.try_recv().is_err());
}

#[tokio::test]
async fn connect_to_own_port_refused_without_second_permit() {
    // Loopback origins allowed (test mode), but never the proxy itself.
    let h = proxy(Opts {
        max_tunnels: 1,
        ..Default::default()
    })
    .await;
    let (port, _) = origin(&h.origin_ca, &["http/1.1"], Mode::Echo).await;
    for target in [
        format!("127.0.0.1:{}", h.port),
        format!("[::ffff:127.0.0.1]:{}", h.port),
    ] {
        let (_s, head) = connect_raw(h.port, &target).await;
        assert!(
            head.starts_with(b"HTTP/1.1 403"),
            "{target}: {}",
            String::from_utf8_lossy(&head)
        );
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let _ok = connect_via(h.port, port).await;
}

#[tokio::test]
async fn h2_only_origin_falls_back_to_tunnel() {
    let mut h = proxy(Opts::default()).await;
    let (port, der) = origin(&h.origin_ca, &["h2"], Mode::Echo).await;
    for round in 0..2 {
        let s = connect_via(h.port, port).await;
        // The client offers http/1.1 too, so we try to intercept; the origin
        // refuses http/1.1 and we fall back to a tunnel with the hello replayed.
        let mut t = tls(s, &h.origin_ca, "localhost", &["h2", "http/1.1"])
            .await
            .unwrap();
        assert_eq!(peer_cert(&t), der.to_vec());
        assert_eq!(t.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
        echo_roundtrip(&mut t).await;
        if round == 0 {
            let ev = wait_for(&mut h.events, |e| {
                matches!(e, ProxyEvent::UpstreamTlsFailed { .. })
            })
            .await;
            let ProxyEvent::UpstreamTlsFailed { app_key, host, .. } = ev else {
                unreachable!()
            };
            assert_eq!((app_key.as_str(), host.as_str()), (APP, "localhost"));
            assert!(h.tls_failed.contains(APP, "localhost"));
        }
        assert_eq!(
            decision(&mut h.events).await,
            Decision::Tunnel(TunnelReason::UpstreamTlsFailed)
        );
    }
    assert!(h.pins.list().is_empty());
}

#[tokio::test]
async fn tunnel_half_close() {
    let mut h = proxy(Opts {
        selected: false,
        ..Default::default()
    })
    .await;
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let mut got = Vec::new();
        s.read_to_end(&mut got).await.unwrap();
        // Client finished sending; the server still has something to say.
        s.write_all(b"trailer:").await.unwrap();
        s.write_all(&got).await.unwrap();
    });
    let mut s = connect_via(h.port, port).await;
    s.write_all(b"request body").await.unwrap();
    s.shutdown().await.unwrap();
    let mut got = Vec::new();
    timeout(WAIT, s.read_to_end(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, b"trailer:request body");
    assert_eq!(
        decision(&mut h.events).await,
        Decision::Tunnel(TunnelReason::NotSelected)
    );
}

/// Plain TCP "origin" that resets every connection once it has read something.
async fn resetting_origin() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut b = [0u8; 4096];
                let _ = s.read(&mut b).await;
                let _ = s.set_zero_linger();
                drop(s);
            });
        }
    });
    port
}

/// One CONNECT + ClientHello to a resetting origin; events up to `Closed`.
async fn hello_to_resetting(h: &mut H, port: u16) -> Vec<ProxyEvent> {
    let mut s = connect_via(h.port, port).await;
    s.write_all(&raw_client_hello()).await.unwrap();
    let mut b = [0u8; 64];
    let _ = timeout(WAIT, s.read(&mut b)).await.unwrap();
    let mut seen = Vec::new();
    loop {
        let ev = wait_for(&mut h.events, |_| true).await;
        let done = matches!(ev, ProxyEvent::Closed { .. });
        seen.push(ev);
        if done {
            return seen;
        }
    }
}

fn tunnelled_after_upstream_failure(seen: &[ProxyEvent]) -> bool {
    seen.iter().any(|e| {
        matches!(
            e,
            ProxyEvent::Connection {
                decision: Decision::Tunnel(TunnelReason::UpstreamTlsFailed),
                ..
            }
        )
    })
}

#[tokio::test]
async fn single_upstream_reset_not_remembered() {
    let mut h = proxy(Opts::default()).await;
    let port = resetting_origin().await;
    let seen = hello_to_resetting(&mut h, port).await;
    // This connection still falls back to a tunnel...
    assert!(tunnelled_after_upstream_failure(&seen), "{seen:?}");
    // ...but one transient reset is not remembered.
    assert!(h.tls_failed.list().is_empty());
    assert!(
        !seen
            .iter()
            .any(|e| matches!(e, ProxyEvent::UpstreamTlsFailed { .. }))
    );
}

#[tokio::test]
async fn second_upstream_reset_within_window_remembered() {
    let mut h = proxy(Opts::default()).await;
    let port = resetting_origin().await;
    hello_to_resetting(&mut h, port).await;
    assert!(h.tls_failed.list().is_empty());
    let seen = hello_to_resetting(&mut h, port).await;
    assert!(tunnelled_after_upstream_failure(&seen), "{seen:?}");
    assert!(h.tls_failed.contains(APP, "localhost"));
    assert!(
        seen.iter()
            .any(|e| matches!(e, ProxyEvent::UpstreamTlsFailed { .. }))
    );
}

/// One `GET /` over `t`, response read in full.
async fn get_ok<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(t: &mut S) {
    t.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut got = vec![0u8; HTTP_RESP.len()];
    timeout(WAIT, t.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, HTTP_RESP);
}

/// Reads until the stream ends; the end must be abrupt (no close_notify).
async fn expect_abrupt_close(t: &mut tokio_rustls::client::TlsStream<TcpStream>) {
    let mut b = [0u8; 1024];
    let end = timeout(WAIT, async {
        loop {
            match t.read(&mut b).await {
                Ok(0) => return Ok(()),
                Ok(_) => {}
                Err(e) => return Err(e),
            }
        }
    })
    .await
    .expect("connection was not closed");
    let err = end.expect_err("expected an abrupt close, not close_notify");
    assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
}

/// Events until `Closed`; then anything else that arrives shortly after.
async fn events_through_closed(h: &mut H) -> Vec<ProxyEvent> {
    let mut seen = Vec::new();
    loop {
        let ev = wait_for(&mut h.events, |_| true).await;
        let done = matches!(ev, ProxyEvent::Closed { .. });
        seen.push(ev);
        if done {
            break;
        }
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    while let Ok(ev) = h.events.try_recv() {
        seen.push(ev);
    }
    seen
}

/// An intercepted connection with one exchange recorded, then `change`
/// applied to the policy: the connection must end abruptly, record nothing
/// more, and the next connection must be tunnelled with `reason`.
async fn policy_change_mid_connection(change: impl FnOnce(&mut Policy), reason: TunnelReason) {
    let mut h = proxy(Opts::default()).await;
    let (port, der) = origin(&h.origin_ca, &["http/1.1"], Mode::Http).await;
    let s = connect_via(h.port, port).await;
    let mut t = tls(s, &h.proxy_ca, "localhost", &["http/1.1"])
        .await
        .unwrap();
    assert_eq!(decision(&mut h.events).await, Decision::Intercept);
    get_ok(&mut t).await;
    wait_for(&mut h.events, |e| matches!(e, ProxyEvent::Exchange(_))).await;

    h.policy.send_modify(|p| {
        let mut np = (**p).clone();
        change(&mut np);
        *p = Arc::new(np);
    });
    let seen = events_through_closed(&mut h).await;
    // Anything the client still sends is not decrypted any more.
    let _ = t
        .write_all(b"GET /after HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await;
    expect_abrupt_close(&mut t).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut all = seen;
    while let Ok(ev) = h.events.try_recv() {
        all.push(ev);
    }
    assert!(
        !all.iter().any(|e| matches!(e, ProxyEvent::Exchange(_))),
        "{all:?}"
    );

    // The client reconnects and is tunnelled to the origin itself.
    let s = connect_via(h.port, port).await;
    let t = tls(s, &h.origin_ca, "localhost", &["http/1.1"])
        .await
        .unwrap();
    assert_eq!(peer_cert(&t), der.to_vec());
    assert_eq!(decision(&mut h.events).await, Decision::Tunnel(reason));
}

#[tokio::test]
async fn deselect_mid_connection_closes_and_stops_exchanges() {
    policy_change_mid_connection(|p| p.selected.clear(), TunnelReason::NotSelected).await;
}

#[tokio::test]
async fn bypass_added_mid_connection_closes() {
    policy_change_mid_connection(
        |p| p.bypass.push("localhost".into()),
        TunnelReason::Bypassed,
    )
    .await;
}

#[tokio::test]
async fn unrelated_policy_change_keeps_connection() {
    let mut h = proxy(Opts::default()).await;
    let (port, _) = origin(&h.origin_ca, &["http/1.1"], Mode::Http).await;
    let s = connect_via(h.port, port).await;
    let mut t = tls(s, &h.proxy_ca, "localhost", &["http/1.1"])
        .await
        .unwrap();
    assert_eq!(decision(&mut h.events).await, Decision::Intercept);
    h.policy.send_modify(|p| {
        let mut np = (**p).clone();
        np.selected.insert("com.other".into());
        np.bypass.push("*.example.org".into());
        *p = Arc::new(np);
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    get_ok(&mut t).await;
    wait_for(&mut h.events, |e| matches!(e, ProxyEvent::Exchange(_))).await;
}

#[tokio::test]
async fn tunnel_has_no_idle_timeout() {
    let mut h = proxy(Opts {
        idle: Duration::from_millis(300),
        ..Default::default()
    })
    .await;
    let (port, _) = origin(&h.origin_ca, &["h2", "http/1.1"], Mode::Echo).await;
    // Tunnelled (the client offers h2 only).
    let s = connect_via(h.port, port).await;
    let mut tunnel = tls(s, &h.origin_ca, "localhost", &["h2"]).await.unwrap();
    assert_eq!(
        decision(&mut h.events).await,
        Decision::Tunnel(TunnelReason::NoHttp1Alpn)
    );
    // Intercepted, same idle timeout in force.
    let s = connect_via(h.port, port).await;
    let mut inter = tls(s, &h.proxy_ca, "localhost", &["http/1.1"])
        .await
        .unwrap();
    assert_eq!(decision(&mut h.events).await, Decision::Intercept);

    tokio::time::sleep(Duration::from_millis(1200)).await;
    // The tunnel outlived the intercept idle timeout...
    echo_roundtrip(&mut tunnel).await;
    // ...the intercepted relay did not.
    expect_abrupt_close(&mut inter).await;
}

#[tokio::test]
async fn intercept_cap_falls_back_to_tunnel() {
    let mut h = proxy(Opts {
        max_conns: 1,
        ..Default::default()
    })
    .await;
    let (port, der) = origin(&h.origin_ca, &["http/1.1"], Mode::Http).await;
    let s = connect_via(h.port, port).await;
    let mut first = tls(s, &h.proxy_ca, "localhost", &["http/1.1"])
        .await
        .unwrap();
    assert_eq!(decision(&mut h.events).await, Decision::Intercept);

    // The only intercept slot is taken: tunnelled, not dropped.
    let s = connect_via(h.port, port).await;
    let mut second = tls(s, &h.origin_ca, "localhost", &["http/1.1"])
        .await
        .unwrap();
    assert_eq!(peer_cert(&second), der.to_vec());
    assert_eq!(
        decision(&mut h.events).await,
        Decision::Tunnel(TunnelReason::Busy)
    );
    get_ok(&mut second).await;
    get_ok(&mut first).await;

    // Freeing the slot lets the next one be intercepted.
    drop(first);
    wait_for(&mut h.events, |e| matches!(e, ProxyEvent::Closed { .. })).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let s = connect_via(h.port, port).await;
    let mut third = tls(s, &h.proxy_ca, "localhost", &["http/1.1"])
        .await
        .unwrap();
    assert_eq!(decision(&mut h.events).await, Decision::Intercept);
    get_ok(&mut third).await;
}

#[tokio::test]
async fn upper_case_sni_intercepts() {
    let mut h = proxy(Opts::default()).await;
    let (port, _) = origin(&h.origin_ca, &["http/1.1"], Mode::Echo).await;
    let mut hello = raw_client_hello();
    let at = hello
        .windows(9)
        .position(|w| w == b"localhost")
        .expect("SNI in hello");
    hello[at..at + 9].copy_from_slice(b"LOCALHOST");
    let mut s = connect_via(h.port, port).await;
    s.write_all(&hello).await.unwrap();
    assert_eq!(decision(&mut h.events).await, Decision::Intercept);
}
