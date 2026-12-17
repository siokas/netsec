//! Proxy integration tests over loopback only: test CAs are minted at test
//! time, the "origin" is a local tokio-rustls server, the client resolver is
//! fake. No live network, no trust-store changes.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::{Duration, SystemTime};

use netsec_tlsi::{
    ClientInfo, ClientResolver, Decision, ExchangeState, LeafCache, LocalCa, PinSet, Policy, Proxy,
    ProxyDeps, ProxyEvent, TunnelReason, reject_own_ca, upstream_client_config,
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
        app_name: "Test App".into(),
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
}

/// Local TLS origin for `localhost`, certificate from `ca`.
async fn origin(ca: &Arc<LocalCa>, alpn: &[&str], mode: Mode) -> (u16, CertificateDer<'static>) {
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
                    match mode {
                        Mode::Echo => {
                            if t.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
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
    (port, der)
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
    event_cap: usize,
}

impl Default for Opts {
    fn default() -> Self {
        Opts {
            client: Some(info()),
            selected: true,
            bypass: vec![],
            upstream_trusts: None,
            max_conns: 64,
            event_cap: 256,
        }
    }
}

struct H {
    port: u16,
    proxy_ca: Arc<LocalCa>,
    origin_ca: Arc<LocalCa>,
    events: mpsc::Receiver<ProxyEvent>,
    pins: Arc<PinSet>,
    dropped: Arc<AtomicU64>,
    cancel: CancellationToken,
    _policy: watch::Sender<Arc<Policy>>,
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
    let upstream = upstream_client_config(reject_own_ca(inner, proxy_ca.cert_der())).unwrap();
    let pins = Arc::new(PinSet::new());
    let dropped = Arc::new(AtomicU64::new(0));
    let deps = ProxyDeps {
        leaves: Arc::new(LeafCache::new(proxy_ca.clone(), 16)),
        resolver: Arc::new(FakeResolver(o.client)),
        upstream,
        pins: pins.clone(),
        max_conns: o.max_conns,
        idle_timeout: Duration::from_secs(10),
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
        dropped,
        cancel,
        _policy: ptx,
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

async fn connect_via(proxy_port: u16, port: u16) -> TcpStream {
    let mut s = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
    s.write_all(
        format!("CONNECT localhost:{port} HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n").as_bytes(),
    )
    .await
    .unwrap();
    let head = read_head(&mut s).await;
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

async fn echo_roundtrip<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(t: &mut S) {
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
    let (port, der) = origin(&h.origin_ca, &["http/1.1"], Mode::Echo).await;
    let s = connect_via(h.port, port).await;
    let mut t = tls(s, &h.origin_ca, "localhost", &["http/1.1"])
        .await
        .unwrap();
    // The client sees the origin's own certificate.
    assert_eq!(peer_cert(&t), der.to_vec());
    echo_roundtrip(&mut t).await;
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
    assert_eq!(ex.app_key, "com.test.app.helper");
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
    assert_eq!(
        (app_key.as_str(), host.as_str()),
        ("com.test.app.helper", "localhost")
    );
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
    let upstream = upstream_client_config(reject_own_ca(inner, own.cert_der())).unwrap();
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
            max_conns: 8,
            idle_timeout: Duration::from_secs(10),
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
async fn pinned_client_abort_then_tunnel() {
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
    assert_eq!(
        (app_key.as_str(), host.as_str()),
        ("com.test.app.helper", "localhost")
    );
    assert!(h.pins.contains("com.test.app.helper", "localhost"));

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
async fn max_conns_enforced() {
    let h = proxy(Opts {
        max_conns: 1,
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
