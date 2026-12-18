//! The TLS inspection actor: owns the local CA, the selected apps and bypass
//! list, the loopback proxy, the temporary system proxy entry and the
//! in-memory exchange store, and answers the `tlsi` IPC requests.
//!
//! Activation: inspection is active iff it is allowed (config, flags, not a
//! replay), the CA exists, at least one app is selected, and no other proxy
//! is configured on this Mac. Start order: bind the listener, then write the
//! proxy entry. Stop order: remove the entry, then close the listener. The
//! entry is never written when the listener failed.
//!
//! Privacy: decrypted content (headers, bodies, request targets) is kept in
//! memory only and never logged. Credential header values leave only in a
//! `header_value` reply.

use crate::config::{ProxyTargetConfig, TlsiConfig};
use crate::convert;
use crate::hub::{Event, HubHandle, HubReq};
use netsec_procmap::{ProcMap, ProcMapConfig, SockProto, SocketTable};
use netsec_proto::v1::{self as p, ClientMessage, ErrorCode, ServerMessage, Topic};
use netsec_tlsi::{
    ClientInfo, ClientResolver, Decision, Exchange, ExchangeFilter, ExchangeState, ExchangeStore,
    LeafCache, LocalCa, PinSet, Policy, Preview, Proxy, ProxyDeps, ProxyEvent, TlsiError,
    UpstreamTls,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// Re-check of an existing proxy and of our entry while inspection is wanted.
pub const NET_POLL: Duration = Duration::from_secs(10);
const LEAF_CACHE: usize = 1024;
/// Idle timeout of intercepted relays only; tunnels have none (TCP keepalive).
const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const EVENT_QUEUE: usize = 1024;
const CERT_ERRORS_MAX: usize = 50;
const STOP_TIMEOUT: Duration = Duration::from_secs(3);

// ---------------------------------------------------------------- seams

/// The system side: the temporary proxy entry and what else is configured.
/// Every method blocks (SystemConfiguration); the actor calls them off the
/// async runtime.
pub trait ProxyEnv: Send + Sync + 'static {
    /// Another proxy in force (described in words), `None` if there is none.
    /// Err: cannot tell (inspection is not started on an Err).
    fn existing_proxy(&self, own_port: u16) -> Result<Option<String>, String>;
    /// Writes the temporary entry pointing HTTP/HTTPS at `127.0.0.1:port`.
    fn start_override(&self, port: u16) -> Result<(), String>;
    /// Ok(false): our entry is gone or on a service that is no longer primary.
    fn override_current(&self) -> Result<bool, String>;
    /// Removes the entry (no-op when there is none).
    fn stop_override(&self);
    /// Used in the CA subject.
    fn host_name(&self) -> String;
}

/// Resolves proxy clients and remembers their app details for the hub.
pub trait AppResolver: ClientResolver {
    /// App of a pid resolved recently by [`ClientResolver::resolve`].
    fn app_ref(&self, pid: i32) -> Option<p::AppRef>;
}

/// Builds the proxy's upstream TLS settings from the CA. Production:
/// [`netsec_tlsi::upstream_client_config`] (system trust store, own CA rejected).
pub type UpstreamFactory = Arc<dyn Fn(&LocalCa) -> Result<UpstreamTls, TlsiError> + Send + Sync>;

pub struct Seams {
    pub env: Arc<dyn ProxyEnv>,
    pub resolver: Arc<dyn AppResolver>,
    pub upstream: UpstreamFactory,
    pub net_poll: Duration,
}

/// The real system: SystemConfiguration and libproc.
pub fn system_seams(target: ProxyTargetConfig) -> Seams {
    Seams {
        env: Arc::new(SystemProxyEnv::new(target)),
        resolver: Arc::new(ProcClientResolver::new()),
        upstream: Arc::new(|ca: &LocalCa| netsec_tlsi::upstream_client_config(ca.cert_der())),
        net_poll: NET_POLL,
    }
}

// ---------------------------------------------------------------- system proxy entry

enum EnvCmd {
    Start(u16, std::sync::mpsc::Sender<Result<(), String>>),
    Current(std::sync::mpsc::Sender<Result<bool, String>>),
    Stop(std::sync::mpsc::Sender<()>),
}

/// The proxy entry lives on its own thread (its configd session is not
/// `Send`). Dropping this ends the thread, which removes the entry; if the
/// process dies the entry ends with the session.
pub struct SystemProxyEnv {
    cmds: Mutex<std::sync::mpsc::Sender<EnvCmd>>,
}

impl SystemProxyEnv {
    pub fn new(target: ProxyTargetConfig) -> Self {
        use netsec_dns::sysdns::{ProxyOverride, ProxyTarget};
        let target = match target {
            ProxyTargetConfig::Own => ProxyTarget::OwnService,
            ProxyTargetConfig::Primary => ProxyTarget::PrimaryService,
        };
        let (tx, rx) = std::sync::mpsc::channel::<EnvCmd>();
        let spawned = std::thread::Builder::new()
            .name("sysproxy".into())
            .spawn(move || {
                let mut cur: Option<ProxyOverride> = None;
                while let Ok(cmd) = rx.recv() {
                    match cmd {
                        EnvCmd::Start(port, reply) => {
                            drop(cur.take());
                            let r = ProxyOverride::start(target, port).map(|o| {
                                tracing::info!(key = %o.key(), port, "tlsi: system proxy entry written");
                                cur = Some(o);
                            });
                            let _ = reply.send(r);
                        }
                        EnvCmd::Current(reply) => {
                            let r = match &cur {
                                Some(o) => o.still_current(),
                                None => Ok(false),
                            };
                            let _ = reply.send(r);
                        }
                        EnvCmd::Stop(reply) => {
                            if cur.take().is_some() {
                                tracing::info!("tlsi: system proxy entry removed");
                            }
                            let _ = reply.send(());
                        }
                    }
                }
                drop(cur);
            });
        if let Err(e) = spawned {
            tracing::error!(error = %e, "tlsi: cannot start the system proxy thread");
        }
        SystemProxyEnv {
            cmds: Mutex::new(tx),
        }
    }

    fn send(&self, cmd: EnvCmd) -> bool {
        self.cmds
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .send(cmd)
            .is_ok()
    }
}

impl ProxyEnv for SystemProxyEnv {
    fn existing_proxy(&self, own_port: u16) -> Result<Option<String>, String> {
        netsec_dns::sysdns::existing_proxy(Some(own_port))
    }

    fn start_override(&self, port: u16) -> Result<(), String> {
        let (tx, rx) = std::sync::mpsc::channel();
        if !self.send(EnvCmd::Start(port, tx)) {
            return Err("system proxy thread is not running".into());
        }
        rx.recv()
            .unwrap_or_else(|_| Err("system proxy thread is not running".into()))
    }

    fn override_current(&self) -> Result<bool, String> {
        let (tx, rx) = std::sync::mpsc::channel();
        if !self.send(EnvCmd::Current(tx)) {
            return Err("system proxy thread is not running".into());
        }
        rx.recv()
            .unwrap_or_else(|_| Err("system proxy thread is not running".into()))
    }

    fn stop_override(&self) {
        let (tx, rx) = std::sync::mpsc::channel();
        if self.send(EnvCmd::Stop(tx)) {
            let _ = rx.recv();
        }
    }

    fn host_name(&self) -> String {
        netsec_dns::sysdns::computer_name().unwrap_or_else(|| "this Mac".into())
    }
}

// ---------------------------------------------------------------- client resolver

const APP_CACHE: usize = 1024;
const APP_CACHE_AGE: Duration = Duration::from_secs(60);

struct ResolverState {
    pm: ProcMap,
    table: SocketTable,
    scanned: Option<Instant>,
    apps: HashMap<i32, (p::AppRef, Instant)>,
}

/// Finds the process behind an accepted proxy connection: the client's own
/// socket is `(local = its ephemeral port, remote = our listener)`.
pub struct ProcClientResolver {
    st: Mutex<ResolverState>,
}

impl Default for ProcClientResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcClientResolver {
    pub fn new() -> Self {
        ProcClientResolver {
            st: Mutex::new(ResolverState {
                pm: ProcMap::new(ProcMapConfig::default()),
                table: SocketTable::default(),
                scanned: None,
                apps: HashMap::new(),
            }),
        }
    }
}

impl ClientResolver for ProcClientResolver {
    fn resolve(&self, peer: SocketAddr, local: SocketAddr) -> Option<ClientInfo> {
        let asked = Instant::now();
        let mut st = self.st.lock().unwrap_or_else(|p| p.into_inner());
        // A table scanned after this call began (by a concurrent call) is
        // fresh enough; an older one may hold a reused port.
        if st.scanned.is_none_or(|t| t < asked) {
            match netsec_procmap::sockets::scan() {
                Ok(t) => st.table = t,
                Err(e) => tracing::warn!(error = %e, "tlsi: socket scan failed"),
            }
            st.scanned = Some(Instant::now());
        }
        let pid = st
            .table
            .find_exact(SockProto::Tcp, peer.port(), (local.ip(), local.port()))?;
        // The uid of the connecting process itself; unreadable means deny.
        let uid = netsec_procmap::uid_of(pid)?;
        let app_keys = netsec_procmap::app_keys_for(&mut st.pm, pid);
        let info = st.pm.app_info(pid, "unknown");
        let app_names = key_names(&mut st.pm, pid, &app_keys, &info);
        let app = convert::app(&info);
        let app_key = app_keys
            .first()
            .cloned()
            .unwrap_or_else(|| convert::app_key(&app));
        if st.apps.len() >= APP_CACHE {
            st.apps.retain(|_, (_, t)| t.elapsed() < APP_CACHE_AGE);
            if st.apps.len() >= APP_CACHE {
                st.apps.clear();
            }
        }
        st.apps.insert(pid, (app, Instant::now()));
        Some(ClientInfo {
            pid,
            uid,
            app_key,
            app_keys,
            app_name: info.name,
            app_names,
        })
    }
}

/// Display names parallel to `keys` (from `app_keys_for`: own key, then the
/// responsible process's, then the outermost bundle's): the own process's
/// name, the responsible process's name when its key matches, else the
/// bundle's name (`Foo` for `/Applications/Foo.app`), else the key's last
/// path component.
fn key_names(
    pm: &mut ProcMap,
    pid: i32,
    keys: &[String],
    own: &netsec_procmap::AppInfo,
) -> Vec<String> {
    let own_key = netsec_procmap::app_key(own);
    let responsible = netsec_procmap::responsible_pid(pid)
        .filter(|r| *r != pid)
        .map(|r| pm.app_info(r, "unknown"));
    let bundle = own
        .exe_path
        .as_deref()
        .and_then(netsec_procmap::outermost_bundle);
    keys.iter()
        .map(|k| {
            if *k == own_key {
                return own.name.clone();
            }
            if let Some(r) = &responsible
                && netsec_procmap::app_key(r) == *k
            {
                return r.name.clone();
            }
            if let Some(b) = &bundle {
                return bundle_name(b);
            }
            bundle_name(k)
        })
        .collect()
}

/// `/Applications/Foo.app` → `Foo`; a key that is not a path is kept.
fn bundle_name(path: &str) -> String {
    let last = path.rsplit('/').find(|c| !c.is_empty()).unwrap_or(path);
    last.strip_suffix(".app").unwrap_or(last).to_string()
}

impl AppResolver for ProcClientResolver {
    fn app_ref(&self, pid: i32) -> Option<p::AppRef> {
        let st = self.st.lock().unwrap_or_else(|p| p.into_inner());
        st.apps
            .get(&pid)
            .filter(|(_, t)| t.elapsed() < APP_CACHE_AGE)
            .map(|(a, _)| a.clone())
    }
}

// ---------------------------------------------------------------- saved state

#[derive(Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
struct SavedState {
    apps: Vec<String>,
    bypass: Vec<String>,
}

/// `Ok(None)` when there is no file.
fn load_state(path: &Path) -> Result<Option<SavedState>, String> {
    match std::fs::read(path) {
        Ok(b) => serde_json::from_slice(&b)
            .map(Some)
            .map_err(|e| e.to_string()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

fn save_state(path: &Path, st: &SavedState) -> std::io::Result<()> {
    let body = serde_json::to_vec_pretty(st).map_err(std::io::Error::other)?;
    crate::dns::write_private(path, &body)
}

/// Order kept, duplicates and blanks dropped.
fn dedup_apps(apps: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    apps.into_iter()
        .filter(|a| !a.trim().is_empty() && seen.insert(a.clone()))
        .collect()
}

/// Lower-cased, trailing dot removed, duplicates dropped.
fn dedup_bypass(domains: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    domains
        .into_iter()
        .map(|d| {
            let d = d.trim().to_ascii_lowercase();
            d.strip_suffix('.').map(str::to_owned).unwrap_or(d)
        })
        .filter(|d| !d.is_empty() && seen.insert(d.clone()))
        .collect()
}

/// A hostname (letters, digits, `-`, `.`; no empty label) or `*.suffix`,
/// as `set_bypass_domains` accepts it.
pub fn valid_bypass(d: &str) -> bool {
    let host = d.strip_prefix("*.").unwrap_or(d);
    host.len() <= p::limits::MAX_HOST
        && !host.is_empty()
        && host.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

// ---------------------------------------------------------------- conversion

fn proto_preview(pv: &Preview, truncated: bool) -> p::ProtoPreview {
    let (kind, text, content_type, encoding) = match pv {
        Preview::None => (p::PreviewKind::None, None, None, None),
        Preview::Text(t) => (p::PreviewKind::Text, Some(t.clone()), None, None),
        Preview::Binary { content_type } => {
            (p::PreviewKind::Binary, None, content_type.clone(), None)
        }
        Preview::Compressed { encoding } => (
            p::PreviewKind::Compressed,
            None,
            None,
            Some(encoding.clone()),
        ),
    };
    p::ProtoPreview {
        kind,
        text,
        content_type,
        encoding,
        truncated,
    }
}

fn proto_exchange(e: Exchange) -> p::ProtoExchange {
    p::ProtoExchange {
        req_preview: proto_preview(&e.req_preview, e.req_truncated),
        resp_preview: proto_preview(&e.resp_preview, e.resp_truncated),
        state: match e.state {
            ExchangeState::Complete => p::ExchangeStateWire::Complete,
            ExchangeState::Partial => p::ExchangeStateWire::Partial,
            ExchangeState::Unparsed => p::ExchangeStateWire::Unparsed,
        },
        id: e.id,
        app_key: e.app_key,
        app_name: e.app_name,
        pid: e.pid,
        host: e.host,
        port: e.port,
        method: e.method,
        target: e.target,
        status: e.status,
        req_headers: e.req_headers,
        resp_headers: e.resp_headers,
        req_size: e.req_size,
        resp_size: e.resp_size,
        started_ms: e.started_ms,
        duration_ms: e.duration_ms,
    }
}

// ---------------------------------------------------------------- handle

pub enum Req {
    Call {
        msg: ClientMessage,
        reply: oneshot::Sender<ServerMessage>,
    },
    /// What a new `tlsi` subscriber is sent first.
    Snapshot {
        id: Option<u64>,
        reply: oneshot::Sender<Vec<ServerMessage>>,
    },
    /// Removes the proxy entry, then closes the listener. Replies when done.
    Shutdown { reply: oneshot::Sender<()> },
}

#[derive(Clone)]
pub struct TlsiHandle {
    tx: mpsc::Sender<Req>,
}

fn error(id: Option<u64>, code: ErrorCode, message: impl Into<String>) -> ServerMessage {
    ServerMessage::Error(p::ErrorMsg {
        id,
        code,
        message: message.into(),
    })
}

impl TlsiHandle {
    pub async fn call(&self, msg: ClientMessage) -> ServerMessage {
        let id = msg.id();
        let (reply, rx) = oneshot::channel();
        if self.tx.send(Req::Call { msg, reply }).await.is_err() {
            return error(id, ErrorCode::Unavailable, "TLS inspection stopped");
        }
        rx.await
            .unwrap_or_else(|_| error(id, ErrorCode::Internal, "TLS inspection stopped"))
    }

    pub async fn snapshot(&self, id: Option<u64>) -> Vec<ServerMessage> {
        let (reply, rx) = oneshot::channel();
        if self.tx.send(Req::Snapshot { id, reply }).await.is_err() {
            return Vec::new();
        }
        rx.await.unwrap_or_default()
    }

    pub async fn shutdown(&self) {
        let (reply, rx) = oneshot::channel();
        if self.tx.send(Req::Shutdown { reply }).await.is_ok() {
            let _ = rx.await;
        }
    }
}

// ---------------------------------------------------------------- actor

const REASON_DISABLED: &str = "disabled";
const REASON_NO_CA: &str = "no_ca";
const REASON_NO_APPS: &str = "no_apps";
const REASON_EXISTING: &str = "existing_proxy";
const REASON_LISTENER: &str = "listener_failed";
const REASON_SETTING: &str = "proxy_setting_failed";

struct Running {
    port: u16,
    cancel: CancellationToken,
    task: JoinHandle<()>,
    started: Instant,
}

/// A proxy that dies this soon after starting counts as a quick death.
const QUICK_DEATH: Duration = Duration::from_secs(10);
/// This many quick deaths in a row start a back-off.
const QUICK_DEATHS_MAX: u32 = 3;
/// The first back-off, then every later one in the same crash loop.
const BACKOFF_FIRST: Duration = Duration::from_secs(60);
const BACKOFF_LATER: Duration = Duration::from_secs(300);

#[derive(Default)]
struct Counters {
    intercepted: u64,
    tunneled: u64,
    exchanges: u64,
}

struct Actor {
    cfg: TlsiConfig,
    allowed: Result<(), String>,
    allowed_uid: u32,
    hub: HubHandle,
    seams: Seams,
    ca: Option<Arc<LocalCa>>,
    apps: Vec<String>,
    bypass: Vec<String>,
    policy: watch::Sender<Arc<Policy>>,
    running: Option<Running>,
    /// Why inspection is not active, when the wanted state could not be reached.
    failure: Option<&'static str>,
    /// The other proxy, in words, when `failure` is `existing_proxy`.
    existing: Option<String>,
    /// Crash-loop guard: quick deaths in a row, back-offs taken in this
    /// loop, and when activation may be tried again.
    quick_deaths: u32,
    backoffs: u32,
    backoff_until: Option<Instant>,
    store: ExchangeStore,
    pins: Arc<PinSet>,
    tls_failed: Arc<PinSet>,
    cert_errors: VecDeque<p::CertError>,
    counters: Counters,
    dropped: Arc<AtomicU64>,
    ev_tx: mpsc::Sender<ProxyEvent>,
    /// Counters changed since the last push (pushed at most once a second).
    dirty: bool,
}

/// Runs a blocking system call off the async runtime.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static, on_panic: T) -> T {
    tokio::task::spawn_blocking(f).await.unwrap_or(on_panic)
}

fn now_ms() -> i64 {
    netsec_core::Timestamp::now().as_millis()
}

/// Starts the actor. `allowed` is `Err(why)` when inspection may never start
/// (replay, `--no-tlsi`, `tlsi.enabled = false`, no `socket.allowed_uid`).
pub fn start(
    cfg: &TlsiConfig,
    allowed: Result<(), String>,
    allowed_uid: Option<u32>,
    hub: HubHandle,
    seams: Seams,
) -> (TlsiHandle, JoinHandle<()>) {
    let (actor, ev_rx) = build(cfg, allowed, allowed_uid, hub, seams);
    let (tx, rx) = mpsc::channel(32);
    (TlsiHandle { tx }, tokio::spawn(actor.run(rx, ev_rx)))
}

fn build(
    cfg: &TlsiConfig,
    allowed: Result<(), String>,
    allowed_uid: Option<u32>,
    hub: HubHandle,
    seams: Seams,
) -> (Actor, mpsc::Receiver<ProxyEvent>) {
    let allowed = match (allowed, allowed_uid) {
        (Err(e), _) => Err(e),
        (Ok(()), None) => Err("socket.allowed_uid is not set".to_string()),
        (Ok(()), Some(_)) => Ok(()),
    };
    if let Err(why) = &allowed {
        tracing::info!(reason = %why, "TLS inspection is off");
    }
    // An existing CA directory must pass the same check as when creating
    // one: a key in a directory others can write to is not trusted.
    let ca = match check_dir(&cfg.ca_dir, own_uid()).and_then(|exists| {
        if exists {
            LocalCa::load(&cfg.ca_dir).map_err(std::io::Error::other)
        } else {
            Ok(None)
        }
    }) {
        Ok(ca) => ca.map(Arc::new),
        Err(e) => {
            tracing::error!(error = %e, dir = %cfg.ca_dir.display(), "tlsi: cannot load the CA; treating it as missing");
            None
        }
    };
    let (apps, bypass) = match load_state(&cfg.state_path) {
        Ok(Some(s)) => (dedup_apps(s.apps), dedup_bypass(s.bypass)),
        Ok(None) => (Vec::new(), dedup_bypass(cfg.bypass_default.clone())),
        Err(e) => {
            tracing::error!(error = %e, path = %cfg.state_path.display(), "tlsi: cannot read the saved selection; no app is selected");
            (Vec::new(), dedup_bypass(cfg.bypass_default.clone()))
        }
    };
    let (policy, _) = watch::channel(Arc::new(Policy::default()));
    let (ev_tx, ev_rx) = mpsc::channel(EVENT_QUEUE);
    let mut actor = Actor {
        cfg: cfg.clone(),
        allowed,
        allowed_uid: allowed_uid.unwrap_or(u32::MAX),
        hub,
        seams,
        ca,
        apps,
        bypass,
        policy,
        running: None,
        failure: None,
        existing: None,
        quick_deaths: 0,
        backoffs: 0,
        backoff_until: None,
        store: ExchangeStore::new(cfg.max_exchanges, cfg.max_bytes),
        pins: Arc::new(PinSet::new()),
        tls_failed: Arc::new(PinSet::new()),
        cert_errors: VecDeque::new(),
        counters: Counters::default(),
        dropped: Arc::new(AtomicU64::new(0)),
        ev_tx,
        dirty: false,
    };
    actor.update_policy();
    (actor, ev_rx)
}

impl Actor {
    async fn run(mut self, mut rx: mpsc::Receiver<Req>, mut events: mpsc::Receiver<ProxyEvent>) {
        self.reconcile().await;
        self.publish_status();
        let mut poll = tokio::time::interval(self.seams.net_poll);
        poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        poll.tick().await;
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        loop {
            tokio::select! {
                r = rx.recv() => match r {
                    Some(Req::Call { msg, reply }) => {
                        let m = self.call(msg).await;
                        let _ = reply.send(m);
                    }
                    Some(Req::Snapshot { id, reply }) => {
                        let _ = reply.send(vec![ServerMessage::TlsiStatus(self.status(id))]);
                    }
                    Some(Req::Shutdown { reply }) => {
                        self.stop().await;
                        let _ = reply.send(());
                        break;
                    }
                    None => {
                        self.stop().await;
                        break;
                    }
                },
                Some(ev) = events.recv() => self.on_event(ev).await,
                _ = poll.tick() => {
                    if self.wanted().is_ok() {
                        let before = (self.running.is_some(), self.failure);
                        self.reconcile().await;
                        if before != (self.running.is_some(), self.failure) {
                            self.publish_status();
                        }
                    }
                }
                _ = tick.tick() => {
                    if self.check_proxy_alive().await || self.dirty {
                        self.publish_status();
                    }
                }
            }
        }
        tracing::info!("tlsi actor stopped");
    }

    // ------------------------------------------------------------ activation

    fn wanted(&self) -> Result<(), &'static str> {
        if self.allowed.is_err() {
            return Err(REASON_DISABLED);
        }
        if self.ca.is_none() {
            return Err(REASON_NO_CA);
        }
        if self.apps.is_empty() {
            return Err(REASON_NO_APPS);
        }
        Ok(())
    }

    /// Brings the proxy to the wanted state, or records why it cannot be.
    async fn reconcile(&mut self) {
        if self.wanted().is_err() {
            self.stop().await;
            self.failure = None;
            self.existing = None;
            self.quick_deaths = 0;
            self.backoffs = 0;
            self.backoff_until = None;
            return;
        }
        match self.running.as_ref().map(|r| r.port) {
            Some(port) => self.recheck(port).await,
            None => {
                if self.backoff_until.is_some_and(|t| Instant::now() < t) {
                    return;
                }
                self.backoff_until = None;
                self.activate().await
            }
        }
    }

    /// The proxy task ended on its own (panic or unexpected exit): remove
    /// the entry so it never points at a dead port. The next poll starts
    /// it again. Returns true when it had died.
    async fn check_proxy_alive(&mut self) -> bool {
        if !self.running.as_ref().is_some_and(|r| r.task.is_finished()) {
            return false;
        }
        tracing::error!("tlsi: the proxy stopped unexpectedly; removing the system proxy entry");
        let quick = self
            .running
            .as_ref()
            .is_some_and(|r| r.started.elapsed() < QUICK_DEATH);
        self.stop().await;
        self.failure = Some(REASON_LISTENER);
        if quick {
            self.quick_deaths += 1;
        } else {
            self.quick_deaths = 0;
            self.backoffs = 0;
        }
        if self.quick_deaths >= QUICK_DEATHS_MAX {
            let wait = if self.backoffs == 0 {
                BACKOFF_FIRST
            } else {
                BACKOFF_LATER
            };
            tracing::error!(
                seconds = wait.as_secs(),
                "tlsi: the proxy keeps stopping right after it starts; waiting before trying again"
            );
            self.backoffs += 1;
            self.quick_deaths = 0;
            self.backoff_until = Some(Instant::now() + wait);
        }
        true
    }

    /// While active: another proxy appeared, or our entry went stale (e.g.
    /// the primary service changed)?
    async fn recheck(&mut self, port: u16) {
        if self.check_proxy_alive().await {
            return;
        }
        let env = self.seams.env.clone();
        let existing = blocking(
            move || env.existing_proxy(port),
            Err("check failed".to_string()),
        )
        .await;
        match existing {
            Ok(Some(desc)) => {
                tracing::warn!(proxy = %desc, "tlsi: another proxy is configured; inspection stops");
                self.stop().await;
                self.failure = Some(REASON_EXISTING);
                self.existing = Some(desc);
                return;
            }
            // Cannot tell right now: keep what is running.
            Err(e) => {
                tracing::debug!(error = %e, "tlsi: cannot read the system proxy settings");
                return;
            }
            Ok(None) => {}
        }
        let env = self.seams.env.clone();
        if let Ok(false) = blocking(move || env.override_current(), Ok(true)).await {
            tracing::info!("tlsi: the network changed; writing the proxy entry again");
            let env = self.seams.env.clone();
            let r = blocking(
                move || {
                    env.stop_override();
                    env.start_override(port)
                },
                Err("proxy thread failed".to_string()),
            )
            .await;
            if let Err(e) = r {
                tracing::warn!(error = %e, "tlsi: cannot write the system proxy entry; inspection stops");
                self.stop().await;
                self.failure = Some(REASON_SETTING);
            }
        }
    }

    /// Listener first, then the system proxy entry.
    async fn activate(&mut self) {
        let Some(ca) = self.ca.clone() else {
            return;
        };
        let env = self.seams.env.clone();
        let want_port = self.cfg.port;
        let existing = blocking(
            move || env.existing_proxy(want_port),
            Err("check failed".to_string()),
        )
        .await;
        match existing {
            Ok(Some(desc)) => {
                tracing::info!(proxy = %desc, "tlsi: another proxy is configured; not starting");
                self.failure = Some(REASON_EXISTING);
                self.existing = Some(desc);
                return;
            }
            Err(e) => {
                tracing::warn!(error = %e, "tlsi: cannot read the system proxy settings; not starting");
                self.failure = Some(REASON_SETTING);
                self.existing = None;
                return;
            }
            Ok(None) => self.existing = None,
        }
        let upstream = match (self.seams.upstream)(&ca) {
            Ok(u) => u,
            Err(e) => {
                tracing::error!(error = %e, "tlsi: cannot set up upstream TLS; not starting");
                self.failure = Some(REASON_LISTENER);
                return;
            }
        };
        let proxy = match Proxy::bind(&Proxy::loopback_addrs(want_port)).await {
            Ok(p) => p,
            Err(e) => {
                tracing::error!(error = %e, port = want_port, "tlsi: cannot listen; not starting");
                self.failure = Some(REASON_LISTENER);
                return;
            }
        };
        let port = proxy.local_port();
        let deps = ProxyDeps {
            leaves: Arc::new(LeafCache::new(ca, LEAF_CACHE)),
            resolver: self.seams.resolver.clone(),
            upstream,
            pins: self.pins.clone(),
            tls_failed: self.tls_failed.clone(),
            max_conns: self.cfg.max_conns,
            max_tunnels: self.cfg.max_tunnels,
            idle_timeout: IDLE_TIMEOUT,
            resolve_timeout: netsec_tlsi::RESOLVE_TIMEOUT,
            dropped_events: self.dropped.clone(),
        };
        // The hub hides the loopback legs and holds netsecd's flows for links.
        let _ = self
            .hub
            .req
            .send(HubReq::ProxyActive { port: Some(port) })
            .await;
        let cancel = CancellationToken::new();
        let task = tokio::spawn(proxy.run(
            deps,
            self.ev_tx.clone(),
            self.policy.subscribe(),
            cancel.clone(),
        ));
        let env = self.seams.env.clone();
        let written = blocking(
            move || env.start_override(port),
            Err("proxy thread failed".to_string()),
        )
        .await;
        match written {
            Ok(()) => {
                tracing::info!(port, "tlsi: inspection active");
                self.running = Some(Running {
                    port,
                    cancel,
                    task,
                    started: Instant::now(),
                });
                self.failure = None;
            }
            Err(e) => {
                tracing::error!(error = %e, "tlsi: cannot write the system proxy entry; not starting");
                cancel.cancel();
                let _ = tokio::time::timeout(STOP_TIMEOUT, task).await;
                let _ = self.hub.req.send(HubReq::ProxyActive { port: None }).await;
                self.failure = Some(REASON_SETTING);
            }
        }
    }

    /// The system proxy entry first, then the listener. Stored exchanges are
    /// dropped when inspection stops.
    async fn stop(&mut self) {
        let Some(r) = self.running.take() else {
            return;
        };
        let env = self.seams.env.clone();
        blocking(move || env.stop_override(), ()).await;
        r.cancel.cancel();
        if tokio::time::timeout(STOP_TIMEOUT, r.task).await.is_err() {
            tracing::warn!("tlsi: proxy did not stop in time");
        }
        let _ = self.hub.req.send(HubReq::ProxyActive { port: None }).await;
        self.store.clear();
        tracing::info!("tlsi: inspection stopped");
    }

    fn update_policy(&mut self) {
        self.policy.send_replace(Arc::new(Policy {
            allowed_uid: self.allowed_uid,
            selected: self.apps.iter().cloned().collect(),
            bypass: self.bypass.clone(),
        }));
    }

    fn save(&self) {
        let st = SavedState {
            apps: self.apps.clone(),
            bypass: self.bypass.clone(),
        };
        if let Err(e) = save_state(&self.cfg.state_path, &st) {
            tracing::error!(error = %e, path = %self.cfg.state_path.display(), "tlsi: cannot save the selection");
        }
    }

    // ------------------------------------------------------------ status

    fn status(&self, id: Option<u64>) -> p::TlsiStatus {
        let active = self.running.is_some();
        let inactive_reason = if active {
            None
        } else {
            Some(
                self.wanted()
                    .err()
                    .or(self.failure)
                    .unwrap_or(REASON_LISTENER)
                    .to_string(),
            )
        };
        let pinned = |s: &PinSet| {
            s.list()
                .into_iter()
                .map(|(app_key, host)| p::PinnedHost { app_key, host })
                .collect()
        };
        p::TlsiStatus {
            id,
            ca: if self.ca.is_some() {
                p::CaState::Present
            } else {
                p::CaState::Missing
            },
            ca_fingerprint: self.ca.as_ref().map(|c| c.fingerprint_sha256()),
            active,
            inactive_reason,
            port: self.running.as_ref().map(|r| r.port),
            apps: self.apps.clone(),
            bypass: self.bypass.clone(),
            pinned: pinned(&self.pins),
            tls_failed: pinned(&self.tls_failed),
            cert_errors: self.cert_errors.iter().cloned().collect(),
            counters: p::TlsiCounters {
                intercepted: self.counters.intercepted,
                tunneled: self.counters.tunneled,
                exchanges: self.counters.exchanges,
                dropped_events: self.dropped.load(Ordering::Relaxed),
            },
        }
    }

    fn publish_status(&mut self) {
        self.dirty = false;
        if self.hub.events.receiver_count() > 0 {
            let msg = ServerMessage::TlsiStatus(self.status(None));
            let payload = serde_json::to_vec(&msg).expect("server messages always serialize");
            let _ = self.hub.events.send(Event {
                topic: Topic::Tlsi,
                payload: payload.into(),
            });
        }
    }

    // ------------------------------------------------------------ proxy events

    async fn on_event(&mut self, ev: ProxyEvent) {
        match ev {
            ProxyEvent::Connection {
                client,
                decision,
                client_local,
                upstream_local,
                upstream_remote,
                client_hello,
                ..
            } => {
                match decision {
                    Decision::Intercept => self.counters.intercepted += 1,
                    Decision::Tunnel(_) => self.counters.tunneled += 1,
                }
                self.dirty = true;
                let app = client
                    .as_ref()
                    .and_then(|c| self.seams.resolver.app_ref(c.pid));
                // Sent even when the client is unresolved: the hub then uses
                // what capture attributes to the client's loopback leg.
                if let (Some(upstream_local), Some(upstream_remote)) =
                    (upstream_local, upstream_remote)
                {
                    let _ = self
                        .hub
                        .req
                        .send(HubReq::ProxyLink {
                            upstream_local,
                            upstream_remote,
                            client_local,
                            app,
                            client_hello,
                        })
                        .await;
                }
            }
            ProxyEvent::Exchange(ex) => {
                self.store.push(ex);
                self.counters.exchanges += 1;
                self.dirty = true;
            }
            ProxyEvent::Pinned { .. } | ProxyEvent::UpstreamTlsFailed { .. } => {
                self.publish_status();
            }
            ProxyEvent::UpstreamCertInvalid {
                app_key,
                host,
                reason,
            } => {
                self.cert_errors.push_back(p::CertError {
                    app_key,
                    host,
                    reason,
                    at_ms: now_ms(),
                });
                while self.cert_errors.len() > CERT_ERRORS_MAX {
                    self.cert_errors.pop_front();
                }
                self.publish_status();
            }
            ProxyEvent::Closed { client_local } => {
                let _ = self.hub.req.try_send(HubReq::ProxyUnlink { client_local });
            }
        }
    }

    // ------------------------------------------------------------ requests

    async fn call(&mut self, msg: ClientMessage) -> ServerMessage {
        let id = msg.id();
        match msg {
            ClientMessage::GetTlsiStatus(_) => ServerMessage::TlsiStatus(self.status(id)),
            ClientMessage::CreateCa(_) => self.create_ca(id).await,
            ClientMessage::RemoveCa(_) => self.remove_ca(id).await,
            ClientMessage::ExportCaCert(_) => match &self.ca {
                Some(ca) => ServerMessage::CaCert(p::CaCert {
                    id,
                    pem: ca.cert_pem(),
                }),
                None => error(id, ErrorCode::CaMissing, "there is no inspection CA"),
            },
            ClientMessage::SetInspectedApps(s) => self.set_apps(id, s.apps).await,
            ClientMessage::SetBypassDomains(s) => {
                self.bypass = dedup_bypass(s.domains);
                self.save();
                self.update_policy();
                self.publish_status();
                ServerMessage::TlsiStatus(self.status(id))
            }
            ClientMessage::GetExchanges(g) => {
                let items = self
                    .store
                    .list(&ExchangeFilter {
                        app_key: g.app_key,
                        host: g.host,
                        since_id: g.since_id,
                        limit: g.limit as usize,
                    })
                    .into_iter()
                    .map(proto_exchange)
                    .collect();
                ServerMessage::Exchanges(p::Exchanges { id, items })
            }
            ClientMessage::RevealHeader(r) => match self.store.reveal(r.exchange_id, &r.name) {
                Some(value) => ServerMessage::HeaderValue(p::HeaderValue {
                    id,
                    exchange_id: r.exchange_id,
                    name: r.name,
                    value,
                }),
                None => error(
                    id,
                    ErrorCode::NotFound,
                    "that exchange or header is no longer stored",
                ),
            },
            ClientMessage::ClearExchanges(_) => {
                self.store.clear();
                ServerMessage::Ok(p::Simple { id })
            }
            _ => error(id, ErrorCode::Internal, "not a TLS inspection request"),
        }
    }

    async fn create_ca(&mut self, id: Option<u64>) -> ServerMessage {
        if let Err(why) = &self.allowed {
            return error(
                id,
                ErrorCode::Unavailable,
                format!("TLS inspection is off: {why}"),
            );
        }
        if self.ca.is_none() {
            let env = self.seams.env.clone();
            let dir = self.cfg.ca_dir.clone();
            let made = blocking(
                move || -> Result<LocalCa, String> {
                    ensure_dir(&dir, own_uid()).map_err(|e| e.to_string())?;
                    let ca = LocalCa::create(&env.host_name(), SystemTime::now())
                        .map_err(|e| e.to_string())?;
                    ca.save(&dir).map_err(|e| e.to_string())?;
                    Ok(ca)
                },
                Err("CA creation failed".to_string()),
            )
            .await;
            match made {
                Ok(ca) => {
                    tracing::info!(fingerprint = %ca.fingerprint_sha256(), "tlsi: CA created");
                    self.ca = Some(Arc::new(ca));
                }
                Err(e) => {
                    tracing::error!(error = %e, "tlsi: cannot create the CA");
                    return error(
                        id,
                        ErrorCode::Internal,
                        format!("cannot create the CA: {e}"),
                    );
                }
            }
            self.reconcile().await;
            self.publish_status();
        }
        ServerMessage::TlsiStatus(self.status(id))
    }

    /// Stops inspection, deletes the CA, deselects every app.
    async fn remove_ca(&mut self, id: Option<u64>) -> ServerMessage {
        self.stop().await;
        let dir = self.cfg.ca_dir.clone();
        let removed = blocking(
            move || LocalCa::remove(&dir).map_err(|e| e.to_string()),
            Err("CA removal failed".to_string()),
        )
        .await;
        self.ca = None;
        self.apps.clear();
        self.save();
        self.update_policy();
        self.pins.clear();
        self.tls_failed.clear();
        self.cert_errors.clear();
        self.store.clear();
        self.reconcile().await;
        self.publish_status();
        match removed {
            Ok(()) => {
                tracing::info!("tlsi: CA removed");
                ServerMessage::TlsiStatus(self.status(id))
            }
            Err(e) => {
                tracing::error!(error = %e, "tlsi: cannot delete the CA files");
                error(
                    id,
                    ErrorCode::Internal,
                    format!("cannot delete the CA files: {e}"),
                )
            }
        }
    }

    async fn set_apps(&mut self, id: Option<u64>, apps: Vec<String>) -> ServerMessage {
        let apps = dedup_apps(apps);
        if !apps.is_empty() && self.ca.is_none() {
            return error(id, ErrorCode::CaMissing, "create the inspection CA first");
        }
        self.apps = apps;
        self.save();
        self.update_policy();
        self.reconcile().await;
        self.publish_status();
        if self.running.is_none() && self.failure == Some(REASON_EXISTING) {
            let what = self.existing.as_deref().unwrap_or("another proxy");
            return error(
                id,
                ErrorCode::ExistingProxy,
                format!("{what} is configured on this Mac; inspection did not start"),
            );
        }
        ServerMessage::TlsiStatus(self.status(id))
    }
}

/// This process's uid (root in production).
fn own_uid() -> u32 {
    netsec_procmap::uid_of(i32::try_from(std::process::id()).unwrap_or(-1)).unwrap_or(0)
}

/// Creates the CA directory (owned by `owner`, 0755), or accepts an existing
/// one only if it is a real directory owned by `owner` and not writable by
/// group or others.
fn ensure_dir(dir: &Path, owner: u32) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    if check_dir(dir, owner)? {
        return Ok(());
    }
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(dir)
}

/// Ok(true): `dir` is a real directory owned by `owner` and not writable
/// by group or others. Ok(false): it does not exist. Err: unsafe.
fn check_dir(dir: &Path, owner: u32) -> std::io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    match std::fs::symlink_metadata(dir) {
        Ok(md) => {
            if !md.is_dir() {
                return Err(std::io::Error::other(format!(
                    "{} is not a directory",
                    dir.display()
                )));
            }
            if md.uid() != owner || md.mode() & 0o022 != 0 {
                return Err(std::io::Error::other(format!(
                    "{} must be owned by uid {owner} and not writable by group or others",
                    dir.display()
                )));
            }
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use tokio::sync::broadcast;

    const UID: u32 = 501;
    const APP: &str = "com.test.client";

    #[derive(Default)]
    struct FakeEnv {
        calls: Mutex<Vec<String>>,
        existing: Mutex<Option<Result<Option<String>, String>>>,
        fail_start: AtomicBool,
        on: AtomicBool,
        port: Mutex<Option<u16>>,
    }

    fn listening(port: u16) -> bool {
        std::net::TcpStream::connect(("127.0.0.1", port)).is_ok()
    }

    impl FakeEnv {
        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
        fn set_existing(&self, r: Result<Option<String>, String>) {
            *self.existing.lock().unwrap() = Some(r);
        }
    }

    impl ProxyEnv for FakeEnv {
        fn existing_proxy(&self, _own_port: u16) -> Result<Option<String>, String> {
            self.existing.lock().unwrap().clone().unwrap_or(Ok(None))
        }
        /// Records whether the listener was already accepting.
        fn start_override(&self, port: u16) -> Result<(), String> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("start listening={}", listening(port)));
            if self.fail_start.load(Ordering::SeqCst) {
                return Err("refused".into());
            }
            *self.port.lock().unwrap() = Some(port);
            self.on.store(true, Ordering::SeqCst);
            Ok(())
        }
        fn override_current(&self) -> Result<bool, String> {
            Ok(self.on.load(Ordering::SeqCst))
        }
        /// Records whether the listener was still accepting.
        fn stop_override(&self) {
            if self.on.swap(false, Ordering::SeqCst) {
                let port = self.port.lock().unwrap().unwrap_or(0);
                self.calls
                    .lock()
                    .unwrap()
                    .push(format!("stop listening={}", listening(port)));
            }
        }
        fn host_name(&self) -> String {
            "test-host".into()
        }
    }

    fn client_info() -> ClientInfo {
        ClientInfo {
            pid: 4242,
            uid: UID,
            app_key: "com.test.client.helper".into(),
            app_keys: vec!["com.test.client.helper".into(), APP.into()],
            app_name: "Client Helper".into(),
            app_names: vec!["Client Helper".into(), "Client".into()],
        }
    }

    struct FakeResolver;

    impl ClientResolver for FakeResolver {
        fn resolve(&self, _peer: SocketAddr, _local: SocketAddr) -> Option<ClientInfo> {
            Some(client_info())
        }
    }

    impl AppResolver for FakeResolver {
        fn app_ref(&self, pid: i32) -> Option<p::AppRef> {
            Some(p::AppRef {
                pid,
                name: "Client".into(),
                ..convert::unknown_app()
            })
        }
    }

    #[allow(deprecated)]
    fn ring() -> Arc<rustls::crypto::CryptoProvider> {
        Arc::new(rustls::crypto::ring::default_provider())
    }

    /// Upstream trusting `origin` (the test origin's CA), loopback origins allowed.
    fn test_upstream(origin: Option<Arc<LocalCa>>) -> UpstreamFactory {
        Arc::new(move |ca: &LocalCa| {
            let trusted = origin
                .clone()
                .unwrap_or_else(|| Arc::new(LocalCa::create("unused", SystemTime::now()).unwrap()));
            let mut roots = rustls::RootCertStore::empty();
            roots
                .add(rustls::pki_types::CertificateDer::from(
                    trusted.cert_der().to_vec(),
                ))
                .unwrap();
            let inner = rustls::client::WebPkiServerVerifier::builder_with_provider(
                Arc::new(roots),
                ring(),
            )
            .build()
            .unwrap();
            UpstreamTls::for_tests(netsec_tlsi::reject_own_ca(inner, ca.cert_der()), true)
        })
    }

    struct T {
        _dir: tempfile::TempDir,
        cfg: TlsiConfig,
        env: Arc<FakeEnv>,
        handle: TlsiHandle,
        task: JoinHandle<()>,
        hub_rx: mpsc::Receiver<HubReq>,
    }

    fn test_cfg(dir: &Path) -> TlsiConfig {
        TlsiConfig {
            port: 0,
            ca_dir: dir.join("ca"),
            state_path: dir.join("tlsi.json"),
            ..TlsiConfig::default()
        }
    }

    fn hub() -> (
        HubHandle,
        mpsc::Receiver<HubReq>,
        broadcast::Receiver<Event>,
    ) {
        let (req, rx) = mpsc::channel(256);
        let (events, ev_rx) = broadcast::channel(256);
        (
            HubHandle {
                req,
                events,
                scan_enabled: false,
                fingerprint_enabled: false,
            },
            rx,
            ev_rx,
        )
    }

    fn launch_with(dir: tempfile::TempDir, cfg: TlsiConfig, origin: Option<Arc<LocalCa>>) -> T {
        let env = Arc::new(FakeEnv::default());
        let (h, hub_rx, _events) = hub();
        let seams = Seams {
            env: env.clone(),
            resolver: Arc::new(FakeResolver),
            upstream: test_upstream(origin),
            net_poll: Duration::from_secs(3600),
        };
        let (handle, task) = start(&cfg, Ok(()), Some(UID), h, seams);
        T {
            _dir: dir,
            cfg,
            env,
            handle,
            task,
            hub_rx,
        }
    }

    fn launch() -> T {
        let dir = tempfile::tempdir().unwrap();
        let cfg = test_cfg(dir.path());
        launch_with(dir, cfg, None)
    }

    impl T {
        async fn status(&self) -> p::TlsiStatus {
            match self
                .handle
                .call(ClientMessage::GetTlsiStatus(p::Simple { id: None }))
                .await
            {
                ServerMessage::TlsiStatus(s) => s,
                m => panic!("unexpected {m:?}"),
            }
        }
        async fn create_ca(&self) -> p::TlsiStatus {
            match self
                .handle
                .call(ClientMessage::CreateCa(p::Simple { id: None }))
                .await
            {
                ServerMessage::TlsiStatus(s) => s,
                m => panic!("unexpected {m:?}"),
            }
        }
        async fn set_apps(&self, apps: &[&str]) -> ServerMessage {
            self.handle
                .call(ClientMessage::SetInspectedApps(p::SetInspectedApps {
                    id: Some(7),
                    apps: apps.iter().map(|a| a.to_string()).collect(),
                }))
                .await
        }
        async fn stop(self) {
            self.handle.shutdown().await;
            let _ = self.task.await;
        }
    }

    fn error_code(m: &ServerMessage) -> Option<ErrorCode> {
        match m {
            ServerMessage::Error(e) => Some(e.code),
            _ => None,
        }
    }

    #[tokio::test]
    async fn inactive_without_ca() {
        let t = launch();
        let s = t.status().await;
        assert_eq!(s.ca, p::CaState::Missing);
        assert!(!s.active);
        assert_eq!(s.inactive_reason.as_deref(), Some("no_ca"));
        assert_eq!(
            error_code(&t.set_apps(&[APP]).await),
            Some(ErrorCode::CaMissing)
        );
        assert!(t.status().await.apps.is_empty());
        // An empty selection is fine without a CA.
        assert!(matches!(
            t.set_apps(&[]).await,
            ServerMessage::TlsiStatus(_)
        ));
        assert!(t.env.calls().is_empty());
        t.stop().await;
    }

    #[tokio::test]
    async fn inactive_with_existing_proxy() {
        let t = launch();
        t.env
            .set_existing(Ok(Some("HTTP proxy 10.0.0.1:3128".into())));
        let s = t.create_ca().await;
        assert_eq!(s.ca, p::CaState::Present);
        assert_eq!(s.inactive_reason.as_deref(), Some("no_apps"));
        let m = t.set_apps(&[APP]).await;
        assert_eq!(error_code(&m), Some(ErrorCode::ExistingProxy), "{m:?}");
        let s = t.status().await;
        assert!(!s.active);
        assert_eq!(s.inactive_reason.as_deref(), Some("existing_proxy"));
        assert_eq!(s.apps, vec![APP]);
        assert!(t.env.calls().is_empty(), "{:?}", t.env.calls());
        t.stop().await;
    }

    #[tokio::test]
    async fn existing_proxy_error_blocks_activation() {
        let t = launch();
        t.env.set_existing(Err("configd unreachable".into()));
        t.create_ca().await;
        assert!(matches!(
            t.set_apps(&[APP]).await,
            ServerMessage::TlsiStatus(_)
        ));
        let s = t.status().await;
        assert!(!s.active);
        assert_eq!(s.inactive_reason.as_deref(), Some("proxy_setting_failed"));
        assert!(t.env.calls().is_empty());
        t.stop().await;
    }

    #[tokio::test]
    async fn activation_order() {
        let mut t = launch();
        t.create_ca().await;
        let s = match t.set_apps(&[APP, APP]).await {
            ServerMessage::TlsiStatus(s) => s,
            m => panic!("unexpected {m:?}"),
        };
        assert!(s.active, "{s:?}");
        assert_eq!(s.inactive_reason, None);
        assert_eq!(s.apps, vec![APP]);
        let port = s.port.unwrap();
        // Listener first, then the proxy entry.
        assert_eq!(t.env.calls(), vec!["start listening=true"]);
        assert!(matches!(
            t.hub_rx.recv().await,
            Some(HubReq::ProxyActive { port: Some(p) }) if p == port
        ));
        // Deselecting the last app: the entry goes first, then the listener.
        let s = match t.set_apps(&[]).await {
            ServerMessage::TlsiStatus(s) => s,
            m => panic!("unexpected {m:?}"),
        };
        assert!(!s.active);
        assert_eq!(s.inactive_reason.as_deref(), Some("no_apps"));
        assert_eq!(
            t.env.calls(),
            vec!["start listening=true", "stop listening=true"]
        );
        assert!(!listening(port));
        assert!(matches!(
            t.hub_rx.recv().await,
            Some(HubReq::ProxyActive { port: None })
        ));
        // Shutdown with inspection active removes the entry before closing too.
        t.set_apps(&[APP]).await;
        let port = t.status().await.port.unwrap();
        let env = t.env.clone();
        t.stop().await;
        assert_eq!(
            env.calls(),
            vec![
                "start listening=true",
                "stop listening=true",
                "start listening=true",
                "stop listening=true"
            ]
        );
        assert!(!listening(port));
    }

    #[tokio::test]
    async fn listener_failure_writes_no_entry() {
        let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = test_cfg(dir.path());
        cfg.port = busy.local_addr().unwrap().port();
        let t = launch_with(dir, cfg, None);
        t.create_ca().await;
        t.set_apps(&[APP]).await;
        let s = t.status().await;
        assert!(!s.active);
        assert_eq!(s.inactive_reason.as_deref(), Some("listener_failed"));
        assert!(t.env.calls().is_empty());
        t.stop().await;
    }

    #[tokio::test]
    async fn entry_failure_closes_listener() {
        let t = launch();
        t.env.fail_start.store(true, Ordering::SeqCst);
        t.create_ca().await;
        t.set_apps(&[APP]).await;
        let s = t.status().await;
        assert!(!s.active);
        assert_eq!(s.inactive_reason.as_deref(), Some("proxy_setting_failed"));
        t.stop().await;
    }

    #[tokio::test]
    async fn export_ca_returns_public_pem_only() {
        let t = launch();
        let m = t
            .handle
            .call(ClientMessage::ExportCaCert(p::Simple { id: Some(3) }))
            .await;
        assert_eq!(error_code(&m), Some(ErrorCode::CaMissing));
        let s = t.create_ca().await;
        let m = t
            .handle
            .call(ClientMessage::ExportCaCert(p::Simple { id: Some(3) }))
            .await;
        let ServerMessage::CaCert(c) = &m else {
            panic!("unexpected {m:?}")
        };
        assert_eq!(c.id, Some(3));
        assert!(c.pem.contains("BEGIN CERTIFICATE"));
        let wire = serde_json::to_string(&m).unwrap();
        assert!(!wire.contains("PRIVATE KEY"));
        let status = serde_json::to_string(&s).unwrap();
        assert!(!status.contains("PRIVATE KEY"));
        let fp = s.ca_fingerprint.unwrap();
        assert_eq!(fp.len(), 32 * 3 - 1);
        // The key file is private.
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(t.cfg.ca_dir.join("tlsi-ca.key"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        // A second create keeps the CA.
        assert_eq!(t.create_ca().await.ca_fingerprint, Some(fp));
        t.stop().await;
    }

    #[tokio::test]
    async fn remove_ca_deactivates_and_deletes() {
        let t = launch();
        t.create_ca().await;
        t.set_apps(&[APP]).await;
        let port = t.status().await.port.unwrap();
        assert!(t.cfg.ca_dir.join("tlsi-ca.key").exists());
        let m = t
            .handle
            .call(ClientMessage::RemoveCa(p::Simple { id: None }))
            .await;
        let ServerMessage::TlsiStatus(s) = m else {
            panic!("unexpected {m:?}")
        };
        assert_eq!(s.ca, p::CaState::Missing);
        assert_eq!(s.ca_fingerprint, None);
        assert!(!s.active);
        assert_eq!(s.inactive_reason.as_deref(), Some("no_ca"));
        assert!(s.apps.is_empty());
        assert_eq!(
            t.env.calls(),
            vec!["start listening=true", "stop listening=true"]
        );
        assert!(!listening(port));
        assert!(!t.cfg.ca_dir.join("tlsi-ca.key").exists());
        assert!(!t.cfg.ca_dir.join("tlsi-ca.pem").exists());
        let saved = load_state(&t.cfg.state_path).unwrap().unwrap();
        assert!(saved.apps.is_empty());
        t.stop().await;
    }

    #[tokio::test]
    async fn state_persists_apps_and_bypass() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = test_cfg(dir.path());
        let t = launch_with(tempfile::tempdir().unwrap(), cfg.clone(), None);
        // Default bypass list until the user edits it.
        assert_eq!(t.status().await.bypass, cfg.bypass_default);
        t.create_ca().await;
        t.set_apps(&[APP, "com.other", APP]).await;
        let m = t
            .handle
            .call(ClientMessage::SetBypassDomains(p::SetBypassDomains {
                id: None,
                domains: vec![
                    "Bank.Example".into(),
                    "bank.example".into(),
                    "*.corp.example".into(),
                ],
            }))
            .await;
        let ServerMessage::TlsiStatus(s) = m else {
            panic!("unexpected {m:?}")
        };
        assert_eq!(s.bypass, vec!["bank.example", "*.corp.example"]);
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&cfg.state_path)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        t.stop().await;

        let t = launch_with(dir, cfg, None);
        let s = t.status().await;
        assert_eq!(s.apps, vec![APP, "com.other"]);
        assert_eq!(s.bypass, vec!["bank.example", "*.corp.example"]);
        assert_eq!(s.ca, p::CaState::Present);
        assert!(s.active);
        t.stop().await;
    }

    fn exchange(auth: &str) -> Exchange {
        Exchange {
            id: 0,
            app_key: APP.into(),
            app_name: "Client".into(),
            pid: 4242,
            host: "api.example".into(),
            port: 443,
            method: "GET".into(),
            target: "/v1/me".into(),
            status: Some(200),
            req_headers: vec![
                ("Host".into(), "api.example".into()),
                ("Authorization".into(), auth.into()),
                ("Cookie".into(), "sid=COOKIE-VALUE".into()),
            ],
            resp_headers: vec![("Set-Cookie".into(), "sid=SET-VALUE".into())],
            req_size: 0,
            resp_size: 5,
            started_ms: 1,
            duration_ms: Some(3),
            req_preview: Preview::None,
            resp_preview: Preview::Text("hello".into()),
            req_truncated: false,
            resp_truncated: true,
            state: ExchangeState::Complete,
        }
    }

    fn test_actor() -> (tempfile::TempDir, Actor, broadcast::Receiver<Event>) {
        let dir = tempfile::tempdir().unwrap();
        let cfg = test_cfg(dir.path());
        let (h, _rx, events) = hub();
        let seams = Seams {
            env: Arc::new(FakeEnv::default()),
            resolver: Arc::new(FakeResolver),
            upstream: test_upstream(None),
            net_poll: Duration::from_secs(3600),
        };
        let (actor, _ev) = build(&cfg, Ok(()), Some(UID), h, seams);
        (dir, actor, events)
    }

    /// Like `test_actor`, with the env and the hub's request queue.
    fn test_actor_env() -> (
        tempfile::TempDir,
        Actor,
        Arc<FakeEnv>,
        mpsc::Receiver<HubReq>,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let cfg = test_cfg(dir.path());
        let (h, rx, _events) = hub();
        let env = Arc::new(FakeEnv::default());
        let seams = Seams {
            env: env.clone(),
            resolver: Arc::new(FakeResolver),
            upstream: test_upstream(None),
            net_poll: Duration::from_secs(3600),
        };
        let (actor, _ev) = build(&cfg, Ok(()), Some(UID), h, seams);
        (dir, actor, env, rx)
    }

    /// Kills the running proxy task and lets the actor notice.
    async fn kill_proxy(a: &mut Actor) {
        a.running.as_ref().unwrap().task.abort();
        while !a.running.as_ref().unwrap().task.is_finished() {
            tokio::task::yield_now().await;
        }
        assert!(a.check_proxy_alive().await);
    }

    #[tokio::test]
    async fn crash_loop_backs_off() {
        let (_d, mut a, env, _hub_rx) = test_actor_env();
        a.call(ClientMessage::CreateCa(p::Simple { id: None }))
            .await;
        a.call(ClientMessage::SetInspectedApps(p::SetInspectedApps {
            id: None,
            apps: vec![APP.into()],
        }))
        .await;
        for _ in 0..2 {
            kill_proxy(&mut a).await;
            a.reconcile().await;
            assert!(a.running.is_some(), "restarted before the limit");
        }
        kill_proxy(&mut a).await;
        let until = a.backoff_until.expect("backing off");
        assert!(until > Instant::now() + BACKOFF_FIRST - Duration::from_secs(5));
        assert!(until <= Instant::now() + BACKOFF_FIRST);
        let starts = env
            .calls()
            .iter()
            .filter(|c| c.starts_with("start"))
            .count();
        a.reconcile().await;
        assert!(a.running.is_none(), "restarted during the back-off");
        assert_eq!(
            env.calls()
                .iter()
                .filter(|c| c.starts_with("start"))
                .count(),
            starts
        );
        assert_eq!(
            a.status(None).inactive_reason.as_deref(),
            Some("listener_failed")
        );
        // After the back-off it tries again; another crash loop waits longer.
        a.backoff_until = Some(Instant::now());
        a.reconcile().await;
        assert!(a.running.is_some());
        for _ in 0..2 {
            kill_proxy(&mut a).await;
            a.reconcile().await;
        }
        kill_proxy(&mut a).await;
        let until = a.backoff_until.expect("backing off again");
        assert!(until > Instant::now() + BACKOFF_LATER - Duration::from_secs(5));
        a.reconcile().await;
        assert!(a.running.is_none());
        // A proxy that ran a while before dying restarts at once.
        a.backoff_until = Some(Instant::now());
        a.reconcile().await;
        a.running.as_mut().unwrap().started = Instant::now() - QUICK_DEATH;
        kill_proxy(&mut a).await;
        assert!(a.backoff_until.is_none());
        assert_eq!((a.quick_deaths, a.backoffs), (0, 0));
        a.reconcile().await;
        assert!(a.running.is_some());
        a.stop().await;
    }

    #[tokio::test]
    async fn unsafe_ca_dir_not_loaded() {
        use std::os::unix::fs::PermissionsExt;
        let (d, mut a, _events) = test_actor();
        a.call(ClientMessage::CreateCa(p::Simple { id: None }))
            .await;
        assert!(a.ca.is_some());
        a.stop().await;
        let cfg = test_cfg(d.path());
        let reload = |cfg: &TlsiConfig| {
            let (h, _rx, _events) = hub();
            let seams = Seams {
                env: Arc::new(FakeEnv::default()),
                resolver: Arc::new(FakeResolver),
                upstream: test_upstream(None),
                net_poll: Duration::from_secs(3600),
            };
            build(cfg, Ok(()), Some(UID), h, seams).0
        };
        assert!(reload(&cfg).ca.is_some(), "safe dir must load");
        std::fs::set_permissions(&cfg.ca_dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        let b = reload(&cfg);
        assert!(b.ca.is_none(), "group/world-writable CA dir loaded");
        assert_eq!(b.status(None).inactive_reason.as_deref(), Some("no_ca"));
    }

    #[tokio::test]
    async fn dead_proxy_task_removes_override() {
        let (_d, mut a, env, mut hub_rx) = test_actor_env();
        a.call(ClientMessage::CreateCa(p::Simple { id: None }))
            .await;
        a.call(ClientMessage::SetInspectedApps(p::SetInspectedApps {
            id: None,
            apps: vec![APP.into()],
        }))
        .await;
        assert!(a.running.is_some());
        assert!(matches!(
            hub_rx.recv().await,
            Some(HubReq::ProxyActive { port: Some(_) })
        ));
        // The proxy task dies on its own.
        a.running.as_ref().unwrap().task.abort();
        while !a.running.as_ref().unwrap().task.is_finished() {
            tokio::task::yield_now().await;
        }
        assert!(a.check_proxy_alive().await);
        assert!(a.running.is_none());
        assert_eq!(
            env.calls(),
            vec!["start listening=true", "stop listening=false"]
        );
        assert!(!env.on.load(Ordering::SeqCst));
        assert!(matches!(
            hub_rx.recv().await,
            Some(HubReq::ProxyActive { port: None })
        ));
        let s = a.status(None);
        assert!(!s.active);
        assert_eq!(s.inactive_reason.as_deref(), Some("listener_failed"));
        // The next poll starts it again.
        a.reconcile().await;
        assert!(a.running.is_some());
        assert_eq!(env.calls().len(), 3);
        a.stop().await;
    }

    #[tokio::test]
    async fn unresolved_connection_still_linked() {
        let (_d, mut a, _env, mut hub_rx) = test_actor_env();
        a.on_event(ProxyEvent::Connection {
            client: None,
            host: "example.com".into(),
            port: 443,
            decision: Decision::Tunnel(netsec_tlsi::TunnelReason::UnknownClient),
            client_local: "127.0.0.1:55000".parse().unwrap(),
            upstream_local: Some("192.168.1.2:61000".parse().unwrap()),
            upstream_remote: Some("93.184.216.34:443".parse().unwrap()),
            client_hello: None,
        })
        .await;
        let got = tokio::time::timeout(Duration::from_secs(2), hub_rx.recv())
            .await
            .expect("no ProxyLink sent");
        assert!(matches!(got, Some(HubReq::ProxyLink { app: None, .. })));
        assert_eq!(a.status(None).counters.tunneled, 1);
    }

    #[test]
    fn ca_dir_must_be_private_and_owned() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let d = tempfile::tempdir().unwrap();
        let me = std::fs::metadata(d.path()).unwrap().uid();
        let new = d.path().join("ca");
        ensure_dir(&new, me).unwrap();
        assert_eq!(std::fs::metadata(&new).unwrap().mode() & 0o777, 0o755);
        ensure_dir(&new, me).unwrap();
        assert!(ensure_dir(&new, me + 1).is_err(), "wrong owner accepted");
        std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(ensure_dir(&new, me).is_err(), "world-writable accepted");
        std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(ensure_dir(&new, me).is_err(), "group-writable accepted");
        let link = d.path().join("link");
        std::os::unix::fs::symlink(d.path().join("elsewhere"), &link).unwrap();
        std::fs::create_dir(d.path().join("elsewhere")).unwrap();
        assert!(ensure_dir(&link, me).is_err(), "symlink accepted");
    }

    #[tokio::test]
    async fn reveal_returns_single_value() {
        let (_d, mut a, mut events) = test_actor();
        a.on_event(ProxyEvent::Exchange(exchange("Bearer TOKEN-ONE")))
            .await;
        a.on_event(ProxyEvent::Exchange(exchange("Bearer TOKEN-TWO")))
            .await;
        let list = a
            .call(ClientMessage::GetExchanges(p::GetExchanges {
                id: None,
                app_key: None,
                host: None,
                since_id: None,
                limit: 10,
            }))
            .await;
        let ServerMessage::Exchanges(x) = &list else {
            panic!("unexpected {list:?}")
        };
        assert_eq!(x.items.len(), 2);
        let wire = serde_json::to_string(&list).unwrap();
        for secret in ["TOKEN-ONE", "TOKEN-TWO", "COOKIE-VALUE", "SET-VALUE"] {
            assert!(!wire.contains(secret), "{secret} listed");
        }
        assert!(x.items[0].resp_preview.truncated && !x.items[0].req_preview.truncated);
        let id = x.items[1].id;
        let m = a
            .call(ClientMessage::RevealHeader(p::RevealHeader {
                id: Some(9),
                exchange_id: id,
                name: "authorization".into(),
            }))
            .await;
        let ServerMessage::HeaderValue(v) = &m else {
            panic!("unexpected {m:?}")
        };
        assert_eq!(
            (v.id, v.exchange_id, v.name.as_str(), v.value.as_str()),
            (Some(9), id, "authorization", "Bearer TOKEN-TWO")
        );
        let wire = serde_json::to_string(&m).unwrap();
        for other in ["TOKEN-ONE", "COOKIE-VALUE", "SET-VALUE"] {
            assert!(!wire.contains(other));
        }
        // Unknown exchange or header.
        let m = a
            .call(ClientMessage::RevealHeader(p::RevealHeader {
                id: None,
                exchange_id: 999,
                name: "Authorization".into(),
            }))
            .await;
        assert_eq!(error_code(&m), Some(ErrorCode::NotFound));
        // Never pushed on a topic.
        a.publish_status();
        while let Ok(ev) = events.try_recv() {
            let s = String::from_utf8_lossy(&ev.payload).into_owned();
            assert!(!s.contains("header_value") && !s.contains("TOKEN"), "{s}");
        }
    }

    #[tokio::test]
    async fn ids_monotonic_across_clear() {
        let (_d, mut a, _events) = test_actor();
        for _ in 0..2 {
            a.on_event(ProxyEvent::Exchange(exchange("x"))).await;
        }
        assert!(matches!(
            a.call(ClientMessage::ClearExchanges(p::Simple { id: None }))
                .await,
            ServerMessage::Ok(_)
        ));
        a.on_event(ProxyEvent::Exchange(exchange("x"))).await;
        let ServerMessage::Exchanges(x) = a
            .call(ClientMessage::GetExchanges(p::GetExchanges {
                id: None,
                app_key: None,
                host: None,
                since_id: None,
                limit: 10,
            }))
            .await
        else {
            panic!()
        };
        assert_eq!(x.items.iter().map(|e| e.id).collect::<Vec<_>>(), vec![3]);
        assert_eq!(a.status(None).counters.exchanges, 3);
    }

    #[tokio::test]
    async fn disabled_never_activates() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = test_cfg(dir.path());
        let env = Arc::new(FakeEnv::default());
        let (h, _rx, _ev) = hub();
        let seams = Seams {
            env: env.clone(),
            resolver: Arc::new(FakeResolver),
            upstream: test_upstream(None),
            net_poll: Duration::from_secs(3600),
        };
        let (handle, task) = start(&cfg, Err("replay mode".into()), Some(UID), h, seams);
        let m = handle
            .call(ClientMessage::CreateCa(p::Simple { id: None }))
            .await;
        assert_eq!(error_code(&m), Some(ErrorCode::Unavailable));
        let ServerMessage::TlsiStatus(s) = handle
            .call(ClientMessage::GetTlsiStatus(p::Simple { id: None }))
            .await
        else {
            panic!()
        };
        assert_eq!(s.inactive_reason.as_deref(), Some("disabled"));
        assert!(!cfg.ca_dir.exists());
        // No allowed uid: also off.
        handle.shutdown().await;
        let _ = task.await;
        assert!(env.calls().is_empty());
    }

    #[test]
    fn bypass_entries_validated_and_deduplicated() {
        assert!(valid_bypass("*.apple.com"));
        assert!(valid_bypass("bank.example"));
        assert!(!valid_bypass("bad host"));
        assert!(!valid_bypass("*."));
        assert_eq!(
            dedup_bypass(vec!["A.example.".into(), "a.example".into(), " ".into()]),
            vec!["a.example"]
        );
        assert_eq!(
            dedup_apps(vec!["x".into(), "y".into(), "x".into(), "".into()]),
            vec!["x", "y"]
        );
    }

    /// netsecd's normal dependency on netsec-tlsi must never enable
    /// `test-util` (the test-only `UpstreamTls::for_tests`); only the
    /// dev-dependency may.
    #[test]
    fn tlsi_test_util_only_in_dev_dependencies() {
        let read = |p: &str| -> toml::Table {
            toml::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
        };
        let daemon = read(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"));
        let ws = read(concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.toml"));
        let features = |t: &toml::Value| -> Vec<String> {
            t.get("features")
                .and_then(|f| f.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default()
        };
        let dep = &daemon["dependencies"]["netsec-tlsi"];
        assert!(!features(dep).iter().any(|f| f == "test-util"));
        let wsdep = &ws["workspace"]["dependencies"]["netsec-tlsi"];
        assert!(!features(wsdep).iter().any(|f| f == "test-util"));
        // No feature of netsecd may turn it on either.
        if let Some(f) = daemon.get("features") {
            assert!(
                !f.to_string().contains("test-util"),
                "a netsecd feature enables test-util"
            );
        }
        for section in ["build-dependencies", "target"] {
            assert!(
                !daemon
                    .get(section)
                    .is_some_and(|s| s.to_string().contains("test-util")),
                "{section} enables test-util"
            );
        }
    }

    // ------------------------------------------------------------ logs

    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[derive(Debug)]
    struct OneCert(Arc<rustls::sign::CertifiedKey>);

    impl rustls::server::ResolvesServerCert for OneCert {
        fn resolve(
            &self,
            _: rustls::server::ClientHello<'_>,
        ) -> Option<Arc<rustls::sign::CertifiedKey>> {
            Some(self.0.clone())
        }
    }

    const RESP: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nSet-Cookie: sid=RESP-COOKIE-SECRET\r\nContent-Length: 20\r\n\r\nRESP-BODY-SECRET-XYZ";

    /// A local TLS origin for `localhost` answering every request with RESP.
    async fn origin(ca: &Arc<LocalCa>) -> u16 {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let leaf = LeafCache::new(ca.clone(), 4)
            .get("localhost", SystemTime::now())
            .unwrap();
        let mut cfg = rustls::ServerConfig::builder_with_provider(ring())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(OneCert(leaf)));
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acc = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((s, _)) = l.accept().await {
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
                        head.extend_from_slice(&buf[..n]);
                        // Request has a body: wait for it, then answer once.
                        if head.windows(17).any(|w| w == b"REQ-BODY-SECRET-1") {
                            let _ = t.write_all(RESP).await;
                            head.clear();
                        }
                    }
                    let _ = t.shutdown().await;
                });
            }
        });
        port
    }

    /// Everything logged while an exchange is intercepted through the real
    /// proxy (and while the app lists and reveals it) holds no header value,
    /// body or request target.
    #[tokio::test(flavor = "current_thread")]
    async fn no_exchange_content_in_logs() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let buf = Captured::default();
        let w = buf.clone();
        let sub = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || w.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(sub);

        let origin_ca = Arc::new(LocalCa::create("origin-test", SystemTime::now()).unwrap());
        let origin_port = origin(&origin_ca).await;
        let dir = tempfile::tempdir().unwrap();
        let cfg = test_cfg(dir.path());
        let t = launch_with(dir, cfg, Some(origin_ca));
        t.create_ca().await;
        t.set_apps(&[APP]).await;
        let s = t.status().await;
        assert!(s.active, "{s:?}");
        let proxy_port = s.port.unwrap();
        let pem = match t
            .handle
            .call(ClientMessage::ExportCaCert(p::Simple { id: None }))
            .await
        {
            ServerMessage::CaCert(c) => c.pem,
            m => panic!("unexpected {m:?}"),
        };

        // The client: CONNECT, then TLS trusting the inspection CA.
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", proxy_port))
            .await
            .unwrap();
        let target = format!("localhost:{origin_port}");
        s.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            assert_eq!(s.read(&mut b).await.unwrap(), 1);
            head.push(b[0]);
        }
        assert!(head.starts_with(b"HTTP/1.1 200"));
        let mut roots = rustls::RootCertStore::empty();
        use rustls::pki_types::pem::PemObject;
        for c in rustls::pki_types::CertificateDer::pem_slice_iter(pem.as_bytes()) {
            roots.add(c.unwrap()).unwrap();
        }
        let mut ccfg = rustls::ClientConfig::builder_with_provider(ring())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        ccfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let mut tls = tokio_rustls::TlsConnector::from(Arc::new(ccfg))
            .connect(name, s)
            .await
            .unwrap();
        let req = "POST /private/PATH-SECRET-ABC?q=QUERY-SECRET HTTP/1.1\r\nHost: localhost\r\n\
                   Authorization: Bearer AUTH-SECRET-TOKEN\r\nCookie: sid=COOKIE-SECRET\r\n\
                   X-Custom: HEADER-SECRET-VALUE\r\nContent-Type: text/plain\r\nContent-Length: 17\r\n\r\nREQ-BODY-SECRET-1";
        tls.write_all(req.as_bytes()).await.unwrap();
        let mut got = Vec::new();
        while !got.ends_with(b"RESP-BODY-SECRET-XYZ") {
            let mut chunk = [0u8; 1024];
            let n = tokio::time::timeout(Duration::from_secs(5), tls.read(&mut chunk))
                .await
                .unwrap()
                .unwrap();
            assert!(n > 0, "proxy closed early");
            got.extend_from_slice(&chunk[..n]);
        }
        let _ = tls.shutdown().await;
        drop(tls);

        // The exchange arrives at the actor; list it and reveal a header.
        let mut items = Vec::new();
        for _ in 0..100 {
            if let ServerMessage::Exchanges(x) = t
                .handle
                .call(ClientMessage::GetExchanges(p::GetExchanges {
                    id: None,
                    app_key: None,
                    host: None,
                    since_id: None,
                    limit: 10,
                }))
                .await
                && !x.items.is_empty()
            {
                items = x.items;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(items.len(), 1, "no exchange recorded");
        assert_eq!(items[0].target, "/private/PATH-SECRET-ABC?q=QUERY-SECRET");
        // Recorded under the selected app (the helper key differs), named after it.
        assert_eq!(items[0].app_key, APP);
        assert_eq!(items[0].app_name, "Client");
        let m = t
            .handle
            .call(ClientMessage::RevealHeader(p::RevealHeader {
                id: None,
                exchange_id: items[0].id,
                name: "Authorization".into(),
            }))
            .await;
        assert!(
            matches!(m, ServerMessage::HeaderValue(ref v) if v.value == "Bearer AUTH-SECRET-TOKEN")
        );
        let s = t.status().await;
        assert_eq!((s.counters.intercepted, s.counters.exchanges), (1, 1));
        t.stop().await;

        let logs = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        assert!(logs.contains("tlsi"), "nothing captured: {logs}");
        for secret in [
            "SECRET",
            "/private",
            "Bearer",
            "sid=",
            "X-Custom",
            "text/plain",
        ] {
            assert!(!logs.contains(secret), "{secret:?} in logs:\n{logs}");
        }
    }

    #[test]
    fn bundle_names() {
        assert_eq!(bundle_name("/Applications/Safari.app"), "Safari");
        assert_eq!(bundle_name("/Applications/Foo Bar.app/"), "Foo Bar");
        assert_eq!(bundle_name("/usr/bin/curl"), "curl");
        assert_eq!(bundle_name("com.apple.Safari"), "com.apple.Safari");
    }

    /// The real resolver finds this test process behind a loopback connection.
    #[test]
    fn proc_resolver_finds_own_process() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let c = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (_srv, peer) = l.accept().unwrap();
        assert_eq!(peer, c.local_addr().unwrap());
        let r = ProcClientResolver::new();
        let Some(info) = r.resolve(peer, l.local_addr().unwrap()) else {
            // libproc can be restricted in some sandboxes; nothing to check then.
            eprintln!("socket table unavailable; skipped");
            return;
        };
        assert_eq!(info.pid, i32::try_from(std::process::id()).unwrap());
        assert!(!info.app_keys.is_empty());
        assert_eq!(info.app_key, info.app_keys[0]);
        assert_eq!(info.app_names.len(), info.app_keys.len());
        assert_eq!(info.app_names[0], info.app_name);
        assert_eq!(r.app_ref(info.pid).unwrap().pid, info.pid);
    }
}
