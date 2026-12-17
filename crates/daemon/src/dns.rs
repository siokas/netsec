//! The DNS actor (spec §7.4): owns the local resolver and the configd
//! override, answers `set_resolver`/`get_resolver`, forwards query records to
//! the hub and reports every status change.
//!
//! Fail-open: the override points macOS at our forwarder, so it is added
//! only once the forwarder is bound and serving, and it is removed first
//! whenever anything stops (turning off, shutdown, the forwarder or the
//! configd session dying). If the process dies, configd drops the temporary
//! key with the session; the marker file then raises the gap alert at the
//! next start.
//!
//! With no DNS servers on the network the override is taken off too (the
//! forwarder stays bound) and put back when servers return (spec §12). A
//! start that failed is retried while the resolver is on.

use crate::alerts::NewAlert;
use crate::config::DnsConfig;
use crate::convert::endpoint;
use crate::hub::{Event, HubHandle, HubReq};
use netsec_dns::{ForwardConfig, Forwarder, Policy, QueryRecord};
use netsec_proto::v1::{self as p, ClientMessage, ErrorCode, ServerMessage, Topic};
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;

/// How often the configd session reads the network's DNS servers.
pub const SYSDNS_POLL: Duration = Duration::from_secs(2);
/// Longest wait for the first upstream list when turning on.
const FIRST_UPSTREAMS: Duration = Duration::from_secs(3);
/// The marker's heartbeat is rewritten this often while active.
const HEARTBEAT: Duration = Duration::from_secs(60);
/// Most records in one hub request.
const RECORD_BATCH: usize = 256;
/// Records queued between the forwarder and the hub.
const RECORD_QUEUE: usize = 4096;
/// Descriptors kept for everything but the resolver's sockets.
const FD_RESERVE: u64 = 64;
/// Soft open-file limit asked for at start.
pub const WANT_NOFILE: u64 = 4096;
/// The open-file limit assumed when it cannot be read: launchd's default.
pub const FALLBACK_NOFILE: u64 = 256;
pub const GAP_ALERT_KEY: &str = "dns:gap";
const TOOL_ID: &str = "dns.resolver";
/// The status while the override is off because the network has no DNS servers.
pub const FAIL_OPEN: &str = "no DNS servers found; DNS goes straight to the network";

/// When to try again after the resolver failed to start or stopped.
#[derive(Debug, Clone, Copy)]
struct Retry {
    first: Duration,
    every: Duration,
}

/// 5 s after the first failure, then every 30 s.
const RETRY: Retry = Retry {
    first: Duration::from_secs(5),
    every: Duration::from_secs(30),
};

impl Retry {
    /// The wait before retry number `attempt` (0 = the first).
    fn delay(&self, attempt: u32) -> Duration {
        if attempt == 0 { self.first } else { self.every }
    }
}

/// The configd side, as the actor uses it. `SysDns` in production, a fake in tests.
pub trait SystemDns: Send {
    fn set_override(&mut self, on: bool) -> Result<(), String>;
    fn stop(self: Box<Self>);
}

impl SystemDns for netsec_dns::sysdns::SysDns {
    fn set_override(&mut self, on: bool) -> Result<(), String> {
        netsec_dns::sysdns::SysDns::set_override(self, on)
    }

    fn stop(self: Box<Self>) {
        netsec_dns::sysdns::SysDns::stop(*self);
    }
}

/// Opens a configd session that publishes the network's DNS servers into
/// the given sender. Called once per activation, off the runtime (it blocks).
pub type SysFactory = Arc<
    dyn Fn(watch::Sender<Vec<SocketAddr>>) -> std::io::Result<Box<dyn SystemDns>> + Send + Sync,
>;

/// The real configd session.
pub fn system_factory() -> SysFactory {
    Arc::new(|tx| {
        netsec_dns::sysdns::SysDns::start(SYSDNS_POLL, tx)
            .map(|s| Box::new(s) as Box<dyn SystemDns>)
    })
}

/// Largest `max_in_flight` whose sockets fit `nofile` descriptors: one UDP
/// socket per query in flight plus as many TCP connections, and
/// [`FD_RESERVE`] for the rest of the daemon. At least 1.
pub fn fit_in_flight(want: usize, nofile: u64) -> usize {
    let room = nofile.saturating_sub(FD_RESERVE) / 2;
    want.min(usize::try_from(room).unwrap_or(usize::MAX)).max(1)
}

pub enum DnsReq {
    Call {
        msg: ClientMessage,
        reply: oneshot::Sender<ServerMessage>,
    },
    /// Removes the override, stops the resolver. Replies when done.
    Shutdown { reply: oneshot::Sender<()> },
    #[cfg(test)]
    FailForwarder { reply: oneshot::Sender<()> },
}

#[derive(Clone)]
pub struct DnsHandle {
    tx: mpsc::Sender<DnsReq>,
    /// The upstream servers while active.
    servers: watch::Receiver<Option<Vec<IpAddr>>>,
}

fn error(id: Option<u64>, code: ErrorCode, message: impl Into<String>) -> ServerMessage {
    ServerMessage::Error(p::ErrorMsg {
        id,
        code,
        message: message.into(),
    })
}

impl DnsHandle {
    pub async fn call(&self, msg: ClientMessage) -> ServerMessage {
        let id = msg.id();
        let (reply, rx) = oneshot::channel();
        if self.tx.send(DnsReq::Call { msg, reply }).await.is_err() {
            return error(id, ErrorCode::Unavailable, "resolver stopped");
        }
        rx.await
            .unwrap_or_else(|_| error(id, ErrorCode::Internal, "resolver stopped"))
    }

    pub async fn shutdown(&self) {
        let (reply, rx) = oneshot::channel();
        if self.tx.send(DnsReq::Shutdown { reply }).await.is_ok() {
            let _ = rx.await;
        }
    }

    /// For the device scanner: the network's own servers while the resolver
    /// is active (`/etc/resolv.conf` then shows 127.0.0.1), else
    /// `/etc/resolv.conf`. Read at each call.
    pub fn servers(&self) -> netsec_scan::DnsServers {
        let rx = self.servers.clone();
        Arc::new(move || {
            rx.borrow()
                .clone()
                .unwrap_or_else(netsec_scan::names::dns_servers)
        })
    }
}

#[cfg(test)]
impl DnsHandle {
    /// Makes the forwarder's `run` return an I/O error, as a socket failure would.
    pub async fn fail_forwarder(&self) {
        let (reply, rx) = oneshot::channel();
        if self.tx.send(DnsReq::FailForwarder { reply }).await.is_ok() {
            let _ = rx.await;
        }
    }
}

/// Starts the actor. `allowed` is `Err(why)` when the resolver may never run
/// (replay, `--no-dns`, `dns.allowed = false`): it then never binds and never
/// opens a configd session. The saved choice is applied at once.
pub fn start(
    cfg: &DnsConfig,
    allowed: Result<(), String>,
    sys: SysFactory,
    hub: HubHandle,
    policy: watch::Receiver<Arc<dyn Policy>>,
    listen: SocketAddr,
) -> (DnsHandle, JoinHandle<()>) {
    start_with(cfg, allowed, sys, hub, policy, listen, RETRY)
}

fn start_with(
    cfg: &DnsConfig,
    allowed: Result<(), String>,
    sys: SysFactory,
    hub: HubHandle,
    policy: watch::Receiver<Arc<dyn Policy>>,
    listen: SocketAddr,
    retry: Retry,
) -> (DnsHandle, JoinHandle<()>) {
    if let Err(why) = &allowed {
        tracing::info!(reason = %why, "DNS resolver is off");
    }
    let (tx, rx) = mpsc::channel(16);
    let (servers_tx, servers) = watch::channel(None);
    let (records, records_rx) = mpsc::channel(RECORD_QUEUE);
    tokio::spawn(forward_records(records_rx, hub.req.clone()));
    let actor = Actor {
        cfg: cfg.clone(),
        allowed,
        sys,
        hub,
        policy,
        listen,
        records,
        servers: servers_tx,
        enabled: false,
        active: None,
        message: None,
        since_ms: None,
        retry,
        retry_at: None,
        attempts: 0,
    };
    (DnsHandle { tx, servers }, tokio::spawn(actor.run(rx)))
}

/// Sends records to the hub as they arrive: each receive takes what is
/// already queued (up to [`RECORD_BATCH`]) and sends it at once, so resolver
/// records reach the hub before captured copies of the same exchange.
async fn forward_records(mut rx: mpsc::Receiver<QueryRecord>, hub: mpsc::Sender<HubReq>) {
    while let Some(first) = rx.recv().await {
        let mut batch = vec![first];
        while batch.len() < RECORD_BATCH {
            match rx.try_recv() {
                Ok(r) => batch.push(r),
                Err(_) => break,
            }
        }
        if hub.send(HubReq::ResolverRecords(batch)).await.is_err() {
            break;
        }
    }
}

fn now_ms() -> i64 {
    netsec_core::Timestamp::now().as_millis()
}

/// `YYYY-MM-DD HH:MM UTC`.
fn utc(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let (days, sod) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Civil date from days since 1970-01-01 (H. Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02} UTC",
        sod / 3600,
        sod % 3600 / 60
    )
}

/// Writes `body` atomically (temp file + rename, mode 0600), creating the
/// parent directory if needed.
pub(crate) fn write_private(path: &Path, body: &[u8]) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = std::path::PathBuf::from(tmp);
    match std::fs::remove_file(&tmp) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        f.write_all(body)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)
}

/// The saved on/off choice; off when missing or unreadable.
fn load_choice(path: &Path) -> bool {
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice::<serde_json::Value>(&bytes)
            .ok()
            .and_then(|v| v.get("enabled").and_then(serde_json::Value::as_bool))
            .unwrap_or_else(|| {
                tracing::warn!(path = %path.display(), "resolver state unreadable; resolver off");
                false
            }),
        Err(_) => false,
    }
}

/// Runs a blocking call on the configd session off the runtime. `None` for
/// the session if the call panicked (the session was dropped with it).
async fn on_session<R: Send + 'static>(
    sys: Box<dyn SystemDns>,
    f: impl FnOnce(&mut dyn SystemDns) -> R + Send + 'static,
) -> (Option<Box<dyn SystemDns>>, Option<R>) {
    match tokio::task::spawn_blocking(move || {
        let mut sys = sys;
        let r = f(sys.as_mut());
        (sys, r)
    })
    .await
    {
        Ok((s, r)) => (Some(s), Some(r)),
        Err(_) => (None, None),
    }
}

async fn stop_session(sys: Box<dyn SystemDns>) {
    let _ = tokio::task::spawn_blocking(move || sys.stop()).await;
}

/// The resolver while it is on.
struct Active {
    /// `None` once a call on it panicked.
    sys: Option<Box<dyn SystemDns>>,
    forwarder: JoinHandle<std::io::Error>,
    upstreams: watch::Receiver<Vec<SocketAddr>>,
    /// The override is in place. Off while the network has no DNS servers.
    override_on: bool,
    #[cfg(test)]
    fail: Option<oneshot::Sender<()>>,
}

impl Drop for Active {
    fn drop(&mut self) {
        self.forwarder.abort();
    }
}

struct Actor {
    cfg: DnsConfig,
    allowed: Result<(), String>,
    sys: SysFactory,
    hub: HubHandle,
    policy: watch::Receiver<Arc<dyn Policy>>,
    listen: SocketAddr,
    records: mpsc::Sender<QueryRecord>,
    servers: watch::Sender<Option<Vec<IpAddr>>>,
    /// The user's choice.
    enabled: bool,
    active: Option<Active>,
    /// Why the resolver is off, when it should be on.
    message: Option<String>,
    since_ms: Option<i64>,
    retry: Retry,
    /// The next start attempt while enabled but not running.
    retry_at: Option<tokio::time::Instant>,
    /// Failed attempts since the last success.
    attempts: u32,
}

enum ActiveEvent {
    /// The forwarder's task ended, with why.
    Stopped(String),
    /// The upstream list changed.
    Upstreams,
    /// The configd session's thread is gone.
    SessionEnded,
}

/// The next event of the active resolver; never resolves while inactive.
async fn active_event(active: &mut Option<Active>) -> ActiveEvent {
    let Some(a) = active else {
        return std::future::pending().await;
    };
    tokio::select! {
        r = &mut a.forwarder => ActiveEvent::Stopped(match r {
            Ok(e) => e.to_string(),
            Err(e) if e.is_panic() => "the resolver task panicked".into(),
            Err(_) => "the resolver task was cancelled".into(),
        }),
        r = a.upstreams.changed() => match r {
            Ok(()) => ActiveEvent::Upstreams,
            Err(_) => ActiveEvent::SessionEnded,
        },
    }
}

/// Resolves at `at`; never when there is none.
async fn retry_due(at: Option<tokio::time::Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

impl Actor {
    async fn run(mut self, mut reqs: mpsc::Receiver<DnsReq>) {
        // Replay and --no-dns touch no resolver file: a marker stays for the
        // next start that may run the resolver.
        if self.allowed.is_ok() {
            self.check_marker().await;
        }
        if self.allowed.is_ok() && load_choice(&self.cfg.state_path) {
            self.enabled = true;
            if let Err(m) = self.activate().await {
                tracing::warn!(reason = %m, "DNS resolver could not start");
                self.message = Some(m);
                self.schedule_retry();
            }
        }
        self.changed().await;
        let mut heartbeat = tokio::time::interval(HEARTBEAT);
        heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        heartbeat.tick().await;
        loop {
            tokio::select! {
                biased;
                // Forwarder or session death first: the override must come
                // off before anything else is served.
                ev = active_event(&mut self.active) => match ev {
                    ActiveEvent::Upstreams => self.on_upstreams().await,
                    ActiveEvent::Stopped(why) => {
                        tracing::error!(error = %why, "DNS resolver stopped; removing the override");
                        self.deactivate().await;
                        self.message = Some(format!("resolver stopped: {why}"));
                        self.schedule_retry();
                        self.changed().await;
                    }
                    ActiveEvent::SessionEnded => {
                        tracing::error!("configd session ended; removing the override");
                        self.deactivate().await;
                        self.message = Some("the system DNS session ended".into());
                        self.schedule_retry();
                        self.changed().await;
                    }
                },
                r = reqs.recv() => match r {
                    Some(DnsReq::Call { msg, reply }) => {
                        let m = self.call(msg).await;
                        let _ = reply.send(m);
                    }
                    Some(DnsReq::Shutdown { reply }) => {
                        self.deactivate().await;
                        let _ = reply.send(());
                        break;
                    }
                    #[cfg(test)]
                    Some(DnsReq::FailForwarder { reply }) => {
                        if let Some(tx) = self.active.as_mut().and_then(|a| a.fail.take()) {
                            let _ = tx.send(());
                        }
                        let _ = reply.send(());
                    }
                    None => {
                        self.deactivate().await;
                        break;
                    }
                },
                () = retry_due(self.retry_at) => self.retry_start().await,
                _ = heartbeat.tick() => {
                    if self.serving() {
                        self.write_marker();
                    }
                }
            }
        }
        tracing::info!("DNS actor stopped");
    }

    async fn call(&mut self, msg: ClientMessage) -> ServerMessage {
        let id = msg.id();
        match msg {
            ClientMessage::GetResolver(_) => ServerMessage::ResolverStatus(self.status(id)),
            ClientMessage::SetResolver(s) if s.enabled => {
                if let Err(why) = &self.allowed {
                    return error(id, ErrorCode::Unavailable, why.clone());
                }
                self.enabled = true;
                self.save_choice();
                if self.active.is_some() {
                    return ServerMessage::ResolverStatus(self.status(id));
                }
                self.clear_retry();
                match self.activate().await {
                    Ok(()) => {
                        self.message = None;
                        self.changed().await;
                        ServerMessage::ResolverStatus(self.status(id))
                    }
                    Err(m) => {
                        tracing::warn!(reason = %m, "DNS resolver could not start");
                        self.message = Some(m.clone());
                        self.schedule_retry();
                        self.changed().await;
                        error(id, ErrorCode::Unavailable, m)
                    }
                }
            }
            ClientMessage::SetResolver(_) => {
                self.enabled = false;
                self.save_choice();
                self.clear_retry();
                self.deactivate().await;
                self.message = None;
                self.changed().await;
                ServerMessage::ResolverStatus(self.status(id))
            }
            _ => error(id, ErrorCode::InvalidRequest, "not a resolver request"),
        }
    }

    /// Bind → configd session → first upstream list → serve → override →
    /// marker. Any failure undoes what was done; no override is left behind.
    /// An empty first list leaves the override off (fail-open) until servers
    /// appear.
    async fn activate(&mut self) -> Result<(), String> {
        let fwd = Forwarder::bind(ForwardConfig {
            listen: self.listen,
            upstream_timeout: Duration::from_millis(self.cfg.upstream_timeout_ms),
            max_in_flight: self.cfg.max_in_flight,
        })
        .await
        .map_err(|e| format!("port 53 is in use: {e}"))?;

        let (up_tx, mut up_rx) = watch::channel(Vec::new());
        let factory = Arc::clone(&self.sys);
        let sys = match tokio::task::spawn_blocking(move || factory(up_tx)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => return Err(format!("cannot open the system DNS session: {e}")),
            Err(_) => return Err("the system DNS session failed to start".into()),
        };
        if let Ok(Err(_)) = tokio::time::timeout(FIRST_UPSTREAMS, up_rx.changed()).await {
            stop_session(sys).await;
            return Err("the system DNS session ended".into());
        }
        up_rx.borrow_and_update();

        let run = fwd.run(up_rx.clone(), self.policy.clone(), self.records.clone());
        #[cfg(test)]
        let (fail_tx, fail_rx) = oneshot::channel::<()>();
        #[cfg(test)]
        let run = async move {
            tokio::select! {
                e = run => e,
                Ok(()) = fail_rx => std::io::Error::other("test socket failure"),
            }
        };
        let forwarder = tokio::spawn(run);

        if up_rx.borrow().is_empty() {
            tracing::warn!("no DNS servers on this network; the DNS override stays off");
            self.active = Some(Active {
                sys: Some(sys),
                forwarder,
                upstreams: up_rx,
                override_on: false,
                #[cfg(test)]
                fail: Some(fail_tx),
            });
            self.since_ms = Some(now_ms());
            return Ok(());
        }

        let (sys, res) = on_session(sys, |s| s.set_override(true)).await;
        match (sys, res) {
            (Some(sys), Some(Ok(()))) => {
                self.active = Some(Active {
                    sys: Some(sys),
                    forwarder,
                    upstreams: up_rx,
                    override_on: true,
                    #[cfg(test)]
                    fail: Some(fail_tx),
                });
            }
            (sys, res) => {
                forwarder.abort();
                let _ = forwarder.await;
                if let Some(sys) = sys {
                    stop_session(sys).await;
                }
                let why = match res {
                    Some(Err(e)) => e,
                    _ => "the system DNS session failed".into(),
                };
                return Err(format!("cannot add the DNS override: {why}"));
            }
        }
        self.since_ms = Some(now_ms());
        self.write_marker();
        tracing::info!(listen = %self.listen, "DNS resolver on");
        Ok(())
    }

    /// Override off first (without waiting for queries in progress), then
    /// the forwarder, the configd session and the marker.
    async fn deactivate(&mut self) {
        let Some(mut a) = self.active.take() else {
            return;
        };
        if let Some(sys) = a.sys.take() {
            let (sys, res) = on_session(sys, |s| s.set_override(false)).await;
            match res {
                Some(Ok(())) => {}
                Some(Err(e)) => tracing::warn!(error = %e, "removing the DNS override failed"),
                None => tracing::warn!("removing the DNS override panicked"),
            }
            a.forwarder.abort();
            if !a.forwarder.is_finished() {
                let _ = (&mut a.forwarder).await;
            }
            if let Some(sys) = sys {
                stop_session(sys).await;
            }
        }
        drop(a);
        self.remove_marker();
        self.since_ms = Some(now_ms());
        tracing::info!("DNS resolver off");
    }

    /// The upstream list changed: keep the override in step with it. No
    /// servers → override off (the forwarder stays bound); servers again →
    /// override back. A failed switch stops the resolver and retries.
    async fn on_upstreams(&mut self) {
        let Some(a) = self.active.as_mut() else {
            return;
        };
        let want = !a.upstreams.borrow().is_empty();
        if want == a.override_on {
            self.changed().await;
            return;
        }
        let res = match a.sys.take() {
            Some(sys) => {
                let (sys, res) = on_session(sys, move |s| s.set_override(want)).await;
                a.sys = sys;
                res
            }
            None => None,
        };
        match res {
            Some(Ok(())) if a.sys.is_some() => {
                a.override_on = want;
                self.since_ms = Some(now_ms());
                if want {
                    tracing::info!("DNS servers found; DNS override back on");
                    self.write_marker();
                } else {
                    tracing::warn!("no DNS servers on this network; DNS override taken off");
                    self.remove_marker();
                }
            }
            res => {
                let why = match res {
                    Some(Err(e)) => e,
                    _ => "the system DNS session failed".into(),
                };
                let what = if want { "add" } else { "remove" };
                tracing::error!(error = %why, "cannot {what} the DNS override; stopping the resolver");
                self.deactivate().await;
                self.message = Some(format!("cannot {what} the DNS override: {why}"));
                self.schedule_retry();
            }
        }
        self.changed().await;
    }

    /// The resolver is on and the override is in place.
    fn serving(&self) -> bool {
        self.active.as_ref().is_some_and(|a| a.override_on)
    }

    /// Plans the next start attempt while the resolver should run but does not.
    fn schedule_retry(&mut self) {
        if !self.enabled || self.allowed.is_err() || self.active.is_some() {
            return;
        }
        let wait = self.retry.delay(self.attempts);
        self.attempts = self.attempts.saturating_add(1);
        self.retry_at = Some(tokio::time::Instant::now() + wait);
        tracing::info!(
            in_secs = wait.as_secs_f64(),
            "DNS resolver start will be retried"
        );
    }

    fn clear_retry(&mut self) {
        self.retry_at = None;
        self.attempts = 0;
    }

    async fn retry_start(&mut self) {
        self.retry_at = None;
        if !self.enabled || self.allowed.is_err() || self.active.is_some() {
            self.clear_retry();
            return;
        }
        match self.activate().await {
            Ok(()) => {
                tracing::info!("DNS resolver started on retry");
                self.clear_retry();
                self.message = None;
            }
            Err(m) => {
                tracing::warn!(reason = %m, "DNS resolver retry failed");
                self.message = Some(m);
                self.schedule_retry();
            }
        }
        self.changed().await;
    }

    fn remove_marker(&self) {
        if let Err(e) = std::fs::remove_file(&self.cfg.marker_path)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(error = %e, "removing the resolver marker failed");
        }
    }

    fn upstreams(&self) -> Vec<SocketAddr> {
        self.active
            .as_ref()
            .map(|a| a.upstreams.borrow().clone())
            .unwrap_or_default()
    }

    fn status(&self, id: Option<u64>) -> p::ResolverStatus {
        let upstream = self.upstreams();
        let message = match (&self.allowed, &self.active) {
            (Err(why), _) => Some(why.clone()),
            (Ok(()), Some(a)) if !a.override_on => Some(FAIL_OPEN.into()),
            (Ok(()), Some(_)) => None,
            (Ok(()), None) => self.message.clone(),
        };
        p::ResolverStatus {
            id,
            allowed: self.allowed.is_ok(),
            enabled: self.enabled,
            active: self.serving(),
            upstream: upstream
                .iter()
                .map(|a| endpoint((a.ip(), a.port())))
                .collect(),
            message,
            since_ms: self.since_ms,
        }
    }

    /// Tells the hub and every status subscriber, and updates the scanner's servers.
    async fn changed(&mut self) {
        let active = self.serving();
        let upstreams = if active { self.upstreams() } else { Vec::new() };
        self.servers
            .send_replace(active.then(|| upstreams.iter().map(SocketAddr::ip).collect()));
        if self
            .hub
            .req
            .send(HubReq::ResolverActive { active, upstreams })
            .await
            .is_err()
        {
            tracing::warn!("hub stopped; resolver status not delivered");
        }
        if self.hub.events.receiver_count() > 0 {
            let msg = ServerMessage::ResolverStatus(self.status(None));
            let payload = serde_json::to_vec(&msg).expect("server messages always serialize");
            let _ = self.hub.events.send(Event {
                topic: Topic::Status,
                payload: payload.into(),
            });
        }
    }

    fn save_choice(&self) {
        let body = serde_json::to_vec(&serde_json::json!({"enabled": self.enabled}))
            .expect("json always serializes");
        if let Err(e) = write_private(&self.cfg.state_path, &body) {
            tracing::warn!(error = %e, path = %self.cfg.state_path.display(), "saving the resolver choice failed");
        }
    }

    fn write_marker(&self) {
        let body = serde_json::to_vec(&serde_json::json!({"heartbeat_ms": now_ms()}))
            .expect("json always serializes");
        if let Err(e) = write_private(&self.cfg.marker_path, &body) {
            tracing::warn!(error = %e, path = %self.cfg.marker_path.display(), "writing the resolver marker failed");
        }
    }

    /// A marker left from the last run means it stopped uncleanly while the
    /// resolver was on: raise the gap alert once and remove the marker.
    async fn check_marker(&mut self) {
        let path = &self.cfg.marker_path;
        let Ok(bytes) = std::fs::read(path) else {
            return;
        };
        let heartbeat = serde_json::from_slice::<serde_json::Value>(&bytes)
            .ok()
            .and_then(|v| v.get("heartbeat_ms").and_then(serde_json::Value::as_i64));
        let now = now_ms();
        let since = heartbeat.map_or_else(|| "an unknown time".to_string(), utc);
        let alert = NewAlert {
            key: Some(GAP_ALERT_KEY.into()),
            tool_id: TOOL_ID.into(),
            severity: p::Severity::Medium,
            title: "DNS protection was off".into(),
            detail: format!(
                "netsecd stopped without turning its DNS resolver off. From {since} \
                 (last heartbeat) until {} (restart), DNS queries went to the \
                 network's servers without netsec's blocking.",
                utc(now)
            ),
            ts_ms: now,
            flow_id: None,
            app: None,
            rule_id: None,
            data: serde_json::json!({"last_heartbeat_ms": heartbeat, "back_ms": now}),
        };
        tracing::warn!(last_heartbeat = %since, "resolver marker found: the last run stopped uncleanly");
        if self
            .hub
            .req
            .send(HubReq::RaiseAlerts(vec![alert]))
            .await
            .is_err()
        {
            tracing::warn!("hub stopped; DNS gap alert dropped");
        }
        if let Err(e) = std::fs::remove_file(path) {
            tracing::warn!(error = %e, "removing the resolver marker failed");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alerts::NewAlert;
    use crate::hub::{Event, HubReq};
    use netsec_dns::Decision;
    use netsec_proto::v1::{self as p, ErrorCode, Topic};
    use std::sync::Mutex;
    use std::time::Duration;
    use tokio::sync::broadcast;

    struct AllowAll;
    impl Policy for AllowAll {
        fn decide(&self, _: &str) -> Decision {
            Decision::Allow
        }
    }

    #[derive(Default)]
    struct FakeState {
        /// `new`, `override:true:bound` / `override:true:unbound`, `override:false`, `stop`.
        calls: Vec<String>,
        /// Published at once by `new`.
        initial: Vec<SocketAddr>,
        upstreams: Option<watch::Sender<Vec<SocketAddr>>>,
    }

    type Shared = Arc<Mutex<FakeState>>;

    struct FakeSys {
        state: Shared,
        listen: SocketAddr,
    }

    impl SystemDns for FakeSys {
        fn set_override(&mut self, on: bool) -> Result<(), String> {
            let call = if on {
                // The forwarder must already hold the port.
                let bound = std::net::UdpSocket::bind(self.listen).is_err();
                format!("override:true:{}", if bound { "bound" } else { "unbound" })
            } else {
                "override:false".to_string()
            };
            self.state.lock().unwrap().calls.push(call);
            Ok(())
        }

        fn stop(self: Box<Self>) {
            let mut s = self.state.lock().unwrap();
            s.calls.push("stop".into());
            s.upstreams = None;
        }
    }

    fn factory(state: Shared, listen: SocketAddr) -> SysFactory {
        Arc::new(move |tx: watch::Sender<Vec<SocketAddr>>| {
            let mut s = state.lock().unwrap();
            s.calls.push("new".into());
            tx.send_replace(s.initial.clone());
            s.upstreams = Some(tx);
            Ok(Box::new(FakeSys {
                state: Arc::clone(&state),
                listen,
            }) as Box<dyn SystemDns>)
        })
    }

    struct Rig {
        dns: DnsHandle,
        task: JoinHandle<()>,
        hub_rx: mpsc::Receiver<HubReq>,
        events: broadcast::Receiver<Event>,
        fake: Shared,
        cfg: DnsConfig,
        listen: SocketAddr,
        _dir: tempfile::TempDir,
    }

    impl Rig {
        fn calls(&self) -> Vec<String> {
            self.fake.lock().unwrap().calls.clone()
        }

        fn publish(&self, list: Vec<SocketAddr>) {
            let s = self.fake.lock().unwrap();
            s.upstreams
                .as_ref()
                .expect("session open")
                .send_replace(list);
        }

        async fn status(&self) -> p::ResolverStatus {
            match self
                .dns
                .call(ClientMessage::GetResolver(p::Simple { id: Some(2) }))
                .await
            {
                ServerMessage::ResolverStatus(s) => s,
                other => panic!("unexpected {other:?}"),
            }
        }

        fn state_file(&self) -> serde_json::Value {
            serde_json::from_slice(&std::fs::read(&self.cfg.state_path).unwrap()).unwrap()
        }

        /// Hub requests received so far.
        fn drain_hub(&mut self) -> Vec<HubReq> {
            let mut v = Vec::new();
            while let Ok(r) = self.hub_rx.try_recv() {
                v.push(r);
            }
            v
        }
    }

    /// A loopback address with a port nobody holds right now.
    fn free_addr() -> SocketAddr {
        let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        s.local_addr().unwrap()
    }

    fn up(ip: [u8; 4]) -> SocketAddr {
        SocketAddr::from((ip, 53))
    }

    struct Setup {
        allowed: Result<(), String>,
        initial: Vec<SocketAddr>,
        listen: Option<SocketAddr>,
        state: Option<&'static str>,
        marker: Option<String>,
        retry: Retry,
    }

    impl Default for Setup {
        fn default() -> Self {
            Self {
                allowed: Ok(()),
                initial: vec![up([192, 168, 1, 1])],
                listen: None,
                state: None,
                marker: None,
                retry: RETRY,
            }
        }
    }

    /// Retries fast enough for a test.
    const FAST_RETRY: Retry = Retry {
        first: Duration::from_millis(50),
        every: Duration::from_millis(100),
    };

    fn rig(s: Setup) -> Rig {
        let dir = tempfile::tempdir().unwrap();
        let cfg = DnsConfig {
            state_path: dir.path().join("etc/resolver.json"),
            marker_path: dir.path().join("var/resolver.marker"),
            ..DnsConfig::default()
        };
        if let Some(text) = s.state {
            std::fs::create_dir_all(cfg.state_path.parent().unwrap()).unwrap();
            std::fs::write(&cfg.state_path, text).unwrap();
        }
        if let Some(text) = &s.marker {
            std::fs::create_dir_all(cfg.marker_path.parent().unwrap()).unwrap();
            std::fs::write(&cfg.marker_path, text).unwrap();
        }
        let listen = s.listen.unwrap_or_else(free_addr);
        let fake: Shared = Arc::new(Mutex::new(FakeState {
            initial: s.initial,
            ..FakeState::default()
        }));
        let (events_tx, events) = broadcast::channel(256);
        let (req, hub_rx) = mpsc::channel(256);
        let hub = HubHandle {
            req,
            events: events_tx,
            scan_enabled: false,
        };
        let (_policy_tx, policy) = watch::channel::<Arc<dyn Policy>>(Arc::new(AllowAll));
        let (dns, task) = start_with(
            &cfg,
            s.allowed,
            factory(Arc::clone(&fake), listen),
            hub,
            policy,
            listen,
            s.retry,
        );
        Rig {
            dns,
            task,
            hub_rx,
            events,
            fake,
            cfg,
            listen,
            _dir: dir,
        }
    }

    fn set(enabled: bool) -> ClientMessage {
        ClientMessage::SetResolver(p::SetResolver {
            id: Some(1),
            enabled,
        })
    }

    async fn wait_for(rig: &Rig, call: &str, within: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + within;
        while tokio::time::Instant::now() < deadline {
            if rig.calls().iter().any(|c| c == call) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        false
    }

    /// The first `resolver_status` on the status topic that satisfies `want`.
    async fn status_event(
        events: &mut broadcast::Receiver<Event>,
        want: impl Fn(&p::ResolverStatus) -> bool,
    ) -> p::ResolverStatus {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let ev = events.recv().await.expect("events open");
                if ev.topic != Topic::Status {
                    continue;
                }
                if let Ok(ServerMessage::ResolverStatus(s)) = serde_json::from_slice(&ev.payload)
                    && want(&s)
                {
                    return s;
                }
            }
        })
        .await
        .expect("a resolver_status event")
    }

    #[tokio::test]
    async fn turn_on_binds_then_overrides() {
        let mut r = rig(Setup::default());
        let ServerMessage::ResolverStatus(s) = r.dns.call(set(true)).await else {
            panic!("expected resolver_status");
        };
        assert_eq!(s.id, Some(1));
        assert!(s.allowed && s.enabled && s.active);
        assert_eq!(s.message, None);
        assert!(s.since_ms.is_some());
        assert_eq!(
            s.upstream,
            vec![p::Endpoint {
                ip: "192.168.1.1".into(),
                port: 53
            }]
        );
        assert_eq!(r.calls(), vec!["new", "override:true:bound"]);
        assert!(r.cfg.marker_path.exists());
        assert_eq!(r.state_file(), serde_json::json!({"enabled": true}));
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&r.cfg.state_path)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        // The hub learns the resolver is active, with its upstreams.
        let active: Vec<(bool, Vec<SocketAddr>)> = r
            .drain_hub()
            .into_iter()
            .filter_map(|h| match h {
                HubReq::ResolverActive { active, upstreams } => Some((active, upstreams)),
                _ => None,
            })
            .collect();
        assert_eq!(active.last(), Some(&(true, vec![up([192, 168, 1, 1])])));
        // The status topic carries the change.
        let ev = status_event(&mut r.events, |s| s.active).await;
        assert_eq!(ev.id, None);
        // The scanner gets the network's own servers while active.
        assert_eq!(
            (r.dns.servers())(),
            vec!["192.168.1.1".parse::<IpAddr>().unwrap()]
        );
    }

    #[tokio::test]
    async fn bind_failure_adds_no_override() {
        let busy = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let r = rig(Setup {
            listen: Some(busy.local_addr().unwrap()),
            ..Setup::default()
        });
        match r.dns.call(set(true)).await {
            ServerMessage::Error(e) => {
                assert_eq!(e.code, ErrorCode::Unavailable);
                assert!(e.message.starts_with("port 53 is in use"), "{}", e.message);
            }
            other => panic!("unexpected {other:?}"),
        }
        assert!(r.calls().is_empty(), "{:?}", r.calls());
        let s = r.status().await;
        assert!(!s.active);
        assert!(s.enabled);
        assert!(
            s.message
                .as_deref()
                .unwrap_or("")
                .starts_with("port 53 is in use"),
            "{:?}",
            s.message
        );
        assert!(!r.cfg.marker_path.exists());
    }

    #[tokio::test]
    async fn override_removed_when_resolver_stops() {
        let mut r = rig(Setup::default());
        assert!(matches!(
            r.dns.call(set(true)).await,
            ServerMessage::ResolverStatus(p::ResolverStatus { active: true, .. })
        ));
        let _ = status_event(&mut r.events, |s| s.active).await;
        r.dns.fail_forwarder().await;
        assert!(
            wait_for(&r, "override:false", Duration::from_secs(1)).await,
            "{:?}",
            r.calls()
        );
        let ev = status_event(&mut r.events, |s| !s.active).await;
        assert!(ev.message.is_some());
        let s = r.status().await;
        assert!(!s.active);
        assert!(s.enabled, "the user's choice stays");
        let msg = s.message.unwrap_or_default();
        assert!(msg.contains("test socket failure"), "{msg}");
        assert_eq!(
            r.calls(),
            vec!["new", "override:true:bound", "override:false", "stop"]
        );
        assert!(!r.cfg.marker_path.exists());
    }

    #[tokio::test]
    async fn turn_off_and_shutdown_remove_override_first() {
        let r = rig(Setup::default());
        r.dns.call(set(true)).await;
        let ServerMessage::ResolverStatus(s) = r.dns.call(set(false)).await else {
            panic!("expected resolver_status");
        };
        assert!(!s.active && !s.enabled);
        assert_eq!(
            r.calls(),
            vec!["new", "override:true:bound", "override:false", "stop"]
        );
        assert!(!r.cfg.marker_path.exists());
        assert_eq!(r.state_file(), serde_json::json!({"enabled": false}));
        // On again (the port was released), then a daemon shutdown.
        let ServerMessage::ResolverStatus(s) = r.dns.call(set(true)).await else {
            panic!("expected resolver_status");
        };
        assert!(s.active);
        assert!(r.cfg.marker_path.exists());
        r.dns.shutdown().await;
        assert_eq!(
            r.calls()[4..],
            ["new", "override:true:bound", "override:false", "stop"]
        );
        assert!(!r.cfg.marker_path.exists());
        // Shutdown keeps the user's choice for the next start.
        assert_eq!(r.state_file(), serde_json::json!({"enabled": true}));
        tokio::time::timeout(Duration::from_secs(1), r.task)
            .await
            .expect("actor ends")
            .unwrap();
    }

    #[tokio::test]
    async fn unavailable_when_not_allowed() {
        let r = rig(Setup {
            allowed: Err("started with --no-dns".into()),
            state: Some(r#"{"enabled":true}"#),
            ..Setup::default()
        });
        match r.dns.call(set(true)).await {
            ServerMessage::Error(e) => {
                assert_eq!(e.code, ErrorCode::Unavailable);
                assert_eq!(e.message, "started with --no-dns");
            }
            other => panic!("unexpected {other:?}"),
        }
        let s = r.status().await;
        assert!(!s.allowed && !s.active);
        assert_eq!(s.message.as_deref(), Some("started with --no-dns"));
        assert!(r.calls().is_empty(), "fake constructed: {:?}", r.calls());
    }

    #[tokio::test]
    async fn not_allowed_leaves_marker_alone() {
        let mut r = rig(Setup {
            allowed: Err("replay mode".into()),
            marker: Some(r#"{"heartbeat_ms":1}"#.into()),
            ..Setup::default()
        });
        let _ = r.status().await;
        assert!(r.cfg.marker_path.exists());
        assert!(
            !r.drain_hub()
                .iter()
                .any(|h| matches!(h, HubReq::RaiseAlerts(_)))
        );
    }

    #[tokio::test]
    async fn stale_marker_raises_gap_alert() {
        let now = netsec_core::Timestamp::now().as_millis();
        let then = now - 5 * 60_000;
        let mut r = rig(Setup {
            marker: Some(format!(r#"{{"heartbeat_ms":{then}}}"#)),
            ..Setup::default()
        });
        let _ = r.status().await;
        let gaps: Vec<NewAlert> = r
            .drain_hub()
            .into_iter()
            .filter_map(|h| match h {
                HubReq::RaiseAlerts(a) => Some(a),
                _ => None,
            })
            .flatten()
            .collect();
        assert_eq!(gaps.len(), 1);
        let a = &gaps[0];
        assert_eq!(a.key.as_deref(), Some("dns:gap"));
        assert_eq!(a.title, "DNS protection was off");
        assert!(a.detail.contains(&utc(then)), "{}", a.detail);
        assert_eq!(a.data["last_heartbeat_ms"], serde_json::json!(then));
        // Handled: the marker is gone (the resolver is off).
        assert!(!r.cfg.marker_path.exists());

        let mut clean = rig(Setup::default());
        let _ = clean.status().await;
        assert!(
            !clean
                .drain_hub()
                .iter()
                .any(|h| matches!(h, HubReq::RaiseAlerts(_)))
        );
    }

    #[tokio::test]
    async fn saved_choice_applied_at_start() {
        let r = rig(Setup {
            state: Some(r#"{"enabled":true}"#),
            ..Setup::default()
        });
        let s = r.status().await;
        assert!(s.enabled && s.active);
        assert_eq!(r.calls(), vec!["new", "override:true:bound"]);
        let off = rig(Setup {
            state: Some(r#"{"enabled":false}"#),
            ..Setup::default()
        });
        assert!(!off.status().await.active);
        assert!(off.calls().is_empty());
    }

    fn last_active(r: &mut Rig) -> Option<(bool, Vec<SocketAddr>)> {
        r.drain_hub()
            .into_iter()
            .filter_map(|h| match h {
                HubReq::ResolverActive { active, upstreams } => Some((active, upstreams)),
                _ => None,
            })
            .next_back()
    }

    #[tokio::test]
    async fn empty_upstream_list_fails_open() {
        let mut r = rig(Setup {
            initial: Vec::new(),
            ..Setup::default()
        });
        // On a network without DNS servers: bound, but no override.
        let ServerMessage::ResolverStatus(s) = r.dns.call(set(true)).await else {
            panic!("expected resolver_status");
        };
        assert!(s.enabled && !s.active);
        assert_eq!(s.message.as_deref(), Some(FAIL_OPEN));
        assert!(s.upstream.is_empty());
        assert_eq!(r.calls(), vec!["new"]);
        assert!(
            std::net::UdpSocket::bind(r.listen).is_err(),
            "the forwarder stays bound"
        );
        assert!(!r.cfg.marker_path.exists());
        assert_eq!(last_active(&mut r), Some((false, vec![])));
        assert_eq!((r.dns.servers())(), netsec_scan::names::dns_servers());

        // Servers appear: the override comes back and the message clears.
        r.publish(vec![up([10, 0, 0, 1])]);
        let ev = status_event(&mut r.events, |s| s.active).await;
        assert_eq!(ev.message, None);
        assert_eq!(ev.upstream.len(), 1);
        assert_eq!(r.calls(), vec!["new", "override:true:bound"]);
        assert!(r.cfg.marker_path.exists());
        assert_eq!(last_active(&mut r), Some((true, vec![up([10, 0, 0, 1])])));

        // They go away again: override off first, forwarder kept.
        r.publish(Vec::new());
        let ev = status_event(&mut r.events, |s| !s.active).await;
        assert!(ev.enabled);
        assert_eq!(ev.message.as_deref(), Some(FAIL_OPEN));
        assert_eq!(
            r.calls(),
            vec!["new", "override:true:bound", "override:false"]
        );
        assert!(std::net::UdpSocket::bind(r.listen).is_err());
        assert!(!r.cfg.marker_path.exists());
        assert_eq!(last_active(&mut r), Some((false, vec![])));

        // And back once more.
        r.publish(vec![up([10, 0, 0, 2])]);
        let ev = status_event(&mut r.events, |s| s.active).await;
        assert_eq!(ev.message, None);
        assert_eq!(
            r.calls(),
            vec![
                "new",
                "override:true:bound",
                "override:false",
                "override:true:bound"
            ]
        );
        // Turning off from the fail-open state stops everything.
        let ServerMessage::ResolverStatus(s) = r.dns.call(set(false)).await else {
            panic!("expected resolver_status");
        };
        assert!(!s.active && !s.enabled);
        assert_eq!(r.calls().last().map(String::as_str), Some("stop"));
    }

    #[tokio::test]
    async fn failed_start_is_retried() {
        let busy = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut r = rig(Setup {
            listen: Some(busy.local_addr().unwrap()),
            retry: FAST_RETRY,
            ..Setup::default()
        });
        assert!(matches!(
            r.dns.call(set(true)).await,
            ServerMessage::Error(_)
        ));
        // Still busy at the first retry: nothing is added.
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(r.calls().is_empty(), "{:?}", r.calls());
        drop(busy);
        assert!(
            wait_for(&r, "override:true:bound", Duration::from_secs(2)).await,
            "{:?}",
            r.calls()
        );
        let ev = status_event(&mut r.events, |s| s.active).await;
        assert_eq!(ev.message, None);
        assert!(r.status().await.active);
    }

    #[tokio::test]
    async fn failed_saved_start_is_retried() {
        let busy = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let r = rig(Setup {
            listen: Some(busy.local_addr().unwrap()),
            state: Some(r#"{"enabled":true}"#),
            retry: FAST_RETRY,
            ..Setup::default()
        });
        assert!(!r.status().await.active);
        drop(busy);
        assert!(wait_for(&r, "override:true:bound", Duration::from_secs(2)).await);
    }

    #[tokio::test]
    async fn turning_off_stops_retries() {
        let busy = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let r = rig(Setup {
            listen: Some(busy.local_addr().unwrap()),
            retry: FAST_RETRY,
            ..Setup::default()
        });
        r.dns.call(set(true)).await;
        r.dns.call(set(false)).await;
        drop(busy);
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(r.calls().is_empty(), "{:?}", r.calls());
        let s = r.status().await;
        assert!(!s.active && !s.enabled);
    }

    #[test]
    fn retry_backoff_is_5s_then_30s() {
        assert_eq!(RETRY.delay(0), Duration::from_secs(5));
        assert_eq!(RETRY.delay(1), Duration::from_secs(30));
        assert_eq!(RETRY.delay(7), Duration::from_secs(30));
    }

    #[tokio::test]
    async fn sysdns_death_removes_override() {
        let r = rig(Setup::default());
        r.dns.call(set(true)).await;
        // The sysdns thread died: its upstream sender is gone.
        r.fake.lock().unwrap().upstreams = None;
        assert!(wait_for(&r, "override:false", Duration::from_secs(1)).await);
        let s = r.status().await;
        assert!(!s.active);
        assert!(s.message.is_some());
    }

    fn record(n: usize) -> QueryRecord {
        QueryRecord {
            ts_ms: n as i64,
            qname: format!("q{n}.example"),
            qtype: "A".into(),
            rcode: "NoError".into(),
            answers: Vec::new(),
            upstream: None,
            decision: Decision::Allow,
            duration_ms: 1,
        }
    }

    #[tokio::test]
    async fn records_go_to_hub_at_once_in_batches() {
        let (tx, rx) = mpsc::channel(1024);
        let (hub_tx, mut hub_rx) = mpsc::channel(16);
        for n in 0..300 {
            tx.send(record(n)).await.unwrap();
        }
        let task = tokio::spawn(forward_records(rx, hub_tx));
        let mut sizes = Vec::new();
        for _ in 0..2 {
            match hub_rx.recv().await.unwrap() {
                HubReq::ResolverRecords(v) => sizes.push(v.len()),
                _ => panic!("unexpected request"),
            }
        }
        assert_eq!(sizes, vec![256, 44]);
        // A single record is sent on its own, without waiting for more.
        tx.send(record(1)).await.unwrap();
        let got = tokio::time::timeout(Duration::from_millis(50), hub_rx.recv())
            .await
            .expect("sent at once");
        assert!(matches!(got, Some(HubReq::ResolverRecords(v)) if v.len() == 1));
        drop(tx);
        task.await.unwrap();
    }

    #[test]
    fn in_flight_fits_descriptor_limit() {
        // launchd's default soft limit: 256 → (256 - 64) / 2 = 96.
        assert_eq!(fit_in_flight(512, 256), 96);
        assert_eq!(fit_in_flight(512, 4096), 512);
        assert_eq!(fit_in_flight(512, 1088), 512);
        assert_eq!(fit_in_flight(512, 1087), 511);
        // Never zero, even with almost no descriptors.
        assert_eq!(fit_in_flight(512, 10), 1);
        // An unreadable limit is taken as launchd's default.
        assert_eq!(FALLBACK_NOFILE, 256);
        assert_eq!(fit_in_flight(512, FALLBACK_NOFILE), 96);
    }

    #[test]
    fn utc_formats_minutes() {
        assert_eq!(utc(0), "1970-01-01 00:00 UTC");
        assert_eq!(utc(1_797_417_000_000), "2026-12-16 10:30 UTC");
    }
}
