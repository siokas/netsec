//! The assess actor (spec §5, §6, §7): one task that owns the engagements,
//! the stored assessments and the CVE database path, answers the assessment
//! requests, runs at most one assessment or one CVE update at a time, and
//! pushes progress on the `assess` topic.
//!
//! Safety: the authorisation gate is enforced here, in the root daemon, with
//! LIVE data. A run starts only when the Mac is attached to a network that
//! overlaps the engagement's scope, the default gateway answers ARP (its MAC
//! is the network identity, `<cidr>@<gateway mac>`), and the Phase 3
//! inventory holds that very network. Every check is then gated per target
//! by `netsec_assess::gate` with a `NetworkContext` built from the live
//! attachment, and the attachment is re-checked about once a second: a change
//! cancels the run and raises `network_changed`. Nothing about scope or
//! attachment is taken from the client.
//!
//! Threading: `CveStore` is `!Sync`, so the assessment future is `!Send` and
//! cannot go through `tokio::spawn`. A run (and a CVE update) therefore owns a
//! dedicated OS thread with its own current-thread runtime and opens its own
//! store connection there; the actor never holds a store across an await.
//!
//! Secrets: the NVD API key is handed straight to the feed fetch. It is never
//! logged, echoed in a reply or push, or written to a report; requests are
//! never formatted into log lines.
//!
//! Reports: `get_report` returns the HTML as a reply, built in memory. The
//! daemon never writes a client-chosen path (nor a temp file). A report larger
//! than one frame is shrunk by trimming the audit appendix; if it still does
//! not fit, the reply is an `internal` error.

use crate::aiusage::TRAFFIC_SAMPLE;
use crate::config::{AssessConfig, ExternalConfig, ImportConfig, Nis2Config};
use crate::convert;
use crate::frames::{FRAME_BUDGET, encoded_len};
use crate::hub::{Event, HubHandle};
use crate::inventory::{mac_str, network_key};
use futures::future::{BoxFuture, LocalBoxFuture};
use netsec_assess::checks::ScanConnector;
use netsec_assess::cvedb::nvd::{self, UpdateProgress, UpdateSummary};
use netsec_assess::cvedb::{Counts, CveStore, epss};
use netsec_assess::external::dns::{DnsClient, NetTransport, Resolver};
use netsec_assess::external::http::{Capped, Fetch, FetchError, HttpFetch};
use netsec_assess::external::{ExternalEnv, run_external};
use netsec_assess::{
    AssessError, Assessment, Assessments, AuditEntry, AuditLog, Check, Connector, Engagement,
    EngagementState, Engagements, ExternalRecord, ExternalSettings, ExternalStore, NetworkContext,
    RunProgress, builtin_checks_with, render_report, run_assessment_detailed,
};
use netsec_proto::v1::{self as p, ClientMessage, DeviceDetail, ErrorCode, ServerMessage, Topic};
use netsec_scan::job::Env;
use netsec_scan::target::{Attached, Ipv4Net};
use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

mod import;
mod nis2;

const OFF: &str = "assessment is off";
/// An inventory scanned longer ago than this is reported as stale.
const STALE_MS: i64 = 24 * 60 * 60 * 1000;
/// How long the gateway gets to answer ARP when a run starts.
const GATEWAY_ARP_TIMEOUT: Duration = Duration::from_secs(3);
/// Live attachment re-check while a run is active.
const NET_POLL: Duration = Duration::from_secs(1);
/// Most findings in one page of `get_assess_findings`, and the page size when none is asked.
const PAGE_MAX: u32 = 200;
/// Evidence is cut to this when a findings reply would not fit in a frame.
const EVIDENCE_SHORT: usize = 512;
/// Hostnames kept per domain when an external posture would not fit in a frame.
const HOSTNAMES_SHORT: usize = 50;
const BUSY_ANY: &str = "an assessment, an external run or a CVE update is already running";
const BUSY_DEVICE: &str = "an assessment or a CVE update is already running";

/// Fetches Devices-tool data (`get_networks`, `get_devices`, `get_device`).
pub type DeviceSource =
    Arc<dyn Fn(ClientMessage) -> BoxFuture<'static, ServerMessage> + Send + Sync>;
pub type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

/// What a CVE update job is given. Deliberately no `Debug`: it carries the key.
pub struct UpdateArgs {
    pub path: PathBuf,
    pub nvd_key: Option<String>,
    pub progress: Arc<dyn Fn(UpdateProgress) + Send + Sync>,
    pub cancel: CancellationToken,
}

/// Runs a CVE update on the job's own thread (the future need not be `Send`).
/// Production uses the NVD/KEV feeds; tests supply a canned one (no network).
pub type Updater = Arc<
    dyn Fn(UpdateArgs) -> LocalBoxFuture<'static, Result<UpdateSummary, AssessError>> + Send + Sync,
>;

pub fn real_updater() -> Updater {
    Arc::new(|a: UpdateArgs| {
        Box::pin(async move {
            let mut store = CveStore::open(&a.path)?;
            nvd::update_default(&mut store, a.nvd_key.as_deref(), &*a.progress, &a.cancel).await
        })
    })
}

/// Reads this Mac's DNS resolvers (the network's own servers).
pub type SystemResolvers = Arc<dyn Fn() -> std::io::Result<Vec<SocketAddr>> + Send + Sync>;
/// Builds the DNS client an external run uses for the given servers.
pub type MakeResolver = Arc<dyn Fn(Vec<SocketAddr>) -> Arc<dyn Resolver> + Send + Sync>;
/// Builds the HTTPS client of one external run, inside that run's own runtime.
pub type MakeFetch = Arc<dyn Fn() -> Arc<dyn Fetch> + Send + Sync>;

/// Everything the actor touches outside itself, injectable for tests.
pub struct Seams {
    /// Live interfaces, default gateway and ARP.
    pub env: Arc<dyn Env>,
    pub devices: DeviceSource,
    pub connector: Arc<dyn Connector>,
    pub now: Clock,
    pub updater: Updater,
    /// Live attachment re-check period during a run.
    pub net_poll: Duration,
    /// HTTPS for crt.sh and InternetDB: a new client per external run, built
    /// on the run's thread (a client is not shared across runtimes).
    pub make_fetch: MakeFetch,
    pub system_resolvers: SystemResolvers,
    pub make_resolver: MakeResolver,
}

pub enum Req {
    Call {
        /// The IPC connection that sent it (0: none); an import session belongs to one.
        conn: u64,
        /// Boxed: a request is far larger than the other variants.
        msg: Box<ClientMessage>,
        reply: oneshot::Sender<ServerMessage>,
    },
    /// What a new `assess` subscriber is sent first.
    Snapshot {
        id: Option<u64>,
        reply: oneshot::Sender<Vec<ServerMessage>>,
    },
    /// What a new `external` subscriber is sent first.
    ExternalSnapshot {
        id: Option<u64>,
        reply: oneshot::Sender<Vec<ServerMessage>>,
    },
    /// One engagement as it is now, for the AI usage sample. `None` when unknown.
    Engagement {
        engagement_id: String,
        reply: oneshot::Sender<Option<Engagement>>,
    },
    /// An IPC connection ended: its import session, if any, is dropped.
    ConnClosed { conn: u64 },
    /// Cancels any job and waits briefly for it to save. Replies when done.
    Shutdown { reply: oneshot::Sender<()> },
}

#[derive(Clone)]
pub struct AssessHandle {
    tx: mpsc::Sender<Req>,
    /// Runs and CVE updates are allowed (reported by `get_tools`).
    pub enabled: bool,
    /// External runs are allowed (reported by `get_tools` as `assess.external`).
    pub external_enabled: bool,
    /// Imports are allowed (reported by `get_tools` as `assess.import`).
    pub import_enabled: bool,
    /// NIS2 requests are allowed (the `nis2` capability is advertised).
    pub nis2_enabled: bool,
}

fn error(id: Option<u64>, code: ErrorCode, message: impl Into<String>) -> ServerMessage {
    ServerMessage::Error(p::ErrorMsg {
        id,
        code,
        message: message.into(),
    })
}

impl AssessHandle {
    pub async fn call(&self, msg: ClientMessage) -> ServerMessage {
        self.call_from(0, msg).await
    }

    /// A request from IPC connection `conn` (an import session belongs to its connection).
    pub async fn call_from(&self, conn: u64, msg: ClientMessage) -> ServerMessage {
        let id = msg.id();
        let (reply, rx) = oneshot::channel();
        if self
            .tx
            .send(Req::Call {
                conn,
                msg: Box::new(msg),
                reply,
            })
            .await
            .is_err()
        {
            return error(id, ErrorCode::Unavailable, "assessment stopped");
        }
        rx.await
            .unwrap_or_else(|_| error(id, ErrorCode::Internal, "assessment stopped"))
    }

    /// The messages a new subscriber to the `assess` topic gets first.
    pub async fn snapshot(&self, id: Option<u64>) -> Vec<ServerMessage> {
        let (reply, rx) = oneshot::channel();
        if self.tx.send(Req::Snapshot { id, reply }).await.is_err() {
            return Vec::new();
        }
        rx.await.unwrap_or_default()
    }

    /// The messages a new subscriber to the `external` topic gets first.
    pub async fn external_snapshot(&self, id: Option<u64>) -> Vec<ServerMessage> {
        let (reply, rx) = oneshot::channel();
        if self
            .tx
            .send(Req::ExternalSnapshot { id, reply })
            .await
            .is_err()
        {
            return Vec::new();
        }
        rx.await.unwrap_or_default()
    }

    /// Reads one engagement. `None` when it is unknown or the actor has stopped.
    pub async fn engagement(&self, engagement_id: String) -> Option<Engagement> {
        let (reply, rx) = oneshot::channel();
        let req = Req::Engagement {
            engagement_id,
            reply,
        };
        self.tx.send(req).await.ok()?;
        rx.await.ok().flatten()
    }

    /// Tells the actor that connection `conn` ended. Never blocks (callable from `Drop`):
    /// when the queue is full the notice is sent from a task.
    pub fn connection_closed(&self, conn: u64) {
        match self.tx.try_send(Req::ConnClosed { conn }) {
            Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => {}
            Err(mpsc::error::TrySendError::Full(req)) => {
                if let Ok(rt) = tokio::runtime::Handle::try_current() {
                    let tx = self.tx.clone();
                    rt.spawn(async move {
                        let _ = tx.send(req).await;
                    });
                } else {
                    tracing::warn!(
                        conn,
                        "cannot report a closed connection; its import session ends when idle"
                    );
                }
            }
        }
    }

    pub async fn shutdown(&self) {
        let (reply, rx) = oneshot::channel();
        if self.tx.send(Req::Shutdown { reply }).await.is_ok() {
            let _ = rx.await;
        }
    }
}

fn now_ms() -> i64 {
    netsec_core::Timestamp::now().as_millis()
}

/// Starts the actor on the real system. `allowed` is `Err(why)` when runs and
/// CVE updates are refused (replay, `--no-assess`, `assess.enabled = false`).
/// Answers every request with a network error: used when the HTTPS client cannot be built.
struct NoFetch;

impl Fetch for NoFetch {
    fn get<'a>(&'a self, _url: &'a str, _max: usize) -> BoxFuture<'a, Result<Capped, FetchError>> {
        Box::pin(async { Err(FetchError::Network) })
    }
}

#[allow(clippy::too_many_arguments)]
pub fn start(
    cfg: &AssessConfig,
    ext: &ExternalConfig,
    imp: &ImportConfig,
    nis2: &Nis2Config,
    allowed: Result<(), String>,
    devices: crate::devices::DevicesHandle,
    hub: HubHandle,
    env: Arc<dyn Env>,
) -> (AssessHandle, JoinHandle<()>) {
    let source: DeviceSource = Arc::new(move |m| {
        let devices = devices.clone();
        Box::pin(async move { devices.call(m).await })
    });
    let connector: Arc<dyn Connector> = Arc::new(PacedConnector::new(
        Arc::new(ScanConnector),
        cfg.rate_per_sec,
        Duration::from_millis(cfg.connect_timeout_ms),
    ));
    // Checked once here so `get_tools` is truthful; each run builds its own client.
    let fetch_ok = match HttpFetch::new() {
        Ok(_) => true,
        Err(e) => {
            tracing::error!(error = %e, "cannot build the HTTPS client; external runs are off");
            false
        }
    };
    let make_fetch: MakeFetch = Arc::new(|| match HttpFetch::new() {
        Ok(f) => Arc::new(f),
        Err(e) => {
            tracing::error!(error = %e, "cannot build the HTTPS client for this run");
            Arc::new(NoFetch)
        }
    });
    let (mut handle, task) = start_with(
        cfg,
        ext,
        imp,
        nis2,
        allowed,
        hub,
        Seams {
            env,
            devices: source,
            connector,
            now: Arc::new(now_ms),
            updater: real_updater(),
            net_poll: NET_POLL,
            make_fetch,
            system_resolvers: Arc::new(netsec_dns::sysdns::read_upstreams),
            make_resolver: Arc::new(|servers| {
                let r: Arc<dyn Resolver> = Arc::new(DnsClient::new(servers, NetTransport));
                r
            }),
        },
    );
    handle.external_enabled &= fetch_ok;
    (handle, task)
}

pub fn start_with(
    cfg: &AssessConfig,
    ext: &ExternalConfig,
    imp: &ImportConfig,
    nis2_cfg: &Nis2Config,
    allowed: Result<(), String>,
    hub: HubHandle,
    seams: Seams,
) -> (AssessHandle, JoinHandle<()>) {
    let mut allowed = allowed;
    if let Err(why) = &allowed {
        tracing::info!(reason = %why, "assessment is off");
    }
    // A damaged file is never replaced: fail closed and leave it for the user.
    let engs = match Engagements::load(&cfg.engagements_path) {
        Ok(e) => e,
        Err(e) => {
            tracing::error!(error = %e, path = %cfg.engagements_path.display(), "cannot read engagements; assessment is off");
            allowed = Err("engagements file is unreadable".into());
            Engagements::default()
        }
    };
    let assessments = match Assessments::load(&cfg.assessments_path) {
        Ok(a) => a,
        Err(e) => {
            tracing::error!(error = %e, path = %cfg.assessments_path.display(), "cannot read assessments; assessment is off");
            allowed = Err("assessments file is unreadable".into());
            Assessments::default()
        }
    };
    // Same rule as the other files: a damaged one is reported and never overwritten.
    let (external, ext_damaged) = match ExternalStore::load(&ext.path) {
        Ok(s) => (s, None),
        Err(e) => {
            tracing::error!(error = %e, path = %ext.path.display(), "cannot read external.json; external runs are off");
            (
                ExternalStore::default(),
                Some(format!(
                    "external.json is damaged ({e}); external runs are off until it is moved aside"
                )),
            )
        }
    };
    let (imports, imports_damaged) = import::load(&imp.path);
    let (nis2, nis2_damaged) = nis2::load(&nis2_cfg.path);
    let (tx, rx) = mpsc::channel(32);
    let (jobs_tx, jobs_rx) = mpsc::unbounded_channel();
    let handle = AssessHandle {
        tx,
        enabled: allowed.is_ok(),
        external_enabled: allowed.is_ok() && ext.enabled && ext_damaged.is_none(),
        import_enabled: allowed.is_ok() && imp.enabled && imports_damaged.is_none(),
        // A damaged file is still advertised, so the app can show why requests are refused.
        nis2_enabled: allowed.is_ok() && nis2_cfg.enabled,
    };
    let import_allowed = imp.enabled;
    let nvd_key = (!cfg.nvd_api_key.is_empty()).then(|| cfg.nvd_api_key.clone());
    let actor = Actor {
        allowed,
        engagements_path: cfg.engagements_path.clone(),
        assessments_path: cfg.assessments_path.clone(),
        cve_path: cfg.cve_db_path.clone(),
        audit: AuditLog::new(cfg.audit_path.clone()),
        nvd_key,
        engs,
        assessments,
        hub,
        seams,
        checks: builtin_checks_with(cfg.nuclei_max_requests_per_port),
        nuclei_max_requests: cfg.nuclei_max_requests_per_port,
        jobs_tx,
        run: None,
        upd: None,
        last_note: None,
        last_epss_error: None,
        counts: CveInfo::default(),
        inventory_ms: HashMap::new(),
        ext_cfg: ext.clone(),
        ext_settings: ext.settings(),
        external_path: ext.path.clone(),
        external,
        ext_damaged,
        ext: None,
        imports_path: imp.path.clone(),
        imports,
        imports_damaged,
        import_allowed,
        imp: None,
        next_import_id: 1,
        nis2,
        nis2_damaged,
        nis2_cfg: nis2_cfg.clone(),
    };
    (handle, tokio::spawn(actor.run(rx, jobs_rx)))
}

// ---- paced connector -------------------------------------------------------

/// Spaces re-probes at `rate_per_sec` and bounds each one by a timeout.
pub struct PacedConnector {
    inner: Arc<dyn Connector>,
    interval: Duration,
    timeout: Duration,
    next: Mutex<Instant>,
}

impl PacedConnector {
    pub fn new(inner: Arc<dyn Connector>, rate_per_sec: u32, timeout: Duration) -> Self {
        Self {
            inner,
            interval: Duration::from_secs(1) / rate_per_sec.max(1),
            timeout,
            next: Mutex::new(Instant::now()),
        }
    }

    fn slot(&self) -> Instant {
        let mut next = self.next.lock().unwrap_or_else(|e| e.into_inner());
        let at = (*next).max(Instant::now());
        *next = at + self.interval;
        at
    }
}

impl Connector for PacedConnector {
    fn get<'a>(&'a self, ip: IpAddr, port: u16, path: &'a str) -> BoxFuture<'a, Vec<u8>> {
        let at = self.slot();
        Box::pin(async move {
            tokio::time::sleep_until(at).await;
            tokio::time::timeout(self.timeout, self.inner.get(ip, port, path))
                .await
                .unwrap_or_default()
        })
    }

    fn get_tls<'a>(&'a self, ip: IpAddr, port: u16, path: &'a str) -> BoxFuture<'a, Vec<u8>> {
        let at = self.slot();
        Box::pin(async move {
            tokio::time::sleep_until(at).await;
            tokio::time::timeout(self.timeout, self.inner.get_tls(ip, port, path))
                .await
                .unwrap_or_default()
        })
    }

    fn banner<'a>(&'a self, ip: IpAddr, port: u16) -> BoxFuture<'a, Vec<u8>> {
        let at = self.slot();
        Box::pin(async move {
            tokio::time::sleep_until(at).await;
            tokio::time::timeout(self.timeout, self.inner.banner(ip, port))
                .await
                .unwrap_or_default()
        })
    }
}

// ---- jobs ------------------------------------------------------------------

/// Which job a thread runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JobKind {
    Run,
    Update,
    External,
}

/// Messages from a job thread to the actor.
enum JobMsg {
    Run(RunProgress),
    RunDone(RunOutcome),
    Update(UpdateProgress),
    UpdateDone(Result<UpdateSummary, AssessError>),
    /// What the external run is doing.
    External(String),
    ExternalDone(Result<ExternalRecord, String>),
    /// The job thread ended without reporting (panic or no runtime).
    Crashed(JobKind),
}

struct RunOutcome {
    result: Result<Assessment, String>,
    /// The live attachment changed while running.
    network_changed: bool,
}

/// Reports a crash if a job thread unwinds before it could report.
struct CrashGuard {
    tx: mpsc::UnboundedSender<JobMsg>,
    kind: JobKind,
    armed: bool,
}

impl Drop for CrashGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.tx.send(JobMsg::Crashed(self.kind));
        }
    }
}

/// Runs `make()`'s future on a new OS thread with its own current-thread
/// runtime. The future may be `!Send`; only `make` must be.
fn spawn_local_job<F, Fut>(name: &str, make: F) -> std::io::Result<()>
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future<Output = ()>,
{
    std::thread::Builder::new()
        .name(name.into())
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    tracing::error!(error = %e, "cannot start a job runtime");
                    return;
                }
            };
            rt.block_on(make());
        })
        .map(|_| ())
}

struct RunJob {
    engagement_id: String,
    cancel: CancellationToken,
    done: u32,
    total: u32,
    findings: u32,
}

struct ExtJob {
    engagement_id: String,
    cancel: CancellationToken,
    progress: String,
}

/// Configured resolvers (port 53) when any, else the system's; loopback and
/// unspecified addresses dropped either way.
fn external_resolvers(
    configured: &[IpAddr],
    system: &dyn Fn() -> std::io::Result<Vec<SocketAddr>>,
) -> Vec<SocketAddr> {
    let usable = |a: &SocketAddr| {
        let ip = a.ip().to_canonical();
        !ip.is_loopback() && !ip.is_unspecified()
    };
    let list = if configured.is_empty() {
        match system() {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(error = %e, "cannot read this Mac's DNS resolvers");
                Vec::new()
            }
        }
    } else {
        configured
            .iter()
            .map(|ip| SocketAddr::new(*ip, 53))
            .collect()
    };
    list.into_iter().filter(usable).collect()
}

struct ExtInput {
    eng: Engagement,
    settings: ExternalSettings,
    configured: Vec<IpAddr>,
    existing: Option<ExternalRecord>,
    cve_path: PathBuf,
    audit: AuditLog,
    make_fetch: MakeFetch,
    system_resolvers: SystemResolvers,
    make_resolver: MakeResolver,
    now: Clock,
    cancel: CancellationToken,
    tx: mpsc::UnboundedSender<JobMsg>,
}

/// The external run, on its job thread. The resolvers are read here (configd
/// is a blocking call).
async fn external_job(i: ExtInput) -> ExternalRecord {
    let servers = external_resolvers(&i.configured, &*i.system_resolvers);
    let resolver = (i.make_resolver)(servers);
    let fetch = (i.make_fetch)();
    let tx = i.tx.clone();
    let progress = move |p: String| {
        let _ = tx.send(JobMsg::External(p));
    };
    let env = ExternalEnv {
        resolver: &*resolver,
        fetch: &*fetch,
        cve_path: &i.cve_path,
        audit: &i.audit,
        now: &*i.now,
        progress: &progress,
        cancel: &i.cancel,
    };
    let rec = run_external(&i.eng, &i.settings, &env, i.existing.as_ref()).await;
    tracing::info!(engagement = %i.eng.id, state = %rec.state, "external run ended");
    rec
}

struct UpdateJob {
    cancel: CancellationToken,
    progress: String,
    /// NVD records fetched / expected, once the first page has arrived.
    done: Option<u64>,
    total: Option<u64>,
    /// When the first NVD page arrived and how many records it brought: the rate is
    /// measured from here so the first request's latency does not skew it.
    first_page: Option<(Instant, u64)>,
    eta_secs: Option<u64>,
}

impl UpdateJob {
    fn new(cancel: CancellationToken) -> Self {
        Self {
            cancel,
            progress: "starting".into(),
            done: None,
            total: None,
            first_page: None,
            eta_secs: None,
        }
    }

    fn on_page(&mut self, done: u64, total: u64, now: Instant) {
        self.progress = format!("NVD {done}/{total}");
        self.done = Some(done);
        self.total = Some(total);
        let (t0, d0) = *self.first_page.get_or_insert((now, done));
        self.eta_secs = eta_secs(
            now.saturating_duration_since(t0),
            done.saturating_sub(d0),
            total.saturating_sub(done),
        );
    }
}

/// Seconds left at the rate `gained` records per `elapsed`, rounded up; `None` until
/// something was gained.
fn eta_secs(elapsed: Duration, gained: u64, remaining: u64) -> Option<u64> {
    if gained == 0 || elapsed.is_zero() {
        return None;
    }
    let secs = elapsed.as_secs_f64() * remaining as f64 / gained as f64;
    Some(secs.ceil() as u64)
}

#[derive(Default, Clone, Copy)]
struct CveInfo {
    cves: u64,
    kev: u64,
    epss: u64,
    nvd_ts: Option<i64>,
    kev_ts: Option<i64>,
    epss_ts: Option<i64>,
}

/// The live network a run is allowed on.
struct Live {
    att: Attached,
    gw_ip: Ipv4Addr,
    ctx: NetworkContext,
}

/// The attachment a run started on is unchanged (an unreadable listing counts as unchanged,
/// like the scan job).
fn same_network(env: &dyn Env, att: &Attached, gw: Ipv4Addr) -> bool {
    let Some(list) = env.attached_listing() else {
        return true;
    };
    list.iter()
        .any(|a| a.iface == att.iface && a.net == att.net && a.addr == att.addr)
        && env.gateway(&att.iface) == Some(gw)
}

/// One ARP request to the gateway (the `Env` has no ARP-cache reader): a different MAC means a
/// look-alike network. No answer is not treated as a change (a lost frame must not stop a run).
async fn gateway_mac_unchanged(
    env: &Arc<dyn Env>,
    att: &Attached,
    gw: Ipv4Addr,
    expected: [u8; 6],
) -> bool {
    let cancel = CancellationToken::new();
    let found = tokio::time::timeout(
        Duration::from_millis(500),
        env.discover(att, vec![gw], &cancel, &|_, _| {}),
    )
    .await;
    match found {
        Ok(Ok(v)) => v
            .iter()
            .find(|f| f.ip == gw)
            .is_none_or(|f| f.mac == expected),
        _ => true,
    }
}

async fn watch_network(
    env: Arc<dyn Env>,
    att: Attached,
    gw: Ipv4Addr,
    gw_mac: [u8; 6],
    every: Duration,
    changed: Arc<AtomicBool>,
    cancel: CancellationToken,
) -> std::convert::Infallible {
    let mut tick = tokio::time::interval(every);
    tick.tick().await;
    loop {
        tick.tick().await;
        if !same_network(env.as_ref(), &att, gw)
            || !gateway_mac_unchanged(&env, &att, gw, gw_mac).await
        {
            changed.store(true, Ordering::SeqCst);
            cancel.cancel();
            // The run notices the cancel and ends; this watcher just stops.
            std::future::pending::<()>().await;
        }
    }
}

struct RunInput {
    eng: Engagement,
    devices: Vec<DeviceDetail>,
    live: Live,
    inv_key: String,
    existing: Option<Assessment>,
    cve_path: PathBuf,
    nuclei_max_requests: usize,
    audit: AuditLog,
    env: Arc<dyn Env>,
    connector: Arc<dyn Connector>,
    now: Clock,
    net_poll: Duration,
    cancel: CancellationToken,
    tx: mpsc::UnboundedSender<JobMsg>,
}

/// The assessment, on its job thread. The store is opened here and never leaves.
async fn run_job(i: RunInput) -> RunOutcome {
    let store = match CveStore::open(&i.cve_path) {
        Ok(s) => s,
        Err(e) => {
            return RunOutcome {
                result: Err(format!("cannot open the CVE database: {e}")),
                network_changed: false,
            };
        }
    };
    let checks = builtin_checks_with(i.nuclei_max_requests);
    let changed = Arc::new(AtomicBool::new(false));
    let watch = watch_network(
        Arc::clone(&i.env),
        i.live.att.clone(),
        i.live.gw_ip,
        parse_mac(&i.live.ctx.gateway_mac).unwrap_or_default(),
        i.net_poll,
        Arc::clone(&changed),
        i.cancel.clone(),
    );
    let tx = i.tx.clone();
    let progress = move |p: RunProgress| {
        let _ = tx.send(JobMsg::Run(p));
    };
    let run = run_assessment_detailed(
        i.devices,
        &checks,
        &i.eng,
        Some(&i.live.ctx),
        &i.inv_key,
        &store,
        i.connector.as_ref(),
        &i.audit,
        &*i.now,
        &progress,
        &i.cancel,
        i.existing.as_ref(),
    );
    let (assessment, summary) = tokio::select! {
        r = run => r,
        never = watch => match never {},
    };
    tracing::info!(
        engagement = %i.eng.id,
        ran = summary.ran.values().sum::<usize>(),
        skipped_by_gate = summary.skipped.values().sum::<usize>(),
        "assessment run ended"
    );
    RunOutcome {
        result: Ok(assessment),
        network_changed: changed.load(Ordering::SeqCst),
    }
}

// ---- actor -----------------------------------------------------------------

struct Actor {
    allowed: Result<(), String>,
    engagements_path: PathBuf,
    assessments_path: PathBuf,
    cve_path: PathBuf,
    audit: AuditLog,
    /// From `[assess] nvd_api_key`. Never logged or shown.
    nvd_key: Option<String>,
    engs: Engagements,
    assessments: Assessments,
    hub: HubHandle,
    seams: Seams,
    checks: Vec<Box<dyn Check>>,
    /// `assess.nuclei_max_requests_per_port`, handed to each run.
    nuclei_max_requests: usize,
    jobs_tx: mpsc::UnboundedSender<JobMsg>,
    run: Option<RunJob>,
    upd: Option<UpdateJob>,
    /// How the last CVE update ended, if it did not succeed.
    last_note: Option<String>,
    /// Why the EPSS step of the last finished update failed, if it did.
    last_epss_error: Option<String>,
    counts: CveInfo,
    /// When the inventory a run used was last scanned, per engagement.
    inventory_ms: HashMap<String, i64>,
    ext_cfg: ExternalConfig,
    ext_settings: ExternalSettings,
    external_path: PathBuf,
    /// `external.json`: one record per engagement.
    external: ExternalStore,
    /// Set when `external.json` could not be read: runs are refused and it is never saved.
    ext_damaged: Option<String>,
    ext: Option<ExtJob>,
    imports_path: PathBuf,
    /// `imports.json`: imported hosts and import records per engagement.
    imports: netsec_assess::import::ImportStore,
    /// Set when `imports.json` could not be read: imports are refused and it is never saved.
    imports_damaged: Option<String>,
    /// `[import] enabled`.
    import_allowed: bool,
    /// The one open import session.
    imp: Option<import::Session>,
    next_import_id: u64,
    /// `nis2.json`: workshop answers per engagement. Never logged.
    nis2: netsec_assess::nis2::answers::Nis2Store,
    /// Set when `nis2.json` could not be read: NIS2 requests are refused and it is never saved.
    nis2_damaged: Option<String>,
    nis2_cfg: Nis2Config,
}

const UNSCOPED: &str = "the engagement needs at least one private range, domain or public address";

fn to_u32(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// Private IPv4 networks only (10/8, 172.16/12, 192.168/16). May be empty: an
/// engagement can list only domains or public addresses.
fn parse_scope(items: &[String]) -> Result<Vec<Ipv4Net>, String> {
    const PRIVATE: [&str; 3] = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"];
    let mut out = Vec::new();
    for s in items {
        let n: Ipv4Net = s
            .parse()
            .map_err(|_| format!("{s:?} is not an IPv4 network (a.b.c.d/n)"))?;
        let private = PRIVATE
            .iter()
            .filter_map(|b| b.parse::<Ipv4Net>().ok())
            .any(|b| b.contains_net(&n));
        if !private {
            return Err(format!(
                "{s} is not a private network (10.x, 172.16-31.x, 192.168.x)"
            ));
        }
        out.push(n);
    }
    Ok(out)
}

/// A Devices network (`cidr`) that overlaps the engagement's private scope, either way round.
fn overlaps_scope(eng: &Engagement, cidr: &str) -> bool {
    cidr.parse::<Ipv4Net>().is_ok_and(|c| {
        eng.scope
            .iter()
            .any(|s| s.contains_net(&c) || c.contains_net(s))
    })
}

/// Why the engagement authorises nothing at `now_ms`: it is closed or outside its dates.
pub fn not_open(eng: &Engagement, now_ms: i64) -> Option<&'static str> {
    if eng.state != EngagementState::Active {
        Some("the engagement is closed")
    } else if now_ms < eng.starts_ms || now_ms > eng.ends_ms {
        Some("the engagement window is not open now")
    } else {
        None
    }
}

/// `id` is a check id (`verify.banner`), a family (`verify`) or the AI usage sample's permission.
pub fn known_check(id: &str, checks: &[Box<dyn Check>]) -> bool {
    id == TRAFFIC_SAMPLE
        || checks
            .iter()
            .any(|c| c.id() == id || (c.id().contains('.') && c.id().split('.').next() == Some(id)))
}

fn db_counts(path: &Path) -> CveInfo {
    if !path.exists() {
        return CveInfo::default();
    }
    let Ok(store) = CveStore::open(path) else {
        return CveInfo::default();
    };
    let Counts { cves, kev, epss } = store.counts().unwrap_or(Counts {
        cves: 0,
        kev: 0,
        epss: 0,
    });
    let ts = |k: &str| {
        store
            .meta_get(k)
            .ok()
            .flatten()
            .and_then(|v| v.parse::<i64>().ok())
    };
    CveInfo {
        cves,
        kev,
        epss,
        nvd_ts: ts(nvd::META_NVD_TS),
        kev_ts: ts(nvd::META_KEV_TS),
        epss_ts: ts(epss::META_EPSS_TS),
    }
}

/// Fits an external posture in one frame: evidence is shortened first, then
/// each hostname list is cut to 50 (marked `truncated`), then resolved and
/// finally the lowest-severity findings are dropped.
fn fit_external(mut p: p::ExternalPosture) -> p::ExternalPosture {
    let fits = |p: &p::ExternalPosture| {
        encoded_len(&ServerMessage::ExternalPosture(p.clone())) <= FRAME_BUDGET
    };
    if fits(&p) {
        return p;
    }
    for f in &mut p.findings {
        if f.evidence.len() > EVIDENCE_SHORT {
            let mut cut = EVIDENCE_SHORT;
            while !f.evidence.is_char_boundary(cut) {
                cut -= 1;
            }
            f.evidence.truncate(cut);
        }
    }
    if fits(&p) {
        return p;
    }
    for h in &mut p.hostnames {
        if h.names.len() > HOSTNAMES_SHORT {
            h.names.truncate(HOSTNAMES_SHORT);
            h.truncated = true;
        }
    }
    let total = p.findings.len();
    if !fits(&p) {
        p.findings.retain(|f| f.state != "resolved");
    }
    while !fits(&p) && !p.findings.is_empty() {
        let keep = p.findings.len() * 7 / 8;
        p.findings.truncate(keep);
    }
    if p.findings.len() < total {
        tracing::warn!(engagement = %p.engagement_id, total, sent = p.findings.len(), "external posture too large for one frame; truncated");
    }
    p
}

/// Fits a findings list in one frame: evidence is shortened first, then the
/// lowest-severity findings (the list is sorted most severe first) are dropped.
/// A page (`total` set) is cut from its end the same way; the client advances by
/// the number of items it received, so nothing is lost and nothing is logged.
fn fit_findings(mut r: p::AssessFindings) -> p::AssessFindings {
    let fits =
        |r: &p::AssessFindings| encoded_len(&ServerMessage::Findings(r.clone())) <= FRAME_BUDGET;
    if fits(&r) {
        return r;
    }
    for f in &mut r.items {
        if f.evidence.len() > EVIDENCE_SHORT {
            let mut cut = EVIDENCE_SHORT;
            while !f.evidence.is_char_boundary(cut) {
                cut -= 1;
            }
            f.evidence.truncate(cut);
        }
    }
    let total = r.items.len();
    while !fits(&r) && !r.items.is_empty() {
        let keep = r.items.len() * 7 / 8;
        r.items.truncate(keep);
    }
    if r.items.len() < total && r.total.is_none() {
        tracing::warn!(engagement = %r.engagement_id, total, sent = r.items.len(), "findings too large for one frame; truncated");
    }
    r
}

impl Actor {
    async fn run(
        mut self,
        mut reqs: mpsc::Receiver<Req>,
        mut jobs: mpsc::UnboundedReceiver<JobMsg>,
    ) {
        self.counts = db_counts(&self.cve_path);
        loop {
            tokio::select! {
                biased;
                r = reqs.recv() => match r {
                    Some(Req::Call { conn, msg, reply }) => {
                        let m = self.call(conn, *msg).await;
                        let _ = reply.send(m);
                    }
                    Some(Req::Engagement { engagement_id, reply }) => {
                        let _ = reply.send(self.engs.get(&engagement_id).cloned());
                    }
                    Some(Req::ConnClosed { conn }) => self.connection_closed(conn),
                    Some(Req::Snapshot { id, reply }) => {
                        let _ = reply.send(self.snapshot(id));
                    }
                    Some(Req::ExternalSnapshot { id, reply }) => {
                        let _ = reply.send(self.external_snapshot(id));
                    }
                    Some(Req::Shutdown { reply }) => {
                        self.shutdown(&mut jobs).await;
                        let _ = reply.send(());
                        break;
                    }
                    None => {
                        self.shutdown(&mut jobs).await;
                        break;
                    }
                },
                Some(m) = jobs.recv() => self.on_job(m),
            }
        }
        tracing::info!("assess actor stopped");
    }

    /// Cancels the jobs and gives a running assessment a moment to save its partial result.
    async fn shutdown(&mut self, jobs: &mut mpsc::UnboundedReceiver<JobMsg>) {
        if let Some(r) = &self.run {
            r.cancel.cancel();
        }
        if let Some(u) = &self.upd {
            u.cancel.cancel();
        }
        if let Some(x) = &self.ext {
            x.cancel.cancel();
        }
        while self.busy() {
            match tokio::time::timeout(Duration::from_secs(2), jobs.recv()).await {
                Ok(Some(m)) => self.on_job(m),
                _ => break,
            }
        }
    }

    fn publish(&self, msg: &ServerMessage) {
        self.publish_on(Topic::Assess, msg);
    }

    fn publish_on(&self, topic: Topic, msg: &ServerMessage) {
        if self.hub.events.receiver_count() > 0 {
            let payload = serde_json::to_vec(msg).expect("server messages always serialize");
            let _ = self.hub.events.send(Event {
                topic,
                payload: payload.into(),
            });
        }
    }

    /// A device run, a CVE update or an external run holds the single job slot.
    fn busy(&self) -> bool {
        self.run.is_some() || self.upd.is_some() || self.ext.is_some()
    }

    /// The engagement's posture: its stored record plus the run in progress, if it is this one's.
    fn posture(&self, id: Option<u64>, eid: &str) -> ServerMessage {
        let progress = self
            .ext
            .as_ref()
            .filter(|x| x.engagement_id == eid)
            .map(|x| x.progress.as_str());
        ServerMessage::ExternalPosture(fit_external(convert::external_posture(
            id,
            eid,
            self.external.get(eid),
            progress,
            self.ext_cfg.crtsh,
            self.ext_cfg.internetdb,
        )))
    }

    fn external_snapshot(&self, id: Option<u64>) -> Vec<ServerMessage> {
        self.ext
            .as_ref()
            .map(|x| self.posture(id, &x.engagement_id))
            .into_iter()
            .collect()
    }

    fn run_status(&self, id: Option<u64>, state: &str) -> Option<ServerMessage> {
        self.run.as_ref().map(|r| {
            ServerMessage::AssessmentStatus(p::AssessmentStatus {
                id,
                engagement_id: r.engagement_id.clone(),
                state: state.into(),
                device_done: r.done,
                device_total: r.total,
                finding_count: r.findings,
            })
        })
    }

    /// The CVE database counts: a running update does not re-count on every request.
    fn cve_counts(&self) -> CveInfo {
        if self.upd.is_some() {
            self.counts
        } else {
            db_counts(&self.cve_path)
        }
    }

    fn cve_status(&self, id: Option<u64>) -> p::CveDbStatus {
        let c = self.cve_counts();
        p::CveDbStatus {
            id,
            cves: c.cves,
            kev: c.kev,
            epss: c.epss,
            nvd_last_ms: c.nvd_ts,
            kev_last_ms: c.kev_ts,
            epss_last_ms: c.epss_ts,
            epss_error: self.last_epss_error.clone(),
            updating: self.upd.is_some(),
            progress: self
                .upd
                .as_ref()
                .map(|u| u.progress.clone())
                .or_else(|| self.last_note.clone()),
            progress_done: self.upd.as_ref().and_then(|u| u.done),
            progress_total: self.upd.as_ref().and_then(|u| u.total),
            eta_secs: self.upd.as_ref().and_then(|u| u.eta_secs),
        }
    }

    fn snapshot(&self, id: Option<u64>) -> Vec<ServerMessage> {
        let mut v = vec![ServerMessage::CveDbStatus(self.cve_status(id))];
        v.extend(self.run_status(id, "running"));
        v
    }

    /// The error to reply with when the engagements cannot be written.
    fn save_engs(&self, id: Option<u64>) -> Option<ServerMessage> {
        self.engs.save(&self.engagements_path).err().map(|e| {
            tracing::error!(error = %e, "cannot save engagements");
            error(id, ErrorCode::Internal, "cannot save engagements")
        })
    }

    fn save_assessments(&self) {
        if let Err(e) = self.assessments.save(&self.assessments_path) {
            tracing::error!(error = %e, "cannot save assessments");
        }
    }

    fn engagements_reply(&self, id: Option<u64>) -> ServerMessage {
        let mut items: Vec<p::ProtoEngagement> =
            self.engs.list().iter().map(convert::engagement).collect();
        items.sort_by_key(|e| std::cmp::Reverse(e.created_ms));
        ServerMessage::Engagements(p::EngagementsReply { id, items })
    }

    fn refused(&self, id: Option<u64>) -> Option<ServerMessage> {
        self.allowed
            .as_ref()
            .err()
            .map(|why| error(id, ErrorCode::Unavailable, format!("{OFF}: {why}")))
    }

    // ---- requests ----

    /// Every assessment request is listed here: a new variant is a compile error, not a no-op.
    async fn call(&mut self, conn: u64, msg: ClientMessage) -> ServerMessage {
        let id = msg.id();
        match msg {
            ClientMessage::ListEngagements(_) => self.engagements_reply(id),
            ClientMessage::CreateEngagement(c) => {
                if let Some(e) = self.refused(id) {
                    return e;
                }
                self.create_engagement(id, c)
            }
            ClientMessage::UpdateEngagement(u) => {
                if let Some(e) = self.refused(id) {
                    return e;
                }
                self.update_engagement(id, u)
            }
            // Closing only ever removes authority, so it works even when runs are off.
            ClientMessage::CloseEngagement(r) => self.close_engagement(id, &r.engagement_id),
            ClientMessage::SetIntrusive(s) => {
                if let Some(e) = self.refused(id) {
                    return e;
                }
                self.set_intrusive(id, s)
            }
            ClientMessage::StartAssessment(s) => {
                if let Some(e) = self.refused(id) {
                    return e;
                }
                self.start_assessment(id, s).await
            }
            ClientMessage::CancelAssessment(_) => {
                // Cancelling a run that is not there is a harmless no-op.
                if let Some(r) = &self.run {
                    tracing::info!(engagement = %r.engagement_id, "assessment cancelled by client");
                    r.cancel.cancel();
                }
                ServerMessage::Ok(p::Simple { id })
            }
            ClientMessage::GetAssessFindings(r) => self.get_findings(id, &r),
            ClientMessage::AcknowledgeFinding(a) => self.acknowledge(id, &a),
            ClientMessage::UpdateCveDb(u) => {
                if let Some(e) = self.refused(id) {
                    return e;
                }
                self.update_cve(id, u.nvd_api_key)
            }
            ClientMessage::CancelCveUpdate(_) => {
                if let Some(u) = &self.upd {
                    tracing::info!("CVE update cancelled by client");
                    u.cancel.cancel();
                }
                ServerMessage::Ok(p::Simple { id })
            }
            ClientMessage::GetCveDbStatus(_) => ServerMessage::CveDbStatus(self.cve_status(id)),
            ClientMessage::GetReport(r) => self.get_report(id, &r.engagement_id).await,
            ClientMessage::StartExternal(s) => {
                if let Some(e) = self.refused(id) {
                    return e;
                }
                self.start_external(id, &s.engagement_id)
            }
            ClientMessage::CancelExternal(_) => {
                if let Some(x) = &self.ext {
                    tracing::info!(engagement = %x.engagement_id, "external run cancelled by client");
                    x.cancel.cancel();
                }
                ServerMessage::Ok(p::Simple { id })
            }
            ClientMessage::GetExternal(r) => self.get_external(id, &r.engagement_id),
            ClientMessage::GetNis2(r) => self.get_nis2(id, &r.engagement_id).await,
            ClientMessage::SetNis2Answer(s) => self.set_nis2_answer(id, *s).await,
            ClientMessage::GetNis2Report(r) => self.get_nis2_report(id, &r.engagement_id).await,
            m @ (ClientMessage::ImportBegin(_)
            | ClientMessage::ImportBatch(_)
            | ClientMessage::ImportFinish(_)
            | ClientMessage::ImportCommit(_)
            | ClientMessage::ImportCancel(_)
            | ClientMessage::RematchImports(_)
            | ClientMessage::RemoveImport(_)
            | ClientMessage::GetImports(_)) => self.import_call(conn, m),
            // The rest belong to other actors; the router never sends them here.
            ClientMessage::Hello(_)
            | ClientMessage::Subscribe(_)
            | ClientMessage::Unsubscribe(_)
            | ClientMessage::GetFlows(_)
            | ClientMessage::GetApps(_)
            | ClientMessage::GetDns(_)
            | ClientMessage::GetStatus(_)
            | ClientMessage::GetTools(_)
            | ClientMessage::Ping(_)
            | ClientMessage::GetFindings(_)
            | ClientMessage::AckFindings(_)
            | ClientMessage::DeleteFindings(_)
            | ClientMessage::GetRules(_)
            | ClientMessage::SaveRule(_)
            | ClientMessage::DeleteRule(_)
            | ClientMessage::GetNetworks(_)
            | ClientMessage::StartScan(_)
            | ClientMessage::CancelScan(_)
            | ClientMessage::GetDevices(_)
            | ClientMessage::GetDevice(_)
            | ClientMessage::ForgetDevice(_)
            | ClientMessage::RenameNetwork(_)
            | ClientMessage::SetResolver(_)
            | ClientMessage::GetResolver(_)
            | ClientMessage::GetTlsiStatus(_)
            | ClientMessage::CreateCa(_)
            | ClientMessage::RemoveCa(_)
            | ClientMessage::ExportCaCert(_)
            | ClientMessage::SetInspectedApps(_)
            | ClientMessage::SetBypassDomains(_)
            | ClientMessage::GetExchanges(_)
            | ClientMessage::RevealHeader(_)
            | ClientMessage::ClearExchanges(_)
            | ClientMessage::GetIntelStatus(_)
            | ClientMessage::UpdateIntel(_)
            | ClientMessage::CancelIntelUpdate(_)
            | ClientMessage::GetAiUsage(_)
            | ClientMessage::ListCaptureInterfaces(_)
            | ClientMessage::StartAiSample(_)
            | ClientMessage::StopAiSample(_)
            | ClientMessage::DeleteAiSample(_)
            | ClientMessage::SetAiApproved(_)
            | ClientMessage::GetAiUsageReport(_) => {
                error(id, ErrorCode::Internal, "not an assessment request")
            }
        }
    }

    fn bad_checks(&self, checks: &[String]) -> Option<String> {
        checks
            .iter()
            .find(|c| !known_check(c, &self.checks))
            .map(|c| format!("unknown check {c:?}"))
    }

    fn create_engagement(&mut self, id: Option<u64>, c: p::CreateEngagement) -> ServerMessage {
        let invalid = |m: String| error(id, ErrorCode::InvalidRequest, m);
        let scope = match parse_scope(&c.scope) {
            Ok(s) => s,
            Err(m) => return invalid(m),
        };
        let domains = match netsec_assess::engagement::parse_domains(&c.domains) {
            Ok(d) => d,
            Err(m) => return invalid(m),
        };
        let addresses = match netsec_assess::engagement::parse_public_addresses(&c.public_addresses)
        {
            Ok(a) => a,
            Err(m) => return invalid(m),
        };
        if scope.is_empty() && domains.is_empty() && addresses.is_empty() {
            return invalid(UNSCOPED.into());
        }
        if c.ends_ms <= c.starts_ms {
            return invalid("the window must end after it starts".into());
        }
        if let Some(m) = self.bad_checks(&c.intrusive) {
            return invalid(m);
        }
        let created = (self.seams.now)();
        let mut eid = format!("eng-{created}");
        let mut n = 1;
        while self.engs.get(&eid).is_some() {
            n += 1;
            eid = format!("eng-{created}-{n}");
        }
        let _ = self.engs.create(
            eid.clone(),
            c.client,
            scope,
            c.authorised_by,
            c.note,
            c.starts_ms,
            c.ends_ms,
            created,
        );
        if !c.intrusive.is_empty() {
            self.engs.set_intrusive(&eid, c.intrusive);
        }
        if !domains.is_empty() || !addresses.is_empty() {
            self.engs.set_external_scope(&eid, domains, addresses);
        }
        tracing::info!(engagement = %eid, "engagement created");
        if let Some(e) = self.save_engs(id) {
            return e;
        }
        self.engagements_reply(id)
    }

    fn update_engagement(&mut self, id: Option<u64>, u: p::UpdateEngagement) -> ServerMessage {
        let invalid = |m: String| error(id, ErrorCode::InvalidRequest, m);
        let Some(cur) = self.engs.get(&u.engagement_id) else {
            return error(id, ErrorCode::NotFound, "unknown engagement");
        };
        if cur.state != EngagementState::Active {
            return invalid("the engagement is closed".into());
        }
        if self
            .run
            .as_ref()
            .is_some_and(|r| r.engagement_id == u.engagement_id)
        {
            return error(id, ErrorCode::Busy, "cancel the running assessment first");
        }
        if self
            .ext
            .as_ref()
            .is_some_and(|x| x.engagement_id == u.engagement_id)
        {
            return error(id, ErrorCode::Busy, "cancel the running external run first");
        }
        let scope = match u.scope.as_deref().map(parse_scope).transpose() {
            Ok(s) => s,
            Err(m) => return invalid(m),
        };
        let domains = match u
            .domains
            .as_deref()
            .map(netsec_assess::engagement::parse_domains)
            .transpose()
        {
            Ok(d) => d,
            Err(m) => return invalid(m),
        };
        let addresses = match u
            .public_addresses
            .as_deref()
            .map(netsec_assess::engagement::parse_public_addresses)
            .transpose()
        {
            Ok(a) => a,
            Err(m) => return invalid(m),
        };
        let starts = u.starts_ms.unwrap_or(cur.starts_ms);
        let ends = u.ends_ms.unwrap_or(cur.ends_ms);
        if ends <= starts {
            return invalid("the window must end after it starts".into());
        }
        // The engagement as it would be: it must still name something, and a
        // change of what it authorises is recorded once it is saved.
        let mut next = cur.clone();
        if let Some(s) = &scope {
            next.scope.clone_from(s);
        }
        if let Some(d) = &domains {
            next.domains.clone_from(d);
        }
        if let Some(a) = &addresses {
            next.public_addresses.clone_from(a);
        }
        if next.is_unscoped() {
            return invalid(UNSCOPED.into());
        }
        let scope_entry = (next.scope != cur.scope
            || next.domains != cur.domains
            || next.public_addresses != cur.public_addresses)
            .then(|| AuditEntry {
                ts_ms: (self.seams.now)(),
                engagement_id: u.engagement_id.clone(),
                target: next.scope_text(),
                check_id: "engagement.scope".into(),
                intrusive: false,
                sent: "nothing".into(),
            });
        self.engs.update(&u.engagement_id, |e| {
            if let Some(c) = u.client {
                e.client = c;
            }
            if let Some(s) = scope {
                e.scope = s;
            }
            if let Some(d) = domains {
                e.domains = d;
            }
            if let Some(a) = addresses {
                e.public_addresses = a;
            }
            if let Some(a) = u.authorised_by {
                e.authorised_by = a;
            }
            if let Some(n) = u.note {
                e.authorisation_note = Some(n);
            }
            e.starts_ms = starts;
            e.ends_ms = ends;
        });
        tracing::info!(engagement = %u.engagement_id, "engagement updated");
        if let Some(e) = self.save_engs(id) {
            return e;
        }
        if let Some(entry) = scope_entry
            && let Err(e) = self.audit.append(&entry)
        {
            tracing::error!(error = %e, "scope saved, but cannot write the audit log");
            return error(
                id,
                ErrorCode::Internal,
                "the engagement was saved, but the scope change could not be written to the audit log",
            );
        }
        self.engagements_reply(id)
    }

    fn close_engagement(&mut self, id: Option<u64>, eid: &str) -> ServerMessage {
        if !self.engs.close(eid) {
            return error(id, ErrorCode::NotFound, "unknown engagement");
        }
        // A closed engagement authorises nothing: stop its run now.
        if let Some(r) = self.run.as_ref().filter(|r| r.engagement_id == eid) {
            r.cancel.cancel();
        }
        if let Some(x) = self.ext.as_ref().filter(|x| x.engagement_id == eid) {
            x.cancel.cancel();
        }
        self.drop_import_of(eid);
        tracing::info!(engagement = %eid, "engagement closed");
        if let Some(e) = self.save_engs(id) {
            return e;
        }
        self.engagements_reply(id)
    }

    fn set_intrusive(&mut self, id: Option<u64>, s: p::SetIntrusive) -> ServerMessage {
        if let Some(m) = self.bad_checks(&s.checks) {
            return error(id, ErrorCode::InvalidRequest, m);
        }
        match self.engs.get(&s.engagement_id) {
            None => return error(id, ErrorCode::NotFound, "unknown engagement"),
            Some(e) if e.state != EngagementState::Active => {
                return error(id, ErrorCode::InvalidRequest, "the engagement is closed");
            }
            Some(_) => {}
        }
        if self
            .run
            .as_ref()
            .is_some_and(|r| r.engagement_id == s.engagement_id)
        {
            return error(id, ErrorCode::Busy, "cancel the running assessment first");
        }
        self.engs.set_intrusive(&s.engagement_id, s.checks);
        tracing::info!(engagement = %s.engagement_id, "intrusive checks changed");
        if let Some(e) = self.save_engs(id) {
            return e;
        }
        self.engagements_reply(id)
    }

    /// Without `offset` and `limit`: the whole list, as before paging existed. With either:
    /// items `offset..offset + limit` (limit 200 when absent) and the full count in `total`.
    fn get_findings(&self, id: Option<u64>, g: &p::GetAssessFindings) -> ServerMessage {
        let eid = g.engagement_id.as_str();
        if self.engs.get(eid).is_none() {
            return error(id, ErrorCode::NotFound, "unknown engagement");
        }
        let all: &[netsec_assess::StoredFinding] = self
            .assessments
            .get(eid)
            .map(|a| a.findings.as_slice())
            .unwrap_or_default();
        let (items, total) = if g.offset.is_none() && g.limit.is_none() {
            (all.iter().map(convert::assess_finding).collect(), None)
        } else {
            let offset = usize::try_from(g.offset.unwrap_or(0)).unwrap_or(usize::MAX);
            let limit = g.limit.unwrap_or(PAGE_MAX).clamp(1, PAGE_MAX);
            let items = all
                .iter()
                .skip(offset)
                .take(usize::try_from(limit).unwrap_or(1))
                .map(convert::assess_finding)
                .collect();
            (items, Some(to_u32(all.len())))
        };
        ServerMessage::Findings(fit_findings(p::AssessFindings {
            id,
            engagement_id: eid.into(),
            items,
            total,
        }))
    }

    fn acknowledge(&mut self, id: Option<u64>, a: &p::AcknowledgeFinding) -> ServerMessage {
        let Some(mut asm) = self.assessments.get(&a.engagement_id).cloned() else {
            return error(id, ErrorCode::NotFound, "unknown finding");
        };
        let Some(f) = asm
            .findings
            .iter_mut()
            .find(|f| convert::assess_finding(f).key() == a.key)
        else {
            return error(id, ErrorCode::NotFound, "unknown finding");
        };
        if f.state == "open" {
            f.state = "acknowledged".into();
            self.assessments.upsert_run(asm);
            self.save_assessments();
        }
        ServerMessage::Ok(p::Simple { id })
    }

    // ---- CVE update ----

    fn update_cve(&mut self, id: Option<u64>, key: Option<String>) -> ServerMessage {
        if self.busy() {
            return error(id, ErrorCode::Busy, BUSY_DEVICE);
        }
        // The request's key wins over the configured one. It goes straight to the job.
        let nvd_key = key.or_else(|| self.nvd_key.clone());
        let cancel = CancellationToken::new();
        let args = UpdateArgs {
            path: self.cve_path.clone(),
            nvd_key,
            progress: {
                let tx = self.jobs_tx.clone();
                Arc::new(move |p| {
                    let _ = tx.send(JobMsg::Update(p));
                })
            },
            cancel: cancel.clone(),
        };
        let updater = Arc::clone(&self.seams.updater);
        let tx = self.jobs_tx.clone();
        let spawned = spawn_local_job("assess-cve-update", move || async move {
            let mut guard = CrashGuard {
                tx: tx.clone(),
                kind: JobKind::Update,
                armed: true,
            };
            let r = updater(args).await;
            guard.armed = false;
            let _ = tx.send(JobMsg::UpdateDone(r));
        });
        if let Err(e) = spawned {
            tracing::error!(error = %e, "cannot start the CVE update thread");
            return error(id, ErrorCode::Internal, "cannot start the update");
        }
        self.counts = db_counts(&self.cve_path);
        self.last_note = None;
        self.upd = Some(UpdateJob::new(cancel));
        tracing::info!("CVE update started");
        ServerMessage::CveDbStatus(self.cve_status(id))
    }

    // ---- report ----

    async fn inventory_scanned_ms(&self, eng: &Engagement, fallback: i64) -> i64 {
        if let Some(ms) = self.inventory_ms.get(&eng.id) {
            return *ms;
        }
        let ServerMessage::NetworksSnapshot(s) =
            (self.seams.devices)(ClientMessage::GetNetworks(p::Simple { id: None })).await
        else {
            return fallback;
        };
        s.networks
            .iter()
            .filter(|n| overlaps_scope(eng, &n.cidr))
            .filter_map(|n| n.last_scan.as_ref())
            .map(|l| l.finished_ms.unwrap_or(l.started_ms))
            .max()
            .unwrap_or(fallback)
    }

    async fn get_report(&self, id: Option<u64>, eid: &str) -> ServerMessage {
        let Some(eng) = self.engs.get(eid) else {
            return error(id, ErrorCode::NotFound, "unknown engagement");
        };
        let asm = self.assessments.get(eid);
        let ext = self.external.get(eid);
        let imports = self.imports.get(eid);
        let Some(started) = asm.map(|a| a.started_ms).or(ext.map(|r| r.started_ms)) else {
            return error(
                id,
                ErrorCode::NotFound,
                "no assessment or external run has been run for this engagement",
            );
        };
        let mut audit = match netsec_assess::audit::read_all(&self.audit.path) {
            Ok(a) => a,
            Err(e) => {
                tracing::error!(error = %e, "cannot read the audit log");
                return error(id, ErrorCode::Internal, "cannot read the audit log");
            }
        };
        audit.retain(|e| e.engagement_id == eid);
        // Without a device assessment there is no inventory to date: the external run's start.
        let scanned = match asm {
            Some(a) => self.inventory_scanned_ms(eng, a.started_ms).await,
            None => started,
        };
        let now = (self.seams.now)();
        let version = env!("CARGO_PKG_VERSION");
        let total = audit.len();
        loop {
            let mut html = render_report(eng, asm, ext, imports, &audit, version, scanned, now);
            let omitted = total - audit.len();
            if omitted > 0 {
                // The trimmed appendix says so: the audit trail never loses rows silently.
                let note = format!(
                    "<p class=\"muted\"><strong>{omitted} audit entries omitted to fit the size limit</strong> (the oldest are left out; the full log stays on the machine that ran the assessment).</p>"
                );
                match html.rfind("</table></section><footer") {
                    Some(at) => html.insert_str(at + "</table>".len(), &note),
                    None => html.push_str(&note),
                }
            }
            let msg = ServerMessage::Report(p::Report { id, html });
            if encoded_len(&msg) <= FRAME_BUDGET {
                return msg;
            }
            // Too big for one frame: the audit appendix is what grows, keep its newest half.
            if audit.is_empty() {
                tracing::warn!(engagement = %eid, "report too large for one frame");
                return error(
                    id,
                    ErrorCode::Unavailable,
                    "the report is too large to send in one message: acknowledge or resolve findings, or narrow the engagement's scope, and try again. If the findings come from an imported file, import it again with a higher minimum severity.",
                );
            }
            let keep = audit.len() / 2;
            audit.drain(..audit.len() - keep);
        }
    }

    // ---- assessment run ----

    /// The live network, from the interfaces and the gateway's ARP answer, never from the client.
    async fn live_network(&self, eng: &Engagement) -> Result<Live, (ErrorCode, String)> {
        let env = &self.seams.env;
        let attached = env.attached();
        if attached.is_empty() {
            return Err((
                ErrorCode::NetworkChanged,
                "this Mac is not connected to a Wi-Fi or Ethernet network".into(),
            ));
        }
        let Some(att) = attached.into_iter().find(|a| {
            eng.scope
                .iter()
                .any(|s| s.contains_net(&a.net) || a.net.contains_net(s))
        }) else {
            return Err((
                ErrorCode::OutOfScope,
                "this Mac is not attached to a network inside the engagement's scope".into(),
            ));
        };
        let unknown = || {
            (
                ErrorCode::NetworkChanged,
                "cannot identify this network (the default gateway did not answer)".to_string(),
            )
        };
        let gw = env
            .gateway(&att.iface)
            .filter(|g| att.net.contains(*g))
            .ok_or_else(unknown)?;
        let cancel = CancellationToken::new();
        let found = tokio::time::timeout(
            GATEWAY_ARP_TIMEOUT,
            env.discover(&att, vec![gw], &cancel, &|_, _| {}),
        )
        .await;
        let mac = match found {
            Ok(Ok(v)) => v.iter().find(|f| f.ip == gw).map(|f| f.mac),
            _ => None,
        }
        .ok_or_else(unknown)?;
        let ctx = NetworkContext {
            cidr: att.net,
            gateway_mac: mac_str(mac),
            our_ip: att.addr,
        };
        Ok(Live {
            att,
            gw_ip: gw,
            ctx,
        })
    }

    async fn start_assessment(&mut self, id: Option<u64>, s: p::StartAssessment) -> ServerMessage {
        if self.busy() {
            return error(id, ErrorCode::Busy, BUSY_DEVICE);
        }
        // An empty CVE database would give a false-clean report: refuse before anything runs.
        if db_counts(&self.cve_path).cves == 0 {
            return error(
                id,
                ErrorCode::Unavailable,
                "Update the CVE database before running an assessment.",
            );
        }
        let Some(eng) = self.engs.get(&s.engagement_id).cloned() else {
            return error(id, ErrorCode::NotFound, "unknown engagement");
        };
        let now = (self.seams.now)();
        if let Some(why) = not_open(&eng, now) {
            return error(id, ErrorCode::NotAuthorised, why);
        }
        if eng.scope.is_empty() {
            return error(
                id,
                ErrorCode::OutOfScope,
                "this engagement has no private ranges; only external checks can run for it",
            );
        }
        // Explicitly requested devices must be inside the scope.
        let mut wanted: Vec<Ipv4Addr> = Vec::new();
        for d in &s.devices {
            let Ok(ip) = d.parse::<Ipv4Addr>() else {
                return error(
                    id,
                    ErrorCode::InvalidRequest,
                    "devices must be IPv4 addresses",
                );
            };
            if !eng.scope.iter().any(|n| n.contains(ip)) {
                return error(
                    id,
                    ErrorCode::OutOfScope,
                    format!("{ip} is outside the engagement's scope"),
                );
            }
            wanted.push(ip);
        }
        let live = match self.live_network(&eng).await {
            Ok(l) => l,
            Err((code, m)) => return error(id, code, m),
        };
        let key = network_key(
            live.att.net,
            parse_mac(&live.ctx.gateway_mac),
            &live.att.iface,
        );
        let no_inv = |m: &str| error(id, ErrorCode::NoInventory, m.to_string());
        let ServerMessage::NetworksSnapshot(nets) =
            (self.seams.devices)(ClientMessage::GetNetworks(p::Simple { id: None })).await
        else {
            return error(id, ErrorCode::Internal, "cannot read the device inventory");
        };
        let Some(net) = nets.networks.iter().find(|n| n.key == key) else {
            return no_inv("there is no device inventory for this network: scan it first");
        };
        let Some(last) = net.last_scan.as_ref().filter(|_| net.devices > 0) else {
            return no_inv("there is no device inventory for this network: scan it first");
        };
        let scanned = last.finished_ms.unwrap_or(last.started_ms);
        if now - scanned > STALE_MS {
            tracing::warn!(
                engagement = %eng.id,
                age_hours = (now - scanned) / 3_600_000,
                "device inventory is older than 24 h; assessing it anyway"
            );
        }
        let ServerMessage::DevicesSnapshot(snap) =
            (self.seams.devices)(ClientMessage::GetDevices(p::GetDevices {
                id: None,
                network: key.clone(),
            }))
            .await
        else {
            return error(id, ErrorCode::Internal, "cannot read the device inventory");
        };
        let mut picked = Vec::new();
        if wanted.is_empty() {
            // Every device that answered in the last scan, except this Mac.
            picked.extend(snap.devices.iter().filter(|d| d.online && !d.is_self));
        } else {
            for ip in &wanted {
                match snap.devices.iter().find(|d| d.ip == ip.to_string()) {
                    Some(d) => picked.push(d),
                    None => {
                        return error(
                            id,
                            ErrorCode::NotFound,
                            format!("{ip} is not in the device inventory"),
                        );
                    }
                }
            }
        }
        let mut devices = Vec::new();
        for d in picked {
            let r = (self.seams.devices)(ClientMessage::GetDevice(p::DeviceRef {
                id: None,
                network: key.clone(),
                mac: d.mac.clone(),
            }))
            .await;
            match r {
                ServerMessage::Device(r) => devices.push(r.device),
                _ => tracing::warn!(device = %d.ip, "device detail unavailable; skipped"),
            }
        }
        if devices.is_empty() {
            return no_inv("the inventory has no devices to assess: scan the network first");
        }
        let total = to_u32(devices.len());
        let cancel = CancellationToken::new();
        let input = RunInput {
            eng: eng.clone(),
            devices,
            live,
            inv_key: key.clone(),
            existing: self.assessments.get(&eng.id).cloned(),
            cve_path: self.cve_path.clone(),
            nuclei_max_requests: self.nuclei_max_requests,
            audit: self.audit.clone(),
            env: Arc::clone(&self.seams.env),
            connector: Arc::clone(&self.seams.connector),
            now: Arc::clone(&self.seams.now),
            net_poll: self.seams.net_poll,
            cancel: cancel.clone(),
            tx: self.jobs_tx.clone(),
        };
        let input_key = key;
        let tx = self.jobs_tx.clone();
        let spawned = spawn_local_job("assess-run", move || async move {
            let mut guard = CrashGuard {
                tx: tx.clone(),
                kind: JobKind::Run,
                armed: true,
            };
            let out = run_job(input).await;
            guard.armed = false;
            let _ = tx.send(JobMsg::RunDone(out));
        });
        if let Err(e) = spawned {
            tracing::error!(error = %e, "cannot start the assessment thread");
            return error(id, ErrorCode::Internal, "cannot start the assessment");
        }
        self.inventory_ms.insert(eng.id.clone(), scanned);
        // The network now belongs to the engagement's evidence (NIS2), also if the run is
        // cancelled or fails. A first run's record gets it from the run itself.
        if let Some(a) = self.assessments.get_mut(&eng.id) {
            let before = a.network_keys.len();
            a.link_network(&input_key);
            if a.network_keys.len() != before {
                self.save_assessments();
            }
        }
        self.run = Some(RunJob {
            engagement_id: eng.id.clone(),
            cancel,
            done: 0,
            total,
            findings: 0,
        });
        tracing::info!(engagement = %eng.id, devices = total, "assessment started");
        if let Some(m) = self.run_status(None, "running") {
            self.publish(&m);
        }
        self.run_status(id, "running")
            .unwrap_or_else(|| error(id, ErrorCode::Internal, "no run"))
    }

    // ---- external run ----

    fn get_external(&self, id: Option<u64>, eid: &str) -> ServerMessage {
        if self.engs.get(eid).is_none() {
            return error(id, ErrorCode::NotFound, "unknown engagement");
        }
        if let Some(m) = &self.ext_damaged {
            return error(id, ErrorCode::Unavailable, m.clone());
        }
        self.posture(id, eid)
    }

    /// The gate at the start of a run; each target is gated again inside the run.
    fn start_external(&mut self, id: Option<u64>, eid: &str) -> ServerMessage {
        if !self.ext_cfg.enabled {
            return error(
                id,
                ErrorCode::Unavailable,
                "external checks are off (external.enabled = false)",
            );
        }
        if let Some(m) = &self.ext_damaged {
            return error(id, ErrorCode::Unavailable, m.clone());
        }
        if self.busy() {
            return error(id, ErrorCode::Busy, BUSY_ANY);
        }
        let Some(eng) = self.engs.get(eid).cloned() else {
            return error(id, ErrorCode::NotFound, "unknown engagement");
        };
        if let Some(why) = not_open(&eng, (self.seams.now)()) {
            return error(id, ErrorCode::NotAuthorised, why);
        }
        if eng.domains.is_empty() && eng.public_addresses.is_empty() {
            return error(
                id,
                ErrorCode::NotAuthorised,
                "this engagement lists no domains or public addresses",
            );
        }
        let cancel = CancellationToken::new();
        let input = ExtInput {
            eng: eng.clone(),
            settings: self.ext_settings.clone(),
            configured: self.ext_cfg.resolver_ips(),
            existing: self.external.get(eid).cloned(),
            cve_path: self.cve_path.clone(),
            audit: self.audit.clone(),
            make_fetch: Arc::clone(&self.seams.make_fetch),
            system_resolvers: Arc::clone(&self.seams.system_resolvers),
            make_resolver: Arc::clone(&self.seams.make_resolver),
            now: Arc::clone(&self.seams.now),
            cancel: cancel.clone(),
            tx: self.jobs_tx.clone(),
        };
        let tx = self.jobs_tx.clone();
        let spawned = spawn_local_job("assess-external", move || async move {
            let mut guard = CrashGuard {
                tx: tx.clone(),
                kind: JobKind::External,
                armed: true,
            };
            let rec = external_job(input).await;
            guard.armed = false;
            let _ = tx.send(JobMsg::ExternalDone(Ok(rec)));
        });
        if let Err(e) = spawned {
            tracing::error!(error = %e, "cannot start the external run thread");
            return error(id, ErrorCode::Internal, "cannot start the external run");
        }
        self.ext = Some(ExtJob {
            engagement_id: eng.id.clone(),
            cancel,
            progress: "starting".into(),
        });
        tracing::info!(engagement = %eng.id, "external run started");
        self.publish_on(Topic::External, &self.posture(None, &eng.id));
        self.posture(id, &eng.id)
    }

    fn on_external_done(&mut self, r: Result<ExternalRecord, String>) {
        let Some(job) = self.ext.take() else { return };
        match r {
            Ok(rec) => {
                self.external.upsert(rec);
                // A damaged file is never overwritten (no run starts then anyway).
                if self.ext_damaged.is_none()
                    && let Err(e) = self.external.save(&self.external_path)
                {
                    tracing::error!(error = %e, "cannot save external.json");
                }
                self.publish_on(Topic::External, &self.posture(None, &job.engagement_id));
            }
            Err(m) => {
                tracing::error!(engagement = %job.engagement_id, error = %m, "external run failed");
                self.publish_on(Topic::External, &self.posture(None, &job.engagement_id));
                self.publish_on(Topic::External, &error(None, ErrorCode::Internal, m));
            }
        }
    }

    // ---- job messages ----

    fn on_job(&mut self, m: JobMsg) {
        match m {
            JobMsg::Run(RunProgress::Device { done, total }) => {
                if let Some(r) = &mut self.run {
                    r.done = to_u32(done);
                    r.total = to_u32(total);
                }
                if let Some(m) = self.run_status(None, "running") {
                    self.publish(&m);
                }
            }
            JobMsg::Run(RunProgress::Finding(_)) => {
                if let Some(r) = &mut self.run {
                    r.findings += 1;
                }
                if let Some(m) = self.run_status(None, "running") {
                    self.publish(&m);
                }
            }
            JobMsg::RunDone(out) => self.on_run_done(out),
            JobMsg::Crashed(JobKind::Run) => {
                tracing::error!("assessment thread ended unexpectedly");
                self.on_run_done(RunOutcome {
                    result: Err("the assessment stopped unexpectedly".into()),
                    network_changed: false,
                });
            }
            JobMsg::Crashed(JobKind::Update) => {
                self.on_update_done(Err(AssessError::Parse(
                    "update stopped unexpectedly".into(),
                )));
            }
            JobMsg::Crashed(JobKind::External) => {
                tracing::error!("external run thread ended unexpectedly");
                self.on_external_done(Err("the external run stopped unexpectedly".into()));
            }
            JobMsg::External(progress) => {
                let Some(x) = &mut self.ext else { return };
                x.progress = progress;
                let eid = x.engagement_id.clone();
                self.publish_on(Topic::External, &self.posture(None, &eid));
            }
            JobMsg::ExternalDone(r) => self.on_external_done(r),
            JobMsg::Update(p) => {
                if let Some(u) = &mut self.upd {
                    match p {
                        UpdateProgress::NvdPage { done, total } => {
                            u.on_page(done, total, Instant::now());
                        }
                        UpdateProgress::Kev => {
                            u.progress = "KEV".into();
                            u.eta_secs = None;
                        }
                        UpdateProgress::Epss => {
                            u.progress = "EPSS".into();
                            u.eta_secs = None;
                        }
                        UpdateProgress::Done => {
                            u.progress = "finishing".into();
                            u.eta_secs = None;
                        }
                    }
                }
                self.publish(&ServerMessage::CveDbStatus(self.cve_status(None)));
            }
            JobMsg::UpdateDone(r) => self.on_update_done(r),
        }
    }

    fn on_run_done(&mut self, out: RunOutcome) {
        let Some(job) = self.run.take() else { return };
        if out.network_changed {
            self.publish(&error(
                None,
                ErrorCode::NetworkChanged,
                "the Mac left the network the assessment started on; the run was stopped",
            ));
        }
        let (state, count) = match out.result {
            Ok(a) => {
                let state = a.state.clone();
                let count = a.findings.iter().filter(|f| f.state != "resolved").count();
                self.assessments.upsert_run(a);
                self.save_assessments();
                (state, to_u32(count))
            }
            Err(m) => {
                tracing::error!(engagement = %job.engagement_id, error = %m, "assessment failed");
                self.publish(&error(None, ErrorCode::Internal, m));
                ("cancelled".to_string(), job.findings)
            }
        };
        self.publish(&ServerMessage::AssessmentStatus(p::AssessmentStatus {
            id: None,
            engagement_id: job.engagement_id,
            state,
            device_done: job.done,
            device_total: job.total,
            finding_count: count,
        }));
    }

    fn on_update_done(&mut self, r: Result<UpdateSummary, AssessError>) {
        self.upd = None;
        self.last_epss_error = match &r {
            Ok(s) => s.epss_error.clone(),
            Err(_) => None,
        };
        self.last_note = match r {
            Ok(s) => {
                tracing::info!(
                    added = s.added,
                    updated = s.updated,
                    kev = s.kev,
                    "CVE update finished"
                );
                // The EPSS error text carries no NVD key: EPSS is fetched without it, and
                // HTTP errors are logged without their URL.
                if let Some(e) = &s.epss_error {
                    tracing::warn!(error = %e, "EPSS step of the CVE update failed, old scores kept");
                }
                None
            }
            Err(AssessError::Cancelled) => Some("update cancelled".into()),
            Err(e) => {
                tracing::warn!(error = %e, "CVE update failed");
                Some(format!("update failed: {e}"))
            }
        };
        self.publish(&ServerMessage::CveDbStatus(self.cve_status(None)));
    }
}

/// `aa:bb:cc:dd:ee:ff` back to bytes (the live gateway MAC is formatted by `mac_str`).
fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let mut out = [0u8; 6];
    let mut parts = s.split(':');
    for b in &mut out {
        *b = u8::from_str_radix(parts.next()?, 16).ok()?;
    }
    parts.next().is_none().then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use netsec_assess::cvedb::{CpeRange, CveRow};
    use netsec_assess::external::dns::{DnsUsage, Lookup, LookupError};
    use netsec_proto::v1::{PortDetail, PortHttp, Severity};
    use netsec_scan::arp::Found;
    use netsec_scan::error::ScanError;
    use netsec_scan::target::IfaceKind;
    use std::sync::atomic::AtomicUsize;
    use tokio::sync::{Semaphore, broadcast};
    use tokio::time::timeout;

    pub(super) const NOW: i64 = 1_800_000_000_000;
    pub(super) const NET: &str = "192.168.77.0/24";
    const GW_MAC: [u8; 6] = [0xa4, 0x91, 0xb1, 0x0c, 0x22, 0x01];
    const KEY: &str = "192.168.77.0/24@a4:91:b1:0c:22:01";
    pub(super) const IN_SCOPE: &str = "192.168.77.5";
    const OUT_OF_SCOPE: &str = "192.168.77.50";
    const SECRET: &str = "NVD-KEY-DO-NOT-LEAK";

    #[test]
    fn eta_from_rate_after_first_page() {
        assert_eq!(eta_secs(Duration::ZERO, 2000, 8000), None);
        assert_eq!(eta_secs(Duration::from_secs(6), 0, 8000), None);
        // 2000 records per 6 s, 8000 left -> 24 s
        assert_eq!(eta_secs(Duration::from_secs(6), 2000, 8000), Some(24));
        assert_eq!(eta_secs(Duration::from_secs(6), 2000, 0), Some(0));

        let t0 = Instant::now();
        let mut u = UpdateJob::new(CancellationToken::new());
        u.on_page(2000, 10_000, t0);
        // One page tells nothing about the rate yet.
        assert_eq!(
            (u.done, u.total, u.eta_secs),
            (Some(2000), Some(10_000), None)
        );
        u.on_page(4000, 10_000, t0 + Duration::from_secs(6));
        assert_eq!(u.eta_secs, Some(18));
        assert_eq!(u.progress, "NVD 4000/10000");
    }

    pub(super) struct FakeEnv {
        attached: bool,
        /// The default gateway changed.
        moved: AtomicBool,
        /// The gateway answers with another MAC.
        mac_moved: AtomicBool,
    }

    impl FakeEnv {
        pub(super) fn new() -> Arc<Self> {
            Arc::new(Self {
                attached: true,
                moved: AtomicBool::new(false),
                mac_moved: AtomicBool::new(false),
            })
        }
    }

    impl Env for FakeEnv {
        fn attached(&self) -> Vec<Attached> {
            if !self.attached {
                return Vec::new();
            }
            vec![Attached {
                iface: "en0".into(),
                kind: IfaceKind::WiFi,
                addr: Ipv4Addr::new(192, 168, 77, 20),
                net: NET.parse().unwrap(),
            }]
        }

        fn discover<'a>(
            &'a self,
            _att: &'a Attached,
            targets: Vec<Ipv4Addr>,
            _cancel: &'a CancellationToken,
            _progress: &'a (dyn Fn(usize, usize) + Send + Sync),
        ) -> BoxFuture<'a, Result<Vec<Found>, ScanError>> {
            Box::pin(async move {
                Ok(targets
                    .into_iter()
                    .map(|ip| Found {
                        ip,
                        mac: if self.mac_moved.load(Ordering::SeqCst) {
                            [2, 0, 0, 0, 0, 9]
                        } else {
                            GW_MAC
                        },
                        rtt_ms: 1,
                    })
                    .collect())
            })
        }

        fn gateway(&self, _iface: &str) -> Option<Ipv4Addr> {
            Some(if self.moved.load(Ordering::SeqCst) {
                Ipv4Addr::new(192, 168, 77, 2)
            } else {
                Ipv4Addr::new(192, 168, 77, 1)
            })
        }
    }

    /// Records every probe; optionally waits for a permit before answering.
    struct FakeConnector {
        calls: Mutex<Vec<String>>,
        hold: Option<Arc<Semaphore>>,
    }

    impl FakeConnector {
        fn new(hold: Option<Arc<Semaphore>>) -> Arc<Self> {
            Arc::new(Self {
                calls: Mutex::new(Vec::new()),
                hold,
            })
        }

        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl Connector for FakeConnector {
        fn get<'a>(&'a self, ip: IpAddr, port: u16, path: &'a str) -> BoxFuture<'a, Vec<u8>> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("get {ip} {port} {path}"));
            Box::pin(async move {
                if let Some(h) = &self.hold {
                    let _ = h.acquire().await.map(|p| p.forget());
                }
                b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.49 (Unix)\r\n\r\nhi".to_vec()
            })
        }

        fn get_tls<'a>(&'a self, ip: IpAddr, port: u16, path: &'a str) -> BoxFuture<'a, Vec<u8>> {
            self.get(ip, port, path)
        }

        fn banner<'a>(&'a self, ip: IpAddr, port: u16) -> BoxFuture<'a, Vec<u8>> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("banner {ip} {port}"));
            Box::pin(async { Vec::new() })
        }
    }

    fn summary(ip: &str, mac: &str) -> p::DeviceSummary {
        serde_json::from_value(serde_json::json!({
            "mac": mac, "ip": ip, "open_ports": [80], "online": true,
            "first_seen_ms": 1, "last_seen_ms": 2
        }))
        .unwrap()
    }

    fn detail(ip: &str, mac: &str) -> DeviceDetail {
        DeviceDetail {
            summary: summary(ip, mac),
            names: serde_json::from_value(serde_json::json!({})).unwrap(),
            os_evidence: vec![],
            ports: vec![PortDetail {
                port: 80,
                service: "http".into(),
                version: Some("Apache httpd 2.4.49".into()),
                banner: None,
                http: Some(PortHttp {
                    status: 200,
                    server: Some("Apache/2.4.49 (Unix)".into()),
                    title: None,
                    auth_scheme: None,
                    location: None,
                    password_form: false,
                }),
                tls: None,
                smb: None,
                rdp: None,
                redis: None,
            }],
            risks: vec![],
            answers_all_ports: false,
            fingerprints: vec![],
        }
    }

    /// What the Devices actor would answer.
    pub(super) struct Inventory {
        devices: Vec<(String, String)>,
        /// `None`: the network was never scanned.
        scanned_ms: Option<i64>,
        key: String,
    }

    fn device_source(inv: Inventory) -> DeviceSource {
        Arc::new(move |m| {
            let devices = inv.devices.clone();
            let (scanned, key) = (inv.scanned_ms, inv.key.clone());
            Box::pin(async move {
                match m {
                    ClientMessage::GetNetworks(_) => {
                        ServerMessage::NetworksSnapshot(p::NetworksSnapshot {
                            id: None,
                            networks: vec![p::ScanNetwork {
                                key,
                                name: "Wi-Fi".into(),
                                iface: "en0".into(),
                                kind: "wifi".into(),
                                cidr: NET.into(),
                                address: "192.168.77.20".into(),
                                hosts: 254,
                                attached: true,
                                devices: u32::try_from(devices.len()).unwrap(),
                                open_risks: 0,
                                last_scan: scanned.map(|ms| p::ScanSummary {
                                    scan_id: 1,
                                    target: NET.into(),
                                    profile: "quick".into(),
                                    started_ms: ms - 1000,
                                    finished_ms: Some(ms),
                                    status: "completed".into(),
                                    message: None,
                                    hosts_up: 2,
                                    open_ports: 2,
                                }),
                            }],
                            active_scan: None,
                        })
                    }
                    ClientMessage::GetDevices(g) => {
                        ServerMessage::DevicesSnapshot(p::DevicesSnapshot {
                            id: None,
                            network: g.network,
                            devices: devices.iter().map(|(ip, mac)| summary(ip, mac)).collect(),
                        })
                    }
                    ClientMessage::GetDevice(d) => {
                        match devices.iter().find(|(_, mac)| *mac == d.mac) {
                            Some((ip, mac)) => ServerMessage::Device(p::DeviceReply {
                                id: None,
                                network: d.network,
                                device: detail(ip, mac),
                            }),
                            None => error(None, ErrorCode::NotFound, "unknown device"),
                        }
                    }
                    _ => error(None, ErrorCode::Internal, "unexpected"),
                }
            })
        })
    }

    pub(super) fn two_devices() -> Inventory {
        Inventory {
            devices: vec![
                (IN_SCOPE.into(), "aa:aa:aa:aa:aa:05".into()),
                (OUT_OF_SCOPE.into(), "aa:aa:aa:aa:aa:32".into()),
            ],
            scanned_ms: Some(NOW - 60_000),
            key: KEY.into(),
        }
    }

    /// Answers every TXT and MX lookup with NXDOMAIN; records names; optionally
    /// waits for a permit first.
    struct FakeResolver {
        asked: Mutex<Vec<String>>,
        hold: Option<Arc<Semaphore>>,
    }

    impl FakeResolver {
        fn asked(&self) -> Vec<String> {
            self.asked.lock().unwrap().clone()
        }

        fn answer<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Lookup, LookupError>> {
            self.asked.lock().unwrap().push(name.to_string());
            Box::pin(async move {
                if let Some(h) = &self.hold {
                    let _ = h.acquire().await.map(|p| p.forget());
                }
                Ok(Lookup::NxDomain)
            })
        }
    }

    impl Resolver for FakeResolver {
        fn txt<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Lookup, LookupError>> {
            self.answer(name)
        }

        fn mx<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Lookup, LookupError>> {
            self.answer(name)
        }

        fn take_usage(&self) -> DnsUsage {
            DnsUsage::default()
        }

        fn has_servers(&self) -> bool {
            true
        }
    }

    /// Records every URL; answers an empty JSON list.
    #[derive(Default)]
    struct FakeFetch {
        asked: Mutex<Vec<String>>,
    }

    impl Fetch for FakeFetch {
        fn get<'a>(
            &'a self,
            url: &'a str,
            _max: usize,
        ) -> BoxFuture<'a, Result<Capped, FetchError>> {
            self.asked.lock().unwrap().push(url.to_string());
            Box::pin(async {
                Ok(Capped {
                    body: b"[]".to_vec(),
                    cut: false,
                })
            })
        }
    }

    pub(super) struct Rig {
        pub(super) handle: AssessHandle,
        task: JoinHandle<()>,
        pub(super) events: broadcast::Receiver<Event>,
        pub(super) dir: tempfile::TempDir,
        conn: Arc<FakeConnector>,
        env: Arc<FakeEnv>,
        key_seen: Arc<Mutex<Option<String>>>,
        updates: Arc<AtomicUsize>,
        resolver: Arc<FakeResolver>,
        fetch: Arc<FakeFetch>,
        /// How many HTTPS clients were built (one per external run).
        fetch_builds: Arc<AtomicUsize>,
        /// The servers each external run's resolver was built with.
        servers: Arc<Mutex<Vec<Vec<SocketAddr>>>>,
    }

    impl Rig {
        pub(super) fn path(&self, f: &str) -> PathBuf {
            self.dir.path().join(f)
        }
    }

    fn seed_cve_db(path: &Path) {
        let mut s = CveStore::open(path).unwrap();
        s.upsert(
            &[CveRow {
                id: "CVE-2021-41773".into(),
                published_ms: 1,
                modified_ms: 2,
                cvss: Some(7.5),
                severity: Severity::High,
                summary: "path traversal".into(),
                kev: true,
                kev_added_ms: None,
                epss: None,
                epss_percentile: None,
            }],
            &[CpeRange {
                cve_id: "CVE-2021-41773".into(),
                vendor: "apache".into(),
                product: "http_server".into(),
                version_start: Some("2.4.49".into()),
                version_end: Some("2.4.49".into()),
                start_incl: true,
                end_incl: true,
            }],
        )
        .unwrap();
    }

    pub(super) fn rig_with(
        allowed: Result<(), String>,
        inv: Inventory,
        env: Arc<FakeEnv>,
        hold: Option<Arc<Semaphore>>,
        nvd_key: &str,
    ) -> Rig {
        rig_ext(allowed, inv, env, hold, nvd_key, |_| {}, None)
    }

    fn rig_ext(
        allowed: Result<(), String>,
        inv: Inventory,
        env: Arc<FakeEnv>,
        hold: Option<Arc<Semaphore>>,
        nvd_key: &str,
        tweak: impl FnOnce(&mut ExternalConfig),
        dns_hold: Option<Arc<Semaphore>>,
    ) -> Rig {
        rig_full(
            allowed,
            inv,
            env,
            hold,
            nvd_key,
            tweak,
            dns_hold,
            |_, _, _| {},
        )
    }

    /// Like `rig_ext`; `files` may change the assess and import configuration (and the
    /// directory) before the actor starts.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn rig_full(
        allowed: Result<(), String>,
        inv: Inventory,
        env: Arc<FakeEnv>,
        hold: Option<Arc<Semaphore>>,
        nvd_key: &str,
        tweak: impl FnOnce(&mut ExternalConfig),
        dns_hold: Option<Arc<Semaphore>>,
        files: impl FnOnce(&Path, &mut AssessConfig, &mut ImportConfig),
    ) -> Rig {
        rig_core(
            allowed,
            inv,
            env,
            hold,
            nvd_key,
            tweak,
            dns_hold,
            files,
            None,
            |_, _| {},
        )
    }

    /// The default rig with an optional device source in place of `two_devices()`, and the
    /// NIS2 configuration (and directory) open to change before the actor starts.
    pub(super) fn rig_nis2(
        devices: Option<DeviceSource>,
        nis2: impl FnOnce(&Path, &mut Nis2Config),
    ) -> Rig {
        rig_core(
            Ok(()),
            two_devices(),
            FakeEnv::new(),
            None,
            "",
            |_| {},
            None,
            |_, _, _| {},
            devices,
            nis2,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn rig_core(
        allowed: Result<(), String>,
        inv: Inventory,
        env: Arc<FakeEnv>,
        hold: Option<Arc<Semaphore>>,
        nvd_key: &str,
        tweak: impl FnOnce(&mut ExternalConfig),
        dns_hold: Option<Arc<Semaphore>>,
        files: impl FnOnce(&Path, &mut AssessConfig, &mut ImportConfig),
        devices: Option<DeviceSource>,
        nis2: impl FnOnce(&Path, &mut Nis2Config),
    ) -> Rig {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        seed_cve_db(&d.join("cve.db"));
        let cfg = AssessConfig {
            engagements_path: d.join("engagements.json"),
            assessments_path: d.join("assessments.json"),
            cve_db_path: d.join("cve.db"),
            audit_path: d.join("audit.log"),
            nvd_api_key: nvd_key.into(),
            ..AssessConfig::default()
        };
        let (events_tx, events) = broadcast::channel(256);
        let (req, _hub_rx) = mpsc::channel(8);
        let hub = HubHandle {
            req,
            events: events_tx,
            scan_enabled: false,
            fingerprint_enabled: false,
        };
        let conn = FakeConnector::new(hold);
        let key_seen = Arc::new(Mutex::new(None));
        let updates = Arc::new(AtomicUsize::new(0));
        let updater: Updater = {
            let (seen, n) = (Arc::clone(&key_seen), Arc::clone(&updates));
            Arc::new(move |a: UpdateArgs| {
                let (seen, n) = (Arc::clone(&seen), Arc::clone(&n));
                Box::pin(async move {
                    *seen.lock().unwrap() = a.nvd_key.clone();
                    let call = n.fetch_add(1, Ordering::SeqCst);
                    (a.progress)(UpdateProgress::NvdPage { done: 1, total: 2 });
                    (a.progress)(UpdateProgress::Epss);
                    let mut s = CveStore::open(&a.path)?;
                    s.meta_set(nvd::META_NVD_TS, "123")?;
                    // The first update's EPSS step fails, later ones succeed.
                    let first = call == 0;
                    Ok(UpdateSummary {
                        added: 1,
                        updated: 0,
                        kev: 0,
                        nvd_ts_ms: 123,
                        kev_ts_ms: 124,
                        epss: (!first).then_some(3),
                        epss_ts_ms: (!first).then_some(125),
                        epss_error: first.then(|| "x".to_string()),
                    })
                })
            })
        };
        let mut ext = ExternalConfig {
            path: d.join("external.json"),
            ..ExternalConfig::default()
        };
        tweak(&mut ext);
        let mut cfg = cfg;
        let mut imp = ImportConfig {
            enabled: true,
            path: d.join("imports.json"),
        };
        files(d, &mut cfg, &mut imp);
        let mut nis2_cfg = Nis2Config {
            enabled: true,
            path: d.join("nis2.json"),
        };
        nis2(d, &mut nis2_cfg);
        let resolver = Arc::new(FakeResolver {
            asked: Mutex::new(Vec::new()),
            hold: dns_hold,
        });
        let fetch = Arc::new(FakeFetch::default());
        let fetch_builds = Arc::new(AtomicUsize::new(0));
        let servers = Arc::new(Mutex::new(Vec::new()));
        let make_resolver: MakeResolver = {
            let (resolver, servers) = (Arc::clone(&resolver), Arc::clone(&servers));
            Arc::new(move |s| {
                servers.lock().unwrap().push(s);
                let r: Arc<dyn Resolver> = resolver.clone();
                r
            })
        };
        let seams = Seams {
            env: env.clone(),
            devices: devices.unwrap_or_else(|| device_source(inv)),
            connector: conn.clone(),
            now: Arc::new(|| NOW),
            updater,
            net_poll: Duration::from_millis(20),
            make_fetch: {
                let (f, n) = (Arc::clone(&fetch), Arc::clone(&fetch_builds));
                Arc::new(move || {
                    n.fetch_add(1, Ordering::SeqCst);
                    let f: Arc<dyn Fetch> = f.clone();
                    f
                })
            },
            system_resolvers: Arc::new(|| {
                Ok(vec![
                    "192.0.2.53:53".parse().unwrap(),
                    "127.0.0.1:53".parse().unwrap(),
                ])
            }),
            make_resolver,
        };
        let (handle, task) = start_with(&cfg, &ext, &imp, &nis2_cfg, allowed, hub, seams);
        Rig {
            handle,
            task,
            events,
            dir,
            conn,
            env,
            key_seen,
            updates,
            resolver,
            fetch,
            fetch_builds,
            servers,
        }
    }

    pub(super) fn rig() -> Rig {
        rig_with(Ok(()), two_devices(), FakeEnv::new(), None, "")
    }

    pub(super) async fn create(r: &Rig, scope: &str, intrusive: &[&str]) -> String {
        let msg = ClientMessage::CreateEngagement(p::CreateEngagement {
            id: None,
            client: "Acme Ltd".into(),
            scope: vec![scope.into()],
            authorised_by: "J. Doe, IT Manager".into(),
            note: None,
            starts_ms: NOW - 1000,
            ends_ms: NOW + 1_000_000,
            intrusive: intrusive.iter().map(|s| (*s).to_string()).collect(),
            domains: vec![],
            public_addresses: vec![],
        });
        match r.handle.call(msg).await {
            ServerMessage::Engagements(e) => e.items[0].id.clone(),
            other => panic!("create failed: {other:?}"),
        }
    }

    pub(super) fn start_msg(eid: &str, devices: &[&str]) -> ClientMessage {
        ClientMessage::StartAssessment(p::StartAssessment {
            id: Some(7),
            engagement_id: eid.into(),
            devices: devices.iter().map(|s| (*s).to_string()).collect(),
        })
    }

    pub(super) fn code(m: &ServerMessage) -> ErrorCode {
        match m {
            ServerMessage::Error(e) => e.code,
            other => panic!("expected an error, got {other:?}"),
        }
    }

    /// Waits for an `assess` push matching `f`.
    pub(super) async fn push<T>(
        events: &mut broadcast::Receiver<Event>,
        mut f: impl FnMut(&ServerMessage) -> Option<T>,
    ) -> T {
        timeout(Duration::from_secs(10), async {
            loop {
                let ev = events.recv().await.unwrap();
                assert_eq!(ev.topic, Topic::Assess);
                let m: ServerMessage = serde_json::from_slice(&ev.payload).unwrap();
                if let Some(t) = f(&m) {
                    return t;
                }
            }
        })
        .await
        .expect("push in time")
    }

    pub(super) async fn wait_done(events: &mut broadcast::Receiver<Event>) -> p::AssessmentStatus {
        push(events, |m| match m {
            ServerMessage::AssessmentStatus(s) if s.state != "running" => Some(s.clone()),
            _ => None,
        })
        .await
    }

    pub(super) fn findings(m: ServerMessage) -> Vec<p::ProtoFinding> {
        match m {
            ServerMessage::Findings(f) => f.items,
            other => panic!("expected findings, got {other:?}"),
        }
    }

    pub(super) fn get_findings(eid: &str) -> ClientMessage {
        ClientMessage::GetAssessFindings(p::GetAssessFindings {
            id: None,
            engagement_id: eid.into(),
            offset: None,
            limit: None,
        })
    }

    #[tokio::test]
    async fn refused_when_not_allowed() {
        let r = rig_with(
            Err("replay mode".into()),
            two_devices(),
            FakeEnv::new(),
            None,
            "",
        );
        assert!(!r.handle.enabled);
        let m = r.handle.call(start_msg("eng-1", &[])).await;
        assert_eq!(code(&m), ErrorCode::Unavailable);
        let m = r
            .handle
            .call(ClientMessage::UpdateCveDb(p::UpdateCveDb {
                id: None,
                nvd_api_key: Some(SECRET.into()),
            }))
            .await;
        assert_eq!(code(&m), ErrorCode::Unavailable);
        assert!(!format!("{m:?}").contains(SECRET));
        assert_eq!(r.updates.load(Ordering::SeqCst), 0);
        // Closing only removes authority and stays available.
        assert_eq!(
            code(
                &r.handle
                    .call(ClientMessage::CloseEngagement(p::EngagementRef {
                        id: None,
                        engagement_id: "nope".into()
                    }))
                    .await
            ),
            ErrorCode::NotFound
        );
    }

    #[tokio::test]
    async fn start_without_inventory() {
        // No devices remembered.
        let r = rig_with(
            Ok(()),
            Inventory {
                devices: vec![],
                scanned_ms: None,
                key: KEY.into(),
            },
            FakeEnv::new(),
            None,
            "",
        );
        let eid = create(&r, NET, &[]).await;
        let m = r.handle.call(start_msg(&eid, &[])).await;
        assert_eq!(code(&m), ErrorCode::NoInventory);
        assert!(r.conn.calls().is_empty());

        // An inventory of another network (other gateway) is no inventory for this one.
        let r = rig_with(
            Ok(()),
            Inventory {
                key: "192.168.77.0/24@de:ad:be:ef:00:01".into(),
                ..two_devices()
            },
            FakeEnv::new(),
            None,
            "",
        );
        let eid = create(&r, NET, &[]).await;
        assert_eq!(
            code(&r.handle.call(start_msg(&eid, &[])).await),
            ErrorCode::NoInventory
        );
        assert!(r.conn.calls().is_empty());
    }

    #[tokio::test]
    async fn gate_blocks_out_of_scope() {
        let mut r = rig();
        // The scope is a /28: the second device (.50) is on the network but outside it.
        let eid = create(&r, "192.168.77.0/28", &["verify"]).await;
        let m = r.handle.call(start_msg(&eid, &[])).await;
        assert!(
            matches!(m, ServerMessage::AssessmentStatus(ref s) if s.state == "running" && s.device_total == 2 && s.id == Some(7)),
            "{m:?}"
        );
        let done = wait_done(&mut r.events).await;
        assert_eq!(done.state, "done");

        // Traffic went to the in-scope device only.
        let calls = r.conn.calls();
        assert!(!calls.is_empty(), "the in-scope device must be probed");
        assert!(calls.iter().all(|c| c.contains(IN_SCOPE)), "{calls:?}");
        assert!(calls.iter().all(|c| !c.contains(OUT_OF_SCOPE)));
        // The audit log names the in-scope device only, under the engagement.
        let audit = netsec_assess::audit::read_all(&r.path("audit.log")).unwrap();
        assert!(!audit.is_empty());
        assert!(
            audit
                .iter()
                .all(|e| e.target == IN_SCOPE && e.engagement_id == eid)
        );
        // No finding for the out-of-scope device; the in-scope one is confirmed.
        let f = findings(r.handle.call(get_findings(&eid)).await);
        assert!(f.iter().all(|f| f.device_ip == IN_SCOPE), "{f:?}");
        assert!(
            f.iter()
                .any(|f| f.cve_id.as_deref() == Some("CVE-2021-41773")
                    && f.confidence == p::Confidence::Confirmed)
        );
    }

    #[tokio::test]
    async fn intrusive_checks_need_the_engagement_to_opt_in() {
        let mut r = rig();
        let eid = create(&r, NET, &[]).await;
        r.handle.call(start_msg(&eid, &[])).await;
        wait_done(&mut r.events).await;
        // Passive matching ran, the verify.* probes were denied by the gate.
        assert!(r.conn.calls().is_empty(), "{:?}", r.conn.calls());
        let f = findings(r.handle.call(get_findings(&eid)).await);
        assert!(
            f.iter()
                .any(|f| f.cve_id.is_some() && f.confidence != p::Confidence::Confirmed)
        );
    }

    #[tokio::test]
    async fn requested_device_outside_scope_is_refused() {
        let r = rig();
        let eid = create(&r, "192.168.77.0/28", &[]).await;
        let m = r.handle.call(start_msg(&eid, &[OUT_OF_SCOPE])).await;
        assert_eq!(code(&m), ErrorCode::OutOfScope);
        assert!(r.conn.calls().is_empty());
    }

    #[tokio::test]
    async fn live_attachment_decides() {
        // Not on any network.
        let env = Arc::new(FakeEnv {
            attached: false,
            moved: AtomicBool::new(false),
            mac_moved: AtomicBool::new(false),
        });
        let r = rig_with(Ok(()), two_devices(), env, None, "");
        let eid = create(&r, NET, &[]).await;
        assert_eq!(
            code(&r.handle.call(start_msg(&eid, &[])).await),
            ErrorCode::NetworkChanged
        );
        // On a network, but not the one in scope.
        let r = rig();
        let eid = create(&r, "10.0.0.0/24", &[]).await;
        assert_eq!(
            code(&r.handle.call(start_msg(&eid, &[])).await),
            ErrorCode::OutOfScope
        );
        assert!(r.conn.calls().is_empty());
    }

    #[tokio::test]
    async fn closed_or_expired_engagement_is_not_authorised() {
        let r = rig();
        let eid = create(&r, NET, &[]).await;
        r.handle
            .call(ClientMessage::CloseEngagement(p::EngagementRef {
                id: None,
                engagement_id: eid.clone(),
            }))
            .await;
        assert_eq!(
            code(&r.handle.call(start_msg(&eid, &[])).await),
            ErrorCode::NotAuthorised
        );
        // A window that is over.
        let msg = ClientMessage::CreateEngagement(p::CreateEngagement {
            id: None,
            client: "Old".into(),
            scope: vec![NET.into()],
            authorised_by: "J. Doe".into(),
            note: None,
            starts_ms: NOW - 2000,
            ends_ms: NOW - 1000,
            intrusive: vec![],
            domains: vec![],
            public_addresses: vec![],
        });
        let ServerMessage::Engagements(e) = r.handle.call(msg).await else {
            panic!()
        };
        assert_eq!(
            code(&r.handle.call(start_msg(&e.items[0].id, &[])).await),
            ErrorCode::NotAuthorised
        );
        assert!(r.conn.calls().is_empty());
    }

    #[tokio::test]
    async fn engagement_is_read_as_it_is_now() {
        let r = rig();
        let eid = create(&r, NET, &[TRAFFIC_SAMPLE]).await;
        let e = r.handle.engagement(eid.clone()).await.expect("known");
        assert_eq!(e.intrusive, [TRAFFIC_SAMPLE]);
        assert_eq!(not_open(&e, NOW), None);
        let close = ClientMessage::CloseEngagement(p::EngagementRef {
            id: None,
            engagement_id: eid.clone(),
        });
        r.handle.call(close).await;
        let e = r.handle.engagement(eid).await.expect("known");
        assert_eq!(not_open(&e, NOW), Some("the engagement is closed"));
        assert!(r.handle.engagement("eng-0".into()).await.is_none());
    }

    #[tokio::test]
    async fn stale_inventory_still_runs() {
        let mut inv = two_devices();
        inv.scanned_ms = Some(NOW - 3 * STALE_MS);
        let mut r = rig_with(Ok(()), inv, FakeEnv::new(), None, "");
        let eid = create(&r, NET, &[]).await;
        let m = r.handle.call(start_msg(&eid, &[])).await;
        assert!(matches!(m, ServerMessage::AssessmentStatus(_)), "{m:?}");
        assert_eq!(wait_done(&mut r.events).await.state, "done");
    }

    #[tokio::test]
    async fn one_job_at_a_time() {
        let hold = Arc::new(Semaphore::new(0));
        let mut r = rig_with(
            Ok(()),
            two_devices(),
            FakeEnv::new(),
            Some(hold.clone()),
            "",
        );
        let eid = create(&r, NET, &["verify"]).await;
        assert!(matches!(
            r.handle.call(start_msg(&eid, &[])).await,
            ServerMessage::AssessmentStatus(_)
        ));
        assert_eq!(
            code(&r.handle.call(start_msg(&eid, &[])).await),
            ErrorCode::Busy
        );
        let upd = ClientMessage::UpdateCveDb(p::UpdateCveDb {
            id: None,
            nvd_api_key: None,
        });
        assert_eq!(code(&r.handle.call(upd).await), ErrorCode::Busy);
        // The running assessment's engagement cannot be edited underneath it.
        let m = r
            .handle
            .call(ClientMessage::SetIntrusive(p::SetIntrusive {
                id: None,
                engagement_id: eid.clone(),
                checks: vec![],
            }))
            .await;
        assert_eq!(code(&m), ErrorCode::Busy);
        hold.add_permits(100);
        wait_done(&mut r.events).await;
    }

    #[tokio::test]
    async fn network_change_stops_the_run() {
        let hold = Arc::new(Semaphore::new(0));
        let mut r = rig_with(
            Ok(()),
            two_devices(),
            FakeEnv::new(),
            Some(hold.clone()),
            "",
        );
        let eid = create(&r, NET, &["verify"]).await;
        r.handle.call(start_msg(&eid, &[])).await;
        // The run is waiting in its first probe; the gateway changes and the watcher notices
        // (it polls every 20 ms here) before the probe is let go.
        r.env.moved.store(true, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(300)).await;
        hold.add_permits(100);
        let msg = push(&mut r.events, |m| match m {
            ServerMessage::Error(e) if e.code == ErrorCode::NetworkChanged => {
                Some(e.message.clone())
            }
            _ => None,
        })
        .await;
        assert!(msg.contains("network"));
        let done = wait_done(&mut r.events).await;
        assert_eq!(done.state, "cancelled");
        // Only the probe that was already in flight went out.
        assert_eq!(r.conn.calls().len(), 1, "{:?}", r.conn.calls());
        // A new run is possible again once the job ended (after the network is back).
        r.env.moved.store(false, Ordering::SeqCst);
        assert!(matches!(
            r.handle.call(start_msg(&eid, &[])).await,
            ServerMessage::AssessmentStatus(_)
        ));
    }

    #[tokio::test]
    async fn status_push() {
        let mut r = rig();
        let eid = create(&r, NET, &["verify"]).await;
        r.handle.call(start_msg(&eid, &[])).await;
        let running = push(&mut r.events, |m| match m {
            ServerMessage::AssessmentStatus(s) if s.state == "running" => Some(s.clone()),
            _ => None,
        })
        .await;
        assert_eq!(running.engagement_id, eid);
        assert_eq!(running.device_total, 2);
        let done = wait_done(&mut r.events).await;
        assert_eq!((done.state.as_str(), done.device_done), ("done", 2));
        assert!(done.finding_count >= 1);
    }

    #[tokio::test]
    async fn acknowledge_persists() {
        let mut r = rig();
        let eid = create(&r, NET, &["verify"]).await;
        r.handle.call(start_msg(&eid, &[])).await;
        wait_done(&mut r.events).await;
        let key = format!("{IN_SCOPE}|80|cve|CVE-2021-41773");
        let m = r
            .handle
            .call(ClientMessage::AcknowledgeFinding(p::AcknowledgeFinding {
                id: Some(3),
                engagement_id: eid.clone(),
                key: key.clone(),
            }))
            .await;
        assert!(matches!(m, ServerMessage::Ok(_)), "{m:?}");
        let state = |items: &[p::ProtoFinding]| {
            items
                .iter()
                .find(|f| f.key() == key)
                .map(|f| f.state.clone())
        };
        let f = findings(r.handle.call(get_findings(&eid)).await);
        assert_eq!(state(&f).as_deref(), Some("acknowledged"));
        // It survives a reload from disk.
        let loaded = Assessments::load(&r.path("assessments.json")).unwrap();
        let stored = loaded.get(&eid).unwrap();
        assert!(
            stored
                .findings
                .iter()
                .any(|s| convert::assess_finding(s).key() == key && s.state == "acknowledged")
        );
        // An unknown key is NotFound.
        let m = r
            .handle
            .call(ClientMessage::AcknowledgeFinding(p::AcknowledgeFinding {
                id: None,
                engagement_id: eid,
                key: "1.2.3.4|0|check|x".into(),
            }))
            .await;
        assert_eq!(code(&m), ErrorCode::NotFound);
    }

    #[tokio::test]
    async fn report_is_content() {
        let mut r = rig();
        let eid = create(&r, NET, &["verify"]).await;
        // Nothing to report before a run.
        let req = ClientMessage::GetReport(p::EngagementRef {
            id: Some(9),
            engagement_id: eid.clone(),
        });
        assert_eq!(code(&r.handle.call(req.clone()).await), ErrorCode::NotFound);
        r.handle.call(start_msg(&eid, &[])).await;
        wait_done(&mut r.events).await;
        let ServerMessage::Report(rep) = r.handle.call(req).await else {
            panic!("expected a report")
        };
        assert_eq!(rep.id, Some(9));
        assert!(rep.html.contains("<html") && rep.html.contains("Acme Ltd"));
        assert!(rep.html.contains("CVE-2021-41773"));
        // The daemon wrote no file for it: only its own state files exist.
        let mut names: Vec<_> = std::fs::read_dir(r.dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| !n.starts_with("cve.db"))
            .collect();
        names.sort();
        assert_eq!(names, ["assessments.json", "audit.log", "engagements.json"]);
    }

    #[tokio::test]
    async fn cve_update_uses_the_seam_and_never_echoes_the_key() {
        let mut r = rig_with(
            Ok(()),
            two_devices(),
            FakeEnv::new(),
            None,
            "CONFIG-KEY-SECRET",
        );
        let m = r
            .handle
            .call(ClientMessage::UpdateCveDb(p::UpdateCveDb {
                id: Some(4),
                nvd_api_key: Some(SECRET.into()),
            }))
            .await;
        let ServerMessage::CveDbStatus(s) = &m else {
            panic!("{m:?}")
        };
        assert!(s.updating && s.id == Some(4));
        let mut seen = vec![serde_json::to_string(&m).unwrap()];
        // Progress pushes, then the final status.
        let fin = loop {
            let ev = timeout(Duration::from_secs(10), r.events.recv())
                .await
                .unwrap()
                .unwrap();
            seen.push(String::from_utf8(ev.payload.to_vec()).unwrap());
            let m: ServerMessage = serde_json::from_slice(&ev.payload).unwrap();
            if let ServerMessage::CveDbStatus(s) = m
                && !s.updating
            {
                break s;
            }
        };
        assert_eq!(fin.cves, 1);
        assert_eq!(fin.nvd_last_ms, Some(123));
        assert!(seen.iter().any(|s| s.contains("NVD 1/2")));
        // The request's key reached the fetch; nothing ever echoed it.
        assert_eq!(r.key_seen.lock().unwrap().as_deref(), Some(SECRET));
        let snap = serde_json::to_string(&r.handle.snapshot(None).await).unwrap();
        for text in seen.iter().chain(std::iter::once(&snap)) {
            assert!(
                !text.contains(SECRET) && !text.contains("CONFIG-KEY-SECRET"),
                "{text}"
            );
        }
        // Without a request key the configured one is used.
        r.handle
            .call(ClientMessage::UpdateCveDb(p::UpdateCveDb {
                id: None,
                nvd_api_key: None,
            }))
            .await;
        timeout(Duration::from_secs(10), async {
            while r.updates.load(Ordering::SeqCst) < 2 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            r.key_seen.lock().unwrap().as_deref(),
            Some("CONFIG-KEY-SECRET")
        );
    }

    #[tokio::test]
    async fn engagement_lifecycle_and_validation() {
        let r = rig();
        let bad = |scope: &str| {
            ClientMessage::CreateEngagement(p::CreateEngagement {
                id: None,
                client: "Acme".into(),
                scope: vec![scope.into()],
                authorised_by: "J. Doe".into(),
                note: None,
                starts_ms: 1,
                ends_ms: 2,
                intrusive: vec![],
                domains: vec![],
                public_addresses: vec![],
            })
        };
        // Public and oversized scopes are refused by the daemon.
        for s in ["8.8.8.0/24", "0.0.0.0/0", "10.0.0.0/7"] {
            assert_eq!(
                code(&r.handle.call(bad(s)).await),
                ErrorCode::InvalidRequest,
                "{s}"
            );
        }
        let eid = create(&r, "192.168.77.0/24", &[]).await;
        // The Nuclei check and its family are known.
        let m = r
            .handle
            .call(ClientMessage::SetIntrusive(p::SetIntrusive {
                id: None,
                engagement_id: eid.clone(),
                checks: vec!["nuclei".into(), "nuclei.http".into()],
            }))
            .await;
        assert!(matches!(m, ServerMessage::Engagements(_)));
        // Unknown check ids are refused.
        let m = r
            .handle
            .call(ClientMessage::SetIntrusive(p::SetIntrusive {
                id: None,
                engagement_id: eid.clone(),
                checks: vec!["no.such.check".into()],
            }))
            .await;
        assert_eq!(code(&m), ErrorCode::InvalidRequest);
        let m = r
            .handle
            .call(ClientMessage::SetIntrusive(p::SetIntrusive {
                id: None,
                engagement_id: eid.clone(),
                checks: vec!["verify".into(), "verify.banner".into()],
            }))
            .await;
        let ServerMessage::Engagements(e) = m else {
            panic!()
        };
        assert_eq!(e.items[0].intrusive, ["verify", "verify.banner"]);
        // Update, with a window check.
        let upd = |ends: Option<i64>| {
            ClientMessage::UpdateEngagement(p::UpdateEngagement {
                id: None,
                engagement_id: eid.clone(),
                client: Some("Acme Holdings".into()),
                scope: Some(vec!["192.168.77.0/25".into()]),
                authorised_by: None,
                note: Some("SOW-12".into()),
                starts_ms: None,
                ends_ms: ends,
                domains: None,
                public_addresses: None,
            })
        };
        assert_eq!(
            code(&r.handle.call(upd(Some(5))).await),
            ErrorCode::InvalidRequest
        );
        let ServerMessage::Engagements(e) = r.handle.call(upd(None)).await else {
            panic!()
        };
        assert_eq!(e.items[0].client, "Acme Holdings");
        assert_eq!(e.items[0].scope, ["192.168.77.0/25"]);
        assert_eq!(e.items[0].authorisation_note.as_deref(), Some("SOW-12"));
        // Persisted: a fresh actor on the same files sees it; closed ones cannot be edited.
        let on_disk = Engagements::load(&r.path("engagements.json")).unwrap();
        assert_eq!(on_disk.get(&eid).unwrap().client, "Acme Holdings");
        r.handle
            .call(ClientMessage::CloseEngagement(p::EngagementRef {
                id: None,
                engagement_id: eid.clone(),
            }))
            .await;
        assert_eq!(
            code(&r.handle.call(upd(None)).await),
            ErrorCode::InvalidRequest
        );
        let ServerMessage::Engagements(e) = r
            .handle
            .call(ClientMessage::ListEngagements(p::Simple { id: None }))
            .await
        else {
            panic!()
        };
        assert_eq!(e.items[0].state, p::EngagementState::Closed);
    }

    #[tokio::test]
    async fn damaged_engagements_file_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("engagements.json");
        std::fs::write(&path, b"{ not json").unwrap();
        let cfg = AssessConfig {
            engagements_path: path.clone(),
            assessments_path: dir.path().join("a.json"),
            cve_db_path: dir.path().join("cve.db"),
            audit_path: dir.path().join("audit.log"),
            ..AssessConfig::default()
        };
        let (events_tx, _) = broadcast::channel(4);
        let (req, _rx) = mpsc::channel(1);
        let hub = HubHandle {
            req,
            events: events_tx,
            scan_enabled: false,
            fingerprint_enabled: false,
        };
        let seams = Seams {
            env: FakeEnv::new(),
            devices: device_source(two_devices()),
            connector: FakeConnector::new(None),
            now: Arc::new(|| NOW),
            updater: real_updater(),
            net_poll: NET_POLL,
            make_fetch: Arc::new(|| Arc::new(NoFetch)),
            system_resolvers: Arc::new(|| Ok(Vec::new())),
            make_resolver: Arc::new(|_| {
                let r: Arc<dyn Resolver> = Arc::new(FakeResolver {
                    asked: Mutex::new(Vec::new()),
                    hold: None,
                });
                r
            }),
        };
        let ext = ExternalConfig {
            path: dir.path().join("external.json"),
            ..ExternalConfig::default()
        };
        let imp = ImportConfig {
            enabled: true,
            path: dir.path().join("imports.json"),
        };
        let nis2 = Nis2Config {
            enabled: true,
            path: dir.path().join("nis2.json"),
        };
        let (h, _t) = start_with(&cfg, &ext, &imp, &nis2, Ok(()), hub, seams);
        assert!(!h.enabled);
        let m = h.call(start_msg("x", &[])).await;
        assert_eq!(code(&m), ErrorCode::Unavailable);
        // The damaged file is left as it was.
        assert_eq!(std::fs::read(&path).unwrap(), b"{ not json");
    }

    #[tokio::test]
    async fn empty_cve_database_refuses_the_run() {
        let r = rig();
        for e in std::fs::read_dir(r.dir.path()).unwrap() {
            let e = e.unwrap();
            if e.file_name().to_string_lossy().starts_with("cve.db") {
                std::fs::remove_file(e.path()).unwrap();
            }
        }
        let eid = create(&r, NET, &["verify"]).await;
        let m = r.handle.call(start_msg(&eid, &[])).await;
        assert_eq!(code(&m), ErrorCode::Unavailable);
        let ServerMessage::Error(e) = m else { panic!() };
        assert_eq!(
            e.message,
            "Update the CVE database before running an assessment."
        );
        assert!(r.conn.calls().is_empty());
    }

    #[tokio::test]
    async fn gateway_mac_change_stops_the_run() {
        let hold = Arc::new(Semaphore::new(0));
        let mut r = rig_with(
            Ok(()),
            two_devices(),
            FakeEnv::new(),
            Some(hold.clone()),
            "",
        );
        let eid = create(&r, NET, &["verify"]).await;
        r.handle.call(start_msg(&eid, &[])).await;
        // Same CIDR, same gateway IP, another gateway MAC.
        r.env.mac_moved.store(true, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(300)).await;
        hold.add_permits(100);
        push(&mut r.events, |m| match m {
            ServerMessage::Error(e) if e.code == ErrorCode::NetworkChanged => Some(()),
            _ => None,
        })
        .await;
        assert_eq!(wait_done(&mut r.events).await.state, "cancelled");
        assert_eq!(r.conn.calls().len(), 1, "{:?}", r.conn.calls());
    }

    #[tokio::test]
    async fn oversized_report_trims_audit_with_a_note_or_errors_clearly() {
        let mut r = rig();
        let eid = create(&r, NET, &["verify"]).await;
        r.handle.call(start_msg(&eid, &[])).await;
        wait_done(&mut r.events).await;
        // Pad the audit log until the report cannot fit with every row.
        let log = AuditLog::new(r.path("audit.log"));
        for i in 0..4000 {
            log.append(&netsec_assess::AuditEntry {
                ts_ms: NOW + i,
                engagement_id: eid.clone(),
                target: IN_SCOPE.into(),
                check_id: "verify.banner".into(),
                intrusive: true,
                sent: "x".repeat(300),
            })
            .unwrap();
        }
        let m = r
            .handle
            .call(ClientMessage::GetReport(p::EngagementRef {
                id: None,
                engagement_id: eid,
            }))
            .await;
        let ServerMessage::Report(rep) = m else {
            panic!("{m:?}")
        };
        assert!(
            rep.html
                .contains("audit entries omitted to fit the size limit")
        );
    }

    #[tokio::test]
    async fn shutdown_stops_the_actor() {
        let r = rig();
        r.handle.shutdown().await;
        timeout(Duration::from_secs(2), r.task)
            .await
            .unwrap()
            .unwrap();
    }

    #[test]
    fn mac_round_trip() {
        assert_eq!(parse_mac(&mac_str(GW_MAC)), Some(GW_MAC));
        assert_eq!(parse_mac("aa:bb"), None);
        assert_eq!(network_key(NET.parse().unwrap(), Some(GW_MAC), "en0"), KEY);
    }

    #[tokio::test]
    async fn paced_connector_spaces_and_bounds_probes() {
        let inner = FakeConnector::new(Some(Arc::new(Semaphore::new(0))));
        let c = PacedConnector::new(inner, 1000, Duration::from_millis(30));
        // The inner probe never answers: the timeout turns it into an empty reply.
        let ip = IpAddr::V4(Ipv4Addr::new(192, 168, 77, 5));
        assert!(c.get(ip, 80, "/").await.is_empty());
        assert!(c.banner(ip, 80).await.is_empty());
    }

    /// Runs one update and returns every status seen up to the finished one.
    async fn run_update(r: &mut Rig) -> (Vec<p::CveDbStatus>, p::CveDbStatus) {
        let m = r
            .handle
            .call(ClientMessage::UpdateCveDb(p::UpdateCveDb {
                id: None,
                nvd_api_key: None,
            }))
            .await;
        let ServerMessage::CveDbStatus(first) = m else {
            panic!("{m:?}")
        };
        let mut seen = vec![first];
        loop {
            let ev = timeout(Duration::from_secs(10), r.events.recv())
                .await
                .unwrap()
                .unwrap();
            if let ServerMessage::CveDbStatus(s) = serde_json::from_slice(&ev.payload).unwrap() {
                if !s.updating {
                    return (seen, s);
                }
                seen.push(s);
            }
        }
    }

    #[tokio::test]
    async fn epss_error_and_progress_reach_the_status() {
        let mut r = rig();
        let (seen, fin) = run_update(&mut r).await;
        assert!(seen.iter().any(|s| s.progress.as_deref() == Some("EPSS")));
        assert_eq!(fin.epss_error.as_deref(), Some("x"));
        let ServerMessage::CveDbStatus(s) = r
            .handle
            .call(ClientMessage::GetCveDbStatus(p::Simple { id: None }))
            .await
        else {
            panic!()
        };
        assert_eq!(s.epss_error.as_deref(), Some("x"));
        // A later update whose EPSS step worked clears the error.
        let (_, fin) = run_update(&mut r).await;
        assert_eq!(fin.epss_error, None);
        assert_eq!(fin.epss, 0); // the stub wrote no rows; counts come from the database
    }

    fn create_ext_msg(scope: &[&str], domains: &[&str], addrs: &[&str]) -> ClientMessage {
        let v = |x: &[&str]| x.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        ClientMessage::CreateEngagement(p::CreateEngagement {
            id: None,
            client: "Acme Ltd".into(),
            scope: v(scope),
            authorised_by: "J. Doe".into(),
            note: None,
            starts_ms: NOW - 1000,
            ends_ms: NOW + 1_000_000,
            intrusive: vec![],
            domains: v(domains),
            public_addresses: v(addrs),
        })
    }

    fn ext_update(eid: &str) -> p::UpdateEngagement {
        p::UpdateEngagement {
            id: None,
            engagement_id: eid.into(),
            client: None,
            scope: None,
            authorised_by: None,
            note: None,
            starts_ms: None,
            ends_ms: None,
            domains: None,
            public_addresses: None,
        }
    }

    #[tokio::test]
    async fn create_external_only_engagement() {
        let r = rig();
        let m = r
            .handle
            .call(create_ext_msg(&[], &["Example.com"], &["1.1.1.1"]))
            .await;
        let ServerMessage::Engagements(e) = m else {
            panic!("{m:?}")
        };
        assert!(e.items[0].scope.is_empty());
        assert_eq!(e.items[0].domains, ["example.com"]);
        assert_eq!(e.items[0].public_addresses, ["1.1.1.1"]);
    }

    #[tokio::test]
    async fn create_refuses_unscoped_and_non_public() {
        let r = rig();
        assert_eq!(
            code(&r.handle.call(create_ext_msg(&[], &[], &[])).await),
            ErrorCode::InvalidRequest
        );
        let m = r
            .handle
            .call(create_ext_msg(&[], &[], &["192.168.1.1"]))
            .await;
        let ServerMessage::Error(e) = &m else {
            panic!("{m:?}")
        };
        assert_eq!(e.code, ErrorCode::InvalidRequest);
        assert!(
            e.message.contains("is not a public address"),
            "{}",
            e.message
        );
        assert_eq!(
            code(&r.handle.call(create_ext_msg(&[], &["nas.lan"], &[])).await),
            ErrorCode::InvalidRequest
        );
    }

    #[tokio::test]
    async fn scope_change_writes_one_audit_entry() {
        let r = rig();
        let eid = create(&r, "192.168.1.0/24", &[]).await;
        let mut u = ext_update(&eid);
        u.domains = Some(vec!["example.com".into()]);
        let m = r.handle.call(ClientMessage::UpdateEngagement(u)).await;
        assert!(matches!(m, ServerMessage::Engagements(_)), "{m:?}");
        let audit = netsec_assess::audit::read_all(&r.path("audit.log")).unwrap();
        assert_eq!(audit.len(), 1);
        assert_eq!(audit[0].check_id, "engagement.scope");
        assert_eq!(audit[0].engagement_id, eid);
        assert_eq!(
            audit[0].target,
            "ranges: 192.168.1.0/24; domains: example.com; public addresses: none"
        );
        assert_eq!(audit[0].sent, "nothing");
        assert!(!audit[0].intrusive);
        let mut u = ext_update(&eid);
        u.client = Some("Acme Holdings".into());
        let m = r.handle.call(ClientMessage::UpdateEngagement(u)).await;
        assert!(matches!(m, ServerMessage::Engagements(_)), "{m:?}");
        // Giving the same list again changes nothing either.
        let mut u = ext_update(&eid);
        u.domains = Some(vec!["example.com".into()]);
        r.handle.call(ClientMessage::UpdateEngagement(u)).await;
        let audit = netsec_assess::audit::read_all(&r.path("audit.log")).unwrap();
        assert_eq!(audit.len(), 1);
    }

    #[tokio::test]
    async fn scope_change_is_audited_only_after_it_is_saved() {
        let r = rig();
        let eid = create(&r, "192.168.1.0/24", &[]).await;
        // The save fails (a non-empty directory where the file goes): no audit entry.
        let path = r.path("engagements.json");
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("x"), b"x").unwrap();
        let mut u = ext_update(&eid);
        u.domains = Some(vec!["example.com".into()]);
        let m = r.handle.call(ClientMessage::UpdateEngagement(u)).await;
        assert_eq!(code(&m), ErrorCode::Internal);
        assert!(
            netsec_assess::audit::read_all(&r.path("audit.log"))
                .unwrap_or_default()
                .is_empty()
        );
        std::fs::remove_dir_all(&path).unwrap();
        // Saved, but the audit log cannot be written: the error is reported.
        std::fs::create_dir(r.path("audit.log")).unwrap();
        let mut u = ext_update(&eid);
        u.domains = Some(vec!["example.org".into()]);
        let m = r.handle.call(ClientMessage::UpdateEngagement(u)).await;
        let ServerMessage::Error(e) = &m else {
            panic!("{m:?}")
        };
        assert_eq!(e.code, ErrorCode::Internal);
        assert!(
            e.message.contains("could not be written to the audit log"),
            "{}",
            e.message
        );
        let on_disk = Engagements::load(&path).unwrap();
        assert_eq!(on_disk.get(&eid).unwrap().domains, ["example.org"]);
    }

    #[tokio::test]
    async fn update_cannot_leave_engagement_unscoped() {
        let r = rig();
        let ServerMessage::Engagements(e) = r
            .handle
            .call(create_ext_msg(&[], &["example.com"], &[]))
            .await
        else {
            panic!()
        };
        let eid = e.items[0].id.clone();
        let mut u = ext_update(&eid);
        u.domains = Some(vec![]);
        assert_eq!(
            code(&r.handle.call(ClientMessage::UpdateEngagement(u)).await),
            ErrorCode::InvalidRequest
        );
        let on_disk = Engagements::load(&r.path("engagements.json")).unwrap();
        assert_eq!(on_disk.get(&eid).unwrap().domains, ["example.com"]);
        assert!(
            netsec_assess::audit::read_all(&r.path("audit.log"))
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn device_run_without_ranges_is_refused() {
        let r = rig();
        let ServerMessage::Engagements(e) = r
            .handle
            .call(create_ext_msg(&[], &["example.com"], &[]))
            .await
        else {
            panic!()
        };
        let eid = e.items[0].id.clone();
        assert_eq!(
            code(&r.handle.call(start_msg(&eid, &[])).await),
            ErrorCode::OutOfScope
        );
    }

    // ---- external posture ----

    fn start_ext(eid: &str) -> ClientMessage {
        ClientMessage::StartExternal(p::StartExternal {
            id: Some(72),
            engagement_id: eid.into(),
        })
    }

    fn get_ext(eid: &str) -> ClientMessage {
        ClientMessage::GetExternal(p::EngagementRef {
            id: Some(74),
            engagement_id: eid.into(),
        })
    }

    /// Sends a `create_engagement` and returns the id it added (engagements
    /// created at the same `NOW` share `created_ms`, so `items[0]` is ambiguous).
    async fn create_new(r: &Rig, msg: ClientMessage) -> String {
        let ids = |m: ServerMessage| match m {
            ServerMessage::Engagements(e) => e.items.into_iter().map(|e| e.id).collect::<Vec<_>>(),
            other => panic!("unexpected {other:?}"),
        };
        let before = ids(r
            .handle
            .call(ClientMessage::ListEngagements(p::Simple { id: None }))
            .await);
        let after = ids(r.handle.call(msg).await);
        after
            .into_iter()
            .find(|i| !before.contains(i))
            .expect("a new engagement")
    }

    async fn create_ext(r: &Rig, domains: &[&str], addrs: &[&str]) -> String {
        create_new(r, create_ext_msg(&[], domains, addrs)).await
    }

    fn posture(m: &ServerMessage) -> p::ExternalPosture {
        match m {
            ServerMessage::ExternalPosture(p) => p.clone(),
            other => panic!("expected a posture, got {other:?}"),
        }
    }

    /// Waits for the final `external_posture` push (`running: false`); every
    /// posture seen must be on the `external` topic.
    async fn ext_done(events: &mut broadcast::Receiver<Event>) -> p::ExternalPosture {
        timeout(Duration::from_secs(10), async {
            loop {
                let ev = events.recv().await.unwrap();
                let m: ServerMessage = serde_json::from_slice(&ev.payload).unwrap();
                if let ServerMessage::ExternalPosture(p) = m {
                    assert_eq!(ev.topic, Topic::External);
                    if !p.running {
                        return p;
                    }
                }
            }
        })
        .await
        .expect("final posture in time")
    }

    fn no_ext_lookups(r: &Rig) {
        assert!(r.resolver.asked().is_empty(), "{:?}", r.resolver.asked());
        assert!(r.fetch.asked.lock().unwrap().is_empty());
    }

    #[test]
    fn external_resolvers_choice() {
        let called = AtomicBool::new(false);
        let system = || -> std::io::Result<Vec<SocketAddr>> {
            called.store(true, Ordering::SeqCst);
            Ok(vec![
                "127.0.0.1:53".parse().unwrap(),
                "192.0.2.53:53".parse().unwrap(),
                "[::1]:53".parse().unwrap(),
                "0.0.0.0:53".parse().unwrap(),
            ])
        };
        let one: SocketAddr = "1.1.1.1:53".parse().unwrap();
        assert_eq!(
            external_resolvers(&["1.1.1.1".parse().unwrap()], &system),
            [one]
        );
        assert!(!called.load(Ordering::SeqCst));
        let sys: SocketAddr = "192.0.2.53:53".parse().unwrap();
        assert_eq!(external_resolvers(&[], &system), [sys]);
        assert!(called.load(Ordering::SeqCst));
        let failing =
            || -> std::io::Result<Vec<SocketAddr>> { Err(std::io::Error::other("no configd")) };
        assert!(external_resolvers(&[], &failing).is_empty());
    }

    #[tokio::test]
    async fn external_run_needs_no_network_inventory_or_cve_db() {
        let env = Arc::new(FakeEnv {
            attached: false,
            moved: AtomicBool::new(false),
            mac_moved: AtomicBool::new(false),
        });
        let empty = Inventory {
            devices: vec![],
            scanned_ms: None,
            key: KEY.into(),
        };
        let mut r = rig_ext(Ok(()), empty, env, None, "", |_| {}, None);
        std::fs::remove_file(r.path("cve.db")).unwrap();
        assert!(r.handle.external_enabled);
        let eid = create_ext(&r, &["example.com"], &[]).await;
        assert_eq!(r.fetch_builds.load(Ordering::SeqCst), 0);
        let first = posture(&r.handle.call(start_ext(&eid)).await);
        assert!(first.running);
        assert_eq!(first.id, Some(72));
        let done = ext_done(&mut r.events).await;
        // The run built its own HTTPS client.
        assert_eq!(r.fetch_builds.load(Ordering::SeqCst), 1);
        assert_eq!(done.engagement_id, eid);
        assert_eq!(done.state.as_deref(), Some("done"));
        assert_eq!(done.steps[0].step, "email");
        assert_eq!(done.steps[0].state, p::ExternalStepState::Ok);
        assert!(!done.findings.is_empty());
        // The system's resolvers, loopback dropped.
        let sys: SocketAddr = "192.0.2.53:53".parse().unwrap();
        assert_eq!(*r.servers.lock().unwrap(), [vec![sys]]);
        let stored = ExternalStore::load(&r.path("external.json")).unwrap();
        assert!(stored.get(&eid).is_some());
        // get_external answers the stored record.
        let again = posture(&r.handle.call(get_ext(&eid)).await);
        assert!(!again.running);
        assert_eq!(again.findings, done.findings);
        assert!(r.conn.calls().is_empty());
    }

    #[tokio::test]
    async fn external_refused_when_not_allowed() {
        let r = rig_with(
            Err("replay mode".into()),
            two_devices(),
            FakeEnv::new(),
            None,
            "",
        );
        assert!(!r.handle.external_enabled);
        assert_eq!(
            code(&r.handle.call(start_ext("eng-1")).await),
            ErrorCode::Unavailable
        );
        no_ext_lookups(&r);

        let r = rig_ext(
            Ok(()),
            two_devices(),
            FakeEnv::new(),
            None,
            "",
            |e| e.enabled = false,
            None,
        );
        assert!(!r.handle.external_enabled);
        let eid = create_ext(&r, &["example.com"], &[]).await;
        let m = r.handle.call(start_ext(&eid)).await;
        assert_eq!(code(&m), ErrorCode::Unavailable);
        assert!(format!("{m:?}").contains("external.enabled = false"));
        no_ext_lookups(&r);

        let r = rig();
        // Closed.
        let eid = create_ext(&r, &["example.com"], &["1.1.1.1"]).await;
        r.handle
            .call(ClientMessage::CloseEngagement(p::EngagementRef {
                id: None,
                engagement_id: eid.clone(),
            }))
            .await;
        assert_eq!(
            code(&r.handle.call(start_ext(&eid)).await),
            ErrorCode::NotAuthorised
        );
        // The window has not opened yet.
        let mut c = create_ext_msg(&[], &["example.com"], &[]);
        if let ClientMessage::CreateEngagement(c) = &mut c {
            c.starts_ms = NOW + 1000;
            c.ends_ms = NOW + 2000;
        }
        let future = create_new(&r, c).await;
        assert_eq!(
            code(&r.handle.call(start_ext(&future)).await),
            ErrorCode::NotAuthorised
        );
        // Private ranges only.
        let ranges = create_new(&r, create_ext_msg(&[NET], &[], &[])).await;
        let m = r.handle.call(start_ext(&ranges)).await;
        assert_eq!(code(&m), ErrorCode::NotAuthorised);
        assert!(format!("{m:?}").contains("no domains or public addresses"));
        // Unknown.
        assert_eq!(
            code(&r.handle.call(start_ext("eng-nope")).await),
            ErrorCode::NotFound
        );
        no_ext_lookups(&r);
    }

    #[tokio::test]
    async fn one_job_at_a_time_with_external() {
        let hold = Arc::new(Semaphore::new(0));
        let mut r = rig_ext(
            Ok(()),
            two_devices(),
            FakeEnv::new(),
            None,
            "",
            |_| {},
            Some(hold.clone()),
        );
        let eid = create_ext(&r, &["example.com"], &[]).await;
        let dev = create_new(&r, create_ext_msg(&[NET], &[], &[])).await;
        assert!(posture(&r.handle.call(start_ext(&eid)).await).running);
        let m = r.handle.call(start_msg(&dev, &[])).await;
        assert_eq!(code(&m), ErrorCode::Busy);
        let upd = ClientMessage::UpdateCveDb(p::UpdateCveDb {
            id: None,
            nvd_api_key: None,
        });
        assert_eq!(code(&r.handle.call(upd).await), ErrorCode::Busy);
        let m = r.handle.call(start_ext(&eid)).await;
        assert_eq!(code(&m), ErrorCode::Busy);
        assert!(format!("{m:?}").contains("an external run"));
        // Its engagement cannot be edited underneath it.
        let mut u = ext_update(&eid);
        u.client = Some("Other".into());
        assert_eq!(
            code(&r.handle.call(ClientMessage::UpdateEngagement(u)).await),
            ErrorCode::Busy
        );
        // A subscriber to `external` gets the run in progress.
        let snap = r.handle.external_snapshot(Some(5)).await;
        assert_eq!(snap.len(), 1);
        let s = posture(&snap[0]);
        assert!(s.running && s.id == Some(5) && s.engagement_id == eid);
        hold.add_permits(1000);
        ext_done(&mut r.events).await;
        assert!(r.handle.external_snapshot(None).await.is_empty());

        // A held device run blocks an external run.
        let hold = Arc::new(Semaphore::new(0));
        let mut r = rig_with(
            Ok(()),
            two_devices(),
            FakeEnv::new(),
            Some(hold.clone()),
            "",
        );
        let dev = create(&r, NET, &["verify"]).await;
        let eid = create_ext(&r, &["example.com"], &[]).await;
        assert_ne!(dev, eid);
        assert!(matches!(
            r.handle.call(start_msg(&dev, &[])).await,
            ServerMessage::AssessmentStatus(_)
        ));
        assert_eq!(code(&r.handle.call(start_ext(&eid)).await), ErrorCode::Busy);
        no_ext_lookups(&r);
        hold.add_permits(100);
        wait_done(&mut r.events).await;
    }

    #[tokio::test]
    async fn external_pushes_only_on_external_topic() {
        let mut r = rig();
        let eid = create_ext(&r, &["example.com"], &[]).await;
        r.handle.call(start_ext(&eid)).await;
        let mut seen = 0;
        timeout(Duration::from_secs(10), async {
            loop {
                let ev = r.events.recv().await.unwrap();
                let m: ServerMessage = serde_json::from_slice(&ev.payload).unwrap();
                if let ServerMessage::ExternalPosture(p) = m {
                    assert_eq!(ev.topic, Topic::External);
                    seen += 1;
                    if !p.running {
                        break;
                    }
                } else {
                    assert_ne!(ev.topic, Topic::External, "{m:?}");
                }
            }
        })
        .await
        .unwrap();
        // The start, at least one progress step and the end.
        assert!(seen >= 3, "{seen}");
        while let Ok(ev) = r.events.try_recv() {
            let m: ServerMessage = serde_json::from_slice(&ev.payload).unwrap();
            if matches!(m, ServerMessage::ExternalPosture(_)) {
                assert_eq!(ev.topic, Topic::External);
            }
        }
    }

    #[tokio::test]
    async fn damaged_external_json_is_reported_and_kept() {
        let bad = tempfile::tempdir().unwrap();
        let path = bad.path().join("external.json");
        std::fs::write(&path, "{").unwrap();
        let p2 = path.clone();
        let r = rig_ext(
            Ok(()),
            two_devices(),
            FakeEnv::new(),
            None,
            "",
            move |e| e.path = p2,
            None,
        );
        assert!(!r.handle.external_enabled);
        let eid = create_ext(&r, &["example.com"], &[]).await;
        for m in [
            r.handle.call(get_ext(&eid)).await,
            r.handle.call(start_ext(&eid)).await,
        ] {
            let ServerMessage::Error(e) = &m else {
                panic!("{m:?}")
            };
            assert_eq!(e.code, ErrorCode::Unavailable);
            assert!(e.message.contains("damaged"), "{}", e.message);
        }
        no_ext_lookups(&r);
        r.handle.shutdown().await;
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{");
    }

    #[tokio::test]
    async fn cancel_and_close_stop_the_run() {
        for close in [false, true] {
            let hold = Arc::new(Semaphore::new(0));
            let mut r = rig_ext(
                Ok(()),
                two_devices(),
                FakeEnv::new(),
                None,
                "",
                |_| {},
                Some(hold.clone()),
            );
            let eid = create_ext(&r, &["example.com"], &[]).await;
            assert!(posture(&r.handle.call(start_ext(&eid)).await).running);
            let m = if close {
                r.handle
                    .call(ClientMessage::CloseEngagement(p::EngagementRef {
                        id: None,
                        engagement_id: eid.clone(),
                    }))
                    .await
            } else {
                r.handle
                    .call(ClientMessage::CancelExternal(p::Simple { id: Some(73) }))
                    .await
            };
            assert!(
                matches!(m, ServerMessage::Ok(_) | ServerMessage::Engagements(_)),
                "{m:?}"
            );
            hold.add_permits(1000);
            let done = ext_done(&mut r.events).await;
            assert_eq!(done.state.as_deref(), Some("cancelled"), "close: {close}");
        }
    }

    #[tokio::test]
    async fn get_external_without_a_run() {
        let r = rig();
        let eid = create_ext(&r, &["example.com"], &[]).await;
        let p = posture(&r.handle.call(get_ext(&eid)).await);
        assert_eq!(p.id, Some(74));
        assert!(!p.running);
        assert!(p.steps.is_empty() && p.findings.is_empty() && p.hostnames.is_empty());
        assert!(p.crtsh);
        assert!(!p.internetdb);
        assert_eq!((p.started_ms, p.state), (None, None));
        assert_eq!(
            code(&r.handle.call(get_ext("eng-nope")).await),
            ErrorCode::NotFound
        );
    }

    #[test]
    fn big_posture_is_fitted_to_one_frame() {
        let finding = |i: usize, sev: Severity, state: &str| p::ProtoExternalFinding {
            key: format!("h{i}.example.com|ext.ct|expiry"),
            check_id: "ext.ct".into(),
            target: format!("h{i}.example.com"),
            severity: sev,
            title: "t".into(),
            evidence: "e".repeat(4000),
            remediation: "r".into(),
            state: state.into(),
            first_seen_ms: 1,
            last_seen_ms: 1,
        };
        let mut findings: Vec<_> = (0..300)
            .map(|i| finding(i, Severity::Medium, "resolved"))
            .collect();
        findings.extend((0..3000).map(|i| finding(i, Severity::Low, "open")));
        findings.insert(0, finding(9999, Severity::High, "open"));
        let big = p::ExternalPosture {
            id: None,
            engagement_id: "e".into(),
            running: false,
            progress: None,
            started_ms: None,
            finished_ms: None,
            state: None,
            steps: vec![],
            hostnames: vec![p::ExternalHostnames {
                domain: "example.com".into(),
                names: (0..500).map(|i| format!("h{i}.example.com")).collect(),
                truncated: false,
            }],
            findings,
            crtsh: true,
            internetdb: false,
        };
        let fit = fit_external(big);
        assert!(encoded_len(&ServerMessage::ExternalPosture(fit.clone())) <= FRAME_BUDGET);
        assert!(
            fit.findings
                .iter()
                .all(|f| f.evidence.len() <= EVIDENCE_SHORT)
        );
        assert_eq!(fit.hostnames[0].names.len(), HOSTNAMES_SHORT);
        assert!(fit.hostnames[0].truncated);
        assert_eq!(fit.findings[0].severity, Severity::High);
        assert!(fit.findings.iter().all(|f| f.state == "open"));
    }

    #[tokio::test]
    async fn report_for_external_only_engagement() {
        let mut r = rig();
        let eid = create_ext(&r, &["example.com"], &[]).await;
        let req = ClientMessage::GetReport(p::EngagementRef {
            id: Some(9),
            engagement_id: eid.clone(),
        });
        // Nothing to report before any run.
        let m = r.handle.call(req.clone()).await;
        assert_eq!(code(&m), ErrorCode::NotFound);
        assert!(format!("{m:?}").contains("no assessment or external run"));
        r.handle.call(start_ext(&eid)).await;
        ext_done(&mut r.events).await;
        let ServerMessage::Report(rep) = r.handle.call(req).await else {
            panic!("expected a report")
        };
        assert_eq!(rep.id, Some(9));
        assert!(rep.html.contains("<h2>External posture</h2>"));
        assert!(
            rep.html
                .contains("No device assessment was run for this engagement.")
        );
        assert!(rep.html.contains("domains example.com"));
        // The run's audit entries are in the appendix.
        assert!(rep.html.contains("ext.spf"));
    }

    // ---- NIS2 ----

    fn nis2_get(eid: &str) -> ClientMessage {
        ClientMessage::GetNis2(p::EngagementRef {
            id: Some(81),
            engagement_id: eid.into(),
        })
    }

    fn nis2_set(eid: &str, control: &str, answer: Option<p::Nis2Answer>) -> ClientMessage {
        ClientMessage::SetNis2Answer(Box::new(p::SetNis2Answer {
            id: Some(82),
            engagement_id: eid.into(),
            control_id: control.into(),
            answer,
        }))
    }

    fn nis2_report(eid: &str) -> ClientMessage {
        ClientMessage::GetNis2Report(p::EngagementRef {
            id: Some(83),
            engagement_id: eid.into(),
        })
    }

    fn nis2_answer(status: &str) -> p::Nis2Answer {
        p::Nis2Answer {
            status: status.into(),
            note: "Policy signed in March".into(),
            owner: "IT Manager".into(),
            priority: "high".into(),
            target_date: Some("2027-03-31".into()),
            override_reason: None,
            updated_ms: 5,
        }
    }

    fn nis2_snap(m: ServerMessage) -> p::Nis2Snapshot {
        match m {
            ServerMessage::Nis2(s) => s,
            other => panic!("expected nis2, got {other:?}"),
        }
    }

    fn nis2_control<'a>(s: &'a p::Nis2Snapshot, id: &str) -> &'a p::Nis2Control {
        s.controls.iter().find(|c| c.id == id).unwrap()
    }

    fn err_text(m: &ServerMessage) -> String {
        match m {
            ServerMessage::Error(e) => e.message.clone(),
            other => panic!("expected an error, got {other:?}"),
        }
    }

    /// A Devices actor that has never scanned anything.
    fn no_networks() -> DeviceSource {
        Arc::new(|m| {
            Box::pin(async move {
                match m {
                    ClientMessage::GetNetworks(_) => {
                        ServerMessage::NetworksSnapshot(p::NetworksSnapshot {
                            id: None,
                            networks: vec![],
                            active_scan: None,
                        })
                    }
                    _ => error(None, ErrorCode::NotFound, "unknown network"),
                }
            })
        })
    }

    fn scan_network(key: &str, cidr: &str, scanned: Option<i64>) -> p::ScanNetwork {
        p::ScanNetwork {
            key: key.into(),
            name: "Wi-Fi".into(),
            iface: "en0".into(),
            kind: "wifi".into(),
            cidr: cidr.into(),
            address: "192.168.77.20".into(),
            hosts: 254,
            attached: true,
            devices: 2,
            open_risks: 1,
            last_scan: scanned.map(|ms| p::ScanSummary {
                scan_id: 1,
                target: cidr.into(),
                profile: "quick".into(),
                started_ms: ms - 1000,
                finished_ms: Some(ms),
                status: "completed".into(),
                message: None,
                hosts_up: 2,
                open_ports: 2,
            }),
        }
    }

    fn device_risk(check: &str, title: &str) -> p::DeviceRisk {
        p::DeviceRisk {
            check_id: check.into(),
            port: Some(445),
            severity: Severity::High,
            title: title.into(),
            evidence: "x".into(),
            remediation: "y".into(),
            state: "open".into(),
            first_seen_ms: 1,
            last_seen_ms: 2,
        }
    }

    /// Two scanned networks, one inside the engagement's scope (`NET`) and one outside, plus an
    /// in-scope network never scanned. Each scanned network has one device with SMB v1 open
    /// and this Mac, whose (fake) telnet risk must be skipped.
    fn two_networks(asked: Arc<Mutex<Vec<String>>>) -> DeviceSource {
        const OUT_KEY: &str = "10.9.9.0/24@en1";
        Arc::new(move |m| {
            let asked = Arc::clone(&asked);
            Box::pin(async move {
                match m {
                    ClientMessage::GetNetworks(_) => {
                        ServerMessage::NetworksSnapshot(p::NetworksSnapshot {
                            id: None,
                            networks: vec![
                                scan_network(KEY, NET, Some(NOW - 60_000)),
                                scan_network(OUT_KEY, "10.9.9.0/24", Some(NOW - 60_000)),
                                scan_network("192.168.77.128/25@en2", "192.168.77.128/25", None),
                            ],
                            active_scan: None,
                        })
                    }
                    ClientMessage::GetDevices(g) => {
                        asked.lock().unwrap().push(format!("devices {}", g.network));
                        let ip = if g.network == KEY {
                            IN_SCOPE
                        } else {
                            "10.9.9.5"
                        };
                        let mut me = summary("192.168.77.20", "ip:192.168.77.20");
                        me.is_self = true;
                        ServerMessage::DevicesSnapshot(p::DevicesSnapshot {
                            id: None,
                            network: g.network,
                            devices: vec![summary(ip, "aa:aa:aa:aa:aa:05"), me],
                        })
                    }
                    ClientMessage::GetDevice(d) => {
                        asked
                            .lock()
                            .unwrap()
                            .push(format!("device {} {}", d.network, d.mac));
                        let mut dev = detail("192.168.77.5", &d.mac);
                        dev.risks = if d.mac.starts_with("ip:") {
                            vec![device_risk("telnet.open", "Telnet on this Mac")]
                        } else {
                            vec![device_risk("smb.v1", "SMB version 1 enabled")]
                        };
                        ServerMessage::Device(p::DeviceReply {
                            id: None,
                            network: d.network,
                            device: dev,
                        })
                    }
                    _ => error(None, ErrorCode::Internal, "unexpected"),
                }
            })
        })
    }

    #[tokio::test]
    async fn get_nis2_unknown_engagement_not_found() {
        let r = rig();
        for m in [
            nis2_get("eng-nope"),
            nis2_set("eng-nope", "a.policy", Some(nis2_answer("met"))),
            nis2_report("eng-nope"),
        ] {
            assert_eq!(code(&r.handle.call(m).await), ErrorCode::NotFound);
        }
        assert!(!r.path("nis2.json").exists());
    }

    #[tokio::test]
    async fn get_nis2_without_data_all_auto_not_assessed() {
        let r = rig_nis2(Some(no_networks()), |_, _| {});
        assert!(r.handle.nis2_enabled);
        let eid = create(&r, NET, &[]).await;
        let s = nis2_snap(r.handle.call(nis2_get(&eid)).await);
        assert_eq!(s.id, Some(81));
        assert_eq!(s.engagement_id, eid);
        assert_eq!(s.catalogue_version, "2026.1");
        assert!(s.draft);
        assert_eq!(s.measures.len(), 10);
        assert!(s.controls.iter().any(|c| c.kind == "auto"));
        for c in &s.controls {
            assert!(c.answer.is_none());
            match c.kind.as_str() {
                "auto" => {
                    assert_eq!(c.effective, "not_assessed", "{}", c.id);
                    assert_eq!(c.auto.as_ref().unwrap().status, "not_assessed");
                }
                "manual" => {
                    assert_eq!(c.effective, "not_answered", "{}", c.id);
                    assert!(c.auto.is_none());
                }
                k => panic!("unexpected kind {k}"),
            }
        }
        // Reading writes nothing.
        assert!(!r.path("nis2.json").exists());
    }

    #[tokio::test]
    async fn set_answer_then_get_returns_it_and_file_is_0600() {
        use std::os::unix::fs::PermissionsExt;
        let r = rig();
        let eid = create(&r, NET, &[]).await;
        let s = nis2_snap(
            r.handle
                .call(nis2_set(&eid, "a.policy", Some(nis2_answer("partly_met"))))
                .await,
        );
        assert_eq!(s.id, Some(82));
        let c = nis2_control(&s, "a.policy");
        assert_eq!(c.effective, "partly_met");
        let a = c.answer.as_ref().unwrap();
        // The daemon stamps its own time; the client's `updated_ms` is ignored.
        assert_eq!(a.updated_ms, NOW);
        assert_eq!(
            p::Nis2Answer {
                updated_ms: 5,
                ..a.clone()
            },
            nis2_answer("partly_met")
        );
        let again = nis2_snap(r.handle.call(nis2_get(&eid)).await);
        assert_eq!(nis2_control(&again, "a.policy"), c);
        let path = r.path("nis2.json");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let stored = netsec_assess::nis2::answers::Nis2Store::load(&path).unwrap();
        assert_eq!(stored.answers(&eid).unwrap()["a.policy"].updated_ms, NOW);
    }

    #[tokio::test]
    async fn set_answer_unknown_control_invalid_request() {
        let r = rig();
        let eid = create(&r, NET, &[]).await;
        let m = r
            .handle
            .call(nis2_set(&eid, "z.nope", Some(nis2_answer("met"))))
            .await;
        assert_eq!(code(&m), ErrorCode::InvalidRequest);
        assert!(err_text(&m).contains("z.nope"), "{m:?}");
        // Clearing an unknown control is refused too.
        let m = r.handle.call(nis2_set(&eid, "z.nope", None)).await;
        assert_eq!(code(&m), ErrorCode::InvalidRequest);
        // Strings the proto layer passes through are checked here.
        let mut bad = nis2_answer("great");
        let m = r
            .handle
            .call(nis2_set(&eid, "a.policy", Some(bad.clone())))
            .await;
        assert_eq!(code(&m), ErrorCode::InvalidRequest);
        bad.status = "not_answered".into();
        let m = r.handle.call(nis2_set(&eid, "a.policy", Some(bad))).await;
        assert_eq!(code(&m), ErrorCode::InvalidRequest);
        let mut bad = nis2_answer("met");
        bad.priority = "urgent".into();
        let m = r.handle.call(nis2_set(&eid, "a.policy", Some(bad))).await;
        assert_eq!(code(&m), ErrorCode::InvalidRequest);
        let mut bad = nis2_answer("met");
        bad.target_date = Some("2027-02-30".into());
        let m = r.handle.call(nis2_set(&eid, "a.policy", Some(bad))).await;
        assert_eq!(code(&m), ErrorCode::InvalidRequest);
        assert!(err_text(&m).contains("target_date"), "{m:?}");
        assert!(!r.path("nis2.json").exists());
    }

    #[tokio::test]
    async fn override_without_reason_invalid_request() {
        let r = rig();
        let eid = create(&r, NET, &[]).await;
        let m = r
            .handle
            .call(nis2_set(
                &eid,
                "j.insecure_protocols",
                Some(nis2_answer("met")),
            ))
            .await;
        assert_eq!(code(&m), ErrorCode::InvalidRequest);
        assert!(err_text(&m).contains("override_reason"), "{m:?}");
        let mut a = nis2_answer("not_applicable");
        a.override_reason = Some("No Windows hosts; SMB is not used".into());
        let s = nis2_snap(
            r.handle
                .call(nis2_set(&eid, "j.insecure_protocols", Some(a)))
                .await,
        );
        let c = nis2_control(&s, "j.insecure_protocols");
        assert_eq!(c.effective, "not_applicable");
        // The computed result is still shown next to the override.
        assert!(c.auto.is_some());
    }

    #[tokio::test]
    async fn clear_answer_with_null() {
        let r = rig();
        let eid = create(&r, NET, &[]).await;
        let before = nis2_snap(r.handle.call(nis2_get(&eid)).await);
        let computed = nis2_control(&before, "j.insecure_protocols")
            .effective
            .clone();
        let mut a = nis2_answer("not_met");
        a.override_reason = Some("Telnet seen on the printer during the workshop".into());
        r.handle
            .call(nis2_set(&eid, "j.insecure_protocols", Some(a)))
            .await;
        r.handle
            .call(nis2_set(&eid, "a.policy", Some(nis2_answer("met"))))
            .await;
        let s = nis2_snap(
            r.handle
                .call(nis2_set(&eid, "j.insecure_protocols", None))
                .await,
        );
        let c = nis2_control(&s, "j.insecure_protocols");
        assert!(c.answer.is_none());
        assert_eq!(c.effective, computed);
        let s = nis2_snap(r.handle.call(nis2_set(&eid, "a.policy", None)).await);
        let c = nis2_control(&s, "a.policy");
        assert!(c.answer.is_none());
        assert_eq!(c.effective, "not_answered");
        // Clearing what is not there is fine.
        let s = nis2_snap(r.handle.call(nis2_set(&eid, "a.policy", None)).await);
        assert_eq!(nis2_control(&s, "a.policy").effective, "not_answered");
        let stored = netsec_assess::nis2::answers::Nis2Store::load(&r.path("nis2.json")).unwrap();
        assert!(stored.answers(&eid).is_none());
    }

    #[tokio::test]
    async fn damaged_nis2_file_refuses_and_is_not_overwritten() {
        let r = rig_nis2(None, |d, _| {
            std::fs::write(d.join("nis2.json"), b"{").unwrap()
        });
        let eid = create(&r, NET, &[]).await;
        for m in [
            nis2_set(&eid, "a.policy", Some(nis2_answer("met"))),
            nis2_set(&eid, "a.policy", None),
            nis2_get(&eid),
            nis2_report(&eid),
        ] {
            let reply = r.handle.call(m).await;
            assert_eq!(code(&reply), ErrorCode::Unavailable);
            assert!(
                err_text(&reply).contains("nis2.json is damaged"),
                "{reply:?}"
            );
        }
        assert_eq!(std::fs::read(r.path("nis2.json")).unwrap(), b"{");
    }

    #[tokio::test]
    async fn nis2_report_contains_client_and_statement() {
        let r = rig();
        let eid = create(&r, NET, &[]).await;
        r.handle
            .call(nis2_set(&eid, "a.policy", Some(nis2_answer("met"))))
            .await;
        let ServerMessage::Nis2Report(rep) = r.handle.call(nis2_report(&eid)).await else {
            panic!("expected a NIS2 report")
        };
        assert_eq!(rep.id, Some(83));
        assert!(rep.html.starts_with("<!DOCTYPE html><html lang=\"en\">"));
        assert!(rep.html.contains("NIS2 readiness assessment"));
        assert!(rep.html.contains("Acme Ltd"));
        assert!(rep.html.contains("It is not a certification"));
        assert!(rep.html.contains("Article 20"));
        assert!(rep.html.contains("Policy signed in March"));
        // A report is not activity against client hosts: nothing in the audit log.
        assert!(!r.path("audit.log").exists());
    }

    #[tokio::test]
    async fn nis2_disabled_unavailable() {
        let r = rig_nis2(None, |_, c| c.enabled = false);
        assert!(!r.handle.nis2_enabled);
        let eid = create(&r, NET, &[]).await;
        for m in [
            nis2_get(&eid),
            nis2_set(&eid, "a.policy", Some(nis2_answer("met"))),
            nis2_report(&eid),
        ] {
            let reply = r.handle.call(m).await;
            assert_eq!(code(&reply), ErrorCode::Unavailable);
            assert!(
                err_text(&reply).contains("nis2.enabled = false"),
                "{reply:?}"
            );
        }
        assert!(!r.path("nis2.json").exists());
        // Assessment off (`--no-assess`, replay): NIS2 is off too.
        let r = rig_with(
            Err("replay mode".into()),
            two_devices(),
            FakeEnv::new(),
            None,
            "",
        );
        assert!(!r.handle.nis2_enabled);
        let reply = r.handle.call(nis2_get("eng-x")).await;
        assert_eq!(code(&reply), ErrorCode::Unavailable);
    }

    #[tokio::test]
    async fn nis2_save_failure_is_internal_and_memory_unchanged() {
        // The directory of the file does not exist: every save fails.
        let r = rig_nis2(None, |d, c| c.path = d.join("missing").join("nis2.json"));
        let eid = create(&r, NET, &[]).await;
        let m = r
            .handle
            .call(nis2_set(&eid, "a.policy", Some(nis2_answer("met"))))
            .await;
        assert_eq!(code(&m), ErrorCode::Internal);
        // The message is generic: nothing of the answer or the path.
        let text = err_text(&m);
        assert!(
            !text.contains("Policy signed") && !text.contains("missing"),
            "{text}"
        );
        let s = nis2_snap(r.handle.call(nis2_get(&eid)).await);
        let c = nis2_control(&s, "a.policy");
        assert!(c.answer.is_none());
        assert_eq!(c.effective, "not_answered");
    }

    #[tokio::test]
    async fn nis2_works_on_a_closed_engagement() {
        let r = rig();
        let eid = create(&r, NET, &[]).await;
        let closed = r
            .handle
            .call(ClientMessage::CloseEngagement(p::EngagementRef {
                id: None,
                engagement_id: eid.clone(),
            }))
            .await;
        assert!(!matches!(closed, ServerMessage::Error(_)), "{closed:?}");
        let s = nis2_snap(
            r.handle
                .call(nis2_set(&eid, "a.policy", Some(nis2_answer("met"))))
                .await,
        );
        assert_eq!(nis2_control(&s, "a.policy").effective, "met");
        assert!(matches!(
            r.handle.call(nis2_report(&eid)).await,
            ServerMessage::Nis2Report(_)
        ));
    }

    /// `two_networks`, except that once `armed`, the in-scope network's `GetDevices` fails
    /// (`fail_list`) or its one device's `GetDevice` fails.
    fn failing_devices(fail_list: bool, armed: Arc<AtomicBool>) -> DeviceSource {
        let inner = two_networks(Arc::new(Mutex::new(Vec::new())));
        Arc::new(move |m| {
            let fail = armed.load(Ordering::SeqCst)
                && match &m {
                    ClientMessage::GetDevices(g) => fail_list && g.network == KEY,
                    ClientMessage::GetDevice(d) => {
                        !fail_list && d.network == KEY && !d.mac.starts_with("ip:")
                    }
                    _ => false,
                };
            if fail {
                Box::pin(async { error(None, ErrorCode::Unavailable, "devices busy") })
            } else {
                inner(m)
            }
        })
    }

    /// Runs an assessment of `eid` on the rig's network, linking that network to it.
    async fn link_by_run(r: &mut Rig, eid: &str) {
        let started = r.handle.call(start_msg(eid, &[])).await;
        assert!(!matches!(started, ServerMessage::Error(_)), "{started:?}");
        assert_eq!(wait_done(&mut r.events).await.state, "done");
    }

    #[tokio::test]
    async fn failed_device_reads_are_never_met() {
        for fail_list in [true, false] {
            let armed = Arc::new(AtomicBool::new(false));
            let mut r = rig_nis2(
                Some(failing_devices(fail_list, Arc::clone(&armed))),
                |_, _| {},
            );
            let eid = create(&r, NET, &[]).await;
            link_by_run(&mut r, &eid).await;
            armed.store(true, Ordering::SeqCst);
            let s = nis2_snap(r.handle.call(nis2_get(&eid)).await);
            let auto = nis2_control(&s, "j.insecure_protocols")
                .auto
                .clone()
                .unwrap();
            assert_eq!(
                auto.status, "not_assessed",
                "fail_list {fail_list}: {auto:?}"
            );
            assert!(auto.evidence[0].contains(NET), "{auto:?}");
            assert!(auto.evidence[0].contains("could not be read in full"));
            // A device list that could not be read gives no inventory either; a list read
            // with a failed detail still counts its devices.
            let inv = nis2_control(&s, "i.assets").auto.clone().unwrap();
            if fail_list {
                assert_eq!(inv.status, "not_assessed", "{inv:?}");
            } else {
                assert_eq!(inv.status, "met", "{inv:?}");
            }
        }
    }

    #[tokio::test]
    async fn snapshot_reads_risks_from_in_scope_network_only() {
        let asked = Arc::new(Mutex::new(Vec::new()));
        let mut r = rig_nis2(Some(two_networks(Arc::clone(&asked))), |_, _| {});
        let eid = create(&r, NET, &[]).await;
        link_by_run(&mut r, &eid).await;
        asked.lock().unwrap().clear();
        let s = nis2_snap(r.handle.call(nis2_get(&eid)).await);
        let c = nis2_control(&s, "j.insecure_protocols");
        let auto = c.auto.as_ref().unwrap();
        assert_eq!(auto.status, "not_met");
        assert_eq!(auto.evidence.len(), 1, "{:?}", auto.evidence);
        assert!(auto.evidence[0].contains(NET));
        assert!(auto.evidence[0].contains("smb.v1"));
        assert!(auto.evidence.iter().all(|l| !l.contains("10.9.9.0")));
        // This Mac is not one of the client's devices.
        assert!(auto.evidence.iter().all(|l| !l.contains("telnet")));
        assert_eq!(auto.as_of_ms, Some(NOW - 60_000));
        // Only the scanned in-scope network makes the inventory.
        let inv = nis2_control(&s, "i.assets").auto.as_ref().unwrap();
        assert_eq!(inv.evidence.len(), 1, "{:?}", inv.evidence);
        assert!(inv.evidence[0].contains(NET));
        let asked = asked.lock().unwrap().clone();
        assert_eq!(
            asked,
            [
                format!("devices {KEY}"),
                format!("device {KEY} aa:aa:aa:aa:aa:05")
            ]
        );
    }

    /// Two Devices networks with the same CIDR (`NET`) behind different gateways: `KEY`, the
    /// one the Mac is on, and another site's. `KEY` holds 192.168.77.5 (SMB v1, in scope),
    /// 192.168.77.50 (Telnet, outside a /28 scope) and this Mac; the other holds
    /// 192.168.77.9 (Redis without auth). Device versions match no CVE.
    fn same_cidr_networks(asked: Arc<Mutex<Vec<String>>>) -> DeviceSource {
        const OTHER: &str = "192.168.77.0/24@bb:bb:bb:bb:bb:01";
        Arc::new(move |m| {
            let asked = Arc::clone(&asked);
            Box::pin(async move {
                match m {
                    ClientMessage::GetNetworks(_) => {
                        ServerMessage::NetworksSnapshot(p::NetworksSnapshot {
                            id: None,
                            networks: vec![
                                scan_network(OTHER, NET, Some(NOW - 30_000)),
                                scan_network(KEY, NET, Some(NOW - 60_000)),
                            ],
                            active_scan: None,
                        })
                    }
                    ClientMessage::GetDevices(g) => {
                        asked.lock().unwrap().push(format!("devices {}", g.network));
                        let mut me = summary("192.168.77.20", "ip:192.168.77.20");
                        me.is_self = true;
                        let devices = if g.network == KEY {
                            vec![
                                summary(IN_SCOPE, "aa:aa:aa:aa:aa:05"),
                                summary(OUT_OF_SCOPE, "aa:aa:aa:aa:aa:32"),
                                me,
                            ]
                        } else {
                            vec![summary("192.168.77.9", "cc:cc:cc:cc:cc:09"), me]
                        };
                        ServerMessage::DevicesSnapshot(p::DevicesSnapshot {
                            id: None,
                            network: g.network,
                            devices,
                        })
                    }
                    ClientMessage::GetDevice(d) => {
                        asked
                            .lock()
                            .unwrap()
                            .push(format!("device {} {}", d.network, d.mac));
                        let (ip, risk) = match d.mac.as_str() {
                            "aa:aa:aa:aa:aa:05" => (IN_SCOPE, ("smb.v1", "SMB version 1 enabled")),
                            "aa:aa:aa:aa:aa:32" => (OUT_OF_SCOPE, ("telnet.open", "Telnet")),
                            "cc:cc:cc:cc:cc:09" => ("192.168.77.9", ("redis.no_auth", "Redis")),
                            _ => ("192.168.77.20", ("telnet.open", "Telnet on this Mac")),
                        };
                        let mut dev = detail(ip, &d.mac);
                        dev.ports[0].version = Some("nginx 1.25.3".into());
                        if let Some(h) = dev.ports[0].http.as_mut() {
                            h.server = Some("nginx/1.25.3".into());
                        }
                        dev.risks = vec![device_risk(risk.0, risk.1)];
                        ServerMessage::Device(p::DeviceReply {
                            id: None,
                            network: d.network,
                            device: dev,
                        })
                    }
                    _ => error(None, ErrorCode::Internal, "unexpected"),
                }
            })
        })
    }

    #[tokio::test]
    async fn nis2_reads_only_networks_linked_by_a_run() {
        let asked = Arc::new(Mutex::new(Vec::new()));
        let mut r = rig_nis2(Some(same_cidr_networks(Arc::clone(&asked))), |_, _| {});
        let eid = create(&r, "192.168.77.0/28", &[]).await;
        // No run yet: no network belongs to the engagement, whatever its CIDR.
        let s = nis2_snap(r.handle.call(nis2_get(&eid)).await);
        for id in ["i.assets", "j.insecure_protocols"] {
            let auto = nis2_control(&s, id).auto.clone().unwrap();
            assert_eq!(auto.status, "not_assessed", "{id}");
            assert_eq!(
                auto.evidence,
                ["No device scan is linked to this engagement: run a device assessment for it"]
            );
        }
        assert!(
            asked.lock().unwrap().is_empty(),
            "{:?}",
            asked.lock().unwrap()
        );
        // A run on the Mac's network links that network (its key) to the engagement.
        let started = r.handle.call(start_msg(&eid, &[])).await;
        assert!(!matches!(started, ServerMessage::Error(_)), "{started:?}");
        assert_eq!(wait_done(&mut r.events).await.state, "done");
        let stored = Assessments::load(&r.path("assessments.json")).unwrap();
        assert_eq!(stored.get(&eid).unwrap().network_keys, [KEY]);
        asked.lock().unwrap().clear();
        let s = nis2_snap(r.handle.call(nis2_get(&eid)).await);
        let c = nis2_control(&s, "j.insecure_protocols")
            .auto
            .clone()
            .unwrap();
        assert_eq!(c.status, "not_met");
        // Only the in-scope device of the linked network: not the other site's Redis, not the
        // Telnet on an address outside the scope, not this Mac.
        assert_eq!(c.evidence.len(), 1, "{:?}", c.evidence);
        assert!(c.evidence[0].contains("smb.v1"), "{:?}", c.evidence);
        assert!(
            c.evidence[0].ends_with(&format!("on {IN_SCOPE}")),
            "{:?}",
            c.evidence
        );
        let inv = nis2_control(&s, "i.assets").auto.clone().unwrap();
        assert_eq!(inv.status, "met");
        assert_eq!(inv.evidence.len(), 1, "{:?}", inv.evidence);
        assert!(inv.evidence[0].contains(": 1 devices in scope"), "{inv:?}");
        let asked = asked.lock().unwrap().clone();
        assert!(asked.iter().all(|a| a.contains(KEY)), "{asked:?}");
        // The clean vulnerability results state their coverage.
        let kev = nis2_control(&s, "e.kev").auto.clone().unwrap();
        assert_eq!(kev.status, "met", "{kev:?}");
        assert!(
            kev.evidence[0].ends_with("; 1 of 1 devices assessed"),
            "{kev:?}"
        );
    }

    #[tokio::test]
    async fn nis2_without_cve_data_has_no_clean_vulnerability_result() {
        let mut r = rig_nis2(
            Some(same_cidr_networks(Arc::new(Mutex::new(Vec::new())))),
            |_, _| {},
        );
        let eid = create(&r, "192.168.77.0/28", &[]).await;
        r.handle.call(start_msg(&eid, &[])).await;
        assert_eq!(wait_done(&mut r.events).await.state, "done");
        let s = nis2_snap(r.handle.call(nis2_get(&eid)).await);
        assert_eq!(nis2_control(&s, "e.kev").effective, "met");
        // The CVE database goes away: "no vulnerability found" is no longer known.
        std::fs::remove_file(r.path("cve.db")).unwrap();
        let s = nis2_snap(r.handle.call(nis2_get(&eid)).await);
        for id in ["e.kev", "e.high"] {
            let a = nis2_control(&s, id).auto.clone().unwrap();
            assert_eq!(a.status, "not_assessed", "{id}: {a:?}");
            assert!(
                a.evidence[0].contains("no vulnerability data was loaded"),
                "{a:?}"
            );
        }
        assert_eq!(nis2_control(&s, "i.default_creds").effective, "met");
    }
}
