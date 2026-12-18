//! The intel actor: owns the stored abuse.ch lists and the update job, and
//! hands the hub a new [`Matcher`] after each update. Matching itself happens
//! in the hub, where flows already become "rules" alerts; this file also
//! builds those alerts ([`flow_alerts`], [`dns_alerts`]).
//!
//! An update runs only when a client asks (`update_intel`), one at a time,
//! never more often than every 5 minutes, and never in replay mode or with
//! `intel.enabled = false`. Each list is fetched whole; nothing about this
//! Mac's traffic is sent.
//!
//! Secrets: the abuse.ch Auth-Key is handed straight to the job as an
//! [`AuthKey`] (redacted `Debug`, no `Display`). Requests are never formatted
//! into log lines, and statuses carry only the per-feed messages of
//! `netsec_intel`, which never hold a URL.

use crate::alerts::NewAlert;
use crate::config::IntelConfig;
use crate::hub::{Event, HubHandle, HubReq};
use futures::future::BoxFuture;
use netsec_intel::update::{self, AuthKey, FeedUrls, Fetch, FetchError, HttpFetch, UpdateSummary};
use netsec_intel::{Feed, FeedState, Hit, Matcher, Store};
use netsec_proto::v1::{self as p, ClientMessage, ErrorCode, ServerMessage, Topic};
use std::future::Future;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// abuse.ch: "Please do not fetch it more often than every 5 minutes."
pub const MIN_INTERVAL_MS: i64 = 5 * 60 * 1000;
pub const TOOL_ID: &str = "intel.match";
const NOT_PROOF: &str = "This is a match against a public list, not proof of infection.";

pub type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

/// What an update job is given. Deliberately no `Debug`: it carries the key.
pub struct Job {
    pub store: Store,
    pub urls: FeedUrls,
    pub key: Option<AuthKey>,
    pub now_ms: i64,
    pub progress: Arc<dyn Fn(Feed) + Send + Sync>,
    pub cancel: CancellationToken,
}

/// Runs one update and gives the store back. Production downloads over
/// HTTPS; tests supply canned bodies (no network).
pub type Updater = Arc<dyn Fn(Job) -> BoxFuture<'static, (Store, UpdateSummary)> + Send + Sync>;

pub fn fetch_updater<F: Fetch + Send + Sync + 'static>(fetch: Arc<F>) -> Updater {
    Arc::new(move |mut j: Job| {
        let fetch = Arc::clone(&fetch);
        Box::pin(async move {
            let s = update::update(
                &mut j.store,
                &*fetch,
                &j.urls,
                j.key.as_ref(),
                j.now_ms,
                &*j.progress,
                &j.cancel,
            )
            .await;
            (j.store, s)
        })
    })
}

/// A fetcher that always fails (the HTTP client could not be built).
struct Broken(FetchError);

impl Fetch for Broken {
    fn get(&self, _: &str, _: usize) -> impl Future<Output = Result<Vec<u8>, FetchError>> + Send {
        let e = self.0;
        async move { Err(e) }
    }
}

pub fn real_updater() -> Updater {
    match HttpFetch::new() {
        Ok(h) => fetch_updater(Arc::new(h)),
        Err(e) => fetch_updater(Arc::new(Broken(e))),
    }
}

pub struct Seams {
    pub now: Clock,
    pub updater: Updater,
}

pub enum Req {
    Call {
        msg: ClientMessage,
        reply: oneshot::Sender<ServerMessage>,
    },
    Snapshot {
        id: Option<u64>,
        reply: oneshot::Sender<Vec<ServerMessage>>,
    },
    Shutdown {
        reply: oneshot::Sender<()>,
    },
}

#[derive(Clone)]
pub struct IntelHandle {
    tx: mpsc::Sender<Req>,
    /// Matching is on (reported by `get_tools`).
    pub enabled: bool,
}

fn error(id: Option<u64>, code: ErrorCode, message: impl Into<String>) -> ServerMessage {
    ServerMessage::Error(p::ErrorMsg {
        id,
        code,
        message: message.into(),
    })
}

impl IntelHandle {
    pub async fn call(&self, msg: ClientMessage) -> ServerMessage {
        let id = msg.id();
        let (reply, rx) = oneshot::channel();
        if self.tx.send(Req::Call { msg, reply }).await.is_err() {
            return error(id, ErrorCode::Unavailable, "threat intel stopped");
        }
        rx.await
            .unwrap_or_else(|_| error(id, ErrorCode::Internal, "threat intel stopped"))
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

fn now_ms() -> i64 {
    netsec_core::Timestamp::now().as_millis()
}

/// Starts the actor. `updates` is `Err(why)` when updates are refused
/// (replay mode); `intel.enabled = false` turns matching off too.
pub fn start(
    cfg: &IntelConfig,
    updates: Result<(), String>,
    hub: HubHandle,
) -> (IntelHandle, JoinHandle<()>) {
    start_with(
        cfg,
        updates,
        hub,
        Seams {
            now: Arc::new(now_ms),
            updater: real_updater(),
        },
    )
}

pub fn start_with(
    cfg: &IntelConfig,
    updates: Result<(), String>,
    hub: HubHandle,
    seams: Seams,
) -> (IntelHandle, JoinHandle<()>) {
    let allowed = if cfg.enabled {
        updates
    } else {
        Err("intel.enabled = false".to_string())
    };
    if let Err(why) = &allowed {
        tracing::info!(reason = %why, "threat-intel updates are off");
    }
    let (tx, rx) = mpsc::channel(32);
    let (jobs_tx, jobs_rx) = mpsc::unbounded_channel();
    let (matchers, matchers_rx) = mpsc::unbounded_channel();
    tokio::spawn(forward_matchers(matchers_rx, hub.req.clone()));
    let handle = IntelHandle {
        tx,
        enabled: cfg.enabled,
    };
    let actor = Actor {
        enabled: cfg.enabled,
        allowed,
        path: cfg.path.clone(),
        urls: cfg.urls(),
        cfg_key: (!cfg.abuse_ch_key.is_empty())
            .then(|| AuthKey::new(&cfg.abuse_ch_key))
            .flatten(),
        store: Some(Store::default()),
        damaged: false,
        damaged_note: None,
        view: View::default(),
        job: None,
        note: None,
        hub,
        seams,
        jobs_tx,
        matchers,
    };
    (handle, tokio::spawn(actor.run(rx, jobs_rx)))
}

enum JobMsg {
    Progress(Feed),
    Done {
        store: Store,
        summary: UpdateSummary,
        matcher: Arc<Matcher>,
        saved: Result<(), String>,
    },
    /// The job task ended without reporting (a panic).
    Crashed,
}

struct Running {
    cancel: CancellationToken,
    progress: String,
}

/// What the status shows, kept while a job owns the store.
#[derive(Default, Clone)]
struct View {
    feeds: Vec<p::IntelFeedStatus>,
    total: u64,
}

fn view(store: &Store) -> View {
    let feeds = Feed::ALL
        .into_iter()
        .map(|f| {
            let r = store.get(f);
            p::IntelFeedStatus {
                id: f.id().into(),
                name: f.name().into(),
                entries: r.map_or(0, |r| r.entries()),
                updated_ms: r.and_then(|r| r.updated_ms),
                state: match r.map_or(FeedState::Never, |r| r.state) {
                    FeedState::Never => p::IntelFeedState::Never,
                    FeedState::Ok => p::IntelFeedState::Ok,
                    FeedState::NeedsKey => p::IntelFeedState::NeedsKey,
                    FeedState::Failed => p::IntelFeedState::Failed,
                },
                error: r.and_then(|r| r.error.clone()),
            }
        })
        .collect();
    View {
        feeds,
        total: store.total(),
    }
}

/// "3 min 20 s", "45 s".
fn wait_text(ms: i64) -> String {
    let secs = (ms.max(0) + 999) / 1000;
    match (secs / 60, secs % 60) {
        (0, s) => format!("{s} s"),
        (m, 0) => format!("{m} min"),
        (m, s) => format!("{m} min {s} s"),
    }
}

struct Actor {
    enabled: bool,
    allowed: Result<(), String>,
    path: PathBuf,
    urls: FeedUrls,
    /// From `[intel] abuse_ch_key`. Never logged or shown.
    cfg_key: Option<AuthKey>,
    /// `None` while an update job owns it.
    store: Option<Store>,
    /// The file on disk could not be read: never overwrite it unless an
    /// update brought new entries.
    damaged: bool,
    /// Why the file is damaged; shown until an update stores data.
    damaged_note: Option<String>,
    view: View,
    job: Option<Running>,
    /// A note on the last update (cancelled, could not save, damaged file).
    note: Option<String>,
    hub: HubHandle,
    seams: Seams,
    jobs_tx: mpsc::UnboundedSender<JobMsg>,
    /// New matchers for the hub, in order (see [`forward_matchers`]).
    matchers: mpsc::UnboundedSender<Arc<Matcher>>,
}

/// Hands the hub each new matcher in turn, one send finished before the next.
async fn forward_matchers(
    mut rx: mpsc::UnboundedReceiver<Arc<Matcher>>,
    hub: mpsc::Sender<HubReq>,
) {
    while let Some(m) = rx.recv().await {
        if hub.send(HubReq::SetIntel(m)).await.is_err() {
            break;
        }
    }
}

impl Actor {
    async fn run(
        mut self,
        mut reqs: mpsc::Receiver<Req>,
        mut jobs: mpsc::UnboundedReceiver<JobMsg>,
    ) {
        if self.enabled {
            self.load().await;
        }
        self.view = view(self.store.as_ref().expect("no job yet"));
        loop {
            tokio::select! {
                biased;
                r = reqs.recv() => match r {
                    Some(Req::Call { msg, reply }) => {
                        let m = self.call(msg);
                        let _ = reply.send(m);
                    }
                    Some(Req::Snapshot { id, reply }) => {
                        let _ = reply.send(vec![ServerMessage::IntelStatus(self.status(id))]);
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
                Some(m) = jobs.recv() => self.on_job(m).await,
            }
        }
        tracing::info!("intel actor stopped");
    }

    /// Reads the stored lists off the actor's thread and gives the hub its matcher.
    async fn load(&mut self) {
        let path = self.path.clone();
        let loaded = tokio::task::spawn_blocking(move || {
            Store::load(&path).map(|s| {
                let m = Arc::new(Matcher::new(&s));
                (s, m)
            })
        })
        .await;
        match loaded {
            Ok(Ok((s, m))) => {
                tracing::info!(entries = s.total(), "threat-intel lists loaded");
                self.store = Some(s);
                self.send_matcher(m);
            }
            Ok(Err(e)) => {
                tracing::error!(error = %e, path = %self.path.display(), "cannot read the threat-intel lists; matching nothing until an update");
                self.damaged = true;
                self.damaged_note = Some(format!("{e}. Update to replace it."));
                self.note = self.damaged_note.clone();
            }
            Err(_) => {
                tracing::error!("reading the threat-intel lists stopped unexpectedly");
                self.damaged = true;
            }
        }
    }

    /// The hub swaps the pointer; nothing is built on its task. Matchers
    /// go through one queue to [`forward_matchers`], so they reach the hub
    /// in the order they were made without holding up the actor.
    fn send_matcher(&self, m: Arc<Matcher>) {
        let _ = self.matchers.send(m);
    }

    async fn shutdown(&mut self, jobs: &mut mpsc::UnboundedReceiver<JobMsg>) {
        if let Some(j) = &self.job {
            j.cancel.cancel();
        }
        while self.job.is_some() {
            match tokio::time::timeout(Duration::from_secs(2), jobs.recv()).await {
                Ok(Some(m)) => self.on_job(m).await,
                _ => break,
            }
        }
    }

    fn publish(&self) {
        if self.hub.events.receiver_count() > 0 {
            let msg = ServerMessage::IntelStatus(self.status(None));
            let payload = serde_json::to_vec(&msg).expect("server messages always serialize");
            let _ = self.hub.events.send(Event {
                topic: Topic::Intel,
                payload: payload.into(),
            });
        }
    }

    fn status(&self, id: Option<u64>) -> p::IntelStatus {
        p::IntelStatus {
            id,
            feeds: self.view.feeds.clone(),
            updating: self.job.is_some(),
            total: self.view.total,
            progress: match &self.job {
                Some(j) => Some(j.progress.clone()),
                None if !self.enabled => Some("threat intel is off (intel.enabled = false)".into()),
                None => self.note.clone(),
            },
        }
    }

    /// Every intel request is listed here: a new variant is a compile error, not a no-op.
    fn call(&mut self, msg: ClientMessage) -> ServerMessage {
        let id = msg.id();
        match msg {
            ClientMessage::GetIntelStatus(_) => ServerMessage::IntelStatus(self.status(id)),
            ClientMessage::UpdateIntel(u) => self.update(id, u.abuse_ch_key),
            ClientMessage::CancelIntelUpdate(_) => {
                if let Some(j) = &self.job {
                    tracing::info!("threat-intel update cancelled by client");
                    j.cancel.cancel();
                }
                ServerMessage::Ok(p::Simple { id })
            }
            _ => error(id, ErrorCode::Internal, "not a threat-intel request"),
        }
    }

    fn update(&mut self, id: Option<u64>, key: Option<String>) -> ServerMessage {
        if let Err(why) = &self.allowed {
            return error(
                id,
                ErrorCode::Unavailable,
                format!("threat-intel updates are off: {why}"),
            );
        }
        if self.job.is_some() {
            return error(
                id,
                ErrorCode::Busy,
                "a threat-intel update is already running",
            );
        }
        let now = (self.seams.now)();
        if let Some(last) = self.store.as_ref().and_then(Store::last_success_ms) {
            let wait = last + MIN_INTERVAL_MS - now;
            if wait > 0 {
                return error(
                    id,
                    ErrorCode::RateLimited,
                    format!(
                        "abuse.ch asks for at most one download every 5 minutes; the lists can be updated again in {}",
                        wait_text(wait)
                    ),
                );
            }
        }
        // The request's key wins over the configured one. It goes straight to the job.
        let key = match key {
            Some(k) => match AuthKey::new(&k) {
                Some(k) => Some(k),
                None => {
                    return error(
                        id,
                        ErrorCode::InvalidRequest,
                        "the abuse.ch Auth-Key has characters it cannot have",
                    );
                }
            },
            None => self.cfg_key.clone(),
        };
        let Some(store) = self.store.take() else {
            return error(
                id,
                ErrorCode::Busy,
                "a threat-intel update is already running",
            );
        };
        let cancel = CancellationToken::new();
        let progress_tx = self.jobs_tx.clone();
        let job = Job {
            store,
            urls: self.urls.clone(),
            key,
            now_ms: now,
            progress: Arc::new(move |f| {
                let _ = progress_tx.send(JobMsg::Progress(f));
            }),
            cancel: cancel.clone(),
        };
        let updater = Arc::clone(&self.seams.updater);
        let path = self.path.clone();
        let damaged = self.damaged;
        let tx = self.jobs_tx.clone();
        let work = tokio::spawn(async move {
            let (store, summary) = updater(job).await;
            // The update parses each list on the blocking pool. Saving and
            // building the matcher are slow on big lists too: there as well.
            // A damaged file is replaced only by an update that brought entries.
            let keep_file = damaged && summary.updated.is_empty();
            let (store, saved, matcher) = tokio::task::spawn_blocking(move || {
                let saved = if keep_file {
                    Ok(())
                } else {
                    store.save(&path).map_err(|e| e.kind().to_string())
                };
                let m = Arc::new(Matcher::new(&store));
                (store, saved, m)
            })
            .await
            .expect("save and build do not panic");
            let _ = tx.send(JobMsg::Done {
                store,
                summary,
                matcher,
                saved,
            });
        });
        let tx = self.jobs_tx.clone();
        tokio::spawn(async move {
            if work.await.is_err() {
                let _ = tx.send(JobMsg::Crashed);
            }
        });
        // The note stays until the job ends: a damaged-file note is cleared
        // only by an update that stores data.
        self.job = Some(Running {
            cancel,
            progress: "starting".into(),
        });
        tracing::info!("threat-intel update started");
        ServerMessage::IntelStatus(self.status(id))
    }

    async fn on_job(&mut self, m: JobMsg) {
        match m {
            JobMsg::Progress(f) => {
                if let Some(j) = &mut self.job {
                    j.progress = f.name().into();
                }
                self.publish();
            }
            JobMsg::Done {
                store,
                summary,
                matcher,
                saved,
            } => {
                self.job = None;
                if !summary.updated.is_empty() && saved.is_ok() {
                    self.damaged = false;
                    self.damaged_note = None;
                }
                self.note = if self.damaged && self.damaged_note.is_some() {
                    self.damaged_note.clone()
                } else if summary.cancelled {
                    Some("update cancelled".into())
                } else {
                    None
                };
                if let Err(e) = saved {
                    tracing::error!(error = %e, path = %self.path.display(), "cannot save the threat-intel lists");
                    self.note = Some(format!(
                        "the lists could not be saved ({e}); they are used until netsecd restarts"
                    ));
                }
                tracing::info!(
                    updated = summary.updated.len(),
                    failed = summary.failed.len(),
                    needs_key = summary.needs_key.len(),
                    cancelled = summary.cancelled,
                    entries = store.total(),
                    "threat-intel update finished"
                );
                self.view = view(&store);
                self.store = Some(store);
                self.send_matcher(matcher);
                self.publish();
            }
            JobMsg::Crashed => {
                tracing::error!("threat-intel update stopped unexpectedly");
                self.job = None;
                // The job owned the store: read the file again, on the blocking pool.
                let path = self.path.clone();
                let loaded = tokio::task::spawn_blocking(move || Store::load(&path)).await;
                let s = match loaded {
                    Ok(Ok(s)) => s,
                    Ok(Err(e)) => {
                        self.damaged = true;
                        self.damaged_note = Some(format!("{e}. Update to replace it."));
                        Store::default()
                    }
                    Err(_) => {
                        self.damaged = true;
                        Store::default()
                    }
                };
                self.view = view(&s);
                self.store = Some(s);
                self.note = Some("the update stopped unexpectedly".into());
                self.publish();
            }
        }
    }
}

// ---- alerts ------------------------------------------------------------------

fn is_unknown(app: Option<&p::AppRef>) -> bool {
    app.is_none_or(|a| a.pid == 0 && a.name == "Unknown")
}

fn app_label(app: Option<&p::AppRef>) -> String {
    match app {
        Some(a) if !is_unknown(Some(a)) => a.name.clone(),
        _ => "An unknown app".into(),
    }
}

/// [`app_label`] for the middle of a sentence.
fn app_label_lower(app: Option<&p::AppRef>) -> String {
    match app {
        Some(a) if !is_unknown(Some(a)) => a.name.clone(),
        _ => "an unknown app".into(),
    }
}

/// Where a match was seen.
enum Seen<'a> {
    Flow {
        flow: &'a p::Flow,
        ip: IpAddr,
        host: Option<&'a str>,
    },
    Dns {
        event: &'a p::DnsEvent,
        name: &'a str,
    },
}

fn alert(
    hit: &Hit,
    app: Option<&p::AppRef>,
    app_key: Option<&str>,
    seen: Seen<'_>,
    now: i64,
) -> NewAlert {
    let i = &hit.indicator;
    let feed = i.feed.name();
    let who = app_label(app);
    let listed = if i.threat.is_empty() {
        format!("{feed} lists {}.", i.value)
    } else {
        format!("{feed} lists {} ({}).", i.value, i.threat)
    };
    let (title, what, flow_id, data_extra) = match &seen {
        Seen::Flow { flow, ip, host } => {
            let kind = if host.is_some() {
                "a host"
            } else {
                "an address"
            };
            let target = match host {
                Some(h) => format!("{h} ({ip} port {})", flow.remote.port),
                None => format!("{ip} port {}", flow.remote.port),
            };
            // Word it by direction: an inbound connection is not the app's doing.
            let lower = app_label_lower(app);
            let (title, what) = match flow.direction {
                p::Direction::Outbound => (
                    format!("{who} connected to {kind} on the {feed} list"),
                    format!("{who} connected to {target}."),
                ),
                p::Direction::Inbound => (
                    format!("Connection from {kind} on the {feed} list to {lower}"),
                    format!("A connection came from {target} to {lower}."),
                ),
                p::Direction::Unknown => (
                    format!("Connection between {lower} and {kind} on the {feed} list"),
                    format!("{who} had a connection with {target}."),
                ),
            };
            (
                title,
                what,
                Some(flow.id),
                serde_json::json!({
                    "source": "flow",
                    "remote_ip": ip.to_string(),
                    "remote_port": flow.remote.port,
                    "host": host,
                }),
            )
        }
        Seen::Dns { event, name } => {
            let title = if is_unknown(app) {
                format!("A DNS lookup matched a host on the {feed} list")
            } else {
                format!("{who} looked up a host on the {feed} list")
            };
            (
                title,
                format!("{who} looked up {name}."),
                None,
                serde_json::json!({
                    "source": "dns",
                    "host": name,
                    "query": event.query,
                }),
            )
        }
    };
    let mut detail = format!("{what} {listed}");
    if i.feed == Feed::Urlhaus {
        detail.push_str(" URLhaus lists hosts that served malware; many are compromised legitimate sites, so the site itself may be harmless now.");
    }
    if let Some(ms) = hit.list_updated_ms {
        detail.push_str(&format!(
            " The list was last updated {}.",
            netsec_intel::format_utc(ms)
        ));
    }
    detail.push(' ');
    detail.push_str(NOT_PROOF);
    let mut data = serde_json::json!({
        "indicator": i.value,
        "kind": i.kind,
        "feed": i.feed.id(),
        "feed_name": feed,
        "threat": i.threat,
        "first_seen": i.first_seen,
        "list_updated_ms": hit.list_updated_ms,
    });
    if let (Some(d), Some(extra)) = (data.as_object_mut(), data_extra.as_object()) {
        d.extend(extra.clone());
    }
    let app_part = match app_key {
        Some(k) if !is_unknown(app) => k,
        _ => "-",
    };
    NewAlert {
        key: Some(format!("intel:{}:{app_part}", i.value)),
        tool_id: TOOL_ID.into(),
        severity: if i.is_c2() {
            p::Severity::High
        } else {
            p::Severity::Medium
        },
        title,
        detail,
        ts_ms: now,
        flow_id,
        app: app.filter(|a| !is_unknown(Some(a))).cloned(),
        rule_id: None,
        data,
    }
}

/// Alerts for a flow whose app is known: its remote address and port, then
/// its TLS server name and DNS name. `seen` holds the indicators this flow
/// already alerted on, so a flow counts once per indicator.
pub fn flow_alerts(
    m: &Matcher,
    flow: &p::Flow,
    app_key: &str,
    seen: &mut Vec<String>,
    now: i64,
) -> Vec<NewAlert> {
    if m.is_empty() {
        return Vec::new();
    }
    let Ok(ip) = flow.remote.ip.parse::<IpAddr>() else {
        return Vec::new();
    };
    let app = flow.app.as_ref();
    let mut out = Vec::new();
    if let Some(h) = m.lookup_addr(ip, flow.remote.port)
        && !seen.contains(&h.indicator.value)
    {
        seen.push(h.indicator.value.clone());
        out.push(alert(
            h,
            app,
            Some(app_key),
            Seen::Flow {
                flow,
                ip,
                host: None,
            },
            now,
        ));
    }
    let sni = flow.tls.as_ref().and_then(|t| t.sni.as_deref());
    let name = flow.remote_name.name.as_deref();
    for host in [sni, name].into_iter().flatten() {
        if let Some(h) = m.lookup_host(host)
            && !seen.contains(&h.indicator.value)
        {
            seen.push(h.indicator.value.clone());
            out.push(alert(
                h,
                app,
                Some(app_key),
                Seen::Flow {
                    flow,
                    ip,
                    host: Some(host),
                },
                now,
            ));
        }
    }
    out
}

/// Alerts for the names in a DNS event: the query and any CNAME targets.
pub fn dns_alerts(m: &Matcher, e: &p::DnsEvent, now: i64) -> Vec<NewAlert> {
    if m.is_empty() {
        return Vec::new();
    }
    let app = e.app.as_ref();
    let key = app.map(crate::convert::app_key);
    let mut seen: Vec<&str> = Vec::new();
    let names = std::iter::once(e.query.as_str()).chain(
        e.answers
            .iter()
            .filter(|a| a.parse::<IpAddr>().is_err())
            .map(String::as_str),
    );
    let mut out = Vec::new();
    for name in names {
        if let Some(h) = m.lookup_host(name)
            && !seen.contains(&h.indicator.value.as_str())
        {
            seen.push(h.indicator.value.as_str());
            out.push(alert(
                h,
                app,
                key.as_deref(),
                Seen::Dns { event: e, name },
                now,
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use netsec_intel::{FeedRecord, Indicator, IndicatorKind};
    use std::collections::HashMap;
    use std::sync::Mutex;
    use tokio::sync::broadcast;

    const KEY: &str = "SECRETABUSEKEY42";
    const FEODO: &str = "\"first_seen_utc\",\"dst_ip\",\"dst_port\",\"c2_status\",\"last_online\",\"malware\"\n\"2025-12-30 13:56:31\",\"50.16.16.211\",\"443\",\"online\",\"2026-03-12\",\"QakBot\"\n";
    const URLHAUS: &str = "# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\n\"1\",\"2026-12-17\",\"http://evil.example/x\",\"online\",\"\",\"malware_download\",\"\",\"\",\"\"\n";

    /// Answers by URL; can hold a download until released.
    struct Canned {
        bodies: HashMap<String, Result<Vec<u8>, FetchError>>,
        asked: Mutex<Vec<String>>,
        hold: Option<Arc<tokio::sync::Semaphore>>,
    }

    impl Fetch for Canned {
        fn get(
            &self,
            url: &str,
            _: usize,
        ) -> impl Future<Output = Result<Vec<u8>, FetchError>> + Send {
            self.asked.lock().unwrap().push(url.into());
            let r = self
                .bodies
                .get(url)
                .cloned()
                .unwrap_or(Err(FetchError::Status(404)));
            let hold = self.hold.clone();
            async move {
                if let Some(h) = hold {
                    let _p = h.acquire().await;
                }
                r
            }
        }
    }

    fn canned(
        urlhaus: Result<&str, FetchError>,
        hold: Option<Arc<tokio::sync::Semaphore>>,
    ) -> Arc<Canned> {
        let u = FeedUrls::default();
        let mut bodies = HashMap::new();
        bodies.insert(u.feodo.clone(), Ok(FEODO.as_bytes().to_vec()));
        bodies.insert(
            u.urlhaus.replace("{key}", KEY),
            urlhaus.map(|s| s.as_bytes().to_vec()),
        );
        Arc::new(Canned {
            bodies,
            asked: Mutex::new(Vec::new()),
            hold,
        })
    }

    struct Rig {
        handle: IntelHandle,
        hub_rx: mpsc::Receiver<HubReq>,
        events: broadcast::Receiver<Event>,
        clock: Arc<Mutex<i64>>,
        dir: tempfile::TempDir,
    }

    impl Rig {
        fn path(&self) -> PathBuf {
            self.dir.path().join("intel.json")
        }
    }

    fn rig_with(
        fetch: Arc<Canned>,
        updates: Result<(), String>,
        enabled: bool,
        seed: Option<&[u8]>,
    ) -> Rig {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("intel.json");
        if let Some(b) = seed {
            std::fs::write(&path, b).unwrap();
        }
        let cfg = IntelConfig {
            enabled,
            path,
            ..IntelConfig::default()
        };
        let (req_tx, hub_rx) = mpsc::channel(16);
        let (events_tx, events) = broadcast::channel(64);
        let hub = HubHandle {
            req: req_tx,
            events: events_tx,
            scan_enabled: false,
            fingerprint_enabled: false,
        };
        let clock = Arc::new(Mutex::new(10 * MIN_INTERVAL_MS));
        let c = clock.clone();
        let (handle, _task) = start_with(
            &cfg,
            updates,
            hub,
            Seams {
                now: Arc::new(move || *c.lock().unwrap()),
                updater: fetch_updater(fetch),
            },
        );
        Rig {
            handle,
            hub_rx,
            events,
            clock,
            dir,
        }
    }

    fn rig(fetch: Arc<Canned>) -> Rig {
        rig_with(fetch, Ok(()), true, None)
    }

    fn upd(key: Option<&str>) -> ClientMessage {
        ClientMessage::UpdateIntel(p::UpdateIntel {
            id: Some(1),
            abuse_ch_key: key.map(String::from),
        })
    }

    fn status(m: ServerMessage) -> p::IntelStatus {
        match m {
            ServerMessage::IntelStatus(s) => s,
            other => panic!("not a status: {other:?}"),
        }
    }

    fn err_code(m: &ServerMessage) -> (ErrorCode, String) {
        match m {
            ServerMessage::Error(e) => (e.code, e.message.clone()),
            other => panic!("not an error: {other:?}"),
        }
    }

    /// Pushed statuses until one with `updating: false`.
    async fn wait_done(r: &mut Rig) -> (Vec<p::IntelStatus>, p::IntelStatus) {
        let mut seen = Vec::new();
        loop {
            let ev = tokio::time::timeout(Duration::from_secs(5), r.events.recv())
                .await
                .expect("a push")
                .unwrap();
            assert_eq!(ev.topic, Topic::Intel);
            let s = status(serde_json::from_slice(&ev.payload).unwrap());
            if !s.updating {
                return (seen, s);
            }
            seen.push(s);
        }
    }

    async fn next_matcher(r: &mut Rig) -> Arc<Matcher> {
        loop {
            match tokio::time::timeout(Duration::from_secs(5), r.hub_rx.recv())
                .await
                .unwrap()
            {
                Some(HubReq::SetIntel(m)) => return m,
                Some(_) => continue,
                None => panic!("hub channel closed"),
            }
        }
    }

    #[tokio::test]
    async fn update_with_key_stores_matches_and_never_echoes_the_key() {
        let f = canned(Ok(URLHAUS), None);
        let mut r = rig(f.clone());
        let first = next_matcher(&mut r).await;
        assert!(first.is_empty(), "nothing stored yet");
        let s = status(r.handle.call(upd(Some(KEY))).await);
        assert!(s.updating);
        assert_eq!(s.id, Some(1));
        let (during, fin) = wait_done(&mut r).await;
        assert!(
            during
                .iter()
                .any(|s| s.progress.as_deref() == Some("Feodo Tracker"))
        );
        assert_eq!(fin.total, 2);
        let by_id: HashMap<&str, &p::IntelFeedStatus> =
            fin.feeds.iter().map(|f| (f.id.as_str(), f)).collect();
        assert_eq!(by_id["feodo"].state, p::IntelFeedState::Ok);
        assert_eq!(by_id["feodo"].entries, 1);
        assert_eq!(by_id["urlhaus"].state, p::IntelFeedState::Ok);
        assert_eq!(by_id["threatfox"].state, p::IntelFeedState::Failed);
        assert_eq!(
            by_id["threatfox"].error.as_deref(),
            Some(
                "ThreatFox: the file was not found (HTTP 404); its address in netsecd.toml may need correcting"
            )
        );
        let m = next_matcher(&mut r).await;
        assert!(
            m.lookup_addr("50.16.16.211".parse().unwrap(), 443)
                .is_some()
        );
        assert!(m.lookup_host("evil.example").is_some());
        // Stored (0600) and read back by a new actor.
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(r.path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let stored = std::fs::read_to_string(r.path()).unwrap();
        assert_eq!(Store::load(&r.path()).unwrap().total(), 2);
        // The key went out in the keyed URLs and nowhere else.
        assert!(f.asked.lock().unwrap().iter().any(|u| u.contains(KEY)));
        let everything = format!("{fin:?} {during:?} {stored}");
        assert!(!everything.contains(KEY));
        let json = serde_json::to_string(&ServerMessage::IntelStatus(fin)).unwrap();
        assert!(!json.contains(KEY) && !json.contains("/v2/files/exports/"));
    }

    #[tokio::test]
    async fn without_a_key_keyed_feeds_need_one() {
        let f = canned(Ok(URLHAUS), None);
        let mut r = rig(f.clone());
        r.handle.call(upd(None)).await;
        let (_, fin) = wait_done(&mut r).await;
        let states: Vec<(String, p::IntelFeedState)> =
            fin.feeds.iter().map(|f| (f.id.clone(), f.state)).collect();
        assert_eq!(
            states,
            [
                ("feodo".into(), p::IntelFeedState::Ok),
                ("threatfox".into(), p::IntelFeedState::NeedsKey),
                ("urlhaus".into(), p::IntelFeedState::NeedsKey),
            ]
        );
        assert_eq!(f.asked.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn refused_in_replay_and_when_disabled_but_stored_lists_still_match() {
        // A store from an earlier update.
        let mut s = Store::default();
        *s.record_mut(Feed::Feodo) = FeedRecord {
            state: FeedState::Ok,
            updated_ms: Some(1),
            error: None,
            indicators: vec![Indicator {
                kind: IndicatorKind::Ip,
                value: "50.16.16.211".into(),
                feed: Feed::Feodo,
                threat: "QakBot".into(),
                first_seen: None,
            }],
        };
        let seed = serde_json::to_vec(&s).unwrap();
        let f = canned(Ok(URLHAUS), None);
        let mut r = rig_with(f.clone(), Err("replay mode".into()), true, Some(&seed));
        let m = next_matcher(&mut r).await;
        assert!(
            m.lookup_addr("50.16.16.211".parse().unwrap(), 1).is_some(),
            "the demo matches"
        );
        let (code, msg) = err_code(&r.handle.call(upd(Some(KEY))).await);
        assert_eq!(code, ErrorCode::Unavailable);
        assert_eq!(msg, "threat-intel updates are off: replay mode");
        assert!(r.handle.enabled);
        let s = status(
            r.handle
                .call(ClientMessage::GetIntelStatus(p::Simple { id: Some(3) }))
                .await,
        );
        assert_eq!(s.total, 1);

        let r = rig_with(f.clone(), Ok(()), false, Some(&seed));
        let (code, msg) = err_code(&r.handle.call(upd(None)).await);
        assert_eq!(code, ErrorCode::Unavailable);
        assert!(msg.contains("intel.enabled = false"));
        assert!(!r.handle.enabled);
        let s = status(
            r.handle
                .call(ClientMessage::GetIntelStatus(p::Simple { id: None }))
                .await,
        );
        assert_eq!(s.total, 0, "matching is off");
        assert!(f.asked.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn rate_limited_for_five_minutes_after_a_success() {
        let f = canned(Ok(URLHAUS), None);
        let mut r = rig(f.clone());
        r.handle.call(upd(None)).await;
        wait_done(&mut r).await;
        *r.clock.lock().unwrap() += MIN_INTERVAL_MS - 200_000;
        let (code, msg) = err_code(&r.handle.call(upd(None)).await);
        assert_eq!(code, ErrorCode::RateLimited);
        assert!(msg.ends_with("again in 3 min 20 s"), "{msg}");
        *r.clock.lock().unwrap() += 200_000;
        assert!(status(r.handle.call(upd(None)).await).updating);
        wait_done(&mut r).await;
    }

    #[tokio::test]
    async fn one_at_a_time_and_cancel() {
        let hold = Arc::new(tokio::sync::Semaphore::new(0));
        let f = canned(Ok(URLHAUS), Some(hold.clone()));
        let mut r = rig(f);
        assert!(status(r.handle.call(upd(None)).await).updating);
        let (code, _) = err_code(&r.handle.call(upd(None)).await);
        assert_eq!(code, ErrorCode::Busy);
        // Status works while the job owns the store.
        assert!(
            status(
                r.handle
                    .call(ClientMessage::GetIntelStatus(p::Simple { id: None }))
                    .await
            )
            .updating
        );
        let ok = r
            .handle
            .call(ClientMessage::CancelIntelUpdate(p::Simple { id: Some(7) }))
            .await;
        assert_eq!(ok, ServerMessage::Ok(p::Simple { id: Some(7) }));
        let (_, fin) = wait_done(&mut r).await;
        assert_eq!(fin.progress.as_deref(), Some("update cancelled"));
        assert_eq!(fin.total, 0);
        hold.add_permits(10);
    }

    async fn note(r: &Rig) -> Option<String> {
        status(
            r.handle
                .call(ClientMessage::GetIntelStatus(p::Simple { id: None }))
                .await,
        )
        .progress
    }

    #[tokio::test]
    async fn damaged_note_stays_until_an_update_stores_data() {
        let mut bodies = HashMap::new();
        bodies.insert(FeedUrls::default().feodo, Err(FetchError::Connect));
        let failing = Arc::new(Canned {
            bodies,
            asked: Mutex::new(Vec::new()),
            hold: None,
        });
        let mut r = rig_with(failing, Ok(()), true, Some(b"{ not json"));
        let damaged = note(&r).await.unwrap();
        assert!(damaged.starts_with("the threat-intel file is damaged"));
        // An update that brings nothing leaves the note in place.
        r.handle.call(upd(None)).await;
        let (_, fin) = wait_done(&mut r).await;
        assert_eq!(fin.progress.as_deref(), Some(damaged.as_str()));
        assert_eq!(note(&r).await.as_deref(), Some(damaged.as_str()));
        // One that stores data clears it.
        let mut r2 = rig_with(
            canned(Err(FetchError::Connect), None),
            Ok(()),
            true,
            Some(b"{ not json"),
        );
        r2.handle.call(upd(None)).await;
        let (_, fin) = wait_done(&mut r2).await;
        assert_eq!(fin.progress, None);
    }

    #[tokio::test]
    async fn a_crashed_update_reads_the_stored_lists_again() {
        let mut s = Store::default();
        *s.record_mut(Feed::Feodo) = FeedRecord {
            state: FeedState::Ok,
            updated_ms: Some(1),
            error: None,
            indicators: vec![Indicator {
                kind: IndicatorKind::Ip,
                value: "50.16.16.211".into(),
                feed: Feed::Feodo,
                threat: String::new(),
                first_seen: None,
            }],
        };
        let mut r = rig_with(canned(Ok(URLHAUS), None), Ok(()), true, None);
        std::fs::write(r.path(), serde_json::to_vec(&s).unwrap()).unwrap();
        // Same rig, but an updater that panics.
        let cfg = IntelConfig {
            enabled: true,
            path: r.path(),
            ..IntelConfig::default()
        };
        let (req_tx, _hub_rx) = mpsc::channel(16);
        let (events_tx, events) = broadcast::channel(64);
        let hub = HubHandle {
            req: req_tx,
            events: events_tx,
            scan_enabled: false,
            fingerprint_enabled: false,
        };
        let (handle, _task) = start_with(
            &cfg,
            Ok(()),
            hub,
            Seams {
                now: Arc::new(|| 10 * MIN_INTERVAL_MS),
                updater: Arc::new(|_job| Box::pin(async { panic!("updater crashed") })),
            },
        );
        r.handle = handle;
        r.events = events;
        r.handle.call(upd(None)).await;
        let (_, fin) = wait_done(&mut r).await;
        assert_eq!(
            fin.progress.as_deref(),
            Some("the update stopped unexpectedly")
        );
        assert_eq!(fin.total, 1, "the stored lists were read again");
        // The store is back with the actor: another update can start.
        assert!(status(r.handle.call(upd(None)).await).updating);
        wait_done(&mut r).await;
    }

    #[tokio::test]
    async fn damaged_file_is_kept_until_an_update_brings_data() {
        let f = canned(Err(FetchError::Connect), None);
        // Feodo fails too: no new data.
        let mut bodies = HashMap::new();
        bodies.insert(FeedUrls::default().feodo, Err(FetchError::Connect));
        let failing = Arc::new(Canned {
            bodies,
            asked: Mutex::new(Vec::new()),
            hold: None,
        });
        let mut r = rig_with(failing, Ok(()), true, Some(b"{ not json"));
        let s = status(
            r.handle
                .call(ClientMessage::GetIntelStatus(p::Simple { id: None }))
                .await,
        );
        assert!(
            s.progress
                .unwrap()
                .starts_with("the threat-intel file is damaged")
        );
        r.handle.call(upd(None)).await;
        wait_done(&mut r).await;
        assert_eq!(
            std::fs::read(r.path()).unwrap(),
            b"{ not json",
            "not overwritten"
        );
        // A working update replaces it.
        let mut r2 = rig_with(f, Ok(()), true, Some(b"{ not json"));
        r2.handle.call(upd(None)).await;
        wait_done(&mut r2).await;
        assert_eq!(Store::load(&r2.path()).unwrap().total(), 1);
    }

    #[tokio::test]
    async fn snapshot_and_shutdown() {
        let r = rig(canned(Ok(URLHAUS), None));
        let snap = r.handle.snapshot(Some(4)).await;
        assert_eq!(snap.len(), 1);
        assert_eq!(status(snap[0].clone()).id, Some(4));
        r.handle.shutdown().await;
        let (code, _) = err_code(&r.handle.call(upd(None)).await);
        assert!(matches!(code, ErrorCode::Unavailable | ErrorCode::Internal));
    }

    #[tokio::test]
    async fn matchers_reach_the_hub_in_order() {
        let (tx, rx) = mpsc::unbounded_channel();
        // A hub queue with room for one: later sends wait their turn.
        let (hub_tx, mut hub_rx) = mpsc::channel(1);
        tokio::spawn(forward_matchers(rx, hub_tx));
        let made: Vec<Arc<Matcher>> = (0..20).map(|_| Arc::new(Matcher::default())).collect();
        for m in &made {
            tx.send(Arc::clone(m)).unwrap();
        }
        drop(tx);
        let mut got = Vec::new();
        while let Some(HubReq::SetIntel(m)) = hub_rx.recv().await {
            got.push(m);
        }
        assert_eq!(got.len(), made.len());
        assert!(got.iter().zip(&made).all(|(a, b)| Arc::ptr_eq(a, b)));
    }

    #[test]
    fn wait_texts() {
        assert_eq!(wait_text(200_000), "3 min 20 s");
        assert_eq!(wait_text(60_000), "1 min");
        assert_eq!(wait_text(1), "1 s");
    }
}
