//! The AI usage actor: runs one timed sample at a time on an interface connected to a switch
//! mirror port, keeps `ai-usage.json`, and answers the seven AI usage requests.
//!
//! Isolation: the capture is its own and its packets go to the sample's counter only. The actor
//! holds no handle to the hub, rules, enforcement, alerts or threat intel ([`Seams`] is all it
//! gets), and of the device inventory it only reads names by MAC address. Promiscuous mode is per
//! interface, though, so the live capture may see the mirrored frames as well: it drops them
//! itself, always (`own.rs` in `netsec-capture-bpf`).
//!
//! Threading: one OS thread reads the capture and passes frames over a bounded channel to a second
//! one that counts them. A full channel drops the frame and counts it. The actor reads the counter
//! under its lock.
//!
//! Privacy: log lines carry ids, the interface, states and totals, never an address or a name
//! seen in traffic.

use crate::assess::{AssessHandle, DeviceSource, not_open};
use crate::config::AiUsageConfig;
use crate::convert;
use crate::devices::DevicesHandle;
use crate::engine::own_mac;
use crate::frames::{FRAME_BUDGET, encoded_len};
use futures::future::BoxFuture;
use netsec_aiusage::{
    AiUsageStore, Limits, MAX_SAMPLES, Row, SampleRecord, SampleState, Sampler, SamplerConfig,
    StoreError, Totals, catalogue, render_ai_usage_report, strip_vlan,
};
use netsec_assess::Engagement;
use netsec_core::Timestamp;
use netsec_core::parse::parse_packet;
use netsec_core::source::{IfaceId, LinkType, PacketMeta};
use netsec_proto::v1::{self as p, ClientMessage, ErrorCode, ServerMessage};
use netsec_scan::Ipv4Net;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

/// The permission an engagement lists in `intrusive` to allow a sample.
pub const TRAFFIC_SAMPLE: &str = "traffic_sample";

/// The traffic a sample needs. Other traffic never reaches the process.
const FILTER: &str = "udp port 53 or tcp port 53 or tcp port 443 or udp port 443";
const SNAPLEN: i32 = 65_535;
const READ_TIMEOUT_MS: i32 = 250;
/// How often the kernel's drop counter is read.
const STATS_EVERY: Duration = Duration::from_secs(2);
/// Frames waiting between the reading and the counting thread.
const QUEUE: usize = 8_192;
/// Progress is saved, and the engagement checked again, this often.
const SAVE_EVERY_MS: i64 = 60_000;
/// How often the actor looks at the running sample.
const POLL: Duration = Duration::from_secs(1);
/// How long the assess actor gets to answer. It can be busy, for example with an import.
const ASK_TIMEOUT: Duration = Duration::from_secs(5);
/// Wall clock and awake time this far apart since the last look mean the Mac slept.
const SLEEP_MS: i64 = 30_000;
/// How long the threads of a sample get to stop and count what is queued.
const HALT_TIMEOUT: Duration = Duration::from_secs(2);
/// How long the inventory gets to answer.
const NAMES_TIMEOUT: Duration = Duration::from_secs(1);
/// Most rows of the selected sample in one reply.
const ROWS_MAX: usize = 2_000;
const NAME_CHARS: usize = 128;

const NOT_ETHERNET: &str = "this interface is not Ethernet";
const NO_ANSWER: &str = "the engagements are busy, try again in a moment";
const DAMAGED: &str = "the AI usage file is damaged";

/// What a capture yields.
#[derive(Debug)]
pub enum FeedItem {
    Packet {
        ts_ms: i64,
        frame: Vec<u8>,
    },
    /// Nothing arrived within the read timeout.
    Idle,
    /// This many more packets were lost before they could be read.
    Dropped(u64),
    /// The capture failed, for example because the interface went away.
    Error(String),
    /// A capture file was read to its end.
    End,
}

/// A source of Ethernet frames. `next` returns within a fraction of a second, so that the reading
/// thread notices a stop.
pub trait PacketFeed: Send {
    fn next(&mut self) -> FeedItem;

    /// Packets lost since this was last reported, asked once more when the capture ends.
    fn lost(&mut self) -> u64 {
        0
    }
}

/// Why an interface could not be opened.
#[derive(Debug)]
pub enum OpenError {
    NotEthernet,
    Failed(String),
}

/// Opens captures: the system's interfaces, or a fake in tests. Calls may block.
pub trait Capture: Send + Sync {
    /// The interfaces to offer, wired first.
    fn interfaces(&self) -> Result<Vec<p::CaptureInterface>, String>;
    /// This Mac's interfaces that have a MAC address, with it.
    fn own_macs(&self) -> Vec<(String, [u8; 6])>;
    fn open(&self, interface: &str) -> Result<Box<dyn PacketFeed>, OpenError>;
}

pub trait Clock: Send + Sync {
    /// Unix milliseconds, and the time this Mac has been awake from any starting point.
    fn read(&self) -> (i64, Duration);

    fn now_ms(&self) -> i64 {
        self.read().0
    }
}

/// Reads one engagement as it is now.
pub type EngagementReader =
    Arc<dyn Fn(String) -> BoxFuture<'static, Option<Engagement>> + Send + Sync>;
/// Looks up inventory names for MAC addresses. MACs without a name are left out.
pub type NameReader =
    Arc<dyn Fn(BTreeSet<String>) -> BoxFuture<'static, HashMap<String, String>> + Send + Sync>;

/// Everything the actor touches outside itself, injectable for tests.
pub struct Seams {
    pub engagement: EngagementReader,
    pub names: NameReader,
    pub capture: Arc<dyn Capture>,
    pub clock: Arc<dyn Clock>,
    /// How often the running sample is looked at.
    pub poll: Duration,
    /// How long the engagement reader gets to answer.
    pub ask_timeout: Duration,
}

pub enum Req {
    Call {
        msg: Box<ClientMessage>,
        reply: oneshot::Sender<ServerMessage>,
    },
    /// Ends a running sample as interrupted and saves it. Replies when done.
    Shutdown { reply: oneshot::Sender<()> },
}

#[derive(Clone)]
pub struct AiUsageHandle {
    tx: mpsc::Sender<Req>,
    /// AI usage requests are served (the `ai_usage` capability is advertised).
    pub enabled: bool,
}

fn error(id: Option<u64>, code: ErrorCode, message: impl Into<String>) -> ServerMessage {
    ServerMessage::Error(p::ErrorMsg {
        id,
        code,
        message: message.into(),
    })
}

impl AiUsageHandle {
    pub async fn call(&self, msg: ClientMessage) -> ServerMessage {
        let id = msg.id();
        let (reply, rx) = oneshot::channel();
        let req = Req::Call {
            msg: Box::new(msg),
            reply,
        };
        if self.tx.send(req).await.is_err() {
            return error(id, ErrorCode::Unavailable, "AI usage stopped");
        }
        rx.await
            .unwrap_or_else(|_| error(id, ErrorCode::Internal, "AI usage stopped"))
    }

    pub async fn shutdown(&self) {
        let (reply, rx) = oneshot::channel();
        if self.tx.send(Req::Shutdown { reply }).await.is_ok() {
            let _ = rx.await;
        }
    }
}

// ---- capture ---------------------------------------------------------------

/// [`FILTER`] for untagged frames and for frames with an 802.1Q tag, as a mirror port may send.
fn capture_filter() -> String {
    // The untagged form must come first: `vlan` shifts the offsets of everything after it.
    format!("({FILTER}) or (vlan and ({FILTER}))")
}

/// Frames from libpcap: a live interface, or a capture file in tests.
struct PcapFeed<T: pcap::Activated> {
    cap: pcap::Capture<T>,
    /// The kernel's drop counter when it was last read. It wraps.
    dropped: u32,
    stats_at: Instant,
}

impl<T: pcap::Activated> PcapFeed<T> {
    fn new(mut cap: pcap::Capture<T>) -> Result<Self, OpenError> {
        if cap.get_datalink() != pcap::Linktype::ETHERNET {
            return Err(OpenError::NotEthernet);
        }
        cap.filter(&capture_filter(), true).map_err(failed)?;
        Ok(PcapFeed {
            cap,
            dropped: 0,
            stats_at: Instant::now(),
        })
    }
}

fn failed(e: pcap::Error) -> OpenError {
    OpenError::Failed(e.to_string())
}

impl PcapFeed<pcap::Active> {
    /// A capture of its own, promiscuous: a mirror port carries other devices' traffic.
    fn live(interface: &str) -> Result<Self, OpenError> {
        let cap = pcap::Capture::from_device(interface)
            .map_err(failed)?
            .promisc(true)
            .immediate_mode(true)
            .snaplen(SNAPLEN)
            .buffer_size(netsec_capture_bpf::DEFAULT_BUFFER)
            .timeout(READ_TIMEOUT_MS)
            .open()
            .map_err(failed)?;
        Self::new(cap)
    }
}

#[cfg(test)]
impl PcapFeed<pcap::Offline> {
    fn from_file(path: &Path) -> Result<Self, OpenError> {
        Self::new(pcap::Capture::from_file(path).map_err(failed)?)
    }
}

impl<T: pcap::Activated> PacketFeed for PcapFeed<T> {
    fn next(&mut self) -> FeedItem {
        if self.stats_at.elapsed() >= STATS_EVERY {
            self.stats_at = Instant::now();
            let lost = self.lost();
            if lost > 0 {
                return FeedItem::Dropped(lost);
            }
        }
        match self.cap.next_packet() {
            Ok(p) => {
                let ts = p.header.ts;
                FeedItem::Packet {
                    ts_ms: Timestamp::from_secs_micros(ts.tv_sec, i64::from(ts.tv_usec))
                        .as_millis(),
                    frame: p.data.to_vec(),
                }
            }
            Err(pcap::Error::TimeoutExpired) => FeedItem::Idle,
            Err(pcap::Error::NoMorePackets) => FeedItem::End,
            Err(e) => FeedItem::Error(e.to_string()),
        }
    }

    fn lost(&mut self) -> u64 {
        let Ok(s) = self.cap.stats() else { return 0 };
        let lost = s.dropped.wrapping_sub(self.dropped);
        self.dropped = s.dropped;
        u64::from(lost)
    }
}

/// This Mac's interfaces.
struct SystemCapture;

impl Capture for SystemCapture {
    fn interfaces(&self) -> Result<Vec<p::CaptureInterface>, String> {
        pcap::Device::list().map(offered).map_err(|e| e.to_string())
    }

    fn own_macs(&self) -> Vec<(String, [u8; 6])> {
        pcap::Device::list()
            .unwrap_or_default()
            .into_iter()
            .filter_map(|d| Some((d.name.clone(), own_mac(&d.name)?)))
            .collect()
    }

    fn open(&self, interface: &str) -> Result<Box<dyn PacketFeed>, OpenError> {
        Ok(Box::new(PcapFeed::live(interface)?))
    }
}

/// The interfaces that can be connected to a mirror port, wired first.
fn offered(devices: Vec<pcap::Device>) -> Vec<p::CaptureInterface> {
    const HIDDEN: [&str; 6] = ["pktap", "utun", "awdl", "llw", "bridge", "ap"];
    let mut out: Vec<p::CaptureInterface> = devices
        .into_iter()
        .filter(|d| !d.flags.is_loopback() && !HIDDEN.iter().any(|h| d.name.starts_with(h)))
        .map(|d| p::CaptureInterface {
            wired: d.name.starts_with("en") && !d.flags.is_wireless(),
            has_address: d.addresses.iter().any(|a| match a.addr {
                IpAddr::V4(ip) => !ip.is_link_local(),
                IpAddr::V6(ip) => !ip.is_unicast_link_local(),
            }),
            description: d.desc,
            name: d.name,
        })
        .collect();
    out.sort_by_key(|i| !i.wired);
    out
}

struct SystemClock(Instant);

impl Clock for SystemClock {
    /// `Instant` stands still while a Mac sleeps.
    fn read(&self) -> (i64, Duration) {
        (Timestamp::now().as_millis(), self.0.elapsed())
    }
}

// ---- the sample's threads --------------------------------------------------

/// What the threads of a sample and the actor share.
struct Shared {
    stop: AtomicBool,
    dropped: AtomicU64,
    /// The planned end. Later packets are not counted, even if the actor is late to stop.
    end_ms: AtomicI64,
    sampler: Mutex<Sampler>,
}

impl Shared {
    fn new(cfg: SamplerConfig, end_ms: i64) -> Self {
        Shared {
            stop: AtomicBool::new(false),
            dropped: AtomicU64::new(0),
            end_ms: AtomicI64::new(end_ms),
            sampler: Mutex::new(Sampler::new(cfg, catalogue())),
        }
    }

    fn sampler(&self) -> MutexGuard<'_, Sampler> {
        // The counts up to a panic of the counting thread are still worth saving.
        self.sampler.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The reading thread's own idea of when the authorised time is over, so that a capture ends even
/// if nothing tells it to.
struct Deadline {
    clock: Arc<dyn Clock>,
    /// Awake time at the planned end, in case the wall clock is set back.
    awake: Duration,
}

impl Deadline {
    fn passed(&self, shared: &Shared) -> bool {
        let (now, awake) = self.clock.read();
        now >= shared.end_ms.load(Ordering::Relaxed) || awake >= self.awake
    }
}

/// Why the reading thread ended.
#[derive(Debug, PartialEq)]
enum FeedEnd {
    Stopped,
    /// The planned end was reached.
    Planned,
    End,
    Error(String),
}

type Frame = (i64, Vec<u8>);

/// The reading thread: never waits for the counting one, and ends at the deadline on its own.
fn read(
    feed: &mut dyn PacketFeed,
    tx: &SyncSender<Frame>,
    shared: &Shared,
    deadline: &Deadline,
) -> FeedEnd {
    let end = loop {
        if shared.stop.load(Ordering::Relaxed) {
            break FeedEnd::Stopped;
        }
        if deadline.passed(shared) {
            break FeedEnd::Planned;
        }
        match feed.next() {
            FeedItem::Packet { ts_ms, frame } => match tx.try_send((ts_ms, frame)) {
                Ok(()) => {}
                Err(TrySendError::Full(_)) => {
                    shared.dropped.fetch_add(1, Ordering::Relaxed);
                }
                Err(TrySendError::Disconnected(_)) => {
                    break FeedEnd::Error("counting stopped".into());
                }
            },
            FeedItem::Idle => {}
            FeedItem::Dropped(n) => {
                shared.dropped.fetch_add(n, Ordering::Relaxed);
            }
            FeedItem::Error(e) => break FeedEnd::Error(e),
            FeedItem::End => break FeedEnd::End,
        }
    };
    shared.dropped.fetch_add(feed.lost(), Ordering::Relaxed);
    end
}

/// The counting thread: ends when the reading one has, after counting what is queued.
fn count(rx: &Receiver<Frame>, shared: &Shared) {
    for (ts_ms, frame) in rx {
        if ts_ms > shared.end_ms.load(Ordering::Relaxed) {
            continue;
        }
        let frame = strip_vlan(&frame);
        let len = u32::try_from(frame.len()).unwrap_or(u32::MAX);
        let meta = PacketMeta {
            ts: Timestamp::from_micros(ts_ms * 1_000),
            iface: IfaceId(0),
            caplen: len,
            origlen: len,
            link: LinkType::Ethernet,
        };
        if let Ok(packet) = parse_packet(&meta, &frame) {
            shared.sampler().packet(&packet);
        }
    }
}

/// The sample in progress. Its counts are in the store's record as of the last look.
struct Running {
    id: String,
    engagement_id: String,
    interface: String,
    started_ms: i64,
    /// The networks being counted.
    scope: Vec<Ipv4Net>,
    shared: Arc<Shared>,
    /// Why the reading thread ended.
    ended: oneshot::Receiver<FeedEnd>,
    /// Closes when the counting thread is done. Taken by [`Running::halt`].
    counted: Option<oneshot::Receiver<()>>,
    next_save_ms: i64,
    /// Wall clock and awake time at the last look.
    seen: (i64, Duration),
}

impl Running {
    fn planned_end_ms(&self) -> i64 {
        self.shared.end_ms.load(Ordering::Relaxed)
    }

    /// Stops the capture and waits until everything read is counted. Later calls do nothing.
    async fn halt(&mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        let Some(counted) = self.counted.take() else {
            return;
        };
        if tokio::time::timeout(HALT_TIMEOUT, counted).await.is_err() {
            tracing::warn!(sample = %self.id, "the capture did not stop in time");
        }
    }
}

/// However the actor ends, a panic included, the capture ends with it.
impl Drop for Running {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
    }
}

/// Starts the two threads. They end with the feed or when `shared.stop` is set.
fn spawn_threads(
    mut feed: Box<dyn PacketFeed>,
    shared: &Arc<Shared>,
    deadline: Deadline,
) -> std::io::Result<(oneshot::Receiver<FeedEnd>, oneshot::Receiver<()>)> {
    let (tx, rx) = sync_channel(QUEUE);
    let (ended_tx, ended) = oneshot::channel();
    let (counted_tx, counted) = oneshot::channel();
    let s = Arc::clone(shared);
    std::thread::Builder::new()
        .name("ai-count".into())
        .spawn(move || {
            count(&rx, &s);
            let _ = counted_tx.send(());
        })?;
    // If this one fails to start, `tx` is dropped and the counting thread ends.
    let s = Arc::clone(shared);
    std::thread::Builder::new()
        .name("ai-capture".into())
        .spawn(move || {
            let end = read(feed.as_mut(), &tx, &s, &deadline);
            // The interface leaves promiscuous mode before the end is reported.
            drop(feed);
            let _ = ended_tx.send(end);
        })?;
    Ok((ended, counted))
}

// ---- actor -----------------------------------------------------------------

/// Starts the actor on the real system. `allowed` is `Err(why)` when AI usage is off (replay,
/// assessment off, `ai_usage.enabled = false`).
pub fn start(
    cfg: &AiUsageConfig,
    allowed: Result<(), String>,
    assess: AssessHandle,
    devices: DevicesHandle,
) -> (AiUsageHandle, JoinHandle<()>) {
    let source: DeviceSource = Arc::new(move |m| {
        let devices = devices.clone();
        Box::pin(async move { devices.call(m).await })
    });
    let seams = Seams {
        engagement: Arc::new(move |id| {
            let assess = assess.clone();
            Box::pin(async move { assess.engagement(id).await })
        }),
        names: Arc::new(move |macs| {
            let devices = Arc::clone(&source);
            Box::pin(async move {
                tokio::time::timeout(NAMES_TIMEOUT, inventory_names(&devices, &macs))
                    .await
                    .unwrap_or_default()
            })
        }),
        capture: Arc::new(SystemCapture),
        clock: Arc::new(SystemClock(Instant::now())),
        poll: POLL,
        ask_timeout: ASK_TIMEOUT,
    };
    start_with(cfg, allowed, seams)
}

/// The inventory's names for `macs`. A device seen on several networks has its latest name.
async fn inventory_names(
    devices: &DeviceSource,
    macs: &BTreeSet<String>,
) -> HashMap<String, String> {
    let mut found: HashMap<String, (i64, String)> = HashMap::new();
    let nets = devices(ClientMessage::GetNetworks(p::Simple { id: None })).await;
    let ServerMessage::NetworksSnapshot(nets) = nets else {
        return HashMap::new();
    };
    for n in nets.networks {
        let get = ClientMessage::GetDevices(p::GetDevices {
            id: None,
            network: n.key,
        });
        let ServerMessage::DevicesSnapshot(d) = devices(get).await else {
            continue;
        };
        for d in d.devices {
            let Some(name) = d.name.filter(|_| macs.contains(&d.mac)) else {
                continue;
            };
            if found
                .get(&d.mac)
                .is_none_or(|(seen, _)| *seen < d.last_seen_ms)
            {
                found.insert(d.mac, (d.last_seen_ms, name));
            }
        }
    }
    found.into_iter().map(|(mac, (_, n))| (mac, n)).collect()
}

pub fn start_with(
    cfg: &AiUsageConfig,
    allowed: Result<(), String>,
    seams: Seams,
) -> (AiUsageHandle, JoinHandle<()>) {
    // When off the file is left alone: it may belong to another daemon (replay).
    let (store, damaged) = match &allowed {
        Ok(()) => load(&cfg.path, seams.clock.now_ms()),
        Err(why) => {
            tracing::info!(reason = %why, "AI usage is off");
            (AiUsageStore::default(), None)
        }
    };
    let (tx, rx) = mpsc::channel(32);
    let handle = AiUsageHandle {
        tx,
        // A damaged file is still advertised, so the app can show why requests are refused.
        enabled: allowed.is_ok(),
    };
    let actor = Actor {
        cfg: cfg.clone(),
        allowed,
        seams,
        store,
        damaged,
        running: None,
    };
    (handle, tokio::spawn(actor.run(rx)))
}

/// `ai-usage.json`, or why it cannot be used. A sample still marked running was cut short.
fn load(path: &Path, now_ms: i64) -> (AiUsageStore, Option<String>) {
    let mut store = match AiUsageStore::load(path) {
        Ok(s) => s,
        Err(e) => {
            // A parse error can quote a value from the file (a device name): not logged or sent.
            let cause = match e {
                StoreError::Parse(_) => "not valid JSON for ai-usage.json".to_string(),
                other => other.to_string(),
            };
            tracing::error!(error = %cause, path = %path.display(), "cannot read ai-usage.json; samples are refused");
            let why = format!("{DAMAGED} ({cause}); move it aside to start again");
            return (AiUsageStore::default(), Some(why));
        }
    };
    // The file was last written while the sample still ran, so that is when it is known to end.
    let written_ms = std::fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .and_then(|d| i64::try_from(d.as_millis()).ok());
    let cut_short = store.mark_interrupted(written_ms.map_or(now_ms, |w| w.min(now_ms)));
    if cut_short > 0 {
        tracing::info!(samples = cut_short, "AI usage sample was interrupted");
        if let Err(e) = store.save(path) {
            tracing::error!(error = %e, "cannot save ai-usage.json");
        }
    }
    (store, None)
}

struct Actor {
    cfg: AiUsageConfig,
    allowed: Result<(), String>,
    seams: Seams,
    store: AiUsageStore,
    /// Set when `ai-usage.json` could not be read: nothing is started and it is never saved.
    damaged: Option<String>,
    running: Option<Running>,
}

/// The assess actor did not answer in time.
#[derive(Debug, PartialEq)]
struct NoAnswer;

/// Runs something that may block for a moment (libpcap, a long count).
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    tokio::task::spawn_blocking(f).await.ok()
}

/// Why the engagement does not allow a sample of `scope` at `now_ms`.
fn not_allowed(eng: &Engagement, scope: &[Ipv4Net], now_ms: i64) -> Option<String> {
    if let Some(why) = not_open(eng, now_ms) {
        return Some(why.into());
    }
    if !eng.intrusive.iter().any(|c| c == TRAFFIC_SAMPLE) {
        return Some(format!(
            "the engagement does not allow watching network traffic ({TRAFFIC_SAMPLE})"
        ));
    }
    let covered = |n: &Ipv4Net| eng.scope.iter().any(|s| s.contains_net(n));
    (!scope.iter().all(covered)).then(|| "the engagement's scope changed".into())
}

/// An inventory name without control characters and not too long, or `None` if nothing is left.
fn clean_name(name: &str) -> Option<String> {
    let name: String = name
        .chars()
        .filter(|c| !c.is_control())
        .take(NAME_CHARS)
        .collect();
    (!name.trim().is_empty()).then_some(name)
}

/// The reply, with the rows of the selected sample halved until it fits in one frame.
fn fit(view: p::AiUsageView) -> ServerMessage {
    let mut msg = ServerMessage::AiUsage(view);
    while encoded_len(&msg) > FRAME_BUDGET {
        let ServerMessage::AiUsage(v) = &mut msg else {
            break;
        };
        let Some(s) = v.samples.iter_mut().find(|s| !s.rows.is_empty()) else {
            break;
        };
        s.rows.truncate(s.rows.len() / 2);
    }
    msg
}

impl Actor {
    async fn run(mut self, mut reqs: mpsc::Receiver<Req>) {
        let mut poll = tokio::time::interval(self.seams.poll);
        poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                r = reqs.recv() => match r {
                    Some(Req::Call { msg, reply }) => {
                        // First, so that no request sees a sample that has ended as running.
                        self.look().await;
                        let _ = reply.send(self.call(*msg).await);
                    }
                    Some(Req::Shutdown { reply }) => {
                        self.interrupt().await;
                        let _ = reply.send(());
                        break;
                    }
                    None => {
                        self.interrupt().await;
                        break;
                    }
                },
                _ = poll.tick(), if self.running.is_some() => self.look().await,
            }
        }
        tracing::info!("AI usage actor stopped");
    }

    async fn interrupt(&mut self) {
        let now = self.seams.clock.now_ms();
        self.finish(SampleState::Interrupted, now).await;
    }

    /// The engagement as it is now; `None` when it is unknown.
    async fn ask(&self, eid: &str) -> Result<Option<Engagement>, NoAnswer> {
        let answer = (self.seams.engagement)(eid.to_string());
        tokio::time::timeout(self.seams.ask_timeout, answer)
            .await
            .map_err(|_| NoAnswer)
    }

    /// The engagement a request is about, or the refusal.
    async fn known(&self, eid: &str) -> Result<Engagement, (ErrorCode, &'static str)> {
        match self.ask(eid).await {
            Ok(Some(e)) => Ok(e),
            Ok(None) => Err((ErrorCode::NotFound, "unknown engagement")),
            Err(NoAnswer) => Err((ErrorCode::Unavailable, NO_ANSWER)),
        }
    }

    // ---- the running sample ----

    /// Ends the running sample if it is over, or saves its progress when that is due.
    async fn look(&mut self) {
        let (now, awake) = self.seams.clock.read();
        let Some(run) = &mut self.running else {
            return;
        };
        let (seen_ms, seen_awake) = std::mem::replace(&mut run.seen, (now, awake));
        let awake_ms = i64::try_from(awake.saturating_sub(seen_awake).as_millis());
        let slept = (now - seen_ms).saturating_sub(awake_ms.unwrap_or(i64::MAX));
        // Negative when the clock was set back: the sample's times no longer hold either.
        if slept.abs() > SLEEP_MS {
            tracing::warn!(sample = %run.id, "the Mac slept or its clock was set");
            return self.finish(SampleState::Interrupted, seen_ms).await;
        }
        let mut over = now >= run.planned_end_ms();
        match run.ended.try_recv() {
            Err(oneshot::error::TryRecvError::Empty) => {}
            Ok(FeedEnd::Planned) => over = true,
            Ok(FeedEnd::End) => return self.finish(SampleState::Done, now).await,
            Ok(FeedEnd::Error(e)) => {
                tracing::warn!(sample = %run.id, error = %e, "the capture failed");
                return self.finish(SampleState::Interrupted, now).await;
            }
            Ok(FeedEnd::Stopped) | Err(oneshot::error::TryRecvError::Closed) => {
                tracing::error!(sample = %run.id, "the capture thread ended");
                return self.finish(SampleState::Interrupted, now).await;
            }
        }
        if !over && now < run.next_save_ms {
            return;
        }
        if over {
            // Before anything that can take time.
            run.halt().await;
        }
        // At the planned end the engagement may be over too: ask about that moment.
        let at = now.min(run.planned_end_ms());
        let (eid, scope) = (run.engagement_id.clone(), run.scope.clone());
        let unanswered_too_long = now >= run.next_save_ms + SAVE_EVERY_MS;
        let eng = self.ask(&eid).await;
        let allowed = |e: &Engagement| not_allowed(e, &scope, at).is_none();
        match eng {
            Ok(Some(e)) if allowed(&e) => {
                if over {
                    return self.finish(SampleState::Done, at).await;
                }
                if let Some(run) = &mut self.running {
                    run.next_save_ms = now + SAVE_EVERY_MS;
                    run.shared.end_ms.fetch_min(e.ends_ms, Ordering::Relaxed);
                }
                self.refresh().await;
                self.save_running(None).await;
            }
            Ok(_) => self.finish(SampleState::Stopped, at).await,
            // The last check, at most a save interval ago, allowed it.
            Err(NoAnswer) if over => self.finish(SampleState::Done, at).await,
            Err(NoAnswer) if unanswered_too_long => self.finish(SampleState::Stopped, at).await,
            // Not saved without the check: asked again at the next look.
            Err(NoAnswer) => {}
        }
    }

    /// Copies the running sample's counts into its record. Memory only.
    async fn refresh(&mut self) {
        let Some(run) = &self.running else { return };
        let shared = Arc::clone(&run.shared);
        let counts = blocking(move || {
            let s = shared.sampler();
            let totals = Totals {
                capture_dropped: shared.dropped.load(Ordering::Relaxed),
                ..s.totals()
            };
            (s.rows(), totals, s.by_address_only())
        })
        .await;
        let Some((rows, totals, by_address_only)) = counts else {
            tracing::error!(sample = %run.id, "cannot read the counts");
            return;
        };
        let planned_end_ms = run.planned_end_ms();
        self.update_record(|r| {
            r.rows = rows;
            r.totals = totals;
            r.by_address_only = by_address_only;
            r.planned_end_ms = planned_end_ms;
        });
    }

    fn update_record(&mut self, change: impl FnOnce(&mut SampleRecord)) {
        let Some(run) = &self.running else { return };
        let Some(mut rec) = self.sample(&run.engagement_id, &run.id).cloned() else {
            return;
        };
        change(&mut rec);
        // Replaces the record with the same id, which is never refused.
        let _ = self.store.upsert_sample(&run.engagement_id, rec);
    }

    /// Resolves device names and saves the running sample, with its end if it has one. The counts
    /// stay in memory when the file cannot be written.
    async fn save_running(&mut self, end: Option<(SampleState, i64)>) {
        let Some(run) = &self.running else { return };
        let macs: BTreeSet<String> = self
            .sample(&run.engagement_id, &run.id)
            .into_iter()
            .flat_map(|r| &r.rows)
            .filter_map(|r| r.mac.clone())
            .collect();
        let found = if macs.is_empty() {
            HashMap::new()
        } else {
            (self.seams.names)(macs.clone()).await
        };
        self.update_record(|r| {
            // A name found earlier stays when the inventory does not answer now.
            r.names.retain(|key, _| macs.contains(key));
            r.names.extend(
                found
                    .into_iter()
                    .filter_map(|(mac, n)| Some((mac, clean_name(&n)?))),
            );
            if let Some((state, ended_ms)) = end {
                r.state = state;
                r.ended_ms = Some(ended_ms);
            }
        });
        if let Err(e) = self.store.save(&self.cfg.path) {
            tracing::error!(error = %e, "cannot save ai-usage.json");
        }
    }

    /// Ends the running sample, if there is one, and saves it.
    async fn finish(&mut self, state: SampleState, ended_ms: i64) {
        let Some(run) = &mut self.running else { return };
        run.halt().await;
        self.refresh().await;
        self.save_running(Some((state, ended_ms))).await;
        let Some(run) = self.running.take() else {
            return;
        };
        let t = self
            .sample(&run.engagement_id, &run.id)
            .map(|r| r.totals)
            .unwrap_or_default();
        tracing::info!(
            sample = %run.id,
            engagement = %run.engagement_id,
            interface = %run.interface,
            state = %convert::ai_sample_state(state),
            devices = t.devices,
            connections = t.connections_seen,
            matched = t.connections_matched,
            dropped = t.capture_dropped,
            "AI usage sample ended"
        );
    }

    // ---- requests ----

    fn sample(&self, eid: &str, sample_id: &str) -> Option<&SampleRecord> {
        self.store.samples(eid).iter().find(|s| s.id == sample_id)
    }

    fn damaged(&self, id: Option<u64>) -> Option<ServerMessage> {
        let why = self.damaged.as_ref()?;
        Some(error(id, ErrorCode::Unavailable, why.clone()))
    }

    /// Changes the store; memory changes only after the file is written.
    fn commit(&mut self, id: Option<u64>, next: AiUsageStore) -> Option<ServerMessage> {
        if let Err(e) = next.save(&self.cfg.path) {
            tracing::error!(error = %e, "cannot save ai-usage.json");
            return Some(error(
                id,
                ErrorCode::Internal,
                "cannot save the AI usage file",
            ));
        }
        self.store = next;
        None
    }

    async fn call(&mut self, msg: ClientMessage) -> ServerMessage {
        let id = msg.id();
        if let Err(why) = &self.allowed {
            let m = format!("AI usage is off: {why}");
            return error(id, ErrorCode::Unavailable, m);
        }
        match msg {
            ClientMessage::GetAiUsage(g) => {
                if let Err((code, why)) = self.known(&g.engagement_id).await {
                    return error(id, code, why);
                }
                self.view(id, &g.engagement_id, g.sample_id.as_deref())
                    .await
            }
            ClientMessage::ListCaptureInterfaces(_) => match self.interfaces().await {
                Ok(interfaces) => {
                    ServerMessage::CaptureInterfaces(p::CaptureInterfaces { id, interfaces })
                }
                Err(e) => error(id, ErrorCode::Internal, e),
            },
            ClientMessage::StartAiSample(s) => match self.start(&s).await {
                Ok(()) => self.view(id, &s.engagement_id, None).await,
                Err((code, why)) => error(id, code, why),
            },
            ClientMessage::StopAiSample(_) => {
                let Some(eid) = self.running.as_ref().map(|r| r.engagement_id.clone()) else {
                    return ServerMessage::Ok(p::Simple { id });
                };
                let now = self.seams.clock.now_ms();
                self.finish(SampleState::Stopped, now).await;
                self.view(id, &eid, None).await
            }
            ClientMessage::DeleteAiSample(d) => self.delete(&d).await,
            ClientMessage::SetAiApproved(s) => self.set_approved(&s).await,
            ClientMessage::GetAiUsageReport(g) => self.report(&g).await,
            // The rest belong to other actors; the router never sends them here.
            _ => error(id, ErrorCode::Internal, "not an AI usage request"),
        }
    }

    async fn interfaces(&self) -> Result<Vec<p::CaptureInterface>, String> {
        let capture = Arc::clone(&self.seams.capture);
        blocking(move || capture.interfaces())
            .await
            .unwrap_or_else(|| Err("the request failed".into()))
            .map_err(|e| format!("cannot list the network interfaces: {e}"))
    }

    async fn start(&mut self, s: &p::StartAiSample) -> Result<(), (ErrorCode, String)> {
        let refuse = |code, why: &str| Err((code, why.to_string()));
        if let Some(why) = &self.damaged {
            return refuse(ErrorCode::Unavailable, why);
        }
        if s.duration_s > self.cfg.max_duration_s {
            let why = format!(
                "a sample lasts at most {} seconds (ai_usage.max_duration_s)",
                self.cfg.max_duration_s
            );
            return Err((ErrorCode::InvalidRequest, why));
        }
        let eid = &s.engagement_id;
        let eng = match self.ask(eid).await {
            Ok(Some(e)) => e,
            Ok(None) => return refuse(ErrorCode::NotAuthorised, "unknown engagement"),
            Err(NoAnswer) => return refuse(ErrorCode::Unavailable, NO_ANSWER),
        };
        if let Some(why) = not_allowed(&eng, &eng.scope, self.seams.clock.now_ms()) {
            return Err((ErrorCode::NotAuthorised, why));
        }
        if eng.scope.is_empty() {
            return refuse(
                ErrorCode::OutOfScope,
                "this engagement has no private ranges, so there are no devices to count",
            );
        }
        if self.running.is_some() {
            return refuse(ErrorCode::Busy, "a sample is already running");
        }
        if self.store.samples(eid).len() >= MAX_SAMPLES {
            let why = format!("the engagement already has {MAX_SAMPLES} samples; delete one first");
            return Err((ErrorCode::LimitReached, why));
        }
        let listed = self
            .interfaces()
            .await
            .map_err(|e| (ErrorCode::Internal, e))?;
        if !listed.iter().any(|i| i.name == s.interface) {
            return refuse(
                ErrorCode::NotFound,
                "no such interface, or it cannot be sampled",
            );
        }
        let capture = Arc::clone(&self.seams.capture);
        let own_macs = blocking(move || capture.own_macs())
            .await
            .unwrap_or_default();
        // Without it this Mac would be counted as a device, and the live capture could not tell
        // the mirrored frames from this Mac's own.
        if !own_macs.iter().any(|(name, _)| *name == s.interface) {
            return refuse(
                ErrorCode::Unavailable,
                "cannot read the MAC address of this interface, so it cannot be sampled",
            );
        }
        let (capture, interface) = (Arc::clone(&self.seams.capture), s.interface.clone());
        let Some(feed) = blocking(move || capture.open(&interface)).await else {
            return refuse(ErrorCode::Internal, "cannot open the interface");
        };
        let feed = feed.map_err(|e| match e {
            OpenError::NotEthernet => (ErrorCode::InvalidRequest, NOT_ETHERNET.to_string()),
            OpenError::Failed(e) => (
                ErrorCode::Internal,
                format!("cannot open the interface: {e}"),
            ),
        })?;

        let seen = self.seams.clock.read();
        let started_ms = seen.0;
        let planned_end_ms = (started_ms + i64::from(s.duration_s) * 1_000).min(eng.ends_ms);
        let mut id = format!("ais-{started_ms}");
        let mut n = 1;
        while self.sample(eid, &id).is_some() {
            n += 1;
            id = format!("ais-{started_ms}-{n}");
        }
        let mut next = self.store.clone();
        let record = SampleRecord {
            id: id.clone(),
            interface: s.interface.clone(),
            started_ms,
            ended_ms: None,
            planned_end_ms,
            state: SampleState::Running,
            catalogue_version: catalogue().version.clone(),
            by_address_only: false,
            totals: Totals::default(),
            rows: Vec::new(),
            names: BTreeMap::new(),
        };
        next.upsert_sample(eid, record)
            .map_err(|e| (ErrorCode::LimitReached, e.to_string()))?;

        let shared = Arc::new(Shared::new(
            SamplerConfig {
                scope: eng.scope.clone(),
                own_macs: own_macs.into_iter().map(|(_, mac)| mac).collect(),
                limits: Limits::default(),
            },
            planned_end_ms,
        ));
        let lasts = u64::try_from(planned_end_ms - started_ms).unwrap_or(0);
        let deadline = Deadline {
            clock: Arc::clone(&self.seams.clock),
            awake: seen.1 + Duration::from_millis(lasts),
        };
        let (ended, counted) = spawn_threads(feed, &shared, deadline).map_err(|e| {
            tracing::error!(error = %e, "cannot start the capture threads");
            (ErrorCode::Internal, "cannot start the capture".to_string())
        })?;
        // From here on dropping it closes the capture.
        let run = Running {
            id,
            engagement_id: eid.clone(),
            interface: s.interface.clone(),
            started_ms,
            scope: eng.scope,
            shared,
            ended,
            counted: Some(counted),
            next_save_ms: started_ms + SAVE_EVERY_MS,
            seen,
        };
        if self.commit(None, next).is_some() {
            return refuse(ErrorCode::Internal, "cannot save the AI usage file");
        }
        tracing::info!(sample = %run.id, engagement = %eid, interface = %s.interface, planned_end_ms, "AI usage sample started");
        self.running = Some(run);
        Ok(())
    }

    /// The engagement's samples, with rows for `selected` only.
    async fn view(&mut self, id: Option<u64>, eid: &str, selected: Option<&str>) -> ServerMessage {
        self.refresh().await;
        let cat = catalogue();
        let mut samples: Vec<&SampleRecord> = self.store.samples(eid).iter().collect();
        samples.sort_by_key(|s| Reverse(s.started_ms));
        let samples = samples
            .into_iter()
            .map(|s| {
                let mut rows: Vec<&Row> = Vec::new();
                if selected == Some(s.id.as_str()) {
                    rows.extend(&s.rows);
                    rows.sort_by_key(|r| Reverse((r.bytes_up, r.connections, r.lookups)));
                    rows.truncate(ROWS_MAX);
                }
                convert::ai_sample(s, &rows)
            })
            .collect();
        let running = self.running.as_ref().map(|r| p::AiRunning {
            sample_id: r.id.clone(),
            engagement_id: r.engagement_id.clone(),
            interface: r.interface.clone(),
            started_ms: r.started_ms,
            planned_end_ms: r.planned_end_ms(),
            totals: self
                .sample(&r.engagement_id, &r.id)
                .map(|s| convert::ai_totals(s.totals))
                .unwrap_or_default(),
        });
        fit(p::AiUsageView {
            id,
            engagement_id: eid.into(),
            catalogue_version: cat.version.clone(),
            catalogue_status: cat.status.clone(),
            services: cat.services.iter().map(convert::ai_service).collect(),
            approved: self.store.approved(eid).clone(),
            samples,
            running,
            unavailable: self.damaged.clone(),
        })
    }

    async fn delete(&mut self, d: &p::DeleteAiSample) -> ServerMessage {
        let (id, eid) = (d.id, &d.engagement_id);
        if let Some(e) = self.damaged(id) {
            return e;
        }
        if let Err((code, why)) = self.known(eid).await {
            return error(id, code, why);
        }
        // The next save would bring it back.
        let running = self.running.as_ref();
        if running.is_some_and(|r| r.engagement_id == *eid && r.id == d.sample_id) {
            return error(id, ErrorCode::Busy, "stop the running sample first");
        }
        let mut next = self.store.clone();
        if !next.delete_sample(eid, &d.sample_id) {
            return error(id, ErrorCode::NotFound, "unknown sample");
        }
        if let Some(e) = self.commit(id, next) {
            return e;
        }
        tracing::info!(sample = %d.sample_id, engagement = %eid, "AI usage sample deleted");
        self.view(id, eid, None).await
    }

    async fn set_approved(&mut self, s: &p::SetAiApproved) -> ServerMessage {
        let (id, eid) = (s.id, &s.engagement_id);
        if let Some(e) = self.damaged(id) {
            return e;
        }
        if let Err((code, why)) = self.known(eid).await {
            return error(id, code, why);
        }
        if catalogue().get(&s.service_id).is_none() {
            return error(id, ErrorCode::InvalidRequest, "unknown AI service");
        }
        let mut next = self.store.clone();
        next.set_approved(eid, &s.service_id, s.approved);
        if let Some(e) = self.commit(id, next) {
            return e;
        }
        self.view(id, eid, None).await
    }

    async fn report(&mut self, g: &p::GetAiUsageReport) -> ServerMessage {
        let (id, eid) = (g.id, &g.engagement_id);
        if let Some(e) = self.damaged(id) {
            return e;
        }
        let eng = match self.known(eid).await {
            Ok(e) => e,
            Err((code, why)) => return error(id, code, why),
        };
        self.refresh().await;
        let Some(sample) = self.sample(eid, &g.sample_id) else {
            return error(id, ErrorCode::NotFound, "unknown sample");
        };
        let html = render_ai_usage_report(
            &eng,
            sample,
            self.store.approved(eid),
            catalogue(),
            g.show_device_names,
            env!("CARGO_PKG_VERSION"),
            self.seams.clock.now_ms(),
        );
        let msg = ServerMessage::AiUsageReport(p::Report { id, html });
        if encoded_len(&msg) > FRAME_BUDGET {
            tracing::warn!(sample = %g.sample_id, "AI usage report too large for one frame");
            return error(
                id,
                ErrorCode::Unavailable,
                "the AI usage report is too large to send in one message",
            );
        }
        msg
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assess::known_check;
    use netsec_assess::EngagementState;
    use std::collections::VecDeque;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicUsize;
    use std::sync::mpsc as smpsc;

    const ENG: &str = "eng-1";
    const T0: i64 = 1_700_000_000_000;
    const HOUR: i64 = 3_600_000;
    const DEV: [u8; 6] = [2, 0, 0, 0, 0, 1];
    const DEV_KEY: &str = "02:00:00:00:00:01";
    const OWN: [u8; 6] = [2, 0, 0, 0, 0, 2];
    const IP: [u8; 4] = [192, 168, 1, 10];
    const OWN_IP: [u8; 4] = [192, 168, 1, 20];
    const CHAT: &str = "openai.chat";

    fn chat_host() -> &'static str {
        &catalogue().get(CHAT).unwrap().domains[0]
    }

    /// A ClientHello naming `sni`, from `mac`/`ip` to a public server.
    fn hello_frame(mac: [u8; 6], ip: [u8; 4], port: u16, sni: &str) -> Vec<u8> {
        let n = sni.len() as u16;
        let mut ext = vec![0, 0];
        ext.extend((n + 5).to_be_bytes());
        ext.extend((n + 3).to_be_bytes());
        ext.push(0);
        ext.extend(n.to_be_bytes());
        ext.extend(sni.as_bytes());
        ext.extend([0, 43, 0, 3, 2, 3, 4]);
        let mut body = vec![3, 3];
        body.extend([7u8; 32]);
        body.extend([0, 0, 2, 0x13, 0x01, 1, 0]);
        body.extend((ext.len() as u16).to_be_bytes());
        body.extend(ext);
        let mut hello = vec![1];
        hello.extend(&(body.len() as u32).to_be_bytes()[1..]);
        hello.extend(body);
        let mut record = vec![0x16, 3, 1];
        record.extend((hello.len() as u16).to_be_bytes());
        record.extend(hello);
        let mut frame = Vec::new();
        etherparse::PacketBuilder::ethernet2(mac, [2, 9, 9, 9, 9, 9])
            .ipv4(ip, [93, 184, 215, 14], 64)
            .tcp(port, 443, 100, 65_535)
            .ack(1)
            .write(&mut frame, &record)
            .unwrap();
        frame
    }

    /// Wall clock and awake time, moved by hand.
    struct FakeClock(Mutex<(i64, Duration)>);

    impl FakeClock {
        fn new() -> Arc<Self> {
            Arc::new(FakeClock(Mutex::new((T0, Duration::ZERO))))
        }

        fn advance(&self, ms: u32) {
            let mut c = self.0.lock().unwrap();
            c.0 += i64::from(ms);
            c.1 += Duration::from_millis(ms.into());
        }

        fn sleep_mac(&self, ms: i64) {
            self.0.lock().unwrap().0 += ms;
        }
    }

    impl Clock for FakeClock {
        fn read(&self) -> (i64, Duration) {
            *self.0.lock().unwrap()
        }
    }

    /// Yields what the test sends, and is idle otherwise.
    struct FakeFeed {
        items: smpsc::Receiver<FeedItem>,
        lost: u64,
    }

    impl PacketFeed for FakeFeed {
        fn next(&mut self) -> FeedItem {
            self.items
                .recv_timeout(Duration::from_millis(2))
                .unwrap_or(FeedItem::Idle)
        }

        fn lost(&mut self) -> u64 {
            std::mem::take(&mut self.lost)
        }
    }

    #[derive(Default)]
    struct FakeCapture {
        opened: AtomicUsize,
        feeds: Mutex<VecDeque<FakeFeed>>,
        not_ethernet: AtomicBool,
        no_mac: AtomicBool,
    }

    impl Capture for FakeCapture {
        fn interfaces(&self) -> Result<Vec<p::CaptureInterface>, String> {
            Ok(vec![p::CaptureInterface {
                name: "en7".into(),
                description: None,
                wired: true,
                has_address: false,
            }])
        }

        fn own_macs(&self) -> Vec<(String, [u8; 6])> {
            let sampled = if self.no_mac.load(Ordering::SeqCst) {
                "en0"
            } else {
                "en7"
            };
            vec![(sampled.into(), OWN)]
        }

        fn open(&self, _: &str) -> Result<Box<dyn PacketFeed>, OpenError> {
            self.opened.fetch_add(1, Ordering::SeqCst);
            if self.not_ethernet.load(Ordering::SeqCst) {
                return Err(OpenError::NotEthernet);
            }
            let feed = self.feeds.lock().unwrap().pop_front();
            Ok(Box::new(feed.expect("a feed was prepared")))
        }
    }

    fn engagement() -> Engagement {
        Engagement {
            id: ENG.into(),
            client: "Example Client".into(),
            scope: vec!["192.168.1.0/24".parse().unwrap()],
            authorised_by: "J. Doe".into(),
            authorisation_note: None,
            starts_ms: T0 - HOUR,
            ends_ms: T0 + 100 * HOUR,
            intrusive: vec![TRAFFIC_SAMPLE.into()],
            created_ms: T0 - HOUR,
            state: EngagementState::Active,
            domains: vec![],
            public_addresses: vec![],
        }
    }

    struct Rig {
        handle: AiUsageHandle,
        clock: Arc<FakeClock>,
        capture: Arc<FakeCapture>,
        eng: Arc<Mutex<Engagement>>,
        /// The engagement reader does not answer.
        eng_hangs: Arc<AtomicBool>,
        dir: tempfile::TempDir,
        task: JoinHandle<()>,
    }

    impl Rig {
        fn new() -> Self {
            Self::in_dir(tempfile::tempdir().unwrap())
        }

        fn in_dir(dir: tempfile::TempDir) -> Self {
            Self::with(dir, Ok(()), "reception-pc".into())
        }

        fn with(dir: tempfile::TempDir, allowed: Result<(), String>, name: String) -> Self {
            let clock = FakeClock::new();
            let capture = Arc::new(FakeCapture::default());
            let eng = Arc::new(Mutex::new(engagement()));
            let read = Arc::clone(&eng);
            let eng_hangs = Arc::new(AtomicBool::new(false));
            let hangs = Arc::clone(&eng_hangs);
            let cfg = AiUsageConfig {
                path: dir.path().join("ai-usage.json"),
                max_duration_s: 7_200,
                ..AiUsageConfig::default()
            };
            let (handle, task) = start_with(
                &cfg,
                allowed,
                Seams {
                    engagement: Arc::new(move |id| {
                        let e = read.lock().unwrap().clone();
                        let hangs = hangs.load(Ordering::SeqCst);
                        Box::pin(async move {
                            if hangs {
                                std::future::pending::<()>().await;
                            }
                            (e.id == id).then_some(e)
                        })
                    }),
                    names: Arc::new(move |macs| {
                        let found = macs
                            .contains(DEV_KEY)
                            .then(|| (DEV_KEY.to_string(), name.clone()));
                        Box::pin(async move { found.into_iter().collect() })
                    }),
                    capture: Arc::<FakeCapture>::clone(&capture),
                    clock: Arc::<FakeClock>::clone(&clock),
                    // The tests move the clock and then send a request, which looks first.
                    poll: Duration::from_secs(3_600),
                    ask_timeout: Duration::from_millis(50),
                },
            );
            Rig {
                handle,
                clock,
                capture,
                eng,
                eng_hangs,
                dir,
                task,
            }
        }

        async fn call(&self, m: ClientMessage) -> ServerMessage {
            tokio::time::timeout(Duration::from_secs(10), self.handle.call(m))
                .await
                .expect("an answer")
        }

        fn path(&self) -> PathBuf {
            self.dir.path().join("ai-usage.json")
        }

        fn file(&self) -> AiUsageStore {
            AiUsageStore::load(&self.path()).unwrap()
        }

        fn feed(&self) -> smpsc::Sender<FeedItem> {
            let (tx, rx) = smpsc::channel();
            self.capture
                .feeds
                .lock()
                .unwrap()
                .push_back(FakeFeed { items: rx, lost: 5 });
            tx
        }

        async fn start(&self, duration_s: u32) -> ServerMessage {
            self.call(start_msg("en7", duration_s)).await
        }

        /// Starts a sample of one hour and returns its id and the feed.
        async fn started(&self) -> (String, smpsc::Sender<FeedItem>) {
            let feed = self.feed();
            let v = view(self.start(3_600).await);
            (v.running.expect("running").sample_id, feed)
        }

        async fn get(&self, sample_id: Option<&str>) -> p::AiUsageView {
            view(self.call(get_msg(ENG, sample_id)).await)
        }

        async fn stop(&self) -> ServerMessage {
            let m = ClientMessage::StopAiSample(p::Simple { id: Some(3) });
            self.call(m).await
        }

        async fn delete(&self, sample_id: &str) -> ServerMessage {
            let m = ClientMessage::DeleteAiSample(p::DeleteAiSample {
                id: Some(4),
                engagement_id: ENG.into(),
                sample_id: sample_id.into(),
            });
            self.call(m).await
        }

        async fn approve(&self, service_id: &str, approved: Option<bool>) -> ServerMessage {
            let m = ClientMessage::SetAiApproved(p::SetAiApproved {
                id: Some(5),
                engagement_id: ENG.into(),
                service_id: service_id.into(),
                approved,
            });
            self.call(m).await
        }

        async fn report(&self, sample_id: &str, show_device_names: bool) -> ServerMessage {
            let m = ClientMessage::GetAiUsageReport(p::GetAiUsageReport {
                id: Some(6),
                engagement_id: ENG.into(),
                sample_id: sample_id.into(),
                show_device_names,
            });
            self.call(m).await
        }

        /// One ClientHello of the chat service, from `mac` at the clock's time.
        fn packet(&self, mac: [u8; 6], ip: [u8; 4], port: u16) -> FeedItem {
            FeedItem::Packet {
                ts_ms: self.clock.now_ms(),
                frame: hello_frame(mac, ip, port, chat_host()),
            }
        }

        /// Waits until the running sample has counted `n` AI connections.
        async fn counted(&self, n: u64) {
            for _ in 0..1_000 {
                let v = self.get(None).await;
                let r = v.running.expect("still running");
                if r.totals.connections_matched == n {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            panic!("{n} connections were not counted");
        }

        /// Waits until no sample runs, for ends that the feed causes.
        async fn ended(&self) -> p::AiUsageView {
            for _ in 0..1_000 {
                let v = self.get(None).await;
                if v.running.is_none() {
                    return v;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            panic!("the sample did not end");
        }
    }

    fn start_msg(interface: &str, duration_s: u32) -> ClientMessage {
        ClientMessage::StartAiSample(p::StartAiSample {
            id: Some(2),
            engagement_id: ENG.into(),
            interface: interface.into(),
            duration_s,
        })
    }

    fn get_msg(eng: &str, sample_id: Option<&str>) -> ClientMessage {
        ClientMessage::GetAiUsage(p::GetAiUsage {
            id: Some(1),
            engagement_id: eng.into(),
            sample_id: sample_id.map(Into::into),
        })
    }

    #[track_caller]
    fn view(m: ServerMessage) -> p::AiUsageView {
        match m {
            ServerMessage::AiUsage(v) => v,
            other => panic!("expected ai_usage, got {other:?}"),
        }
    }

    #[track_caller]
    fn refusal(m: ServerMessage) -> (ErrorCode, String) {
        match m {
            ServerMessage::Error(e) => (e.code, e.message),
            other => panic!("expected an error, got {other:?}"),
        }
    }

    fn record(id: &str, state: SampleState, rows: Vec<Row>) -> SampleRecord {
        SampleRecord {
            id: id.into(),
            interface: "en7".into(),
            started_ms: T0 - HOUR,
            ended_ms: None,
            planned_end_ms: T0,
            state,
            catalogue_version: "2026.1".into(),
            by_address_only: false,
            totals: Totals::default(),
            rows,
            names: BTreeMap::new(),
        }
    }

    fn row(n: u32, bytes_up: u64) -> Row {
        let ip = std::net::Ipv4Addr::from(0xc0a8_0000 + n).to_string();
        Row {
            device: ip.clone(),
            mac: None,
            ip,
            service_id: CHAT.into(),
            connections: 1,
            lookups: 0,
            bytes_up,
            bytes_down: 0,
            first_ms: T0,
            last_ms: T0,
        }
    }

    /// A state directory whose file holds these samples.
    fn stored(records: Vec<SampleRecord>) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let mut s = AiUsageStore::default();
        for r in records {
            s.upsert_sample(ENG, r).unwrap();
        }
        s.save(&dir.path().join("ai-usage.json")).unwrap();
        dir
    }

    #[tokio::test]
    async fn start_needs_the_traffic_sample_permission() {
        let r = Rig::new();
        r.eng.lock().unwrap().intrusive = vec!["verify".into()];
        let (code, text) = refusal(r.start(3_600).await);
        assert_eq!(code, ErrorCode::NotAuthorised);
        assert!(text.contains(TRAFFIC_SAMPLE), "{text}");
        assert_eq!(r.capture.opened.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn start_refused_for_closed_or_expired_engagement() {
        let r = Rig::new();
        let refused = async |change: fn(&mut Engagement), why: &str| {
            *r.eng.lock().unwrap() = engagement();
            change(&mut r.eng.lock().unwrap());
            let (code, text) = refusal(r.start(3_600).await);
            assert_eq!(code, ErrorCode::NotAuthorised);
            assert!(text.contains(why), "{text}");
        };
        refused(|e| e.state = EngagementState::Closed, "closed").await;
        refused(|e| e.ends_ms = T0 - 1, "window").await;
        refused(|e| e.starts_ms = T0 + 1, "window").await;
        refused(|e| e.id = "eng-other".into(), "unknown").await;
        assert_eq!(r.capture.opened.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn start_refuses_bad_scope_duration_and_interface() {
        let r = Rig::new();
        let (code, _) = refusal(r.start(7_201).await);
        assert_eq!(code, ErrorCode::InvalidRequest);
        let (code, _) = refusal(r.call(start_msg("en8", 3_600)).await);
        assert_eq!(code, ErrorCode::NotFound);
        assert_eq!(r.capture.opened.load(Ordering::SeqCst), 0);

        r.capture.not_ethernet.store(true, Ordering::SeqCst);
        let (code, text) = refusal(r.start(3_600).await);
        assert_eq!(
            (code, text.as_str()),
            (ErrorCode::InvalidRequest, NOT_ETHERNET)
        );

        r.eng.lock().unwrap().scope.clear();
        assert_eq!(refusal(r.start(3_600).await).0, ErrorCode::OutOfScope);
        assert!(!r.path().exists());
    }

    #[tokio::test]
    async fn second_start_is_refused_while_one_runs() {
        let r = Rig::new();
        let (_, _feed) = r.started().await;
        assert_eq!(refusal(r.start(3_600).await).0, ErrorCode::Busy);
        assert_eq!(r.capture.opened.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn sample_counts_packets_from_the_feed_and_saves_done() {
        let r = Rig::new();
        let (id, feed) = r.started().await;
        assert_eq!(r.file().samples(ENG)[0].state, SampleState::Running);
        feed.send(FeedItem::Dropped(3)).unwrap();
        feed.send(FeedItem::Dropped(4)).unwrap();
        feed.send(r.packet(DEV, IP, 50_000)).unwrap();
        feed.send(r.packet(DEV, IP, 50_001)).unwrap();
        r.counted(2).await;
        // The running sample already shows live rows.
        assert_eq!(r.get(Some(&id)).await.samples[0].rows[0].connections, 2);

        r.clock.advance(3_600_000);
        // Sent after the end, before anybody looked: not counted.
        r.clock.advance(1);
        // It may already have closed the capture itself.
        let _ = feed.send(r.packet(DEV, IP, 50_002));
        let v = r.get(Some(&id)).await;
        assert!(v.running.is_none());
        let s = &v.samples[0];
        assert_eq!((s.state.as_str(), s.ended_ms), ("done", Some(T0 + HOUR)));
        // The last five were lost after the last regular report.
        assert_eq!(s.totals.capture_dropped, 3 + 4 + 5);
        assert_eq!((s.rows_total, s.rows.len()), (1, 1));
        let row = &s.rows[0];
        assert_eq!((row.device.as_str(), row.connections), (DEV_KEY, 2));
        assert_eq!(row.service_id, CHAT);
        assert_eq!(row.name.as_deref(), Some("reception-pc"));

        let file = r.file();
        let saved = &file.samples(ENG)[0];
        assert_eq!(saved.state, SampleState::Done);
        assert_eq!(saved.rows[0].connections, 2);
        assert_eq!(saved.names[DEV_KEY], "reception-pc");
        // Without the id no sample carries rows.
        assert!(r.get(None).await.samples[0].rows.is_empty());
        assert!(r.get(Some("ais-0")).await.samples[0].rows.is_empty());
    }

    #[tokio::test]
    async fn progress_is_saved_every_minute() {
        let r = Rig::new();
        let (_, feed) = r.started().await;
        feed.send(r.packet(DEV, IP, 50_000)).unwrap();
        r.counted(1).await;
        r.clock.advance(59_999);
        r.get(None).await;
        assert!(r.file().samples(ENG)[0].rows.is_empty());
        r.clock.advance(1);
        r.get(None).await;
        let file = r.file();
        assert_eq!(file.samples(ENG)[0].state, SampleState::Running);
        assert_eq!(file.samples(ENG)[0].rows.len(), 1);
    }

    #[tokio::test]
    async fn planned_end_is_capped_at_the_engagement_end() {
        let r = Rig::new();
        r.eng.lock().unwrap().ends_ms = T0 + 1_000_000;
        let _feed = r.feed();
        let v = view(r.start(3_600).await);
        assert_eq!(v.running.unwrap().planned_end_ms, T0 + 1_000_000);
        // Ending with the engagement is still a complete sample.
        r.clock.advance(1_000_500);
        let v = r.get(None).await;
        assert_eq!(v.samples[0].state, "done");
        assert_eq!(v.samples[0].ended_ms, Some(T0 + 1_000_000));
    }

    #[tokio::test]
    async fn shortened_engagement_brings_the_end_forward() {
        let r = Rig::new();
        let (_, _feed) = r.started().await;
        r.eng.lock().unwrap().ends_ms = T0 + 90_000;
        r.clock.advance(60_000);
        let v = r.get(None).await;
        assert_eq!(v.running.unwrap().planned_end_ms, T0 + 90_000);
        assert_eq!(v.samples[0].planned_end_ms, T0 + 90_000);
    }

    #[tokio::test]
    async fn stop_saves_partial_counts_as_stopped() {
        let r = Rig::new();
        assert!(matches!(r.stop().await, ServerMessage::Ok(_)));
        let (_, feed) = r.started().await;
        feed.send(r.packet(DEV, IP, 50_000)).unwrap();
        r.counted(1).await;
        r.clock.advance(5_000);
        let v = view(r.stop().await);
        assert!(v.running.is_none());
        assert_eq!(v.samples[0].state, "stopped");
        assert_eq!(v.samples[0].ended_ms, Some(T0 + 5_000));
        let file = r.file();
        assert_eq!(file.samples(ENG)[0].state, SampleState::Stopped);
        assert_eq!(file.samples(ENG)[0].rows[0].connections, 1);
    }

    #[tokio::test]
    async fn capture_error_ends_sample_interrupted() {
        let r = Rig::new();
        let (_, feed) = r.started().await;
        feed.send(r.packet(DEV, IP, 50_000)).unwrap();
        feed.send(FeedItem::Error("the interface disappeared".into()))
            .unwrap();
        let v = r.ended().await;
        assert_eq!(v.samples[0].state, "interrupted");
        // What was queued before the error is counted.
        assert_eq!(r.file().samples(ENG)[0].rows[0].connections, 1);

        r.clock.advance(1);
        let (_, _feed) = r.started().await;
        assert_eq!(r.get(None).await.samples.len(), 2);
    }

    #[tokio::test]
    async fn a_mac_that_slept_ends_the_sample_interrupted() {
        let r = Rig::new();
        let (_, _feed) = r.started().await;
        r.clock.advance(10_000);
        r.get(None).await;
        r.clock.sleep_mac(2 * HOUR);
        let v = r.get(None).await;
        assert_eq!(v.samples[0].state, "interrupted");
        // The end is the last time it was known to be awake.
        assert_eq!(v.samples[0].ended_ms, Some(T0 + 10_000));
    }

    #[tokio::test]
    async fn closing_engagement_stops_sample() {
        let ended_by = async |change: fn(&mut Engagement)| {
            let r = Rig::new();
            let (_, _feed) = r.started().await;
            change(&mut r.eng.lock().unwrap());
            r.clock.advance(60_000);
            let v = r.get(None).await;
            assert!(v.running.is_none());
            assert_eq!(v.samples[0].state, "stopped");
            assert_eq!(r.file().samples(ENG)[0].state, SampleState::Stopped);
        };
        ended_by(|e| e.state = EngagementState::Closed).await;
        ended_by(|e| e.intrusive.clear()).await;
        ended_by(|e| e.scope = vec!["192.168.1.0/28".parse().unwrap()]).await;
    }

    #[tokio::test]
    async fn the_poll_ends_a_sample_without_a_request() {
        let clock = FakeClock::new();
        let r = Rig::new();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ai-usage.json");
        let _feed = r.feed();
        let (handle, _task) = start_with(
            &AiUsageConfig {
                path: path.clone(),
                ..AiUsageConfig::default()
            },
            Ok(()),
            Seams {
                engagement: Arc::new(|_| Box::pin(async { Some(engagement()) })),
                names: Arc::new(|_| Box::pin(async { HashMap::new() })),
                capture: Arc::<FakeCapture>::clone(&r.capture),
                clock: Arc::<FakeClock>::clone(&clock),
                poll: Duration::from_millis(5),
                ask_timeout: Duration::from_secs(5),
            },
        );
        view(handle.call(start_msg("en7", 900)).await);
        clock.advance(900_000);
        for _ in 0..1_000 {
            let s = AiUsageStore::load(&path).unwrap();
            if s.samples(ENG)[0].state == SampleState::Done {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("the sample did not end");
    }

    #[tokio::test]
    async fn shutdown_saves_the_sample_as_interrupted() {
        let r = Rig::new();
        let (_, feed) = r.started().await;
        feed.send(r.packet(DEV, IP, 50_000)).unwrap();
        r.counted(1).await;
        r.handle.shutdown().await;
        let file = r.file();
        assert_eq!(file.samples(ENG)[0].state, SampleState::Interrupted);
        assert_eq!(file.samples(ENG)[0].rows.len(), 1);
    }

    #[tokio::test]
    async fn running_record_found_at_start_becomes_interrupted() {
        let r = Rig::in_dir(stored(vec![
            record("ais-1", SampleState::Done, vec![]),
            record("ais-2", SampleState::Running, vec![row(1, 5)]),
        ]));
        let v = r.get(None).await;
        assert!(v.running.is_none());
        let state = |id: &str| {
            let s = v.samples.iter().find(|s| s.id == id).unwrap();
            (s.state.clone(), s.ended_ms)
        };
        assert_eq!(state("ais-1"), ("done".into(), None));
        assert_eq!(state("ais-2"), ("interrupted".into(), Some(T0)));
        let file = r.file();
        assert_eq!(file.samples(ENG)[1].state, SampleState::Interrupted);
        assert_eq!(file.samples(ENG)[1].rows.len(), 1);
    }

    #[tokio::test]
    async fn own_mac_is_not_a_device() {
        let r = Rig::new();
        let (id, feed) = r.started().await;
        feed.send(r.packet(OWN, OWN_IP, 50_000)).unwrap();
        feed.send(r.packet(DEV, IP, 50_000)).unwrap();
        r.counted(1).await;
        let v = r.get(Some(&id)).await;
        assert_eq!(v.samples[0].totals.devices, 1);
        assert_eq!(v.samples[0].rows.len(), 1);
        assert_eq!(v.samples[0].rows[0].device, DEV_KEY);
    }

    #[tokio::test]
    async fn damaged_store_is_unavailable_and_not_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ai-usage.json");
        let bytes = br#"{"engagements": {"eng-1": "secret-laptop"}}"#;
        std::fs::write(&path, bytes).unwrap();
        let r = Rig::in_dir(dir);
        let v = r.get(None).await;
        let why = v.unavailable.expect("says why");
        assert!(why.starts_with(DAMAGED), "{why}");
        assert!(!why.contains("secret-laptop"));
        assert!(v.samples.is_empty());
        for reply in [
            r.start(3_600).await,
            r.approve(CHAT, Some(true)).await,
            r.delete("ais-1").await,
            r.report("ais-1", false).await,
        ] {
            assert_eq!(refusal(reply).0, ErrorCode::Unavailable);
        }
        assert_eq!(r.capture.opened.load(Ordering::SeqCst), 0);
        r.handle.shutdown().await;
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
    }

    #[tokio::test]
    async fn approvals_round_trip_and_unknown_service_is_refused() {
        let r = Rig::new();
        let v = view(r.approve(CHAT, Some(false)).await);
        assert_eq!(v.approved, BTreeMap::from([(CHAT.to_string(), false)]));
        assert!(!r.file().approved(ENG)[CHAT]);
        assert!(view(r.approve(CHAT, None).await).approved.is_empty());
        let (code, _) = refusal(r.approve("no.such", Some(true)).await);
        assert_eq!(code, ErrorCode::InvalidRequest);
        assert!(r.file().approved(ENG).is_empty());
    }

    #[tokio::test]
    async fn twenty_first_sample_is_refused_before_capture_starts() {
        let full = (0..MAX_SAMPLES)
            .map(|n| record(&format!("ais-{n}"), SampleState::Done, vec![]))
            .collect();
        let r = Rig::in_dir(stored(full));
        assert_eq!(refusal(r.start(3_600).await).0, ErrorCode::LimitReached);
        assert_eq!(r.capture.opened.load(Ordering::SeqCst), 0);
        assert_eq!(view(r.delete("ais-3").await).samples.len(), MAX_SAMPLES - 1);
        r.started().await;
    }

    #[tokio::test]
    async fn delete_refuses_the_running_sample_and_unknown_ones() {
        let r = Rig::new();
        let (id, _feed) = r.started().await;
        assert_eq!(refusal(r.delete(&id).await).0, ErrorCode::Busy);
        assert_eq!(refusal(r.delete("ais-0").await).0, ErrorCode::NotFound);
        r.stop().await;
        assert!(view(r.delete(&id).await).samples.is_empty());
        assert!(r.file().samples(ENG).is_empty());
    }

    #[tokio::test]
    async fn unknown_engagement_is_not_found() {
        let r = Rig::new();
        r.eng.lock().unwrap().id = "eng-other".into();
        for reply in [
            r.call(get_msg(ENG, None)).await,
            r.approve(CHAT, Some(true)).await,
            r.delete("ais-1").await,
            r.report("ais-1", false).await,
        ] {
            assert_eq!(refusal(reply).0, ErrorCode::NotFound);
        }
    }

    #[tokio::test]
    async fn everything_is_unavailable_when_off() {
        let dir = stored(vec![record("ais-1", SampleState::Running, vec![])]);
        let r = Rig::with(dir, Err("replay mode".into()), String::new());
        assert!(!r.handle.enabled);
        let list = ClientMessage::ListCaptureInterfaces(p::Simple { id: None });
        for reply in [
            r.call(get_msg(ENG, None)).await,
            r.call(list).await,
            r.start(3_600).await,
            r.stop().await,
        ] {
            let (code, text) = refusal(reply);
            assert_eq!(code, ErrorCode::Unavailable);
            assert!(text.contains("replay mode"), "{text}");
        }
        // Another daemon may own the file.
        assert_eq!(r.file().samples(ENG)[0].state, SampleState::Running);
    }

    #[tokio::test]
    async fn report_hides_device_names_unless_asked() {
        let r = Rig::new();
        let (id, feed) = r.started().await;
        feed.send(r.packet(DEV, IP, 50_000)).unwrap();
        r.counted(1).await;
        r.stop().await;
        let html = async |show| match r.report(&id, show).await {
            ServerMessage::AiUsageReport(rep) => rep.html,
            other => panic!("expected a report, got {other:?}"),
        };
        let hidden = html(false).await;
        assert!(hidden.contains("Example Client"));
        assert!(hidden.contains("Device 1"));
        assert!(!hidden.contains("reception-pc"));
        assert!(html(true).await.contains("reception-pc"));
        assert_eq!(
            refusal(r.report("ais-0", false).await).0,
            ErrorCode::NotFound
        );
    }

    #[tokio::test]
    async fn device_names_are_cleaned_when_saved() {
        let name = format!("lap\u{0}top\n{}", "é".repeat(200));
        let r = Rig::with(tempfile::tempdir().unwrap(), Ok(()), name);
        let (_, feed) = r.started().await;
        feed.send(r.packet(DEV, IP, 50_000)).unwrap();
        r.counted(1).await;
        r.stop().await;
        let want = format!("laptop{}", "é".repeat(NAME_CHARS - 6));
        assert_eq!(r.file().samples(ENG)[0].names[DEV_KEY], want);
    }

    #[tokio::test]
    async fn selected_rows_are_the_top_uploads() {
        let rows = (0..3_000).map(|n| row(n, u64::from(n))).collect();
        let r = Rig::in_dir(stored(vec![record("ais-1", SampleState::Done, rows)]));
        let v = r.get(Some("ais-1")).await;
        let s = &v.samples[0];
        assert_eq!((s.rows.len(), s.rows_total), (ROWS_MAX, 3_000));
        assert_eq!(
            (s.rows[0].bytes_up, s.rows[ROWS_MAX - 1].bytes_up),
            (2_999, 1_000)
        );
    }

    #[test]
    fn oversized_reply_has_its_rows_halved() {
        let mut rec = record(
            "ais-1",
            SampleState::Done,
            (0..2_000).map(|n| row(n, 1)).collect(),
        );
        for r in &rec.rows {
            rec.names.insert(r.device.clone(), "€".repeat(300));
        }
        let rows: Vec<&Row> = rec.rows.iter().collect();
        let reply = fit(p::AiUsageView {
            id: None,
            engagement_id: ENG.into(),
            catalogue_version: "2026.1".into(),
            catalogue_status: "draft".into(),
            services: vec![],
            approved: BTreeMap::new(),
            samples: vec![convert::ai_sample(&rec, &rows)],
            running: None,
            unavailable: None,
        });
        assert!(encoded_len(&reply) <= FRAME_BUDGET);
        let v = view(reply);
        assert_eq!(
            (v.samples[0].rows.len(), v.samples[0].rows_total),
            (500, 2_000)
        );
    }

    #[test]
    fn full_queue_counts_as_dropped() {
        let (items, rx) = smpsc::channel();
        for _ in 0..5 {
            items
                .send(FeedItem::Packet {
                    ts_ms: T0,
                    frame: vec![],
                })
                .unwrap();
        }
        items.send(FeedItem::End).unwrap();
        let shared = shared();
        let (tx, _queue) = sync_channel(2);
        assert_eq!(
            read(&mut fake_feed(rx), &tx, &shared, &deadline(HOUR)),
            FeedEnd::End
        );
        // Three did not fit, and the feed itself lost five.
        assert_eq!(shared.dropped.load(Ordering::SeqCst), 3 + 5);
    }

    #[test]
    fn dead_counting_thread_is_a_capture_error() {
        let (items, rx) = smpsc::channel();
        items
            .send(FeedItem::Packet {
                ts_ms: T0,
                frame: vec![],
            })
            .unwrap();
        let (tx, queue) = sync_channel(2);
        drop(queue);
        let end = read(&mut fake_feed(rx), &tx, &shared(), &deadline(HOUR));
        assert!(matches!(end, FeedEnd::Error(_)));
    }

    fn shared() -> Shared {
        let cfg = SamplerConfig {
            scope: vec![],
            own_macs: vec![],
            limits: Limits::default(),
        };
        Shared::new(cfg, T0 + HOUR)
    }

    fn fake_feed(items: smpsc::Receiver<FeedItem>) -> FakeFeed {
        FakeFeed { items, lost: 5 }
    }

    fn deadline(awake_ms: i64) -> Deadline {
        Deadline {
            clock: FakeClock::new(),
            awake: Duration::from_millis(awake_ms as u64),
        }
    }

    /// Waits until the reading thread has let go of the feed.
    async fn released(feed: &smpsc::Sender<FeedItem>) {
        for _ in 0..1_000 {
            if feed.send(FeedItem::Idle).is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        panic!("the capture is still open");
    }

    #[tokio::test]
    async fn capture_closes_when_the_actor_dies() {
        let r = Rig::new();
        let (_, feed) = r.started().await;
        r.task.abort();
        released(&feed).await;
    }

    #[tokio::test]
    async fn capture_closes_at_the_planned_end_on_its_own() {
        // The rig's actor looks only when asked, and nobody asks.
        let r = Rig::new();
        let (_, feed) = r.started().await;
        r.clock.advance(3_600_000);
        released(&feed).await;
        assert_eq!(r.file().samples(ENG)[0].state, SampleState::Running);
        assert_eq!(r.get(None).await.samples[0].state, "done");
    }

    #[test]
    fn reading_ends_at_the_deadline_even_with_the_clock_set_back() {
        let (_items, rx) = smpsc::channel();
        let (tx, _queue) = sync_channel(2);
        let d = deadline(1_000);
        let clock = FakeClock::new();
        clock.advance(1_000);
        clock.sleep_mac(-HOUR);
        let d = Deadline { clock, ..d };
        let shared = Arc::new(shared());
        let stop = Arc::clone(&shared);
        // So that a failure does not hang the test.
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(1));
            stop.stop.store(true, Ordering::SeqCst);
        });
        let end = read(&mut fake_feed(rx), &tx, &shared, &d);
        assert_eq!(end, FeedEnd::Planned);
    }

    #[tokio::test]
    async fn clock_set_backwards_ends_the_sample_interrupted() {
        let r = Rig::new();
        let (_, _feed) = r.started().await;
        r.clock.advance(10_000);
        r.get(None).await;
        r.clock.sleep_mac(-HOUR);
        let v = r.get(None).await;
        assert_eq!(v.samples[0].state, "interrupted");
        assert_eq!(v.samples[0].ended_ms, Some(T0 + 10_000));
    }

    #[tokio::test]
    async fn start_is_refused_when_the_interface_has_no_readable_mac() {
        let r = Rig::new();
        r.capture.no_mac.store(true, Ordering::SeqCst);
        let (code, text) = refusal(r.start(3_600).await);
        assert_eq!(code, ErrorCode::Unavailable);
        assert!(text.contains("MAC address"), "{text}");
        assert_eq!(r.capture.opened.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_busy_assess_actor_does_not_hang_requests() {
        let r = Rig::new();
        r.eng_hangs.store(true, Ordering::SeqCst);
        for reply in [
            r.start(3_600).await,
            r.call(get_msg(ENG, None)).await,
            r.approve(CHAT, Some(true)).await,
            r.delete("ais-1").await,
            r.report("ais-1", false).await,
        ] {
            assert_eq!(refusal(reply).0, ErrorCode::Unavailable);
        }
        assert_eq!(r.capture.opened.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn an_unanswered_check_is_repeated_and_then_stops_the_sample() {
        let r = Rig::new();
        let (_, feed) = r.started().await;
        r.eng_hangs.store(true, Ordering::SeqCst);
        r.clock.advance(60_000);
        assert_eq!(
            refusal(r.call(get_msg(ENG, None)).await).0,
            ErrorCode::Unavailable
        );
        // Nothing is saved without the check, and the sample goes on for one more interval.
        r.eng_hangs.store(false, Ordering::SeqCst);
        assert!(r.get(None).await.running.is_some());

        r.eng_hangs.store(true, Ordering::SeqCst);
        r.clock.advance(120_000);
        assert_eq!(
            refusal(r.call(get_msg(ENG, None)).await).0,
            ErrorCode::Unavailable
        );
        released(&feed).await;
        assert_eq!(r.file().samples(ENG)[0].state, SampleState::Stopped);
    }

    #[tokio::test]
    async fn planned_end_does_not_wait_for_the_assess_actor() {
        let r = Rig::new();
        let (_, _feed) = r.started().await;
        r.eng_hangs.store(true, Ordering::SeqCst);
        r.clock.advance(3_600_000);
        // It ran its whole time, and the last check allowed it.
        assert!(matches!(r.stop().await, ServerMessage::Ok(_)));
        assert_eq!(r.file().samples(ENG)[0].state, SampleState::Done);
    }

    #[tokio::test]
    async fn a_cut_short_sample_ends_when_the_file_was_last_written() {
        let dir = stored(vec![record("ais-1", SampleState::Running, vec![])]);
        let written = std::time::UNIX_EPOCH + Duration::from_millis(T0 as u64 - 5_000);
        std::fs::File::options()
            .write(true)
            .open(dir.path().join("ai-usage.json"))
            .and_then(|f| f.set_modified(written))
            .unwrap();
        let v = Rig::in_dir(dir).get(None).await;
        assert_eq!(v.samples[0].state, "interrupted");
        assert_eq!(v.samples[0].ended_ms, Some(T0 - 5_000));
    }

    #[tokio::test]
    async fn report_too_large_for_a_frame_is_unavailable() {
        // Every backslash takes two bytes in the JSON reply.
        let mut rec = record(
            "ais-1",
            SampleState::Done,
            (0..150).map(|n| row(n, 1)).collect(),
        );
        for row in &rec.rows {
            rec.names.insert(row.device.clone(), "\\".repeat(4_000));
        }
        let r = Rig::in_dir(stored(vec![rec]));
        let (code, text) = refusal(r.report("ais-1", true).await);
        assert_eq!(code, ErrorCode::Unavailable);
        assert!(text.contains("too large"), "{text}");
        assert!(matches!(
            r.report("ais-1", false).await,
            ServerMessage::AiUsageReport(_)
        ));
    }

    /// The actor's constructor takes its configuration and [`Seams`] only: an engagement reader, a
    /// name reader, the capture, the clock and a period. A handle to the hub, rules, enforcement,
    /// alerts or intel would have to be added here, and this would no longer compile.
    #[tokio::test]
    async fn live_pipeline_is_untouched_by_a_sample() {
        type Start =
            fn(&AiUsageConfig, Result<(), String>, Seams) -> (AiUsageHandle, JoinHandle<()>);
        let _: Start = start_with;
        let _ = |s: Seams| {
            let Seams {
                engagement: _,
                names: _,
                capture: _,
                clock: _,
                poll: _,
                ask_timeout: _,
            } = s;
        };
        // The readers can only be asked: a sample runs from start to end with nothing else.
        let r = Rig::new();
        let (_, feed) = r.started().await;
        feed.send(r.packet(DEV, IP, 50_000)).unwrap();
        r.counted(1).await;
        view(r.stop().await);
    }

    #[test]
    fn offline_feed_reads_a_pcap_fixture() {
        use pcap_file::pcap::{PcapHeader, PcapPacket, PcapWriter};
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, header: PcapHeader, frames: &[&[u8]]| {
            let path = dir.path().join(name);
            let file = std::fs::File::create(&path).unwrap();
            let mut w = PcapWriter::with_header(file, header).unwrap();
            for f in frames {
                let ts = Duration::from_millis(T0 as u64);
                w.write_packet(&PcapPacket::new(ts, f.len() as u32, *f).unwrap())
                    .unwrap();
            }
            path
        };
        let wanted = hello_frame(DEV, IP, 50_000, chat_host());
        let mut other = wanted.clone();
        other[37] = 80; // the destination port, 443, becomes 336
        let path = write("a.pcap", PcapHeader::default(), &[&other, &wanted]);
        let mut feed = PcapFeed::from_file(&path).unwrap();
        // The capture filter leaves only the second one.
        let FeedItem::Packet { ts_ms, frame } = feed.next() else {
            panic!("expected a packet");
        };
        assert_eq!((ts_ms, frame), (T0, wanted));
        assert!(matches!(feed.next(), FeedItem::End));

        let raw = PcapHeader {
            datalink: pcap_file::DataLink::RAW,
            ..PcapHeader::default()
        };
        let path = write("raw.pcap", raw, &[]);
        assert!(matches!(
            PcapFeed::from_file(&path),
            Err(OpenError::NotEthernet)
        ));
    }

    #[test]
    fn offered_interfaces_are_filtered_and_wired_first() {
        let device = |name: &str, flags: pcap::IfFlags, ip: Option<&str>| {
            let mut d = pcap::Device::from(name);
            d.flags.if_flags = flags;
            d.addresses = ip
                .map(|ip| pcap::Address {
                    addr: ip.parse().unwrap(),
                    netmask: None,
                    broadcast_addr: None,
                    dst_addr: None,
                })
                .into_iter()
                .collect();
            d
        };
        let none = pcap::IfFlags::empty();
        let list = offered(vec![
            device("ap1", none, None),
            device("en0", pcap::IfFlags::WIRELESS, Some("192.168.1.5")),
            device("awdl0", none, None),
            device("llw0", none, None),
            device("utun3", none, Some("10.0.0.1")),
            device("bridge0", none, None),
            device("pktap0", none, None),
            device("lo0", pcap::IfFlags::LOOPBACK, Some("127.0.0.1")),
            device("en7", none, Some("169.254.3.4")),
            device("en5", none, Some("10.1.1.1")),
        ]);
        let got: Vec<_> = list
            .iter()
            .map(|i| (i.name.as_str(), i.wired, i.has_address))
            .collect();
        // A self-assigned address, as on a mirror port, is not one.
        assert_eq!(
            got,
            [
                ("en7", true, false),
                ("en5", true, true),
                ("en0", false, true)
            ]
        );
    }

    #[tokio::test]
    async fn inventory_name_is_the_latest_one_and_is_only_read() {
        use netsec_proto::fixtures;
        let mut nets = None;
        let mut devs = None;
        for (_, m) in fixtures::server_messages() {
            match m {
                ServerMessage::NetworksSnapshot(n) => nets = Some(n),
                ServerMessage::DevicesSnapshot(d) => devs = Some(d),
                _ => {}
            }
        }
        let (mut nets, devs) = (nets.unwrap(), devs.unwrap());
        nets.networks.truncate(1);
        let mut second = nets.networks[0].clone();
        nets.networks[0].key = "old".into();
        second.key = "new".into();
        nets.networks.insert(0, second);
        let source: DeviceSource = Arc::new(move |m| {
            let reply = match m {
                ClientMessage::GetNetworks(_) => ServerMessage::NetworksSnapshot(nets.clone()),
                ClientMessage::GetDevices(g) => {
                    let mut d = devs.clone();
                    d.devices.truncate(1);
                    d.devices[0].mac = DEV_KEY.into();
                    d.devices[0].name = Some(format!("{}-name", g.network));
                    d.devices[0].last_seen_ms = i64::from(g.network == "new");
                    ServerMessage::DevicesSnapshot(d)
                }
                other => panic!("only reads are expected, got {other:?}"),
            };
            Box::pin(async move { reply })
        });
        let names = inventory_names(&source, &BTreeSet::from([DEV_KEY.to_string()])).await;
        assert_eq!(names, HashMap::from([(DEV_KEY.into(), "new-name".into())]));
        let other = BTreeSet::from(["02:00:00:00:00:99".to_string()]);
        assert!(inventory_names(&source, &other).await.is_empty());
    }

    #[test]
    fn traffic_sample_is_a_known_check() {
        assert!(known_check(TRAFFIC_SAMPLE, &[]));
        assert!(!known_check("traffic", &[]));
    }

    #[test]
    fn capture_filter_accepts_tagged_and_untagged_frames() {
        let frame = |tcp: bool, port: u16| {
            let b = etherparse::PacketBuilder::ethernet2(DEV, [2, 9, 9, 9, 9, 9]).ipv4(
                IP,
                [93, 184, 215, 14],
                64,
            );
            let mut f = Vec::new();
            if tcp {
                b.tcp(50_000, port, 1, 1_024).write(&mut f, b"x").unwrap();
            } else {
                b.udp(50_000, port).write(&mut f, b"x").unwrap();
            }
            f
        };
        let filter = pcap::Capture::dead(pcap::Linktype::ETHERNET)
            .unwrap()
            .compile(&capture_filter(), true)
            .unwrap();
        for (tcp, port, wanted) in [
            (false, 53, true),
            (true, 53, true),
            (true, 443, true),
            (false, 443, true),
            (true, 80, false),
            (false, 80, false),
        ] {
            let plain = frame(tcp, port);
            let tagged = [&plain[..12], &[0x81, 0, 0, 10], &plain[12..]].concat();
            assert_eq!(filter.filter(&plain), wanted, "tcp {tcp}, port {port}");
            assert_eq!(
                filter.filter(&tagged),
                wanted,
                "tagged, tcp {tcp}, port {port}"
            );
        }
    }
}
