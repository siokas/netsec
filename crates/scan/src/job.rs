//! The scan job: discovery, port scan and inspection, one phase after another.
//!
//! The target is re-validated before every phase and about once a second during each one,
//! so a laptop that moves to another network mid-scan stops with `failed: network changed`
//! instead of scanning the new network. The network is the same only while the target is
//! still attached on the same interface, this Mac keeps the address it started with and the
//! default gateway is unchanged. Port probes are bound to that address as well.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures::future::BoxFuture;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinSet;
use tokio::time::{Instant, MissedTickBehavior, interval};
use tokio_util::sync::CancellationToken;

use crate::arp::Found;
use crate::connect::{Limits, PortState, scan_ports};
use crate::error::ScanError;
use crate::names::{Names, dns_servers, os_guess, rdns_server, resolve_names};
use crate::ports::TOP_100;
use crate::probe::{PortInfo, inspect_port};
use crate::risk::{Risk, risks};
use crate::target::{Attached, Ipv4Net, validate_target};

/// Largest target, in addresses (a `/20`).
pub const MAX_HOSTS: usize = 4096;
/// Inspection probes (and name lookups) in flight across the whole job.
const INSPECT_IN_FLIGHT: usize = 32;
/// Most open ports inspected per host; beyond this the host "answers all ports".
const INSPECT_PORTS_MAX: usize = 256;
/// Open ports out of [`TOP_100`] from which a quick scan treats a host as answering every port.
const TARPIT_TOP100: usize = 90;
/// How often the network is checked again while a phase runs.
const RECHECK_EVERY: Duration = Duration::from_secs(1);
/// Network checks in a row whose interface list could not be read before the job stops.
const UNREADABLE_CHECKS: usize = 4;
/// At most 4 progress events per second.
const PROGRESS_EVERY: Duration = Duration::from_millis(250);
const NETWORK_CHANGED: &str = "network changed";
/// Failure message when discovery finds another network than the caller expected.
pub const DIFFERENT_NETWORK: &str = "different network";

/// Decides right after discovery, from the default gateway's MAC, whether this is the network
/// the caller meant. `false` stops the job before any port is probed.
pub type Accept = Arc<dyn Fn(Option<[u8; 6]>) -> bool + Send + Sync>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    /// Every host of the target, [`TOP_100`] ports.
    Quick,
    /// One host (`/32`), ports 1..=65535.
    Full,
}

/// The DNS servers a job may ask for reverse names (`rdns_server` still
/// picks only one inside the scanned network).
pub type DnsServers = Arc<dyn Fn() -> Vec<IpAddr> + Send + Sync>;

#[derive(Clone)]
pub struct JobConfig {
    pub limits: Limits,
    pub max_hosts: usize,
    /// Read once per job. Default: `/etc/resolv.conf` (`names::dns_servers`).
    pub dns_servers: DnsServers,
    #[cfg(test)]
    test: TestHooks,
}

/// Test-only overrides. Not compiled into the daemon.
#[cfg(test)]
#[derive(Clone, Default)]
struct TestHooks {
    /// Skip the private-address and interface-name checks (never the size check).
    loopback: bool,
    /// Replace the profile's port list.
    ports: Option<Vec<u16>>,
    /// Inspect a port as if it were another, well-known one (see `probe::inspect_port_as`).
    roles: HashMap<u16, u16>,
    /// Replace port inspection entirely.
    inspector: Option<Inspector>,
    /// Replace name lookup entirely.
    resolver: Option<Resolver>,
}

#[cfg(test)]
impl std::fmt::Debug for TestHooks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TestHooks")
            .field("loopback", &self.loopback)
            .field("ports", &self.ports)
            .field("roles", &self.roles)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for JobConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JobConfig")
            .field("limits", &self.limits)
            .field("max_hosts", &self.max_hosts)
            .finish_non_exhaustive()
    }
}

impl Default for JobConfig {
    fn default() -> Self {
        Self::new(Limits::default(), MAX_HOSTS)
    }
}

impl JobConfig {
    pub fn new(limits: Limits, max_hosts: usize) -> Self {
        Self {
            limits,
            max_hosts,
            dns_servers: Arc::new(dns_servers),
            #[cfg(test)]
            test: TestHooks::default(),
        }
    }

    #[cfg(test)]
    pub(crate) fn loopback_for_tests() -> Self {
        let mut c = Self::new(
            Limits {
                rate_per_sec: 100_000,
                ..Limits::default()
            },
            MAX_HOSTS,
        );
        c.test.loopback = true;
        c
    }

    fn ports(&self, profile: Profile) -> Vec<u16> {
        #[cfg(test)]
        if let Some(p) = &self.test.ports {
            return p.clone();
        }
        match profile {
            Profile::Quick => TOP_100.to_vec(),
            Profile::Full => (1..=u16::MAX).collect(),
        }
    }

    fn inspector(&self) -> Inspector {
        #[cfg(test)]
        if let Some(i) = &self.test.inspector {
            return Arc::clone(i);
        }
        #[cfg(test)]
        if !self.test.roles.is_empty() {
            let roles = self.test.roles.clone();
            return Arc::new(move |ip, port| {
                let role = roles.get(&port).copied().unwrap_or(port);
                Box::pin(crate::probe::inspect_port_as(ip, port, role))
            });
        }
        Arc::new(|ip, port| Box::pin(inspect_port(ip, port)))
    }

    fn resolver(&self) -> Resolver {
        #[cfg(test)]
        if let Some(r) = &self.test.resolver {
            return Arc::clone(r);
        }
        Arc::new(|ip, dns| Box::pin(resolve_names(ip, dns)))
    }

    fn validate(&self, target: Ipv4Net, iface: &str, attached: &[Attached]) -> Option<Attached> {
        // The crate enforces the /20 cap whatever the caller configured.
        let max_hosts = self.max_hosts.min(MAX_HOSTS);
        #[cfg(test)]
        if self.test.loopback {
            return crate::target::validate_attached(target, iface, attached, max_hosts).ok();
        }
        validate_target(target, iface, attached, max_hosts).ok()
    }
}

type Inspector = Arc<dyn Fn(IpAddr, u16) -> BoxFuture<'static, PortInfo> + Send + Sync>;
/// Name lookup of a host; the second argument is the reverse-DNS resolver, if any.
type Resolver = Arc<dyn Fn(Ipv4Addr, Option<Ipv4Addr>) -> BoxFuture<'static, Names> + Send + Sync>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Discovery,
    Ports,
    Inspection,
}

// `Host` is sent once per host, `Progress` at most 4 times a second: boxing buys nothing.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq)]
pub enum JobEvent {
    Progress {
        phase: Phase,
        done: usize,
        total: usize,
        hosts_up: usize,
        open_ports: usize,
    },
    /// Discovery succeeded. Sent exactly once, before any `Ports` progress or `Host`; never
    /// when discovery fails or is cancelled. Carries what the network key needs.
    Discovered {
        gateway_mac: Option<[u8; 6]>,
    },
    Host(HostResult),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortSet {
    Top100,
    All,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HostResult {
    pub ip: Ipv4Addr,
    pub mac: Option<[u8; 6]>,
    pub is_self: bool,
    pub ports_checked: PortSet,
    /// Inspected open ports, ascending. At most 256 (see `answers_all_ports`).
    pub open: Vec<PortInfo>,
    pub names: Names,
    pub os: Option<(String, Vec<String>)>,
    pub risks: Vec<Risk>,
    /// The host answers (nearly) every port: more than 256 open ports, or 90 or more of the
    /// top 100 on a quick scan. Only the lowest 256 open ports are inspected, port-only risks
    /// need a banner or a recognised service, and new ports are no signal. The one definition
    /// is [`answers_all_ports`].
    pub answers_all_ports: bool,
    /// This host's MAC answered at more than one address in this scan (a proxy-ARP router, a
    /// bridge or a host with several addresses), so the MAC does not identify it.
    pub shared_mac: bool,
}

/// Whether a host whose open ports are `open` (deduplicated) answers every port: more than
/// 256 open ports, or on a quick scan 90 or more of the top 100. A SYN proxy or tarpit.
pub fn answers_all_ports(open: &[u16], profile: Profile) -> bool {
    open.len() > INSPECT_PORTS_MAX
        || (profile == Profile::Quick
            && open.iter().filter(|p| TOP_100.contains(p)).count() >= TARPIT_TOP100)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobOutcome {
    pub status: JobStatus,
    pub gateway_mac: Option<[u8; 6]>,
    pub hosts_up: usize,
    /// Open ports found by the port scan, including any beyond the inspection cap.
    pub open_ports: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobStatus {
    Completed,
    Cancelled,
    Failed(String),
}

/// What the job needs from the system. Tests replace it with fixed loopback hosts.
pub trait Env: Send + Sync {
    fn attached(&self) -> Vec<Attached>;
    /// The attached networks, or `None` when they could not be read at all. A running job
    /// treats `None` as "unknown" for a few checks instead of as a network change.
    fn attached_listing(&self) -> Option<Vec<Attached>> {
        Some(self.attached())
    }
    fn discover<'a>(
        &'a self,
        att: &'a Attached,
        targets: Vec<Ipv4Addr>,
        cancel: &'a CancellationToken,
        progress: &'a (dyn Fn(usize, usize) + Send + Sync),
    ) -> BoxFuture<'a, Result<Vec<Found>, ScanError>>;
    fn gateway(&self, iface: &str) -> Option<Ipv4Addr>;
}

/// The real system: pcap interfaces, ARP over pcap, the routing table.
pub struct SystemEnv;

impl Env for SystemEnv {
    fn attached(&self) -> Vec<Attached> {
        crate::attached::attached_networks()
    }

    fn attached_listing(&self) -> Option<Vec<Attached>> {
        crate::attached::try_attached_networks()
    }

    fn discover<'a>(
        &'a self,
        att: &'a Attached,
        targets: Vec<Ipv4Addr>,
        cancel: &'a CancellationToken,
        progress: &'a (dyn Fn(usize, usize) + Send + Sync),
    ) -> BoxFuture<'a, Result<Vec<Found>, ScanError>> {
        Box::pin(crate::arp::discover(att, targets, cancel, progress))
    }

    fn gateway(&self, iface: &str) -> Option<Ipv4Addr> {
        crate::route::default_gateway(iface)
    }
}

/// Progress counters, shared with the phase that updates them.
#[derive(Default)]
struct Counters {
    done: AtomicUsize,
    total: AtomicUsize,
    hosts_up: AtomicUsize,
    open_ports: AtomicUsize,
}

impl Counters {
    fn start_phase(&self, total: usize) {
        self.done.store(0, Ordering::Relaxed);
        self.total.store(total, Ordering::Relaxed);
    }

    fn add_done(&self) {
        self.done.fetch_add(1, Ordering::Relaxed);
    }
}

/// Sends events. Progress is throttled to one per [`PROGRESS_EVERY`], except the final event
/// of each phase. A closed receiver cancels the job.
struct Reporter<'a> {
    tx: &'a mpsc::Sender<JobEvent>,
    cancel: &'a CancellationToken,
    last_at: Option<Instant>,
    last: Option<JobEvent>,
}

impl Reporter<'_> {
    /// False when the job must stop (cancelled, or nobody is listening any more).
    async fn send(&mut self, ev: JobEvent) -> bool {
        tokio::select! {
            biased;
            () = self.cancel.cancelled() => false,
            r = self.tx.send(ev) => {
                if r.is_err() {
                    self.cancel.cancel();
                }
                r.is_ok()
            }
        }
    }

    async fn progress(&mut self, phase: Phase, c: &Counters, last_of_phase: bool) -> bool {
        let total = c.total.load(Ordering::Relaxed);
        let done = if last_of_phase {
            total
        } else {
            c.done.load(Ordering::Relaxed).min(total)
        };
        let ev = JobEvent::Progress {
            phase,
            done,
            total,
            hosts_up: c.hosts_up.load(Ordering::Relaxed),
            open_ports: c.open_ports.load(Ordering::Relaxed),
        };
        if !last_of_phase
            && (self.last.as_ref() == Some(&ev)
                || self.last_at.is_some_and(|t| t.elapsed() < PROGRESS_EVERY))
        {
            return true;
        }
        self.last_at = Some(Instant::now());
        self.last = Some(ev.clone());
        self.send(ev).await
    }
}

fn ticker() -> tokio::time::Interval {
    let mut t = interval(PROGRESS_EVERY);
    t.set_missed_tick_behavior(MissedTickBehavior::Delay);
    t
}

/// The network check of a running job (see [`phases`]).
type Check<'a> = &'a (dyn Fn() -> Result<Attached, JobStatus> + Send + Sync);

/// Runs `check` when [`RECHECK_EVERY`] has passed since `last`.
fn recheck(check: Check<'_>, last: &mut Instant) -> Result<(), JobStatus> {
    if last.elapsed() >= RECHECK_EVERY {
        *last = Instant::now();
        check()?;
    }
    Ok(())
}

/// Drive `fut` to completion, reporting throttled progress and checking the network about
/// once a second meanwhile. `Err` when the job was cancelled or the network changed (the
/// future is dropped).
async fn drive<F: Future>(
    fut: F,
    phase: Phase,
    c: &Counters,
    rep: &mut Reporter<'_>,
    check: Check<'_>,
) -> Result<F::Output, JobStatus> {
    let cancel = rep.cancel.clone();
    let tx = rep.tx;
    tokio::pin!(fut);
    let mut tick = ticker();
    let mut last_check = Instant::now();
    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(JobStatus::Cancelled),
            () = tx.closed() => {
                cancel.cancel();
                return Err(JobStatus::Cancelled);
            }
            out = &mut fut => return Ok(out),
            _ = tick.tick() => {
                recheck(check, &mut last_check)?;
                if !rep.progress(phase, c, false).await {
                    return Err(JobStatus::Cancelled);
                }
            }
        }
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

fn network_changed() -> JobStatus {
    JobStatus::Failed(NETWORK_CHANGED.into())
}

fn scan_error(e: ScanError) -> JobStatus {
    match e {
        ScanError::Cancelled => JobStatus::Cancelled,
        ScanError::NetworkChanged => network_changed(),
        ScanError::Io(m) => JobStatus::Failed(m),
    }
}

/// Run one scan job. Events go to `events`; if its receiver goes away the job cancels itself.
pub async fn run(
    env: &dyn Env,
    target: Ipv4Net,
    iface: &str,
    profile: Profile,
    cfg: &JobConfig,
    cancel: CancellationToken,
    events: mpsc::Sender<JobEvent>,
) -> JobOutcome {
    run_expecting(env, target, iface, profile, cfg, cancel, events, None).await
}

/// [`run`], stopping with `failed: different network` right after discovery when `accept`
/// rejects the network found (no `Discovered` event, no port probe).
#[allow(clippy::too_many_arguments)]
pub async fn run_expecting(
    env: &dyn Env,
    target: Ipv4Net,
    iface: &str,
    profile: Profile,
    cfg: &JobConfig,
    cancel: CancellationToken,
    events: mpsc::Sender<JobEvent>,
    accept: Option<Accept>,
) -> JobOutcome {
    // A child token, so a dropped receiver stops this job without touching the caller's token.
    let cancel = cancel.child_token();
    let counters = Arc::new(Counters::default());
    let mut rep = Reporter {
        tx: &events,
        cancel: &cancel,
        last_at: None,
        last: None,
    };
    let mut out = JobOutcome {
        status: JobStatus::Completed,
        gateway_mac: None,
        hosts_up: 0,
        open_ports: 0,
    };
    let r = phases(
        env,
        target,
        iface,
        profile,
        cfg,
        &cancel,
        &counters,
        &mut rep,
        &mut out,
        accept.as_deref(),
    )
    .await;
    out.status = match r {
        Ok(()) => JobStatus::Completed,
        Err(s) => s,
    };
    out
}

#[allow(clippy::too_many_arguments)]
async fn phases(
    env: &dyn Env,
    target: Ipv4Net,
    iface: &str,
    profile: Profile,
    cfg: &JobConfig,
    cancel: &CancellationToken,
    counters: &Arc<Counters>,
    rep: &mut Reporter<'_>,
    out: &mut JobOutcome,
    accept: Option<&(dyn Fn(Option<[u8; 6]>) -> bool + Send + Sync)>,
) -> Result<(), JobStatus> {
    if profile == Profile::Full && target.prefix() != 32 {
        return Err(JobStatus::Failed(
            "a full scan covers a single host (/32)".into(),
        ));
    }
    if cancel.is_cancelled() {
        return Err(JobStatus::Cancelled);
    }
    // The network as it was at the start: the target attached on `iface`, this Mac's address
    // and the default gateway. Any difference later means the Mac is on another network.
    let first = cfg
        .validate(target, iface, &env.attached())
        .ok_or_else(network_changed)?;
    let start_gateway = env.gateway(iface);
    let start_addr = first.addr;
    // A listing that cannot be read at all (not an empty one) is "unknown": it is tolerated
    // for up to UNREADABLE_CHECKS checks in a row, keeping the last known network.
    let unreadable = AtomicUsize::new(0);
    let last_good = std::sync::Mutex::new(first.clone());
    let check = move || -> Result<Attached, JobStatus> {
        let Some(listing) = env.attached_listing() else {
            if unreadable.fetch_add(1, Ordering::SeqCst) + 1 >= UNREADABLE_CHECKS {
                return Err(network_changed());
            }
            return Ok(last_good
                .lock()
                .map(|a| a.clone())
                .unwrap_or_else(|p| p.into_inner().clone()));
        };
        unreadable.store(0, Ordering::SeqCst);
        let att = cfg
            .validate(target, iface, &listing)
            .ok_or_else(network_changed)?;
        if att.addr != start_addr || env.gateway(iface) != start_gateway {
            return Err(network_changed());
        }
        if let Ok(mut g) = last_good.lock() {
            *g = att.clone();
        }
        Ok(att)
    };
    let check: Check<'_> = &check;

    // Discovery.
    let att = first;
    let mut targets: Vec<Ipv4Addr> = target.hosts().collect();
    let n = targets.len();
    // Always ask the default gateway too (ARP only), so its MAC (the network key) is known
    // for /32 and sub-range scans. It is never port-scanned or reported unless in the target.
    let gateway = start_gateway.filter(|g| att.net.contains(*g));
    if let Some(g) = gateway.filter(|g| !target.contains(*g)) {
        targets.push(g);
    }
    counters.start_phase(n);
    let c = Arc::clone(counters);
    // Progress counts target addresses only: scale the ARP request count to `n`.
    let on_progress = move |sent: usize, total: usize| {
        let done = (sent.min(total) * n).checked_div(total).unwrap_or(0);
        c.done.store(done, Ordering::Relaxed);
    };
    let found = drive(
        env.discover(&att, targets, cancel, &on_progress),
        Phase::Discovery,
        counters,
        rep,
        check,
    )
    .await?
    .map_err(scan_error)?;
    out.gateway_mac = gateway
        .and_then(|g| found.iter().find(|f| f.ip == g))
        .map(|f| f.mac);
    // A MAC that answered at several addresses does not identify a device.
    let mut mac_count: HashMap<[u8; 6], usize> = HashMap::new();
    for f in &found {
        *mac_count.entry(f.mac).or_default() += 1;
    }
    let live: BTreeMap<Ipv4Addr, Found> = found
        .into_iter()
        .filter(|f| target.contains(f.ip))
        .map(|f| (f.ip, f))
        .collect();
    out.hosts_up = live.len();
    counters.hosts_up.store(live.len(), Ordering::Relaxed);
    if accept.is_some_and(|ok| !ok(out.gateway_mac)) {
        return Err(JobStatus::Failed(DIFFERENT_NETWORK.into()));
    }
    if !rep.progress(Phase::Discovery, counters, true).await
        || !rep
            .send(JobEvent::Discovered {
                gateway_mac: out.gateway_mac,
            })
            .await
    {
        return Err(JobStatus::Cancelled);
    }

    // Ports.
    let att = check()?;
    let ports = cfg.ports(profile);
    let mut limits = cfg.limits.clone();
    if profile == Profile::Full {
        // One host: the per-host limit would make a filtered full scan take ~100 minutes.
        limits.per_host = limits.max_in_flight;
    }
    let hosts: Vec<Ipv4Addr> = live.keys().copied().collect();
    counters.start_phase(hosts.len() * ports.len());
    let mut open: HashMap<Ipv4Addr, Vec<u16>> = HashMap::new();
    let scan = scan_ports(
        &hosts,
        &ports,
        &limits,
        att.addr,
        cancel,
        |ip, port, state| {
            counters.add_done();
            if state == PortState::Open {
                counters.open_ports.fetch_add(1, Ordering::Relaxed);
                open.entry(ip).or_default().push(port);
            }
        },
    );
    drive(scan, Phase::Ports, counters, rep, check)
        .await?
        .map_err(scan_error)?;
    out.open_ports = open.values().map(Vec::len).sum();
    if !rep.progress(Phase::Ports, counters, true).await {
        return Err(JobStatus::Cancelled);
    }

    // Inspection.
    let att = check()?;
    let ports_checked = match profile {
        Profile::Quick => PortSet::Top100,
        Profile::Full => PortSet::All,
    };
    let sem = Arc::new(Semaphore::new(INSPECT_IN_FLIGHT));
    let inspector = cfg.inspector();
    let resolver = cfg.resolver();
    // Reverse DNS only to a resolver on the scanned network itself; read once per job.
    let dns = rdns_server(&(cfg.dns_servers)(), att.net);
    let mut work = Vec::new();
    for (ip, f) in &live {
        let mut p = open.remove(ip).unwrap_or_default();
        p.sort_unstable();
        p.dedup();
        let answers_all = answers_all_ports(&p, profile);
        p.truncate(INSPECT_PORTS_MAX);
        let shared_mac = mac_count.get(&f.mac).is_some_and(|n| *n > 1);
        work.push((*ip, f.mac, p, answers_all, shared_mac));
    }
    // One unit per inspected port plus one name lookup per host.
    counters.start_phase(work.iter().map(|w| w.2.len() + 1).sum());
    // Dropping `set` (cancel, early return) aborts every host task and, with it, its probes.
    let mut set = JoinSet::new();
    // A bare result per task, sent if the task panics, so every live host gets one event.
    let mut bare: HashMap<tokio::task::Id, HostResult> = HashMap::new();
    for (ip, mac, ports, answers_all_ports, shared_mac) in work {
        let host = HostResult {
            ip,
            mac: Some(mac),
            is_self: ip == att.addr,
            ports_checked,
            open: Vec::new(),
            names: Names::default(),
            os: None,
            risks: Vec::new(),
            answers_all_ports,
            shared_mac,
        };
        let handle = set.spawn(inspect_host(
            host.clone(),
            ports,
            Arc::clone(&sem),
            Arc::clone(counters),
            Arc::clone(&inspector),
            Arc::clone(&resolver),
            dns,
        ));
        bare.insert(handle.id(), host);
    }
    let tx = rep.tx;
    let mut tick = ticker();
    let mut last_check = Instant::now();
    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(JobStatus::Cancelled),
            () = tx.closed() => {
                cancel.cancel();
                return Err(JobStatus::Cancelled);
            }
            r = set.join_next_with_id() => {
                let host = match r {
                    None => break,
                    Some(Ok((id, host))) => {
                        bare.remove(&id);
                        host
                    }
                    Some(Err(e)) => {
                        tracing::warn!(error = %e, "scan job: host inspection failed");
                        match bare.remove(&e.id()) {
                            Some(h) => h,
                            None => continue,
                        }
                    }
                };
                if !rep.send(JobEvent::Host(host)).await {
                    return Err(JobStatus::Cancelled);
                }
            }
            _ = tick.tick() => {
                recheck(check, &mut last_check)?;
                if !rep.progress(Phase::Inspection, counters, false).await {
                    return Err(JobStatus::Cancelled);
                }
            }
        }
    }
    if !rep.progress(Phase::Inspection, counters, true).await {
        return Err(JobStatus::Cancelled);
    }
    Ok(())
}

/// Names and open ports of one host, every probe holding a permit of the job-wide `sem`.
async fn inspect_host(
    mut host: HostResult,
    ports: Vec<u16>,
    sem: Arc<Semaphore>,
    counters: Arc<Counters>,
    inspector: Inspector,
    resolver: Resolver,
    dns: Option<Ipv4Addr>,
) -> HostResult {
    let ip = host.ip;
    let names = async {
        let _permit = sem.acquire().await;
        let n = resolver(ip, dns).await;
        counters.add_done();
        n
    };
    let probes = async {
        let mut set = JoinSet::new();
        for port in ports {
            let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
                break;
            };
            let fut = inspector(IpAddr::V4(ip), port);
            let c = Arc::clone(&counters);
            set.spawn(async move {
                let info = fut.await;
                drop(permit);
                c.add_done();
                info
            });
        }
        let mut infos = Vec::new();
        while let Some(r) = set.join_next().await {
            match r {
                Ok(info) => infos.push(info),
                Err(e) => tracing::warn!(error = %e, "scan job: port inspection failed"),
            }
        }
        infos.sort_by_key(|i| i.port);
        infos
    };
    let (names, open) = tokio::join!(names, probes);
    host.os = os_guess(&names, &open);
    host.risks = risks(&open, now_ms(), host.answers_all_ports);
    host.names = names;
    host.open = open;
    host
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::Service;
    use crate::target::IfaceKind;
    use std::sync::atomic::AtomicBool;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::time::{sleep, timeout};

    const LO: Ipv4Addr = Ipv4Addr::LOCALHOST;
    const LO_MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
    const GW: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 254);
    const GW_MAC: [u8; 6] = [2, 0, 0, 0, 0, 0xfe];

    struct TestEnv {
        att: Attached,
        gateway: Option<Ipv4Addr>,
        /// `attached()` returns nothing once discovery has run (the laptop moved).
        vanish_after_discovery: bool,
        /// `attached()` returns nothing from this call on (1-based).
        vanish_from_call: Option<usize>,
        /// `attached_listing` calls (1-based) whose interface list cannot be read.
        unreadable: Option<std::ops::Range<usize>>,
        attached_calls: AtomicUsize,
        discovered: AtomicBool,
        /// Addresses that answer ARP, if asked.
        answer: Vec<(Ipv4Addr, [u8; 6])>,
        /// Every target list `discover` was given.
        seen: std::sync::Mutex<Vec<Vec<Ipv4Addr>>>,
        /// `discover` fails with an I/O error.
        fail_discovery: bool,
        /// From this `attached()` call on (1-based), this Mac has another address.
        moved_from_call: Option<usize>,
        /// Once `attached()` has been called this often, the default gateway is another one.
        new_gateway_after_calls: Option<usize>,
    }

    impl TestEnv {
        fn new() -> Self {
            Self {
                att: Attached {
                    iface: "en0".into(),
                    kind: IfaceKind::Ethernet,
                    addr: LO,
                    net: "127.0.0.0/8".parse().unwrap(),
                },
                gateway: Some(LO),
                vanish_after_discovery: false,
                vanish_from_call: None,
                unreadable: None,
                attached_calls: AtomicUsize::new(0),
                discovered: AtomicBool::new(false),
                answer: vec![(LO, LO_MAC)],
                seen: std::sync::Mutex::new(Vec::new()),
                fail_discovery: false,
                moved_from_call: None,
                new_gateway_after_calls: None,
            }
        }
    }

    impl Env for TestEnv {
        fn attached(&self) -> Vec<Attached> {
            let call = self.attached_calls.fetch_add(1, Ordering::SeqCst) + 1;
            if self.vanish_from_call.is_some_and(|n| call >= n)
                || (self.vanish_after_discovery && self.discovered.load(Ordering::SeqCst))
            {
                Vec::new()
            } else if self.moved_from_call.is_some_and(|n| call >= n) {
                vec![Attached {
                    addr: Ipv4Addr::new(127, 0, 0, 2),
                    ..self.att.clone()
                }]
            } else {
                vec![self.att.clone()]
            }
        }

        fn attached_listing(&self) -> Option<Vec<Attached>> {
            let next = self.attached_calls.load(Ordering::SeqCst) + 1;
            if self.unreadable.as_ref().is_some_and(|r| r.contains(&next)) {
                self.attached_calls.fetch_add(1, Ordering::SeqCst);
                return None;
            }
            Some(self.attached())
        }

        fn discover<'a>(
            &'a self,
            _att: &'a Attached,
            targets: Vec<Ipv4Addr>,
            _cancel: &'a CancellationToken,
            progress: &'a (dyn Fn(usize, usize) + Send + Sync),
        ) -> BoxFuture<'a, Result<Vec<Found>, ScanError>> {
            Box::pin(async move {
                // Like ARP: two requests per address.
                progress(2 * targets.len(), 2 * targets.len());
                self.discovered.store(true, Ordering::SeqCst);
                self.seen.lock().unwrap().push(targets.clone());
                if self.fail_discovery {
                    return Err(ScanError::Io("no pcap".into()));
                }
                Ok(self
                    .answer
                    .iter()
                    .filter(|(ip, _)| targets.contains(ip))
                    .map(|&(ip, mac)| Found { ip, mac, rtt_ms: 0 })
                    .collect())
            })
        }

        fn gateway(&self, _iface: &str) -> Option<Ipv4Addr> {
            let calls = self.attached_calls.load(Ordering::SeqCst);
            if self.new_gateway_after_calls.is_some_and(|n| calls >= n) {
                return Some(Ipv4Addr::new(127, 0, 0, 253));
            }
            self.gateway
        }
    }

    fn lo32() -> Ipv4Net {
        "127.0.0.1/32".parse().unwrap()
    }

    /// Accept connections forever, handling each with `serve`.
    async fn listen<F, Fut>(serve: F) -> u16
    where
        F: Fn(TcpStream) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((s, _)) = l.accept().await {
                tokio::spawn(serve(s));
            }
        });
        port
    }

    /// Read until a blank line, a quiet second, or EOF.
    async fn read_request(s: &mut TcpStream) -> Vec<u8> {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        while let Ok(Ok(n)) = timeout(Duration::from_secs(1), s.read(&mut chunk)).await {
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.ends_with(b"\r\n") {
                break;
            }
        }
        buf
    }

    async fn collect(mut rx: mpsc::Receiver<JobEvent>) -> Vec<JobEvent> {
        let mut v = Vec::new();
        while let Some(e) = rx.recv().await {
            v.push(e);
        }
        v
    }

    fn hosts(events: &[JobEvent]) -> Vec<&HostResult> {
        events
            .iter()
            .filter_map(|e| match e {
                JobEvent::Host(h) => Some(h),
                _ => None,
            })
            .collect()
    }

    fn phases(events: &[JobEvent]) -> Vec<Phase> {
        events
            .iter()
            .filter_map(|e| match e {
                JobEvent::Progress { phase, .. } => Some(*phase),
                _ => None,
            })
            .collect()
    }

    #[tokio::test]
    async fn quick_scan_finds_services() {
        let ssh = listen(|mut s| async move {
            let _ = s
                .write_all(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n")
                .await;
            sleep(Duration::from_secs(5)).await;
        })
        .await;
        let http = listen(|mut s| async move {
            if read_request(&mut s).await.starts_with(b"GET ") {
                let body = "<html><head><title>NAS</title></head><body></body></html>";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            }
        })
        .await;
        let redis = listen(|mut s| async move {
            if read_request(&mut s).await.starts_with(b"PING") {
                let _ = s.write_all(b"+PONG\r\n").await;
            }
        })
        .await;

        let mut cfg = JobConfig::loopback_for_tests();
        cfg.test.ports = Some(vec![ssh, http, redis]);
        cfg.test.roles.insert(redis, 6379);
        let env = TestEnv::new();
        let (tx, rx) = mpsc::channel(1024);
        let (out, events) = tokio::join!(
            run(
                &env,
                lo32(),
                "en0",
                Profile::Quick,
                &cfg,
                CancellationToken::new(),
                tx
            ),
            collect(rx)
        );

        assert_eq!(out.status, JobStatus::Completed);
        assert_eq!(out.gateway_mac, Some(LO_MAC));
        assert_eq!((out.hosts_up, out.open_ports), (1, 3));
        let hs = hosts(&events);
        assert_eq!(hs.len(), 1, "{events:?}");
        let h = hs[0];
        assert_eq!((h.ip, h.mac, h.is_self), (LO, Some(LO_MAC), true));
        assert_eq!(h.ports_checked, PortSet::Top100);
        assert!(!h.answers_all_ports);
        let mut want = vec![ssh, http, redis];
        want.sort_unstable();
        assert_eq!(h.open.iter().map(|p| p.port).collect::<Vec<_>>(), want);
        let by = |port| h.open.iter().find(|p| p.port == port).unwrap();
        assert_eq!(by(ssh).service, Service::Ssh);
        assert_eq!(
            by(http).http.as_ref().and_then(|x| x.title.as_deref()),
            Some("NAS")
        );
        assert!(
            h.risks
                .iter()
                .any(|r| r.check_id == "redis.no_auth" && r.port == Some(redis)),
            "{:?}",
            h.risks
        );
        // Every phase ends with a final, complete progress event.
        for ph in [Phase::Discovery, Phase::Ports, Phase::Inspection] {
            let last = events
                .iter()
                .filter_map(|e| match e {
                    JobEvent::Progress {
                        phase, done, total, ..
                    } if *phase == ph => Some((*done, *total)),
                    _ => None,
                })
                .next_back();
            let (done, total) = last.unwrap_or_else(|| panic!("no {ph:?} progress"));
            assert_eq!(done, total, "{ph:?}");
        }
    }

    #[tokio::test]
    async fn aborts_when_target_check_fails() {
        let open = listen(|_s| async {}).await;
        let mut cfg = JobConfig::loopback_for_tests();
        cfg.test.ports = Some(vec![open]);
        let mut env = TestEnv::new();
        env.vanish_after_discovery = true;
        let (tx, rx) = mpsc::channel(1024);
        let (out, events) = tokio::join!(
            run(
                &env,
                lo32(),
                "en0",
                Profile::Quick,
                &cfg,
                CancellationToken::new(),
                tx
            ),
            collect(rx)
        );
        assert_eq!(out.status, JobStatus::Failed("network changed".into()));
        assert!(env.discovered.load(Ordering::SeqCst));
        let ph = phases(&events);
        assert!(ph.contains(&Phase::Discovery), "{events:?}");
        assert!(
            ph.iter().all(|p| *p == Phase::Discovery),
            "later-phase progress after the network changed: {events:?}"
        );
        assert!(hosts(&events).is_empty());
    }

    #[tokio::test]
    async fn caps_inspection_on_all_open_host() {
        // 300 open ports that close at once: inspection of each is quick.
        let mut ports = Vec::new();
        for _ in 0..300 {
            ports.push(listen(|_s| async {}).await);
        }
        ports.sort_unstable();
        let mut cfg = JobConfig::loopback_for_tests();
        cfg.test.ports = Some(ports.clone());
        let env = TestEnv::new();
        let (tx, rx) = mpsc::channel(1024);
        let (out, events) = tokio::join!(
            run(
                &env,
                lo32(),
                "en0",
                Profile::Full,
                &cfg,
                CancellationToken::new(),
                tx
            ),
            collect(rx)
        );
        assert_eq!(out.status, JobStatus::Completed);
        assert_eq!(out.open_ports, 300);
        let hs = hosts(&events);
        assert_eq!(hs.len(), 1);
        let h = hs[0];
        assert!(h.answers_all_ports);
        assert_eq!(h.ports_checked, PortSet::All);
        assert_eq!(
            h.open.iter().map(|p| p.port).collect::<Vec<_>>(),
            ports[..256].to_vec(),
            "the lowest 256 open ports are inspected, no more"
        );
    }

    #[tokio::test]
    async fn full_profile_needs_single_host() {
        let cfg = JobConfig::loopback_for_tests();
        let env = TestEnv::new();
        let (tx, _rx) = mpsc::channel(16);
        let out = run(
            &env,
            "127.0.0.0/30".parse().unwrap(),
            "en0",
            Profile::Full,
            &cfg,
            CancellationToken::new(),
            tx,
        )
        .await;
        assert!(matches!(out.status, JobStatus::Failed(_)), "{out:?}");
        assert!(!env.discovered.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn cancel_mid_scan() {
        // Ports that accept and then say nothing: inspection would take seconds per port.
        let mut ports = Vec::new();
        for _ in 0..4 {
            ports.push(
                listen(|_s| async move {
                    sleep(Duration::from_secs(30)).await;
                })
                .await,
            );
        }
        let mut cfg = JobConfig::loopback_for_tests();
        cfg.test.ports = Some(ports);
        let env = TestEnv::new();
        let cancel = CancellationToken::new();
        let (tx, mut rx) = mpsc::channel(1024);
        let c2 = cancel.clone();
        let watcher = async move {
            // Cancel once inspection (the slowest phase) has started.
            while let Some(e) = rx.recv().await {
                if matches!(
                    e,
                    JobEvent::Progress {
                        phase: Phase::Inspection,
                        ..
                    }
                ) {
                    c2.cancel();
                    return Some(Instant::now());
                }
            }
            None
        };
        let job = async {
            let out = run(
                &env,
                lo32(),
                "en0",
                Profile::Quick,
                &cfg,
                cancel.clone(),
                tx,
            )
            .await;
            (out, Instant::now())
        };
        let (cancelled_at, (out, ended_at)) = tokio::join!(watcher, job);
        assert_eq!(out.status, JobStatus::Cancelled);
        let cancelled_at = cancelled_at.expect("inspection never started");
        let took = ended_at.duration_since(cancelled_at);
        assert!(took < Duration::from_secs(1), "{took:?}");
    }

    fn final_progress(events: &[JobEvent], ph: Phase) -> Option<(usize, usize)> {
        events
            .iter()
            .filter_map(|e| match e {
                JobEvent::Progress {
                    phase, done, total, ..
                } if *phase == ph => Some((*done, *total)),
                _ => None,
            })
            .next_back()
    }

    fn quiet_names() -> Resolver {
        Arc::new(|_, _| Box::pin(async { Names::default() }))
    }

    async fn run_collect(
        env: &TestEnv,
        target: &str,
        profile: Profile,
        cfg: &JobConfig,
    ) -> (JobOutcome, Vec<JobEvent>) {
        let (tx, rx) = mpsc::channel(4096);
        tokio::join!(
            run(
                env,
                target.parse().unwrap(),
                "en0",
                profile,
                cfg,
                CancellationToken::new(),
                tx
            ),
            collect(rx)
        )
    }

    #[tokio::test]
    async fn rdns_uses_injected_servers() {
        let mut cfg = JobConfig::loopback_for_tests();
        cfg.test.ports = Some(Vec::new());
        // One server outside the scanned network, one inside it.
        cfg.dns_servers = Arc::new(|| {
            vec![
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 53)),
            ]
        });
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen2 = Arc::clone(&seen);
        cfg.test.resolver = Some(Arc::new(move |_, dns| {
            seen2.lock().unwrap().push(dns);
            Box::pin(async { Names::default() })
        }));
        let env = TestEnv::new();
        let (out, _) = run_collect(&env, "127.0.0.1/32", Profile::Quick, &cfg).await;
        assert_eq!(out.status, JobStatus::Completed);
        assert_eq!(
            *seen.lock().unwrap(),
            vec![Some(Ipv4Addr::new(127, 0, 0, 53))]
        );
    }

    #[tokio::test]
    async fn gateway_is_arped_for_single_host_scan() {
        let open = listen(|_s| async {}).await;
        let mut cfg = JobConfig::loopback_for_tests();
        cfg.test.ports = Some(vec![open]);
        cfg.test.resolver = Some(quiet_names());
        let mut env = TestEnv::new();
        env.gateway = Some(GW);
        env.answer = vec![(LO, LO_MAC), (GW, GW_MAC)];
        let (out, events) = run_collect(&env, "127.0.0.1/32", Profile::Full, &cfg).await;
        assert_eq!(out.status, JobStatus::Completed);
        assert_eq!(*env.seen.lock().unwrap(), vec![vec![LO, GW]]);
        assert_eq!(out.gateway_mac, Some(GW_MAC));
        assert_eq!(out.hosts_up, 1);
        let hs = hosts(&events);
        assert_eq!(hs.iter().map(|h| h.ip).collect::<Vec<_>>(), vec![LO]);
        // The gateway is not counted in progress, nor port-scanned.
        assert_eq!(final_progress(&events, Phase::Discovery), Some((1, 1)));
        assert_eq!(final_progress(&events, Phase::Ports), Some((1, 1)));
    }

    #[tokio::test]
    async fn gateway_in_target_is_not_asked_twice() {
        let mut cfg = JobConfig::loopback_for_tests();
        cfg.test.ports = Some(Vec::new());
        cfg.test.resolver = Some(quiet_names());
        let mut env = TestEnv::new();
        env.gateway = Some(GW);
        env.answer = vec![(LO, LO_MAC), (GW, GW_MAC)];
        let (out, events) = run_collect(&env, "127.0.0.0/24", Profile::Quick, &cfg).await;
        assert_eq!(out.status, JobStatus::Completed);
        let seen = env.seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].len(), 254);
        assert_eq!(seen[0].iter().filter(|ip| **ip == GW).count(), 1);
        assert_eq!(out.gateway_mac, Some(GW_MAC));
        // Inside the target, the gateway is a host like any other.
        let mut ips: Vec<_> = hosts(&events).iter().map(|h| h.ip).collect();
        ips.sort_unstable();
        assert_eq!(ips, vec![LO, GW]);
        assert_eq!(final_progress(&events, Phase::Discovery), Some((254, 254)));
    }

    #[tokio::test]
    async fn discovered_comes_once_before_ports_and_hosts() {
        let open = listen(|_s| async {}).await;
        let mut cfg = JobConfig::loopback_for_tests();
        cfg.test.ports = Some(vec![open]);
        cfg.test.resolver = Some(quiet_names());
        let mut env = TestEnv::new();
        env.gateway = Some(GW);
        env.answer = vec![(LO, LO_MAC), (GW, GW_MAC)];
        let (out, events) = run_collect(&env, "127.0.0.1/32", Profile::Quick, &cfg).await;
        assert_eq!(out.status, JobStatus::Completed);
        let at: Vec<usize> = events
            .iter()
            .enumerate()
            .filter(|(_, e)| matches!(e, JobEvent::Discovered { .. }))
            .map(|(i, _)| i)
            .collect();
        assert_eq!(at.len(), 1, "exactly one Discovered: {events:?}");
        assert_eq!(
            events[at[0]],
            JobEvent::Discovered {
                gateway_mac: Some(GW_MAC)
            }
        );
        assert!(
            events[..at[0]].iter().all(|e| matches!(
                e,
                JobEvent::Progress {
                    phase: Phase::Discovery,
                    ..
                }
            )),
            "only discovery progress before Discovered: {events:?}"
        );
        assert!(!hosts(&events[at[0]..]).is_empty());
    }

    #[tokio::test]
    async fn no_discovered_when_discovery_fails() {
        let cfg = JobConfig::loopback_for_tests();
        let mut env = TestEnv::new();
        env.fail_discovery = true;
        let (out, events) = run_collect(&env, "127.0.0.1/32", Profile::Quick, &cfg).await;
        assert!(matches!(out.status, JobStatus::Failed(_)), "{out:?}");
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, JobEvent::Discovered { .. })),
            "{events:?}"
        );
    }

    #[tokio::test]
    async fn aborts_when_network_vanishes_before_inspection() {
        let open = listen(|_s| async {}).await;
        let mut cfg = JobConfig::loopback_for_tests();
        cfg.test.ports = Some(vec![open]);
        let mut env = TestEnv::new();
        // Calls: 1 before discovery, 2 before ports, 3 before inspection.
        env.vanish_from_call = Some(3);
        let (out, events) = run_collect(&env, "127.0.0.1/32", Profile::Quick, &cfg).await;
        assert_eq!(out.status, JobStatus::Failed("network changed".into()));
        assert_eq!(env.attached_calls.load(Ordering::SeqCst), 3);
        assert!(hosts(&events).is_empty(), "{events:?}");
        assert!(!phases(&events).contains(&Phase::Inspection), "{events:?}");
    }

    #[tokio::test]
    async fn inspection_cap_holds_across_job() {
        let mut ports = Vec::new();
        for _ in 0..100 {
            ports.push(listen(|_s| async {}).await);
        }
        #[derive(Default)]
        struct Gauge {
            cur: usize,
            peak: usize,
        }
        let gauge = Arc::new(std::sync::Mutex::new(Gauge::default()));
        let g = Arc::clone(&gauge);
        let mut cfg = JobConfig::loopback_for_tests();
        cfg.test.ports = Some(ports);
        cfg.test.resolver = Some(quiet_names());
        cfg.test.inspector = Some(Arc::new(move |_ip, port| {
            let g = Arc::clone(&g);
            Box::pin(async move {
                {
                    let mut g = g.lock().unwrap();
                    g.cur += 1;
                    g.peak = g.peak.max(g.cur);
                }
                sleep(Duration::from_millis(50)).await;
                g.lock().unwrap().cur -= 1;
                PortInfo {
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
            })
        }));
        let env = TestEnv::new();
        let (out, events) = run_collect(&env, "127.0.0.1/32", Profile::Quick, &cfg).await;
        assert_eq!(out.status, JobStatus::Completed);
        assert_eq!(hosts(&events)[0].open.len(), 100);
        let peak = gauge.lock().unwrap().peak;
        assert_eq!(peak, INSPECT_IN_FLIGHT, "peak {peak}");
    }

    #[tokio::test]
    async fn panicking_host_task_still_reports_host() {
        let open = listen(|_s| async {}).await;
        let mut cfg = JobConfig::loopback_for_tests();
        cfg.test.ports = Some(vec![open]);
        cfg.test.resolver = Some(quiet_names());
        // Panics in the host task itself (the inspector is called there).
        cfg.test.inspector = Some(Arc::new(|_, _| panic!("inspector blew up")));
        let env = TestEnv::new();
        let (out, events) = run_collect(&env, "127.0.0.1/32", Profile::Quick, &cfg).await;
        assert_eq!(out.status, JobStatus::Completed);
        let hs = hosts(&events);
        assert_eq!(hs.len(), 1);
        assert_eq!((hs[0].ip, hs[0].mac), (LO, Some(LO_MAC)));
        assert!(hs[0].open.is_empty());
    }

    #[tokio::test]
    async fn dropped_receiver_mid_inspection_cancels() {
        let mut ports = Vec::new();
        for _ in 0..4 {
            ports.push(
                listen(|_s| async move {
                    sleep(Duration::from_secs(30)).await;
                })
                .await,
            );
        }
        let mut cfg = JobConfig::loopback_for_tests();
        cfg.test.ports = Some(ports);
        let env = TestEnv::new();
        let (tx, mut rx) = mpsc::channel(1024);
        let watcher = async move {
            while let Some(e) = rx.recv().await {
                if matches!(
                    e,
                    JobEvent::Progress {
                        phase: Phase::Inspection,
                        ..
                    }
                ) {
                    drop(rx);
                    return Some(Instant::now());
                }
            }
            None
        };
        let job = async {
            let out = run(
                &env,
                lo32(),
                "en0",
                Profile::Quick,
                &cfg,
                CancellationToken::new(),
                tx,
            )
            .await;
            (out, Instant::now())
        };
        let (dropped_at, (out, ended_at)) = tokio::join!(watcher, job);
        assert_eq!(out.status, JobStatus::Cancelled);
        let took = ended_at.duration_since(dropped_at.expect("inspection never started"));
        assert!(took < Duration::from_millis(1500), "{took:?}");
    }

    /// Closed ports, connect-scanned 5 a second: the ports phase lasts about 4 s.
    async fn slow_ports_cfg() -> JobConfig {
        let mut ports = Vec::new();
        for _ in 0..20 {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            ports.push(l.local_addr().unwrap().port());
        }
        let mut cfg = JobConfig::loopback_for_tests();
        cfg.limits.rate_per_sec = 5;
        cfg.test.ports = Some(ports);
        cfg.test.resolver = Some(quiet_names());
        cfg
    }

    #[tokio::test]
    async fn network_change_during_ports_phase_stops_within_a_second_or_so() {
        let cfg = slow_ports_cfg().await;
        let mut env = TestEnv::new();
        // Calls 1 and 2 come before discovery and ports; call 3 is a check during ports.
        env.vanish_from_call = Some(3);
        let t = Instant::now();
        let (out, events) = run_collect(&env, "127.0.0.1/32", Profile::Quick, &cfg).await;
        assert_eq!(out.status, JobStatus::Failed("network changed".into()));
        assert!(
            t.elapsed() < Duration::from_millis(2500),
            "{:?}",
            t.elapsed()
        );
        assert!(env.attached_calls.load(Ordering::SeqCst) >= 3);
        assert!(hosts(&events).is_empty(), "{events:?}");
        assert!(!phases(&events).contains(&Phase::Inspection), "{events:?}");
    }

    #[tokio::test]
    async fn unreadable_interface_list_for_a_moment_is_not_a_network_change() {
        // While a scan holds many sockets, listing the interfaces can briefly fail ("Too many
        // open files"). That says nothing about the network: the scan goes on.
        let cfg = slow_ports_cfg().await;
        let mut env = TestEnv::new();
        // Calls 1 and 2 come before discovery and ports; 3 and 4 are checks during ports.
        env.unreadable = Some(3..5);
        let (out, _events) = run_collect(&env, "127.0.0.1/32", Profile::Quick, &cfg).await;
        assert_eq!(out.status, JobStatus::Completed, "{out:?}");
        assert!(env.attached_calls.load(Ordering::SeqCst) >= 5);
    }

    #[tokio::test]
    async fn interface_list_that_stays_unreadable_stops_the_scan() {
        let mut cfg = slow_ports_cfg().await;
        // Long enough (about 10 s) that the ports phase cannot finish first.
        cfg.limits.rate_per_sec = 2;
        let mut env = TestEnv::new();
        env.unreadable = Some(3..usize::MAX);
        let (out, events) = run_collect(&env, "127.0.0.1/32", Profile::Quick, &cfg).await;
        assert_eq!(out.status, JobStatus::Failed("network changed".into()));
        assert!(hosts(&events).is_empty(), "{events:?}");
    }

    #[tokio::test]
    async fn network_change_during_inspection_stops_it() {
        let open = listen(|_s| async {}).await;
        let mut cfg = JobConfig::loopback_for_tests();
        cfg.test.ports = Some(vec![open]);
        cfg.test.resolver = Some(quiet_names());
        cfg.test.inspector = Some(Arc::new(|_, port| {
            Box::pin(async move {
                sleep(Duration::from_secs(10)).await;
                PortInfo {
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
            })
        }));
        let mut env = TestEnv::new();
        // Calls 1-3 at the phase starts; call 4 is a check during inspection.
        env.vanish_from_call = Some(4);
        let t = Instant::now();
        let (out, events) = run_collect(&env, "127.0.0.1/32", Profile::Quick, &cfg).await;
        assert_eq!(out.status, JobStatus::Failed("network changed".into()));
        assert!(
            t.elapsed() < Duration::from_millis(2500),
            "{:?}",
            t.elapsed()
        );
        assert!(hosts(&events).is_empty(), "{events:?}");
    }

    #[tokio::test]
    async fn new_address_of_this_mac_is_a_network_change() {
        let open = listen(|_s| async {}).await;
        let mut cfg = JobConfig::loopback_for_tests();
        cfg.test.ports = Some(vec![open]);
        cfg.test.resolver = Some(quiet_names());
        let mut env = TestEnv::new();
        // Same network and interface, but this Mac's address differs before the ports phase.
        env.moved_from_call = Some(2);
        let (out, events) = run_collect(&env, "127.0.0.1/32", Profile::Quick, &cfg).await;
        assert_eq!(out.status, JobStatus::Failed("network changed".into()));
        assert!(!phases(&events).contains(&Phase::Ports), "{events:?}");
    }

    #[tokio::test]
    async fn new_default_gateway_is_a_network_change() {
        let open = listen(|_s| async {}).await;
        let mut cfg = JobConfig::loopback_for_tests();
        cfg.test.ports = Some(vec![open]);
        cfg.test.resolver = Some(quiet_names());
        let mut env = TestEnv::new();
        env.new_gateway_after_calls = Some(2);
        let (out, events) = run_collect(&env, "127.0.0.1/32", Profile::Quick, &cfg).await;
        assert_eq!(out.status, JobStatus::Failed("network changed".into()));
        assert!(!phases(&events).contains(&Phase::Ports), "{events:?}");
    }

    #[tokio::test]
    async fn mac_seen_at_several_addresses_is_marked_shared() {
        let mut cfg = JobConfig::loopback_for_tests();
        cfg.test.ports = Some(Vec::new());
        cfg.test.resolver = Some(quiet_names());
        let mut env = TestEnv::new();
        let two = Ipv4Addr::new(127, 0, 0, 2);
        let three = Ipv4Addr::new(127, 0, 0, 3);
        let other = [2, 0, 0, 0, 0, 3];
        env.answer = vec![(LO, LO_MAC), (two, LO_MAC), (three, other)];
        let (out, events) = run_collect(&env, "127.0.0.0/29", Profile::Quick, &cfg).await;
        assert_eq!(out.status, JobStatus::Completed);
        let mut got: Vec<_> = hosts(&events)
            .iter()
            .map(|h| (h.ip, h.shared_mac))
            .collect();
        got.sort_unstable();
        assert_eq!(got, vec![(LO, true), (two, true), (three, false)]);
    }

    #[tokio::test]
    async fn unexpected_network_stops_before_any_port_is_probed() {
        let open = listen(|_s| async {}).await;
        let mut cfg = JobConfig::loopback_for_tests();
        cfg.test.ports = Some(vec![open]);
        cfg.test.resolver = Some(quiet_names());
        let mut env = TestEnv::new();
        env.gateway = Some(GW);
        env.answer = vec![(LO, LO_MAC), (GW, GW_MAC)];
        let seen = Arc::new(std::sync::Mutex::new(None));
        let s2 = Arc::clone(&seen);
        let accept: Accept = Arc::new(move |gw| {
            *s2.lock().unwrap() = Some(gw);
            false
        });
        let (tx, rx) = mpsc::channel(1024);
        let (out, events) = tokio::join!(
            run_expecting(
                &env,
                lo32(),
                "en0",
                Profile::Quick,
                &cfg,
                CancellationToken::new(),
                tx,
                Some(accept)
            ),
            collect(rx)
        );
        assert_eq!(out.status, JobStatus::Failed(DIFFERENT_NETWORK.into()));
        assert_eq!(*seen.lock().unwrap(), Some(Some(GW_MAC)));
        assert!(env.discovered.load(Ordering::SeqCst));
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, JobEvent::Discovered { .. })),
            "{events:?}"
        );
        assert!(
            phases(&events).iter().all(|p| *p == Phase::Discovery),
            "{events:?}"
        );
        assert!(hosts(&events).is_empty());
    }

    #[test]
    fn answers_all_ports_has_one_definition() {
        let top: Vec<u16> = TOP_100.to_vec();
        // Quick scan: 90 or more of the top 100 open.
        assert!(answers_all_ports(&top[..90], Profile::Quick));
        assert!(!answers_all_ports(&top[..89], Profile::Quick));
        // A full scan needs more than 256 open ports; the top-100 rule does not apply.
        assert!(!answers_all_ports(&top, Profile::Full));
        let many: Vec<u16> = (1000..1257).collect();
        assert!(answers_all_ports(&many, Profile::Full));
        assert!(!answers_all_ports(&many[..256], Profile::Full));
        assert!(answers_all_ports(&many, Profile::Quick));
    }

    /// The daemon spawns the job, so its future must be `Send`.
    #[test]
    fn job_future_is_send() {
        fn assert_send<T: Send>(_: &T) {}
        let (tx, _rx) = mpsc::channel(1);
        let cfg = JobConfig::default();
        let fut = run(
            &SystemEnv,
            "192.168.1.0/24".parse().unwrap(),
            "en0",
            Profile::Quick,
            &cfg,
            CancellationToken::new(),
            tx,
        );
        assert_send(&fut);
    }

    #[tokio::test]
    async fn dropped_receiver_cancels_job() {
        let open = listen(|_s| async move {
            sleep(Duration::from_secs(30)).await;
        })
        .await;
        let mut cfg = JobConfig::loopback_for_tests();
        cfg.test.ports = Some(vec![open]);
        let env = TestEnv::new();
        let (tx, rx) = mpsc::channel(1);
        drop(rx);
        let t = Instant::now();
        let out = run(
            &env,
            lo32(),
            "en0",
            Profile::Quick,
            &cfg,
            CancellationToken::new(),
            tx,
        )
        .await;
        assert_eq!(out.status, JobStatus::Cancelled);
        assert!(t.elapsed() < Duration::from_secs(1), "{:?}", t.elapsed());
    }
}
