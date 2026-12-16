//! The scan job: discovery, port scan and inspection, one phase after another.
//!
//! The target is re-validated before every phase, so a laptop that moves to another network
//! mid-scan stops with `failed: network changed` instead of scanning the new network.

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
use crate::names::{Names, os_guess, resolve_names};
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
/// At most 4 progress events per second.
const PROGRESS_EVERY: Duration = Duration::from_millis(250);
const NETWORK_CHANGED: &str = "network changed";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    /// Every host of the target, [`TOP_100`] ports.
    Quick,
    /// One host (`/32`), ports 1..=65535.
    Full,
}

#[derive(Debug, Clone)]
pub struct JobConfig {
    pub limits: Limits,
    pub max_hosts: usize,
    #[cfg(test)]
    test: TestHooks,
}

/// Test-only overrides. Not compiled into the daemon.
#[cfg(test)]
#[derive(Debug, Clone, Default)]
struct TestHooks {
    /// Skip the private-address and interface-name checks (never the size check).
    loopback: bool,
    /// Replace the profile's port list.
    ports: Option<Vec<u16>>,
    /// Inspect a port as if it were another, well-known one (see `probe::inspect_port_as`).
    roles: HashMap<u16, u16>,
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
        if !self.test.roles.is_empty() {
            let roles = self.test.roles.clone();
            return Arc::new(move |ip, port| {
                let role = roles.get(&port).copied().unwrap_or(port);
                Box::pin(crate::probe::inspect_port_as(ip, port, role))
            });
        }
        Arc::new(|ip, port| Box::pin(inspect_port(ip, port)))
    }

    fn validate(&self, target: Ipv4Net, iface: &str, attached: &[Attached]) -> Option<Attached> {
        #[cfg(test)]
        if self.test.loopback {
            return crate::target::validate_attached(target, iface, attached, self.max_hosts).ok();
        }
        validate_target(target, iface, attached, self.max_hosts).ok()
    }
}

type Inspector = Arc<dyn Fn(IpAddr, u16) -> BoxFuture<'static, PortInfo> + Send + Sync>;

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
    /// More than 256 ports were open; only the lowest 256 were inspected.
    pub answers_all_ports: bool,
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

/// Drive `fut` to completion, reporting throttled progress meanwhile. `None` when the job
/// was cancelled (the future is dropped).
async fn drive<F: Future>(
    fut: F,
    phase: Phase,
    c: &Counters,
    rep: &mut Reporter<'_>,
) -> Option<F::Output> {
    let cancel = rep.cancel.clone();
    tokio::pin!(fut);
    let mut tick = ticker();
    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => return None,
            out = &mut fut => return Some(out),
            _ = tick.tick() => {
                if !rep.progress(phase, c, false).await {
                    return None;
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
        env, target, iface, profile, cfg, &cancel, &counters, &mut rep, &mut out,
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
) -> Result<(), JobStatus> {
    if profile == Profile::Full && target.prefix() != 32 {
        return Err(JobStatus::Failed(
            "a full scan covers a single host (/32)".into(),
        ));
    }
    let check = || {
        cfg.validate(target, iface, &env.attached())
            .ok_or_else(network_changed)
    };
    if cancel.is_cancelled() {
        return Err(JobStatus::Cancelled);
    }

    // Discovery.
    let att = check()?;
    let targets: Vec<Ipv4Addr> = target.hosts().collect();
    counters.start_phase(targets.len());
    let c = Arc::clone(counters);
    let on_progress = move |sent: usize, total: usize| {
        c.total.store(total, Ordering::Relaxed);
        c.done.store(sent, Ordering::Relaxed);
    };
    let found = drive(
        env.discover(&att, targets, cancel, &on_progress),
        Phase::Discovery,
        counters,
        rep,
    )
    .await
    .ok_or(JobStatus::Cancelled)?
    .map_err(|e| match e {
        ScanError::Cancelled => JobStatus::Cancelled,
        ScanError::NetworkChanged => network_changed(),
        ScanError::Io(m) => JobStatus::Failed(m),
    })?;
    // The gateway may lie outside the target (a /32 full scan), so look in everything found.
    out.gateway_mac = env
        .gateway(iface)
        .and_then(|g| found.iter().find(|f| f.ip == g))
        .map(|f| f.mac);
    let live: BTreeMap<Ipv4Addr, Found> = found
        .into_iter()
        .filter(|f| target.contains(f.ip))
        .map(|f| (f.ip, f))
        .collect();
    out.hosts_up = live.len();
    counters.hosts_up.store(live.len(), Ordering::Relaxed);
    if !rep.progress(Phase::Discovery, counters, true).await {
        return Err(JobStatus::Cancelled);
    }

    // Ports.
    check()?;
    let ports = cfg.ports(profile);
    let mut limits = cfg.limits.clone();
    if profile == Profile::Full {
        // One host: the per-host limit would make a filtered full scan take ~100 minutes.
        limits.per_host = limits.max_in_flight;
    }
    let hosts: Vec<Ipv4Addr> = live.keys().copied().collect();
    counters.start_phase(hosts.len() * ports.len());
    let mut open: HashMap<Ipv4Addr, Vec<u16>> = HashMap::new();
    let scan = scan_ports(&hosts, &ports, &limits, cancel, |ip, port, state| {
        counters.add_done();
        if state == PortState::Open {
            counters.open_ports.fetch_add(1, Ordering::Relaxed);
            open.entry(ip).or_default().push(port);
        }
    });
    drive(scan, Phase::Ports, counters, rep)
        .await
        .ok_or(JobStatus::Cancelled)?
        .map_err(|_| JobStatus::Cancelled)?;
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
    let mut work = Vec::new();
    for (ip, f) in &live {
        let mut p = open.remove(ip).unwrap_or_default();
        p.sort_unstable();
        p.dedup();
        let answers_all_ports = p.len() > INSPECT_PORTS_MAX;
        p.truncate(INSPECT_PORTS_MAX);
        work.push((*ip, f.mac, p, answers_all_ports));
    }
    // One unit per inspected port plus one name lookup per host.
    counters.start_phase(work.iter().map(|w| w.2.len() + 1).sum());
    // Dropping `set` (cancel, early return) aborts every host task and, with it, its probes.
    let mut set = JoinSet::new();
    for (ip, mac, ports, answers_all_ports) in work {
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
        };
        set.spawn(inspect_host(
            host,
            ports,
            Arc::clone(&sem),
            Arc::clone(counters),
            Arc::clone(&inspector),
        ));
    }
    let mut tick = ticker();
    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(JobStatus::Cancelled),
            r = set.join_next() => match r {
                None => break,
                Some(Ok(host)) => {
                    if !rep.send(JobEvent::Host(host)).await {
                        return Err(JobStatus::Cancelled);
                    }
                }
                Some(Err(e)) => tracing::warn!(error = %e, "scan job: host inspection failed"),
            },
            _ = tick.tick() => {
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
) -> HostResult {
    let ip = host.ip;
    let names = async {
        let _permit = sem.acquire().await;
        let n = resolve_names(ip).await;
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
    host.risks = risks(&open, now_ms());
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

    struct TestEnv {
        att: Attached,
        gateway: Option<Ipv4Addr>,
        /// `attached()` returns nothing once discovery has run (the laptop moved).
        vanish_after_discovery: bool,
        discovered: AtomicBool,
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
                discovered: AtomicBool::new(false),
            }
        }
    }

    impl Env for TestEnv {
        fn attached(&self) -> Vec<Attached> {
            if self.vanish_after_discovery && self.discovered.load(Ordering::SeqCst) {
                Vec::new()
            } else {
                vec![self.att.clone()]
            }
        }

        fn discover<'a>(
            &'a self,
            _att: &'a Attached,
            targets: Vec<Ipv4Addr>,
            _cancel: &'a CancellationToken,
            progress: &'a (dyn Fn(usize, usize) + Send + Sync),
        ) -> BoxFuture<'a, Result<Vec<Found>, ScanError>> {
            Box::pin(async move {
                progress(targets.len(), targets.len());
                self.discovered.store(true, Ordering::SeqCst);
                Ok(targets
                    .iter()
                    .filter(|ip| **ip == LO)
                    .map(|&ip| Found {
                        ip,
                        mac: LO_MAC,
                        rtt_ms: 0,
                    })
                    .collect())
            })
        }

        fn gateway(&self, _iface: &str) -> Option<Ipv4Addr> {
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
                JobEvent::Progress { .. } => None,
            })
            .collect()
    }

    fn phases(events: &[JobEvent]) -> Vec<Phase> {
        events
            .iter()
            .filter_map(|e| match e {
                JobEvent::Progress { phase, .. } => Some(*phase),
                JobEvent::Host(_) => None,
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
