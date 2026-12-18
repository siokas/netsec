//! The devices actor (spec §7.5–§7.7): one task that owns the device
//! inventory, runs at most one scan job at a time, answers the Devices
//! requests, streams scan events on the `devices` topic and raises device
//! alerts through the hub.
//!
//! Safety: every target is checked with `netsec_scan::validate_target`
//! against the live attached networks before a job starts (and the job checks
//! again, with this Mac's address and the gateway, before and during each
//! phase), so a client can never scan a public range or a
//! network behind anything but an `en*` interface. Scan data never reaches a
//! command, path or format string.

use crate::config::DevicesConfig;
use crate::frames::{FRAME_BUDGET, encoded_len};
use crate::hub::{Event, HubHandle, HubReq};
use crate::inventory::{self, Inventory};
use futures::future::BoxFuture;
use netsec_fingerprint::{Observation, Store};
use netsec_proto::v1::{self as p, ClientMessage, ErrorCode, ServerMessage, Topic};
use netsec_scan::job::{self, Env, JobEvent, JobOutcome, JobStatus, Phase, Profile};
use netsec_scan::target::{Attached, Ipv4Net, TargetError, validate_target};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

/// While a scan runs, the inventory is written at most this often.
const SAVE_EVERY: Duration = Duration::from_secs(5);
const OFF: &str = "scanning is off";
/// MAC addresses whose passive fingerprint evidence is held in memory.
const HEARD_MAX: usize = 4096;
/// Open ports listed per device when a snapshot would not fit in a frame.
const SNAPSHOT_PORTS_SHORT: usize = 16;

pub enum DevReq {
    Call {
        msg: ClientMessage,
        reply: oneshot::Sender<ServerMessage>,
    },
    /// Cancels any scan, marks it interrupted and saves. Replies when done.
    Shutdown { reply: oneshot::Sender<()> },
    /// Passive fingerprint evidence heard by the capture.
    Observed(Vec<Observation>),
}

#[derive(Clone)]
pub struct DevicesHandle {
    tx: mpsc::Sender<DevReq>,
    /// Scans are allowed (reported by `get_tools`).
    pub enabled: bool,
}

fn error(id: Option<u64>, code: ErrorCode, message: impl Into<String>) -> ServerMessage {
    ServerMessage::Error(p::ErrorMsg {
        id,
        code,
        message: message.into(),
    })
}

impl DevicesHandle {
    pub async fn call(&self, msg: ClientMessage) -> ServerMessage {
        let id = msg.id();
        let (reply, rx) = oneshot::channel();
        if self.tx.send(DevReq::Call { msg, reply }).await.is_err() {
            return error(id, ErrorCode::Unavailable, "devices stopped");
        }
        rx.await
            .unwrap_or_else(|_| error(id, ErrorCode::Internal, "devices stopped"))
    }

    /// Hands over passive fingerprint evidence. `false` when the actor is gone.
    pub async fn observed(&self, batch: Vec<Observation>) -> bool {
        self.tx.send(DevReq::Observed(batch)).await.is_ok()
    }

    pub async fn shutdown(&self) {
        let (reply, rx) = oneshot::channel();
        if self.tx.send(DevReq::Shutdown { reply }).await.is_ok() {
            let _ = rx.await;
        }
    }
}

/// One scan to run.
pub struct ScanJob {
    pub target: Ipv4Net,
    pub iface: String,
    pub profile: Profile,
    pub cancel: CancellationToken,
    pub events: mpsc::Sender<JobEvent>,
    /// The network the client expects (`StartScan::expected_network`): the
    /// job stops right after discovery when the gateway says otherwise.
    pub accept: Option<job::Accept>,
}

/// Runs a scan job to its end. Production runs `netsec_scan::job::run`;
/// tests script the events.
pub type Starter = Arc<dyn Fn(ScanJob) -> BoxFuture<'static, JobOutcome> + Send + Sync>;

pub fn job_starter(env: Arc<dyn Env>, cfg: job::JobConfig) -> Starter {
    Arc::new(move |j: ScanJob| {
        let env = Arc::clone(&env);
        let cfg = cfg.clone();
        Box::pin(async move {
            job::run_expecting(
                env.as_ref(),
                j.target,
                &j.iface,
                j.profile,
                &cfg,
                j.cancel,
                j.events,
                j.accept,
            )
            .await
        })
    })
}

/// Starts the actor on the real system (pcap interfaces, ARP, TCP).
/// `enabled` is `Err(why)` when scans are refused (replay, `--no-scan`,
/// `devices.enabled = false`); the inventory stays readable either way.
/// `dns_servers` gives the reverse-DNS candidates (the DNS actor's).
pub fn start(
    cfg: &DevicesConfig,
    inventory: Inventory,
    enabled: Result<(), String>,
    hub: HubHandle,
    acks: mpsc::Receiver<Vec<String>>,
    dns_servers: netsec_scan::DnsServers,
) -> (DevicesHandle, JoinHandle<()>) {
    let env: Arc<dyn Env> = Arc::new(job::SystemEnv);
    let starter = job_starter(Arc::clone(&env), cfg.job_config(dns_servers));
    start_with(cfg.max_hosts, inventory, enabled, hub, acks, env, starter)
}

pub fn start_with(
    max_hosts: usize,
    inventory: Inventory,
    enabled: Result<(), String>,
    hub: HubHandle,
    acks: mpsc::Receiver<Vec<String>>,
    env: Arc<dyn Env>,
    starter: Starter,
) -> (DevicesHandle, JoinHandle<()>) {
    if let Err(why) = &enabled {
        tracing::info!(reason = %why, "device scans are off");
    }
    let (tx, rx) = mpsc::channel(32);
    let handle = DevicesHandle {
        tx,
        enabled: enabled.is_ok(),
    };
    let actor = Actor {
        inv: inventory,
        enabled,
        max_hosts: max_hosts.min(job::MAX_HOSTS),
        hub,
        env,
        starter,
        active: None,
        dirty: false,
        last_save: Instant::now(),
        heard: Store::new(HEARD_MAX),
    };
    (handle, tokio::spawn(actor.run(rx, acks)))
}

struct Active {
    /// Reported as `active_scan`; replaced by the inventory's record once the
    /// network is known.
    scan: p::ScanSummary,
    /// Network key, known after discovery.
    key: Option<String>,
    att: Attached,
    target: Ipv4Net,
    profile: Profile,
    cancel: CancellationToken,
    events: mpsc::Receiver<JobEvent>,
    job: JoinHandle<JobOutcome>,
    /// Why the actor stopped the job itself (another network than expected).
    failed: Option<String>,
    /// `StartScan::expected_network`.
    expected: Option<String>,
}

struct Actor {
    inv: Inventory,
    enabled: Result<(), String>,
    max_hosts: usize,
    hub: HubHandle,
    env: Arc<dyn Env>,
    starter: Starter,
    active: Option<Active>,
    dirty: bool,
    last_save: Instant,
    /// Passive fingerprint evidence by MAC address, in memory. It reaches
    /// the inventory only for devices a scan has found.
    heard: Store,
}

fn now_ms() -> i64 {
    netsec_core::Timestamp::now().as_millis()
}

fn phase_str(p: Phase) -> &'static str {
    match p {
        Phase::Discovery => "discovery",
        Phase::Ports => "ports",
        Phase::Inspection => "inspection",
    }
}

fn status_str(s: &JobStatus) -> (&'static str, Option<String>) {
    match s {
        JobStatus::Completed => ("completed", None),
        JobStatus::Cancelled => ("cancelled", None),
        JobStatus::Failed(m) => ("failed", Some(m.clone())),
    }
}

fn to_u32(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// Shrinks a device reply until it fits in one frame: banners go first, then
/// certificate names, then the highest ports.
fn fit_detail(mut reply: p::DeviceReply) -> p::DeviceReply {
    let fits = |r: &p::DeviceReply| encoded_len(&ServerMessage::Device(r.clone())) <= FRAME_BUDGET;
    if fits(&reply) {
        return reply;
    }
    tracing::warn!(network = %reply.network, device = %reply.device.summary.mac, "device detail too large for one frame; trimmed");
    for port in &mut reply.device.ports {
        port.banner = None;
    }
    if fits(&reply) {
        return reply;
    }
    for port in &mut reply.device.ports {
        if let Some(t) = &mut port.tls {
            t.sans.clear();
        }
    }
    while !fits(&reply) && !reply.device.ports.is_empty() {
        let keep = reply.device.ports.len() * 3 / 4;
        reply.device.ports.truncate(keep);
    }
    while !fits(&reply) && !reply.device.risks.is_empty() {
        let keep = reply.device.risks.len() / 2;
        reply.device.risks.truncate(keep);
    }
    reply
}

/// Shrinks a devices snapshot until it fits in one frame: long port lists are
/// shortened first, then makers are left out, then devices are dropped (logged).
fn fit_snapshot(mut snap: p::DevicesSnapshot) -> p::DevicesSnapshot {
    let fits = |s: &p::DevicesSnapshot| {
        encoded_len(&ServerMessage::DevicesSnapshot(s.clone())) <= FRAME_BUDGET
    };
    if fits(&snap) {
        return snap;
    }
    for d in &mut snap.devices {
        d.open_ports.truncate(SNAPSHOT_PORTS_SHORT);
    }
    // The maker goes next: a row without it still identifies its device.
    if !fits(&snap) {
        for d in &mut snap.devices {
            d.vendor = None;
        }
    }
    let total = snap.devices.len();
    while !fits(&snap) && !snap.devices.is_empty() {
        let keep = snap.devices.len() * 7 / 8;
        snap.devices.truncate(keep);
    }
    if snap.devices.len() < total {
        tracing::warn!(network = %snap.network, total, sent = snap.devices.len(), "devices snapshot too large for one frame; truncated");
    }
    snap
}

/// The next event of the running job; pending when there is none.
async fn next_event(active: &mut Option<Active>) -> Option<JobEvent> {
    match active {
        Some(a) => a.events.recv().await,
        None => std::future::pending().await,
    }
}

impl Actor {
    async fn run(
        mut self,
        mut reqs: mpsc::Receiver<DevReq>,
        mut acks: mpsc::Receiver<Vec<String>>,
    ) {
        let restore = self.inv.open_risk_alerts();
        if !restore.is_empty() {
            tracing::info!(alerts = restore.len(), "re-raising open device risks");
            self.to_hub(HubReq::RestoreAlerts(restore)).await;
        }
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            // Biased: acknowledgements first (a client that acks and then
            // reads sees its ack), then requests, then job events.
            tokio::select! {
                biased;
                Some(keys) = acks.recv() => self.on_acks(&keys),
                r = reqs.recv() => match r {
                    Some(DevReq::Call { msg, reply }) => {
                        let m = self.call(msg).await;
                        let _ = reply.send(m);
                    }
                    Some(DevReq::Shutdown { reply }) => {
                        self.shutdown();
                        let _ = reply.send(());
                        break;
                    }
                    Some(DevReq::Observed(batch)) => self.on_observed(batch),
                    None => {
                        self.shutdown();
                        break;
                    }
                },
                ev = next_event(&mut self.active) => match ev {
                    Some(ev) => self.on_event(ev).await,
                    None => self.on_job_end().await,
                },
                _ = tick.tick() => {
                    if self.dirty && self.last_save.elapsed() >= SAVE_EVERY {
                        self.save();
                    }
                }
            }
        }
        tracing::info!("devices actor stopped");
    }

    fn publish(&self, msg: &ServerMessage) {
        if self.hub.events.receiver_count() > 0 {
            let payload = serde_json::to_vec(msg).expect("server messages always serialize");
            let _ = self.hub.events.send(Event {
                topic: Topic::Devices,
                payload: payload.into(),
            });
        }
    }

    async fn to_hub(&self, r: HubReq) {
        if self.hub.req.send(r).await.is_err() {
            tracing::warn!("hub stopped; device alert dropped");
        }
    }

    fn save(&mut self) {
        self.dirty = false;
        self.last_save = Instant::now();
        if let Err(e) = self.inv.save() {
            tracing::error!(error = %e, "cannot save device inventory");
        }
    }

    fn shutdown(&mut self) {
        if let Some(a) = self.active.take() {
            tracing::info!(scan_id = a.scan.scan_id, "cancelling scan for shutdown");
            a.cancel.cancel();
        }
        // Write only if something changed: a refused-scan daemon (replay,
        // --no-scan) must not rewrite the inventory on every exit.
        if self.inv.interrupt_running() || self.dirty {
            self.save();
        }
    }

    /// Remembers passive evidence and adds it to the devices the inventory
    /// already has for that MAC address. A device that was only heard is
    /// not created.
    fn on_observed(&mut self, batch: Vec<Observation>) {
        let now = now_ms();
        for obs in batch {
            for (network, device) in self.inv.apply_observation(&obs, now) {
                self.dirty = true;
                self.publish(&ServerMessage::DeviceUpdated(p::DeviceUpdated {
                    network,
                    device,
                }));
            }
            self.heard.record(obs, now);
        }
    }

    fn on_acks(&mut self, keys: &[String]) {
        let mut changed = false;
        for k in keys {
            changed |= self.inv.acknowledge(k);
        }
        if changed {
            self.save();
        }
    }

    fn networks(&self, id: Option<u64>) -> p::NetworksSnapshot {
        let attached = self.env.attached();
        let mut nets = self.inv.networks();
        for n in &mut nets {
            n.attached = attached
                .iter()
                .any(|a| a.iface == n.iface && a.net.to_string() == n.cidr);
        }
        // Attached networks never scanned are listed too, so they can be.
        for a in &attached {
            let cidr = a.net.to_string();
            if nets
                .iter()
                .any(|n| n.attached && n.iface == a.iface && n.cidr == cidr)
            {
                continue;
            }
            let kind = inventory::kind_str(a.kind);
            let label = if kind == "wifi" { "Wi-Fi" } else { "Ethernet" };
            nets.push(p::ScanNetwork {
                key: inventory::network_key(a.net, None, &a.iface),
                name: format!("{label} — {cidr}"),
                iface: a.iface.clone(),
                kind: kind.into(),
                cidr,
                address: a.addr.to_string(),
                hosts: to_u32(a.net.len()),
                attached: true,
                devices: 0,
                open_risks: 0,
                last_scan: None,
            });
        }
        p::NetworksSnapshot {
            id,
            networks: nets,
            active_scan: self.active.as_ref().map(|a| a.scan.clone()),
        }
    }

    async fn call(&mut self, msg: ClientMessage) -> ServerMessage {
        let id = msg.id();
        match msg {
            ClientMessage::GetNetworks(_) => ServerMessage::NetworksSnapshot(self.networks(id)),
            ClientMessage::StartScan(s) => self.start_scan(id, &s),
            ClientMessage::CancelScan(c) => {
                if self.enabled.is_err() {
                    return error(id, ErrorCode::Unavailable, OFF);
                }
                // Cancelling a scan that is not running is a harmless no-op.
                if let Some(a) = &self.active
                    && a.scan.scan_id == c.scan_id
                {
                    tracing::info!(scan_id = c.scan_id, "scan cancelled by client");
                    a.cancel.cancel();
                }
                ServerMessage::Ok(p::Simple { id })
            }
            ClientMessage::GetDevices(g) => match self.inv.summaries(&g.network) {
                Some(devices) => ServerMessage::DevicesSnapshot(fit_snapshot(p::DevicesSnapshot {
                    id,
                    network: g.network,
                    devices,
                })),
                None => error(id, ErrorCode::NotFound, "unknown network"),
            },
            ClientMessage::GetDevice(d) => match self.inv.detail(&d.network, &d.mac) {
                Some(device) => ServerMessage::Device(fit_detail(p::DeviceReply {
                    id,
                    network: d.network,
                    device,
                })),
                None => error(id, ErrorCode::NotFound, "unknown device"),
            },
            ClientMessage::ForgetDevice(d) => {
                if self.inv.forget(&d.network, &d.mac) {
                    tracing::info!(network = %d.network, device = %d.mac, "device forgotten");
                    self.save();
                    // Its alerts go too: risks and change alerts share this prefix.
                    let prefix = format!(
                        "{}{}:{}:",
                        crate::hub::DEVICE_ALERT_PREFIX,
                        d.network,
                        d.mac
                    );
                    self.to_hub(HubReq::RemoveAlertPrefix(prefix)).await;
                    ServerMessage::Ok(p::Simple { id })
                } else {
                    error(id, ErrorCode::NotFound, "unknown device")
                }
            }
            ClientMessage::RenameNetwork(r) => {
                if self.inv.rename(&r.network, &r.name) {
                    self.save();
                    ServerMessage::Ok(p::Simple { id })
                } else {
                    error(id, ErrorCode::NotFound, "unknown network")
                }
            }
            _ => error(id, ErrorCode::Internal, "not a devices request"),
        }
    }

    fn start_scan(&mut self, id: Option<u64>, s: &p::StartScan) -> ServerMessage {
        let invalid = |m: String| error(id, ErrorCode::InvalidRequest, m);
        let Ok(target) = s.target.parse::<Ipv4Net>() else {
            return invalid("not an IPv4 network (a.b.c.d/n)".into());
        };
        let profile = match s.profile.as_str() {
            "quick" => Profile::Quick,
            "full" if target.prefix() == 32 => Profile::Full,
            "full" => return invalid("a full scan needs one host (/32)".into()),
            _ => return invalid("profile must be quick or full".into()),
        };
        // What can be decided without the live interfaces: private range,
        // interface type, size. Bad requests are refused even when scans are off.
        match validate_target(target, &s.interface, &[], self.max_hosts) {
            Err(TargetError::NotAttached) => {}
            Err(e) => return invalid(e.to_string()),
            Ok(_) => return invalid(TargetError::NotAttached.to_string()),
        }
        if target.len() > self.max_hosts {
            return invalid(
                TargetError::TooLarge {
                    hosts: target.len(),
                    max: self.max_hosts,
                }
                .to_string(),
            );
        }
        if self.enabled.is_err() {
            return error(id, ErrorCode::Unavailable, OFF);
        }
        if let Some(a) = &self.active {
            return error(
                id,
                ErrorCode::Busy,
                format!("scan {} is still running", a.scan.scan_id),
            );
        }
        let att = match validate_target(target, &s.interface, &self.env.attached(), self.max_hosts)
        {
            Ok(a) => a,
            Err(e) => return invalid(e.to_string()),
        };
        let scan = p::ScanSummary {
            scan_id: self.inv.reserve_scan_id(),
            target: target.to_string(),
            profile: s.profile.clone(),
            started_ms: now_ms(),
            finished_ms: None,
            status: "running".into(),
            message: None,
            hosts_up: 0,
            open_ports: 0,
        };
        let cancel = CancellationToken::new();
        let (tx, rx) = mpsc::channel(256);
        // The job itself stops before probing any port when the gateway shows
        // another network than the client chose; `on_event` checks again.
        let accept = s.expected_network.clone().map(|want| {
            let (net, iface) = (att.net, att.iface.clone());
            Arc::new(move |gw: Option<[u8; 6]>| inventory::network_key(net, gw, &iface) == want)
                as job::Accept
        });
        let job = tokio::spawn((self.starter)(ScanJob {
            target,
            iface: att.iface.clone(),
            profile,
            cancel: cancel.clone(),
            events: tx,
            accept,
        }));
        tracing::info!(scan_id = scan.scan_id, target = %target, iface = %att.iface, profile = %s.profile, "scan started");
        self.active = Some(Active {
            scan: scan.clone(),
            key: None,
            att,
            target,
            profile,
            cancel,
            events: rx,
            job,
            failed: None,
            expected: s.expected_network.clone(),
        });
        ServerMessage::ScanStarted(p::ScanStarted { id, scan })
    }

    async fn on_event(&mut self, ev: JobEvent) {
        let Some(a) = &mut self.active else { return };
        match ev {
            JobEvent::Progress {
                phase,
                done,
                total,
                hosts_up,
                open_ports,
            } => {
                a.scan.hosts_up = to_u32(hosts_up);
                a.scan.open_ports = to_u32(open_ports);
                let m = ServerMessage::ScanProgress(p::ScanProgress {
                    scan_id: a.scan.scan_id,
                    phase: phase_str(phase).into(),
                    done: done as u64,
                    total: total as u64,
                    hosts_up: hosts_up as u64,
                    open_ports: open_ports as u64,
                });
                self.publish(&m);
            }
            JobEvent::Discovered { gateway_mac } => {
                let key = inventory::network_key(a.att.net, gateway_mac, &a.att.iface);
                if a.expected.as_ref().is_some_and(|want| *want != key) {
                    // Not the network the client chose: stop, record nothing.
                    tracing::info!(network = %key, expected = ?a.expected, "scan found a different network; stopped");
                    a.failed = Some(job::DIFFERENT_NETWORK.into());
                    a.cancel.cancel();
                    return;
                }
                let evicted = match self.inv.begin_scan_as(
                    &key,
                    &a.att,
                    a.target,
                    a.profile,
                    a.scan.scan_id,
                    a.scan.started_ms,
                ) {
                    Ok((s, evicted)) => {
                        a.scan.status = s.status;
                        a.key = Some(key);
                        self.dirty = true;
                        evicted
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, network = %key, "cannot record scan; stopping it");
                        a.failed = Some(e.to_string());
                        a.cancel.cancel();
                        return;
                    }
                };
                if let Some(old) = evicted {
                    // The evicted network's alerts go with it.
                    let prefix = format!("{}{old}:", crate::hub::DEVICE_ALERT_PREFIX);
                    self.to_hub(HubReq::RemoveAlertPrefix(prefix)).await;
                }
                // The app learns the network's key (`@<gateway mac>` on a first
                // scan) while the scan still runs.
                let snap = self.networks(None);
                self.publish(&ServerMessage::NetworksSnapshot(snap));
            }
            JobEvent::Host(h) => {
                let Some(key) = a.key.clone() else {
                    tracing::warn!("host result before discovery finished; ignored");
                    return;
                };
                match self.inv.apply_host(&key, &h, now_ms()) {
                    Ok(mut applied) => {
                        // What was heard from this MAC before the scan found it.
                        if let Some(mac) = h.mac.filter(|_| !h.is_self && !h.shared_mac) {
                            for (obs, seen_ms) in self.heard.get(mac) {
                                for (network, device) in self.inv.apply_observation(obs, seen_ms) {
                                    if network == key {
                                        applied.summary = device;
                                    }
                                }
                            }
                        }
                        self.dirty = true;
                        self.publish(&ServerMessage::DeviceUpdated(p::DeviceUpdated {
                            network: key,
                            device: applied.summary,
                        }));
                        if !applied.alerts.is_empty() {
                            self.to_hub(HubReq::RaiseAlerts(applied.alerts)).await;
                        }
                        if !applied.resolved.is_empty() {
                            self.to_hub(HubReq::RemoveAlerts(applied.resolved)).await;
                        }
                        if self.last_save.elapsed() >= SAVE_EVERY {
                            self.save();
                        }
                    }
                    Err(e) => tracing::warn!(error = %e, ip = %h.ip, "host result not recorded"),
                }
            }
        }
    }

    async fn on_job_end(&mut self) {
        let Some(a) = self.active.take() else { return };
        let mut outcome = a.job.await.unwrap_or_else(|e| {
            tracing::error!(error = %e, "scan job ended abnormally");
            JobOutcome {
                status: JobStatus::Failed("internal error".into()),
                gateway_mac: None,
                hosts_up: 0,
                open_ports: 0,
            }
        });
        if let Some(m) = a.failed {
            outcome.status = JobStatus::Failed(m);
        }
        let now = now_ms();
        let recorded = a
            .key
            .as_deref()
            .and_then(|k| self.inv.finish_scan(k, &outcome, now));
        let scan = recorded.unwrap_or_else(|| {
            // Discovery never finished: the network is unknown, nothing was recorded.
            let (status, message) = status_str(&outcome.status);
            p::ScanSummary {
                finished_ms: Some(now),
                status: status.into(),
                message,
                hosts_up: to_u32(outcome.hosts_up),
                open_ports: to_u32(outcome.open_ports),
                ..a.scan
            }
        });
        let network = a
            .key
            .unwrap_or_else(|| inventory::network_key(a.att.net, None, &a.att.iface));
        tracing::info!(scan_id = scan.scan_id, status = %scan.status, message = ?scan.message, hosts_up = scan.hosts_up, open_ports = scan.open_ports, "scan finished");
        self.save();
        self.publish(&ServerMessage::ScanFinished(p::ScanFinished {
            scan,
            network,
        }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alerts::NewAlert;
    use netsec_proto::frame::MAX_FRAME_LEN;
    use netsec_scan::arp::Found;
    use netsec_scan::error::ScanError;
    use netsec_scan::job::{HostResult, PortSet};
    use netsec_scan::names::Names;
    use netsec_scan::probe::{PortInfo, Service};
    use netsec_scan::risk::{Risk, Severity};
    use netsec_scan::target::IfaceKind;
    use std::net::Ipv4Addr;
    use tokio::sync::broadcast;
    use tokio::time::timeout;

    const GW: [u8; 6] = [0xa4, 0x91, 0xb1, 0x0c, 0x22, 0x01];
    const NET: &str = "192.168.77.0/24";

    fn att() -> Attached {
        Attached {
            iface: "en0".into(),
            kind: IfaceKind::WiFi,
            addr: Ipv4Addr::new(192, 168, 77, 20),
            net: NET.parse().unwrap(),
        }
    }

    fn key() -> String {
        format!("{NET}@a4:91:b1:0c:22:01")
    }

    /// Attached to 192.168.77.0/24 on en0. Discovery waits for cancel when
    /// `hold`, else finds nobody.
    struct FakeEnv {
        hold: bool,
    }

    impl Env for FakeEnv {
        fn attached(&self) -> Vec<Attached> {
            vec![att()]
        }

        fn discover<'a>(
            &'a self,
            _att: &'a Attached,
            _targets: Vec<Ipv4Addr>,
            cancel: &'a CancellationToken,
            _progress: &'a (dyn Fn(usize, usize) + Send + Sync),
        ) -> BoxFuture<'a, Result<Vec<Found>, ScanError>> {
            Box::pin(async move {
                if self.hold {
                    cancel.cancelled().await;
                    return Err(ScanError::Cancelled);
                }
                Ok(Vec::new())
            })
        }

        fn gateway(&self, _iface: &str) -> Option<Ipv4Addr> {
            None
        }
    }

    fn telnet_host(with_risk: bool) -> HostResult {
        HostResult {
            ip: Ipv4Addr::new(192, 168, 77, 5),
            mac: Some([2, 0, 0, 0, 0, 5]),
            is_self: false,
            ports_checked: PortSet::Top100,
            open: if with_risk {
                vec![PortInfo {
                    port: 23,
                    service: Service::Unknown,
                    version: None,
                    banner: None,
                    http: None,
                    tls: None,
                    smb: None,
                    rdp: None,
                    redis: None,
                }]
            } else {
                Vec::new()
            },
            names: Names::default(),
            os: None,
            risks: if with_risk {
                vec![Risk {
                    check_id: "telnet.open",
                    port: Some(23),
                    severity: Severity::High,
                    title: "Telnet is open".into(),
                    evidence: "port 23 accepts connections".into(),
                    remediation: "Turn off Telnet and use SSH.",
                }]
            } else {
                Vec::new()
            },
            answers_all_ports: false,
            shared_mac: false,
        }
    }

    fn telnet_key() -> String {
        format!("device:{}:02:00:00:00:00:05:telnet.open:23", key())
    }

    /// Sends `script`, then (when `hold`) waits for cancel.
    fn scripted(script: Vec<JobEvent>, hold: bool) -> Starter {
        Arc::new(move |j: ScanJob| {
            let script = script.clone();
            Box::pin(async move {
                for ev in script {
                    let _ = j.events.send(ev).await;
                }
                let status = if hold {
                    j.cancel.cancelled().await;
                    JobStatus::Cancelled
                } else {
                    JobStatus::Completed
                };
                JobOutcome {
                    status,
                    gateway_mac: Some(GW),
                    hosts_up: 1,
                    open_ports: 1,
                }
            })
        })
    }

    struct Rig {
        dev: DevicesHandle,
        task: JoinHandle<()>,
        hub_rx: mpsc::Receiver<HubReq>,
        events: broadcast::Receiver<Event>,
        acks: mpsc::Sender<Vec<String>>,
    }

    fn rig(
        inv: Inventory,
        enabled: Result<(), String>,
        env: FakeEnv,
        starter: Option<Starter>,
    ) -> Rig {
        let (events_tx, events) = broadcast::channel(256);
        let (req, hub_rx) = mpsc::channel(64);
        let hub = HubHandle {
            req,
            events: events_tx,
            scan_enabled: false,
            fingerprint_enabled: false,
        };
        let env: Arc<dyn Env> = Arc::new(env);
        let starter =
            starter.unwrap_or_else(|| job_starter(Arc::clone(&env), job::JobConfig::default()));
        let (acks, acks_rx) = mpsc::channel(8);
        let (dev, task) = start_with(4096, inv, enabled, hub, acks_rx, env, starter);
        Rig {
            dev,
            task,
            hub_rx,
            events,
            acks,
        }
    }

    fn start_msg(target: &str, iface: &str, profile: &str) -> ClientMessage {
        ClientMessage::StartScan(p::StartScan {
            id: Some(7),
            target: target.into(),
            interface: iface.into(),
            profile: profile.into(),
            expected_network: None,
        })
    }

    fn start_expecting(expected: &str) -> ClientMessage {
        ClientMessage::StartScan(p::StartScan {
            id: Some(7),
            target: NET.into(),
            interface: "en0".into(),
            profile: "quick".into(),
            expected_network: Some(expected.into()),
        })
    }

    fn get_networks() -> ClientMessage {
        ClientMessage::GetNetworks(p::Simple { id: Some(3) })
    }

    async fn finished(events: &mut broadcast::Receiver<Event>) -> p::ScanFinished {
        timeout(Duration::from_secs(5), async {
            loop {
                let ev = events.recv().await.expect("events channel open");
                assert_eq!(ev.topic, Topic::Devices);
                if let Ok(ServerMessage::ScanFinished(f)) = serde_json::from_slice(&ev.payload) {
                    return f;
                }
            }
        })
        .await
        .expect("scan_finished within 5 s")
    }

    fn drain_hub(rx: &mut mpsc::Receiver<HubReq>) -> (Vec<NewAlert>, Vec<NewAlert>, Vec<String>) {
        let (mut raised, mut restored, mut removed) = (Vec::new(), Vec::new(), Vec::new());
        while let Ok(r) = rx.try_recv() {
            match r {
                HubReq::RaiseAlerts(a) => raised.extend(a),
                HubReq::RestoreAlerts(a) => restored.extend(a),
                HubReq::RemoveAlerts(k) => removed.extend(k),
                _ => {}
            }
        }
        (raised, restored, removed)
    }

    fn err_of(m: ServerMessage) -> p::ErrorMsg {
        match m {
            ServerMessage::Error(e) => e,
            other => panic!("expected an error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn snapshot_reports_active_scan() {
        let mut r = rig(Inventory::empty(None), Ok(()), FakeEnv { hold: true }, None);
        // Before any scan: the attached network is listed, no active scan.
        let ServerMessage::NetworksSnapshot(before) = r.dev.call(get_networks()).await else {
            panic!("networks_snapshot expected");
        };
        assert!(before.active_scan.is_none());
        assert_eq!(before.networks.len(), 1);
        assert!(before.networks[0].attached);
        assert_eq!(before.networks[0].key, format!("{NET}@en0"));

        let ServerMessage::ScanStarted(started) = r.dev.call(start_msg(NET, "en0", "quick")).await
        else {
            panic!("scan_started expected");
        };
        assert_eq!(started.id, Some(7));
        assert_eq!(started.scan.status, "running");

        // A client that connects (or reconnects) now sees the running scan.
        let ServerMessage::NetworksSnapshot(snap) = r.dev.call(get_networks()).await else {
            panic!("networks_snapshot expected");
        };
        assert_eq!(snap.id, Some(3));
        let active = snap.active_scan.expect("active_scan while scanning");
        assert_eq!(active.status, "running");
        assert_eq!(active.scan_id, started.scan.scan_id);
        assert_eq!(active.target, NET);

        // Cancel: the scan ends as cancelled and is no longer active.
        let ok = r
            .dev
            .call(ClientMessage::CancelScan(p::CancelScan {
                id: Some(8),
                scan_id: started.scan.scan_id,
            }))
            .await;
        assert_eq!(ok, ServerMessage::Ok(p::Simple { id: Some(8) }));
        let f = finished(&mut r.events).await;
        assert_eq!(f.scan.scan_id, started.scan.scan_id);
        assert_eq!(f.scan.status, "cancelled");
        let ServerMessage::NetworksSnapshot(after) = r.dev.call(get_networks()).await else {
            panic!("networks_snapshot expected");
        };
        assert!(after.active_scan.is_none());
    }

    #[tokio::test]
    async fn second_scan_is_busy() {
        let r = rig(Inventory::empty(None), Ok(()), FakeEnv { hold: true }, None);
        assert!(matches!(
            r.dev.call(start_msg(NET, "en0", "quick")).await,
            ServerMessage::ScanStarted(_)
        ));
        let e = err_of(
            r.dev
                .call(start_msg("192.168.77.9/32", "en0", "full"))
                .await,
        );
        assert_eq!(e.code, ErrorCode::Busy);
        assert_eq!(e.id, Some(7));
    }

    #[tokio::test]
    async fn public_target_is_invalid() {
        let r = rig(Inventory::empty(None), Ok(()), FakeEnv { hold: true }, None);
        let e = err_of(r.dev.call(start_msg("8.8.8.0/24", "en0", "quick")).await);
        assert_eq!(e.code, ErrorCode::InvalidRequest);
        assert!(e.message.contains("private"), "{}", e.message);
        let e = err_of(r.dev.call(start_msg(NET, "utun3", "quick")).await);
        assert_eq!(e.code, ErrorCode::InvalidRequest);
        let e = err_of(r.dev.call(start_msg("10.9.9.0/24", "en0", "quick")).await);
        assert_eq!(e.code, ErrorCode::InvalidRequest);
        assert!(e.message.contains("not connected"), "{}", e.message);
        let e = err_of(r.dev.call(start_msg("10.0.0.0/16", "en0", "quick")).await);
        assert_eq!(e.code, ErrorCode::InvalidRequest);
        assert!(e.message.contains("too large"), "{}", e.message);
        let e = err_of(r.dev.call(start_msg(NET, "en0", "full")).await);
        assert_eq!(e.code, ErrorCode::InvalidRequest);
        // Nothing started.
        let ServerMessage::NetworksSnapshot(s) = r.dev.call(get_networks()).await else {
            panic!()
        };
        assert!(s.active_scan.is_none());
    }

    #[tokio::test]
    async fn scans_off_refuse_but_inventory_reads() {
        let r = rig(
            Inventory::empty(None),
            Err("replay mode".into()),
            FakeEnv { hold: true },
            None,
        );
        assert!(!r.dev.enabled);
        let e = err_of(r.dev.call(start_msg(NET, "en0", "quick")).await);
        assert_eq!(e.code, ErrorCode::Unavailable);
        assert_eq!(e.message, "scanning is off");
        // Bad targets are still named as such.
        let e = err_of(r.dev.call(start_msg("8.8.8.0/24", "en0", "quick")).await);
        assert_eq!(e.code, ErrorCode::InvalidRequest);
        let e = err_of(
            r.dev
                .call(ClientMessage::CancelScan(p::CancelScan {
                    id: None,
                    scan_id: 1,
                }))
                .await,
        );
        assert_eq!(e.code, ErrorCode::Unavailable);
        assert!(matches!(
            r.dev.call(get_networks()).await,
            ServerMessage::NetworksSnapshot(_)
        ));
    }

    #[tokio::test]
    async fn unknown_network_and_device_are_not_found() {
        let r = rig(Inventory::empty(None), Ok(()), FakeEnv { hold: true }, None);
        let dref = p::DeviceRef {
            id: Some(1),
            network: key(),
            mac: "02:00:00:00:00:09".into(),
        };
        for m in [
            ClientMessage::GetDevice(dref.clone()),
            ClientMessage::ForgetDevice(dref),
            ClientMessage::GetDevices(p::GetDevices {
                id: Some(1),
                network: key(),
            }),
            ClientMessage::RenameNetwork(p::RenameNetwork {
                id: Some(1),
                network: key(),
                name: "Office".into(),
            }),
        ] {
            assert_eq!(err_of(r.dev.call(m).await).code, ErrorCode::NotFound);
        }
        // Cancelling when nothing runs is a no-op.
        assert_eq!(
            r.dev
                .call(ClientMessage::CancelScan(p::CancelScan {
                    id: Some(2),
                    scan_id: 99,
                }))
                .await,
            ServerMessage::Ok(p::Simple { id: Some(2) })
        );
    }

    async fn scan_telnet(r: &mut Rig) -> p::ScanFinished {
        let ServerMessage::ScanStarted(_) = r.dev.call(start_msg(NET, "en0", "quick")).await else {
            panic!("scan_started expected")
        };
        finished(&mut r.events).await
    }

    fn telnet_starter(with_risk: bool) -> Starter {
        scripted(
            vec![
                JobEvent::Discovered {
                    gateway_mac: Some(GW),
                },
                JobEvent::Host(telnet_host(with_risk)),
            ],
            false,
        )
    }

    #[tokio::test]
    async fn host_results_update_inventory_and_alerts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("inventory.json");
        let mut r = rig(
            Inventory::load(&path),
            Ok(()),
            FakeEnv { hold: false },
            Some(telnet_starter(true)),
        );
        let f = scan_telnet(&mut r).await;
        assert_eq!(f.network, key());
        assert_eq!(f.scan.status, "completed");
        let (raised, restored, removed) = drain_hub(&mut r.hub_rx);
        assert!(restored.is_empty() && removed.is_empty());
        let keys: Vec<_> = raised.iter().filter_map(|a| a.key.clone()).collect();
        assert_eq!(keys, vec![telnet_key()]);
        assert_eq!(raised[0].tool_id, "devices.scan");
        // Saved at the end of the scan, owner-only.
        let md = std::fs::metadata(&path).unwrap();
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(&md.permissions()) & 0o777,
            0o600
        );
        let ServerMessage::DevicesSnapshot(s) = r
            .dev
            .call(ClientMessage::GetDevices(p::GetDevices {
                id: None,
                network: key(),
            }))
            .await
        else {
            panic!()
        };
        assert_eq!(s.devices.len(), 1);
        assert_eq!(s.devices[0].open_ports, vec![23]);
        let ServerMessage::NetworksSnapshot(n) = r.dev.call(get_networks()).await else {
            panic!()
        };
        // The remembered network is the attached one: no second entry.
        assert_eq!(n.networks.len(), 1);
        assert_eq!(n.networks[0].key, key());
        assert!(n.networks[0].attached);
        assert_eq!(n.networks[0].open_risks, 1);
    }

    #[tokio::test]
    async fn resolved_risk_removes_its_alert() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("inventory.json");
        let mut r = rig(
            Inventory::load(&path),
            Ok(()),
            FakeEnv { hold: false },
            Some(telnet_starter(true)),
        );
        scan_telnet(&mut r).await;
        drop(r);
        // Restart on the saved inventory with telnet gone.
        let mut r = rig(
            Inventory::load(&path),
            Ok(()),
            FakeEnv { hold: false },
            Some(telnet_starter(false)),
        );
        scan_telnet(&mut r).await;
        let (_, restored, removed) = drain_hub(&mut r.hub_rx);
        assert_eq!(
            restored
                .iter()
                .filter_map(|a| a.key.clone())
                .collect::<Vec<_>>(),
            vec![telnet_key()],
            "open risk re-raised at start"
        );
        assert_eq!(removed, vec![telnet_key()]);
    }

    #[tokio::test]
    async fn ack_forwards_to_inventory() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("inventory.json");
        let mut r = rig(
            Inventory::load(&path),
            Ok(()),
            FakeEnv { hold: false },
            Some(telnet_starter(true)),
        );
        scan_telnet(&mut r).await;
        r.acks.send(vec![telnet_key()]).await.unwrap();
        let dref = p::DeviceRef {
            id: None,
            network: key(),
            mac: "02:00:00:00:00:05".into(),
        };
        let ServerMessage::Device(d) = r.dev.call(ClientMessage::GetDevice(dref)).await else {
            panic!("device expected")
        };
        assert_eq!(d.device.risks.len(), 1);
        assert_eq!(d.device.risks[0].state, "acknowledged");
        // Saved: a restart does not raise the acknowledged risk again.
        r.dev.shutdown().await;
        r.task.await.unwrap();
        let r2 = rig(
            Inventory::load(&path),
            Ok(()),
            FakeEnv { hold: false },
            None,
        );
        r2.dev.call(get_networks()).await; // the actor has started
        let mut hub_rx = r2.hub_rx;
        let (_, restored, _) = drain_hub(&mut hub_rx);
        assert!(restored.is_empty());
    }

    #[tokio::test]
    async fn rename_and_forget_persist() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("inventory.json");
        let mut r = rig(
            Inventory::load(&path),
            Ok(()),
            FakeEnv { hold: false },
            Some(telnet_starter(true)),
        );
        scan_telnet(&mut r).await;
        let ok = r
            .dev
            .call(ClientMessage::RenameNetwork(p::RenameNetwork {
                id: Some(4),
                network: key(),
                name: "Office".into(),
            }))
            .await;
        assert_eq!(ok, ServerMessage::Ok(p::Simple { id: Some(4) }));
        let ok = r
            .dev
            .call(ClientMessage::ForgetDevice(p::DeviceRef {
                id: Some(5),
                network: key(),
                mac: "02:00:00:00:00:05".into(),
            }))
            .await;
        assert_eq!(ok, ServerMessage::Ok(p::Simple { id: Some(5) }));
        let inv = Inventory::load(&path);
        let n = inv.networks();
        assert_eq!(n[0].name, "Office");
        assert_eq!(n[0].devices, 0);
    }

    #[tokio::test]
    async fn shutdown_mid_scan_records_cancelled() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("inventory.json");
        let r = rig(
            Inventory::load(&path),
            Ok(()),
            FakeEnv { hold: false },
            Some(scripted(
                vec![JobEvent::Discovered {
                    gateway_mac: Some(GW),
                }],
                true,
            )),
        );
        let ServerMessage::ScanStarted(s) = r.dev.call(start_msg(NET, "en0", "quick")).await else {
            panic!()
        };
        // Wait until the actor has seen Discovered (the network is known).
        timeout(Duration::from_secs(5), async {
            loop {
                let ServerMessage::NetworksSnapshot(n) = r.dev.call(get_networks()).await else {
                    panic!()
                };
                if n.networks.iter().any(|x| x.key == key()) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        r.dev.shutdown().await;
        r.task.await.unwrap();
        let inv = Inventory::load(&path);
        let scans = inv.scans(&key());
        assert_eq!(scans.len(), 1);
        assert_eq!(scans[0].scan_id, s.scan.scan_id);
        assert_eq!(scans[0].status, "cancelled");
    }

    #[tokio::test]
    async fn discovery_failure_reports_without_recording() {
        let r = rig(
            Inventory::empty(None),
            Ok(()),
            FakeEnv { hold: false },
            Some(Arc::new(|_j: ScanJob| {
                Box::pin(async {
                    JobOutcome {
                        status: JobStatus::Failed("network changed".into()),
                        gateway_mac: None,
                        hosts_up: 0,
                        open_ports: 0,
                    }
                })
            })),
        );
        let mut events = r.events;
        let ServerMessage::ScanStarted(s) = r.dev.call(start_msg(NET, "en0", "quick")).await else {
            panic!()
        };
        let f = finished(&mut events).await;
        assert_eq!(f.scan.scan_id, s.scan.scan_id);
        assert_eq!(f.scan.status, "failed");
        assert_eq!(f.scan.message.as_deref(), Some("network changed"));
        assert_eq!(f.network, format!("{NET}@en0"));
        // Nothing recorded: only the attached placeholder, with no history.
        let ServerMessage::NetworksSnapshot(n) = r.dev.call(get_networks()).await else {
            panic!()
        };
        assert_eq!(n.networks.len(), 1);
        assert_eq!(n.networks[0].key, format!("{NET}@en0"));
        assert!(n.networks[0].last_scan.is_none());
        assert_eq!(n.networks[0].devices, 0);
        assert!(n.active_scan.is_none());
        for k in [format!("{NET}@en0"), key()] {
            let m = r
                .dev
                .call(ClientMessage::GetDevices(p::GetDevices {
                    id: None,
                    network: k,
                }))
                .await;
            assert_eq!(err_of(m).code, ErrorCode::NotFound, "network recorded");
        }
    }

    #[tokio::test]
    async fn shutdown_without_changes_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("inventory.json");
        // No file and nothing changed: none is created.
        let r = rig(
            Inventory::load(&path),
            Err("replay mode".into()),
            FakeEnv { hold: false },
            None,
        );
        r.dev.call(get_networks()).await;
        r.dev.shutdown().await;
        r.task.await.unwrap();
        assert!(!path.exists(), "shutdown created an inventory file");

        // An existing file is left exactly as it was.
        let mut r = rig(
            Inventory::load(&path),
            Ok(()),
            FakeEnv { hold: false },
            Some(telnet_starter(true)),
        );
        scan_telnet(&mut r).await;
        r.dev.shutdown().await;
        r.task.await.unwrap();
        let before = std::fs::read(&path).unwrap();
        let mtime = std::fs::metadata(&path).unwrap().modified().unwrap();
        std::thread::sleep(Duration::from_millis(20));
        let r = rig(
            Inventory::load(&path),
            Err("replay mode".into()),
            FakeEnv { hold: false },
            None,
        );
        r.dev.call(get_networks()).await;
        r.dev.shutdown().await;
        r.task.await.unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_eq!(std::fs::metadata(&path).unwrap().modified().unwrap(), mtime);
    }

    #[tokio::test]
    async fn forget_removes_device_alerts() {
        let mut r = rig(
            Inventory::empty(None),
            Ok(()),
            FakeEnv { hold: false },
            Some(telnet_starter(true)),
        );
        scan_telnet(&mut r).await;
        drain_hub(&mut r.hub_rx);
        let ok = r
            .dev
            .call(ClientMessage::ForgetDevice(p::DeviceRef {
                id: Some(5),
                network: key(),
                mac: "02:00:00:00:00:05".into(),
            }))
            .await;
        assert_eq!(ok, ServerMessage::Ok(p::Simple { id: Some(5) }));
        let mut prefixes = Vec::new();
        while let Ok(req) = r.hub_rx.try_recv() {
            if let HubReq::RemoveAlertPrefix(pfx) = req {
                prefixes.push(pfx);
            }
        }
        let want = format!("device:{}:02:00:00:00:00:05:", key());
        assert_eq!(prefixes, vec![want.clone()]);
        assert!(telnet_key().starts_with(&want));
    }

    #[tokio::test]
    async fn different_network_stops_after_discovery() {
        let mut r = rig(
            Inventory::empty(None),
            Ok(()),
            FakeEnv { hold: false },
            Some(telnet_starter(true)),
        );
        // The client picked a remembered network with another gateway.
        let other = format!("{NET}@a4:91:b1:0c:22:99");
        let ServerMessage::ScanStarted(_) = r.dev.call(start_expecting(&other)).await else {
            panic!("scan_started expected")
        };
        let f = finished(&mut r.events).await;
        assert_eq!(f.scan.status, "failed");
        assert_eq!(f.scan.message.as_deref(), Some("different network"));
        // Nothing recorded: no history, no devices, no alerts.
        let (raised, _, _) = drain_hub(&mut r.hub_rx);
        assert!(raised.is_empty(), "{} alerts raised", raised.len());
        let ServerMessage::NetworksSnapshot(n) = r.dev.call(get_networks()).await else {
            panic!()
        };
        assert!(n.networks.iter().all(|x| x.key != key()), "{n:?}");
        assert!(n.networks.iter().all(|x| x.last_scan.is_none()), "{n:?}");
        let m = r
            .dev
            .call(ClientMessage::GetDevices(p::GetDevices {
                id: None,
                network: key(),
            }))
            .await;
        assert_eq!(err_of(m).code, ErrorCode::NotFound);

        // The same network as expected scans normally.
        let ServerMessage::ScanStarted(_) = r.dev.call(start_expecting(&key())).await else {
            panic!("scan_started expected")
        };
        let f = finished(&mut r.events).await;
        assert_eq!(f.scan.status, "completed");
        assert_eq!(f.network, key());
    }

    #[tokio::test]
    async fn real_job_stops_on_a_different_network_before_ports() {
        // The real job: FakeEnv has no gateway, so the network found is
        // `<cidr>@en0`, not the remembered `@<mac>` one the client chose.
        let mut r = rig(
            Inventory::empty(None),
            Ok(()),
            FakeEnv { hold: false },
            None,
        );
        let ServerMessage::ScanStarted(_) = r.dev.call(start_expecting(&key())).await else {
            panic!("scan_started expected")
        };
        let f = finished(&mut r.events).await;
        assert_eq!(f.scan.status, "failed");
        assert_eq!(f.scan.message.as_deref(), Some("different network"));
        let ServerMessage::NetworksSnapshot(n) = r.dev.call(get_networks()).await else {
            panic!()
        };
        assert!(n.networks.iter().all(|x| x.last_scan.is_none()), "{n:?}");
    }

    #[tokio::test]
    async fn networks_snapshot_is_pushed_after_discovery() {
        let mut r = rig(
            Inventory::empty(None),
            Ok(()),
            FakeEnv { hold: false },
            Some(scripted(
                vec![JobEvent::Discovered {
                    gateway_mac: Some(GW),
                }],
                true,
            )),
        );
        let ServerMessage::ScanStarted(s) = r.dev.call(start_msg(NET, "en0", "quick")).await else {
            panic!()
        };
        // A first scan: the app learns the `@mac` key while the scan still runs.
        let snap = timeout(Duration::from_secs(5), async {
            loop {
                let ev = r.events.recv().await.unwrap();
                if let Ok(ServerMessage::NetworksSnapshot(n)) = serde_json::from_slice(&ev.payload)
                {
                    return n;
                }
            }
        })
        .await
        .expect("networks_snapshot after discovery");
        assert!(snap.networks.iter().any(|n| n.key == key()), "{snap:?}");
        assert_eq!(snap.active_scan.map(|a| a.scan_id), Some(s.scan.scan_id));
    }

    #[tokio::test]
    async fn ninth_network_evicts_oldest_and_its_alerts() {
        let mut inv = Inventory::empty(None);
        let a = att();
        for i in 0..inventory::MAX_NETWORKS {
            let k = format!("192.168.{i}.0/24@en0");
            let t = 1_000 * i64::try_from(i).unwrap();
            inv.begin_scan(&k, &a, a.net, Profile::Quick, t).unwrap();
            inv.finish_scan(
                &k,
                &JobOutcome {
                    status: JobStatus::Completed,
                    gateway_mac: None,
                    hosts_up: 0,
                    open_ports: 0,
                },
                t + 1,
            );
        }
        let mut r = rig(
            inv,
            Ok(()),
            FakeEnv { hold: false },
            Some(telnet_starter(true)),
        );
        let f = scan_telnet(&mut r).await;
        assert_eq!(f.scan.status, "completed");
        let mut prefixes = Vec::new();
        while let Ok(req) = r.hub_rx.try_recv() {
            if let HubReq::RemoveAlertPrefix(pfx) = req {
                prefixes.push(pfx);
            }
        }
        assert_eq!(prefixes, vec!["device:192.168.0.0/24@en0:".to_string()]);
        let ServerMessage::NetworksSnapshot(n) = r.dev.call(get_networks()).await else {
            panic!()
        };
        assert!(n.networks.iter().any(|x| x.key == key()));
        assert!(n.networks.iter().all(|x| x.key != "192.168.0.0/24@en0"));
    }

    fn big_port(port: u16) -> p::PortDetail {
        p::PortDetail {
            port,
            service: "https".into(),
            version: None,
            banner: Some("b".repeat(1024)),
            http: None,
            tls: Some(p::PortTls {
                version: "TLS1.3".into(),
                cipher: "x".into(),
                subject: "s".into(),
                sans: (0..32)
                    .map(|i| format!("{i}-{}", "n".repeat(200)))
                    .collect(),
                issuer: "i".into(),
                not_before_ms: 0,
                not_after_ms: 0,
                self_signed: true,
                key: "RSA".into(),
                rsa_bits: Some(2048),
                sha256: "0".repeat(64),
            }),
            smb: None,
            rdp: None,
            redis: None,
        }
    }

    #[test]
    fn detail_fits_in_one_frame() {
        let reply = p::DeviceReply {
            id: Some(1),
            network: key(),
            device: p::DeviceDetail {
                summary: p::DeviceSummary {
                    mac: "02:00:00:00:00:05".into(),
                    ip: "192.168.77.5".into(),
                    name: None,
                    os_guess: None,
                    open_ports: (1..=256).collect(),
                    top_risk: None,
                    online: true,
                    first_seen_ms: 0,
                    last_seen_ms: 0,
                    is_self: false,
                    answers_all_ports: true,
                    vendor: None,
                    private_mac: true,
                },
                names: p::DeviceNames::default(),
                os_evidence: Vec::new(),
                ports: (1..=256).map(big_port).collect(),
                risks: Vec::new(),
                answers_all_ports: true,
                fingerprints: Vec::new(),
            },
        };
        assert!(encoded_len(&ServerMessage::Device(reply.clone())) > MAX_FRAME_LEN);
        let fitted = fit_detail(reply);
        assert!(encoded_len(&ServerMessage::Device(fitted.clone())) <= MAX_FRAME_LEN);
        assert_eq!(fitted.device.ports[0].port, 1, "lowest ports kept");
        // A small reply is untouched.
        let small = p::DeviceReply {
            device: p::DeviceDetail {
                ports: vec![big_port(443)],
                ..fitted.device.clone()
            },
            ..fitted
        };
        assert_eq!(fit_detail(small.clone()), small);
    }

    #[test]
    fn devices_snapshot_fits_in_one_frame() {
        let devices: Vec<p::DeviceSummary> = (0..4096u32)
            .map(|i| p::DeviceSummary {
                mac: format!("02:00:00:00:{:02x}:{:02x}", i >> 8, i & 0xff),
                ip: format!("10.0.{}.{}", i >> 8, i & 0xff),
                name: Some("n".repeat(16)),
                os_guess: Some("Linux".into()),
                open_ports: (1..=256).collect(),
                top_risk: Some(p::Severity::High),
                online: true,
                first_seen_ms: 1,
                last_seen_ms: 2,
                is_self: false,
                answers_all_ports: false,
                vendor: Some("v".repeat(64)),
                private_mac: false,
            })
            .collect();
        let snap = fit_snapshot(p::DevicesSnapshot {
            id: None,
            network: key(),
            devices,
        });
        assert!(encoded_len(&ServerMessage::DevicesSnapshot(snap.clone())) <= MAX_FRAME_LEN);
        assert_eq!(
            snap.devices.len(),
            4096,
            "short port lists and no makers make room for every device"
        );
        assert!(snap.devices.iter().all(|d| d.vendor.is_none()));
    }
}
