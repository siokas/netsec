//! Capture threads, the analysis thread and the interface supervisor.
//!
//! Threads (all plain OS threads, none on tokio):
//! * one capture thread per [`PacketSource`] (one for pktap, one per
//!   interface in BPF mode, one for replay), each writing into its own pool;
//! * the analysis thread, which owns the [`Pipeline`] and sends a [`Delta`]
//!   to the hub every 250 ms, but only when the hub has room (otherwise
//!   changes keep accumulating in the flow table; nothing blocks);
//! * the supervisor, which refreshes local addresses and, in BPF mode,
//!   starts capture on interfaces that come up.

use crate::config::{CaptureMode, Config};
use netsec_capture_bpf::{BpfSource, CaptureStats, Mac, MacLookup, PktapSource, interfaces};
use netsec_core::Timestamp;
use netsec_core::flow::FlowTableConfig;
use netsec_core::pipeline::{Delta, Pipeline};
use netsec_core::pool::{self, PacketReader, PacketWriter};
use netsec_core::source::{IfaceNames, PacketMeta, PacketSource, SourceError};
use netsec_proto::v1 as proto;
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const SLOT_SIZE: usize = netsec_capture_bpf::DEFAULT_SNAPLEN as usize + 256;
const DELTA_INTERVAL: Duration = Duration::from_millis(250);
const SUPERVISE_INTERVAL: Duration = Duration::from_secs(5);

enum Control {
    AddReader(PacketReader),
    LocalAddrs(Vec<IpAddr>),
}

/// Capture state the hub reports in `status` messages.
#[derive(Default)]
pub struct CaptureRegistry {
    pub sources: Mutex<Vec<(String, Arc<CaptureStats>)>>,
    pub interfaces: Mutex<Vec<proto::InterfaceInfo>>,
}

impl CaptureRegistry {
    pub fn kernel_dropped(&self) -> u64 {
        self.sources
            .lock()
            .map(|s| {
                s.iter()
                    .map(|(_, st)| st.kernel_dropped.load(Ordering::Relaxed))
                    .sum()
            })
            .unwrap_or(0)
    }
}

pub struct Engine {
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
    pub mode: proto::CaptureMode,
    pub names: Arc<IfaceNames>,
    pub registry: Arc<CaptureRegistry>,
}

pub struct ReplayOptions {
    pub path: PathBuf,
    pub repeat: bool,
}

/// The MAC address of one of this Mac's interfaces.
pub fn own_mac(interface: &str) -> Option<Mac> {
    netsec_scan::iface_mac(interface).filter(|m| *m != [0; 6])
}

fn own_mac_lookup() -> MacLookup {
    Arc::new(own_mac)
}

fn spawn_source(
    mut src: Box<dyn PacketSource>,
    mut writer: PacketWriter,
    stop: Arc<AtomicBool>,
) -> std::io::Result<JoinHandle<()>> {
    let name = format!("capture-{}", src.name());
    std::thread::Builder::new().name(name).spawn(move || {
        if let Err(e) = src.run(&mut writer, &stop) {
            tracing::error!(source = src.name(), error = %e, "capture source failed");
        }
    })
}

impl Engine {
    pub fn start(
        cfg: &Config,
        delta_tx: tokio::sync::mpsc::Sender<Delta>,
        replay: Option<ReplayOptions>,
    ) -> anyhow::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let names = Arc::new(IfaceNames::default());
        let registry = Arc::new(CaptureRegistry::default());
        let (ctl_tx, ctl_rx) = mpsc::channel::<Control>();
        let mut threads = Vec::new();
        let slots = cfg.capture.pool_slots;

        // Decide the capture mode.
        let mode = if replay.is_some() {
            proto::CaptureMode::Replay
        } else {
            match cfg.capture.mode {
                CaptureMode::Bpf => proto::CaptureMode::Bpf,
                CaptureMode::Pktap => proto::CaptureMode::Pktap,
                CaptureMode::Auto => match PktapSource::new(names.clone(), own_mac_lookup()).open()
                {
                    Ok(_) => proto::CaptureMode::Pktap,
                    Err(e) => {
                        tracing::warn!(error = %e, "pktap unavailable, falling back to per-interface BPF");
                        proto::CaptureMode::Bpf
                    }
                },
            }
        };
        tracing::info!(?mode, "capture mode selected");

        match (&mode, replay) {
            (proto::CaptureMode::Replay, Some(r)) => {
                let (w, rd) = pool::channel(slots, SLOT_SIZE);
                ctl_tx.send(Control::AddReader(rd)).ok();
                let src = ReplaySource {
                    path: r.path,
                    repeat: r.repeat,
                    names: names.clone(),
                };
                threads.push(spawn_source(Box::new(src), w, stop.clone())?);
            }
            (proto::CaptureMode::Pktap, _) => {
                let src = PktapSource::new(names.clone(), own_mac_lookup());
                registry
                    .sources
                    .lock()
                    .map_err(|_| anyhow::anyhow!("poisoned"))?
                    .push(("pktap".into(), src.stats()));
                let (w, rd) = pool::channel(slots, SLOT_SIZE);
                ctl_tx.send(Control::AddReader(rd)).ok();
                threads.push(spawn_source(Box::new(src), w, stop.clone())?);
            }
            _ => {} // BPF sources are started by the supervisor.
        }

        // Analysis thread.
        let flow_cfg = FlowTableConfig {
            max_flows: cfg.flows.max_flows,
            tcp_idle_secs: cfg.flows.tcp_idle_secs,
            udp_idle_secs: cfg.flows.udp_idle_secs,
            other_idle_secs: cfg.flows.other_idle_secs,
            ..Default::default()
        };
        let scan = cfg.scan.to_core();
        let mut pipeline = Pipeline::new(flow_cfg, scan);
        if cfg.fingerprint.enabled {
            pipeline.register(Box::new(netsec_core::analyzer::FingerprintAnalyzer::new()));
        }
        {
            let stop = stop.clone();
            threads.push(
                std::thread::Builder::new()
                    .name("analysis".into())
                    .spawn(move || analysis_loop(pipeline, ctl_rx, delta_tx, stop))?,
            );
        }

        // Supervisor thread.
        {
            let stop = stop.clone();
            let names = names.clone();
            let registry = registry.clone();
            let bpf = mode == proto::CaptureMode::Bpf;
            let exclude = cfg.capture.exclude.clone();
            threads.push(
                std::thread::Builder::new()
                    .name("supervisor".into())
                    .spawn(move || supervise(bpf, exclude, slots, names, registry, ctl_tx, stop))?,
            );
        }

        Ok(Self {
            stop,
            threads,
            mode,
            names,
            registry,
        })
    }

    /// Stops all threads and waits for them (capture reads time out every 100 ms).
    pub fn shutdown(self) {
        self.stop.store(true, Ordering::Relaxed);
        for t in self.threads {
            let _ = t.join();
        }
    }
}

fn analysis_loop(
    mut p: Pipeline,
    ctl: Receiver<Control>,
    tx: tokio::sync::mpsc::Sender<Delta>,
    stop: Arc<AtomicBool>,
) {
    let mut last_delta = Instant::now();
    while !stop.load(Ordering::Relaxed) {
        while let Ok(c) = ctl.try_recv() {
            match c {
                Control::AddReader(r) => p.add_reader(r),
                Control::LocalAddrs(a) => p.set_local_addrs(a),
            }
        }
        let n = p.poll(4096);
        let now = Timestamp::now();
        p.tick(now);
        if last_delta.elapsed() >= DELTA_INTERVAL && tx.capacity() > 0 {
            last_delta = Instant::now();
            if tx.try_send(p.take_delta(now)).is_err() && tx.is_closed() {
                break;
            }
        }
        if n == 0 {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    tracing::info!("analysis thread stopped");
}

fn supervise(
    bpf: bool,
    exclude: Vec<String>,
    slots: usize,
    names: Arc<IfaceNames>,
    registry: Arc<CaptureRegistry>,
    ctl: Sender<Control>,
    stop: Arc<AtomicBool>,
) {
    let mut running: HashMap<String, JoinHandle<()>> = HashMap::new();
    let mut last = None::<Instant>;
    while !stop.load(Ordering::Relaxed) {
        if last.is_none_or(|t| t.elapsed() >= SUPERVISE_INTERVAL) {
            last = Some(Instant::now());
            match interfaces() {
                Ok(ifs) => {
                    let addrs: Vec<IpAddr> =
                        ifs.iter().flat_map(|i| i.addrs.iter().copied()).collect();
                    let _ = ctl.send(Control::LocalAddrs(addrs));
                    if let Ok(mut r) = registry.interfaces.lock() {
                        *r = ifs
                            .iter()
                            .map(|i| proto::InterfaceInfo {
                                name: i.name.clone(),
                                up: i.up,
                                gateway: if i.up {
                                    netsec_scan::route::default_gateway(&i.name)
                                        .map(|g| g.to_string())
                                } else {
                                    None
                                },
                            })
                            .collect();
                    }
                    if bpf {
                        running.retain(|_, h| !h.is_finished());
                        for i in ifs.iter().filter(|i| {
                            i.up && !exclude.iter().any(|x| i.name.starts_with(x.as_str()))
                        }) {
                            if running.contains_key(&i.name) {
                                continue;
                            }
                            let src = BpfSource::new(&i.name, &names, own_mac_lookup());
                            if let Ok(mut s) = registry.sources.lock() {
                                s.retain(|(n, _)| n != &i.name);
                                s.push((i.name.clone(), src.stats()));
                            }
                            let (w, rd) = pool::channel(slots, SLOT_SIZE);
                            let _ = ctl.send(Control::AddReader(rd));
                            match spawn_source(Box::new(src), w, stop.clone()) {
                                Ok(h) => {
                                    running.insert(i.name.clone(), h);
                                }
                                Err(e) => {
                                    tracing::error!(iface = %i.name, error = %e, "cannot start capture thread")
                                }
                            }
                        }
                    }
                }
                Err(e) => tracing::warn!(error = %e, "interface listing failed"),
            }
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    for (_, h) in running {
        let _ = h.join();
    }
}

/// Plays a pcap file as if it were live traffic: timestamps are shifted to
/// "now" and the pool is never overrun (replay waits instead of dropping).
/// Lets the daemon and app be exercised without root.
struct ReplaySource {
    path: PathBuf,
    repeat: bool,
    names: Arc<IfaceNames>,
}

impl PacketSource for ReplaySource {
    fn name(&self) -> &str {
        "replay"
    }

    fn run(&mut self, out: &mut PacketWriter, stop: &AtomicBool) -> Result<(), SourceError> {
        let iface = self.names.intern("replay");
        loop {
            let mut cap = pcap::Capture::from_file(&self.path)
                .map_err(|e| SourceError::Backend(e.to_string()))?;
            let dlt = cap.get_datalink().0;
            let link = netsec_capture_bpf::link_type(dlt)
                .ok_or_else(|| SourceError::Backend(format!("unsupported link type {dlt}")))?;
            let start_wall = Timestamp::now();
            let mut first: Option<Timestamp> = None;
            while let Ok(p) = cap.next_packet() {
                if stop.load(Ordering::Relaxed) {
                    return Ok(());
                }
                let ts =
                    Timestamp::from_secs_micros(p.header.ts.tv_sec, i64::from(p.header.ts.tv_usec));
                let base = *first.get_or_insert(ts);
                // Real-time pacing keeps flow durations meaningful.
                let due = start_wall.0 + ts.micros_since(base);
                let wait = due - Timestamp::now().0;
                if wait > 0 {
                    std::thread::sleep(Duration::from_micros(wait.min(1_000_000) as u64));
                }
                while !out.has_space() {
                    if stop.load(Ordering::Relaxed) {
                        return Ok(());
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
                let meta = PacketMeta {
                    ts: Timestamp(due),
                    iface,
                    caplen: p.header.caplen,
                    origlen: p.header.len,
                    link,
                };
                out.write(meta, p.data);
            }
            if !self.repeat || stop.load(Ordering::Relaxed) {
                return Ok(());
            }
        }
    }
}
