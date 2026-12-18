//! The analysis loop: packet pool → parser → flow table → analyzers → deltas.
//! Runs on one thread and owns all mutable state, so nothing here locks.

use crate::Timestamp;
use crate::analyzer::{
    Analyzer, Ctx, DnsAnalyzer, DnsRecord, Finding, Interests, Observation, ScanConfig,
    ScanDetector, TlsAnalyzer,
};
use crate::flow::{FlowTable, FlowTableConfig, FlowView};
use crate::names::NameCache;
use crate::parse::{L4, Net, TcpFlags, parse_packet};
use crate::pool::PacketReader;
use crate::source::PacketMeta;
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::atomic::Ordering;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PipelineCounters {
    pub pkts: u64,
    pub bytes: u64,
    pub parse_errors: u64,
    pub dropped_ring: u64,
    pub flows_evicted: u64,
    pub flows_rejected: u64,
}

/// Everything that changed since the previous [`Pipeline::take_delta`].
#[derive(Debug, Default)]
pub struct Delta {
    pub upserts: Vec<FlowView>,
    pub closed: Vec<u64>,
    pub dns: Vec<DnsRecord>,
    pub findings: Vec<Finding>,
    /// Passive fingerprint evidence (empty unless the fingerprint analyzer
    /// is registered).
    pub observations: Vec<Observation>,
    pub counters: PipelineCounters,
    pub flows_active: usize,
}

pub struct Pipeline {
    readers: Vec<PacketReader>,
    table: FlowTable,
    names: NameCache,
    analyzers: Vec<(Interests, Box<dyn Analyzer>)>,
    local_addrs: HashSet<IpAddr>,
    counters: PipelineCounters,
    dns: Vec<DnsRecord>,
    findings: Vec<Finding>,
    observations: Vec<Observation>,
    last_tick: Timestamp,
}

/// Bound on DNS events buffered between deltas.
const MAX_PENDING_DNS: usize = 10_000;

impl Pipeline {
    /// Creates a pipeline with the standard analyzers (TLS hello and JA4,
    /// DNS) plus the scan detector when `scan` is given. The passive
    /// fingerprint analyzer is added with [`Pipeline::register`].
    pub fn new(cfg: FlowTableConfig, scan: Option<ScanConfig>) -> Self {
        let mut p = Self::bare(cfg);
        p.register(Box::new(TlsAnalyzer));
        p.register(Box::new(DnsAnalyzer));
        if let Some(sc) = scan {
            p.register(Box::new(ScanDetector::new(sc)));
        }
        p
    }

    /// Creates a pipeline with no analyzers.
    pub fn bare(cfg: FlowTableConfig) -> Self {
        Self {
            readers: Vec::new(),
            table: FlowTable::new(cfg),
            names: NameCache::new(50_000),
            analyzers: Vec::new(),
            local_addrs: HashSet::new(),
            counters: PipelineCounters::default(),
            dns: Vec::new(),
            findings: Vec::new(),
            observations: Vec::new(),
            last_tick: Timestamp(0),
        }
    }

    pub fn register(&mut self, a: Box<dyn Analyzer>) {
        self.analyzers.push((a.interests(), a));
    }

    pub fn analyzer_ids(&self) -> Vec<&'static str> {
        self.analyzers.iter().map(|(_, a)| a.id()).collect()
    }

    pub fn add_reader(&mut self, r: PacketReader) {
        self.readers.push(r);
    }

    /// Addresses of this host, used to tell local from remote when the
    /// capture backend does not provide packet direction.
    pub fn set_local_addrs(&mut self, addrs: impl IntoIterator<Item = IpAddr>) {
        self.local_addrs = addrs.into_iter().collect();
    }

    /// Drains up to `budget` packets per reader. Returns packets processed.
    pub fn poll(&mut self, budget: usize) -> usize {
        let mut readers = std::mem::take(&mut self.readers);
        let mut n = 0;
        for r in &mut readers {
            n += r.drain(budget, |meta, data| self.process(meta, data));
        }
        self.readers = readers;
        n
    }

    /// True when every capture source has stopped and all packets are consumed.
    pub fn sources_finished(&self) -> bool {
        self.readers.iter().all(PacketReader::is_abandoned)
    }

    /// Processes one packet. Public so tests and replay tools can feed packets
    /// without a pool.
    pub fn process(&mut self, meta: &PacketMeta, data: &[u8]) {
        self.counters.pkts += 1;
        self.counters.bytes += u64::from(meta.origlen);
        let pkt = match parse_packet(meta, data) {
            Ok(p) => p,
            Err(_) => {
                self.counters.parse_errors += 1;
                return;
            }
        };
        let want = match pkt.l4 {
            _ if matches!(pkt.net, Net::Arp(_)) => Interests::ARP,
            _ if matches!(pkt.net, Net::Discovery(_)) => Interests::L2_DISCOVERY,
            L4::Tcp { flags, payload, .. } => {
                let mut w = Interests::ALL_IP;
                if !payload.is_empty() {
                    w |= Interests::TCP_PAYLOAD;
                }
                if flags.has(TcpFlags::SYN | TcpFlags::FIN | TcpFlags::RST) {
                    w |= Interests::TCP_CONTROL;
                }
                w
            }
            L4::Udp { .. } => Interests::ALL_IP | Interests::UDP,
            L4::Icmp { .. } => Interests::ALL_IP | Interests::ICMP,
            L4::None => Interests::ALL_IP,
        };
        let mut ctx = Ctx {
            now: meta.ts,
            names: &mut self.names,
            dns: &mut self.dns,
            findings: &mut self.findings,
            observations: &mut self.observations,
            local_addrs: &self.local_addrs,
        };
        let mut touched = self.table.update(&pkt, &self.local_addrs);
        for (interests, a) in &mut self.analyzers {
            if interests.intersects(want) {
                match touched.as_mut() {
                    Some(t) => a.on_packet(&mut ctx, &pkt, Some(t.flow), t.outbound),
                    None => a.on_packet(&mut ctx, &pkt, None, false),
                }
            }
        }
        if self.dns.len() > MAX_PENDING_DNS {
            self.dns.drain(..self.dns.len() - MAX_PENDING_DNS);
        }
    }

    /// Housekeeping; call about once per second with the current time.
    pub fn tick(&mut self, now: Timestamp) {
        if now.micros_since(self.last_tick) < 900_000 {
            return;
        }
        self.last_tick = now;
        self.table.expire(now);
        let mut ctx = Ctx {
            now,
            names: &mut self.names,
            dns: &mut self.dns,
            findings: &mut self.findings,
            observations: &mut self.observations,
            local_addrs: &self.local_addrs,
        };
        for (_, a) in &mut self.analyzers {
            a.on_tick(&mut ctx);
        }
    }

    fn fill_names(&mut self, views: &mut [FlowView], now: Timestamp) {
        for v in views {
            v.dns_name = self.names.get(&v.remote.0, now);
        }
    }

    pub fn take_delta(&mut self, now: Timestamp) -> Delta {
        let (mut upserts, closed) = self.table.take_delta();
        self.fill_names(&mut upserts, now);
        Delta {
            upserts,
            closed,
            dns: std::mem::take(&mut self.dns),
            findings: std::mem::take(&mut self.findings),
            observations: std::mem::take(&mut self.observations),
            counters: self.counters(),
            flows_active: self.table.len(),
        }
    }

    pub fn snapshot(&mut self, now: Timestamp) -> Vec<FlowView> {
        let mut v = self.table.snapshot();
        self.fill_names(&mut v, now);
        v
    }

    pub fn counters(&self) -> PipelineCounters {
        let dropped: u64 = self
            .readers
            .iter()
            .map(|r| r.stats().dropped_full.load(Ordering::Relaxed))
            .sum();
        PipelineCounters {
            dropped_ring: dropped,
            flows_evicted: self.table.evicted,
            flows_rejected: self.table.rejected_full,
            ..self.counters
        }
    }
}
