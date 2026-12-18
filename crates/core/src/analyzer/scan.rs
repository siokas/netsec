//! Network scan detection (`tool_id = "scan.detect"`).
//!
//! Counts, per source address and per time window, what a scanner touches:
//! distinct ports on one host (vertical port scan), distinct hosts (sweep),
//! distinct ARP targets (ARP sweep) and distinct ping targets (ping sweep).
//! Only probe-like packets count: TCP segments without ACK (SYN, FIN, NULL,
//! Xmas), the first packet of a remotely started UDP flow, ICMP echo
//! requests and ARP requests. Traffic this host starts never counts.
//!
//! Each window that crosses a threshold produces one finding keyed by
//! `scan:<kind>:<source>`, so a scan that lasts minutes is one alert whose
//! count and latest numbers are updated.
//!
//! From a Mac on a switched or Wi-Fi network this sees scans aimed at this
//! Mac, ARP sweeps and broadcast pings. Scans between other hosts are only
//! visible on a mirror port.

use super::{Analyzer, Ctx, Finding, Interests, Severity};
use crate::Timestamp;
use crate::flow::Flow;
use crate::parse::{L4, Net, ParsedPacket, TcpFlags};
use crate::source::PacketDir;
use lru::LruCache;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroUsize;

pub const TOOL_ID: &str = "scan.detect";

/// Cap on distinct values remembered per set; counts stop growing there.
const MAX_SET: usize = 4096;
/// How many sample ports/targets a finding carries.
const SAMPLE: usize = 24;

#[derive(Debug, Clone, PartialEq)]
pub struct ScanConfig {
    pub window_secs: u32,
    /// Distinct ports on one destination host.
    pub port_threshold: u32,
    /// Distinct destination hosts (TCP/UDP probes).
    pub host_threshold: u32,
    /// Distinct ARP target addresses.
    pub arp_threshold: u32,
    /// Distinct ICMP echo targets.
    pub ping_threshold: u32,
    /// Sources that are never reported (router, management hosts).
    pub allow: Vec<IpAddr>,
    /// Bound on sources tracked at once (least recently seen are dropped).
    pub max_sources: usize,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            window_secs: 10,
            port_threshold: 20,
            host_threshold: 20,
            arp_threshold: 30,
            ping_threshold: 10,
            allow: Vec::new(),
            max_sources: 4096,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanKind {
    PortScan,
    HostSweep,
    ArpSweep,
    PingSweep,
}

impl ScanKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PortScan => "port_scan",
            Self::HostSweep => "host_sweep",
            Self::ArpSweep => "arp_sweep",
            Self::PingSweep => "ping_sweep",
        }
    }
}

mod hint {
    pub const SYN: u8 = 1;
    pub const NULL: u8 = 2;
    pub const FIN: u8 = 4;
    pub const XMAS: u8 = 8;
    pub const UDP: u8 = 16;

    pub fn names(bits: u8) -> Vec<&'static str> {
        [
            (SYN, "syn"),
            (NULL, "null"),
            (FIN, "fin"),
            (XMAS, "xmas"),
            (UDP, "udp"),
        ]
        .iter()
        .filter(|(b, _)| bits & b != 0)
        .map(|(_, n)| *n)
        .collect()
    }
}

struct Source {
    window_start: Timestamp,
    /// (destination host, port) pairs, so a scan spread over hosts still
    /// counts per host.
    ports: HashSet<(IpAddr, u16)>,
    hosts: HashSet<IpAddr>,
    arp: HashSet<Ipv4Addr>,
    ping: HashSet<IpAddr>,
    hints: u8,
    mac: Option<[u8; 6]>,
}

impl Source {
    fn new(now: Timestamp) -> Self {
        Self {
            window_start: now,
            ports: HashSet::new(),
            hosts: HashSet::new(),
            arp: HashSet::new(),
            ping: HashSet::new(),
            hints: 0,
            mac: None,
        }
    }
}

pub struct ScanDetector {
    cfg: ScanConfig,
    allow: HashSet<IpAddr>,
    sources: LruCache<IpAddr, Source>,
}

fn insert_capped<T: std::hash::Hash + Eq>(set: &mut HashSet<T>, v: T) {
    if set.len() < MAX_SET {
        set.insert(v);
    }
}

fn is_broadcast_or_multicast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => v.is_multicast() || v.is_broadcast() || v.octets()[3] == 255,
        IpAddr::V6(v) => v.is_multicast(),
    }
}

fn mac_str(m: [u8; 6]) -> String {
    m.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

impl ScanDetector {
    pub fn new(cfg: ScanConfig) -> Self {
        let cap = NonZeroUsize::new(cfg.max_sources.max(16)).unwrap_or(NonZeroUsize::MIN);
        Self {
            allow: cfg.allow.iter().copied().collect(),
            sources: LruCache::new(cap),
            cfg,
        }
    }

    fn window_us(&self) -> i64 {
        i64::from(self.cfg.window_secs.max(1)) * 1_000_000
    }

    fn source(&mut self, ip: IpAddr, now: Timestamp) -> &mut Source {
        if !self.sources.contains(&ip) {
            self.sources.put(ip, Source::new(now));
        }
        self.sources.get_mut(&ip).expect("just inserted")
    }

    /// Reports a finished window and returns the findings it produced.
    fn evaluate(&self, src: IpAddr, s: &Source, now: Timestamp) -> Vec<Finding> {
        let c = &self.cfg;
        let mut out = Vec::new();
        let secs = c.window_secs;
        let mac = s.mac.map(mac_str);
        let by = match &mac {
            Some(m) => format!("{src} ({m})"),
            None => src.to_string(),
        };
        let mut push = |kind: ScanKind,
                        severity: Severity,
                        title: String,
                        detail: String,
                        count: usize,
                        sample: serde_json::Value| {
            out.push(Finding {
                tool_id: TOOL_ID,
                severity,
                title,
                detail,
                ts: now,
                flow_id: None,
                key: Some(format!("scan:{}:{src}", kind.as_str())),
                data: serde_json::json!({
                    "kind": kind.as_str(),
                    "source_ip": src.to_string(),
                    "source_mac": mac,
                    "count": count,
                    "window_secs": secs,
                    "probe_types": hint::names(s.hints),
                    "sample": sample,
                }),
            });
        };

        // Vertical: the most-probed single host.
        let mut per_host: std::collections::HashMap<IpAddr, Vec<u16>> = Default::default();
        for (h, p) in &s.ports {
            per_host.entry(*h).or_default().push(*p);
        }
        if let Some((host, mut ports)) = per_host.into_iter().max_by_key(|(_, v)| v.len())
            && ports.len() >= c.port_threshold as usize
        {
            ports.sort_unstable();
            let n = ports.len();
            ports.truncate(SAMPLE);
            let types = hint::names(s.hints).join("/");
            push(
                ScanKind::PortScan,
                if n >= 100 {
                    Severity::High
                } else {
                    Severity::Medium
                },
                format!("Port scan from {src}"),
                format!(
                    "{by} probed {n} ports on {host} in {secs} s ({}).",
                    if types.is_empty() { "tcp" } else { &types }
                ),
                n,
                serde_json::json!({ "target": host.to_string(), "ports": ports }),
            );
        }
        if s.hosts.len() >= c.host_threshold as usize {
            let n = s.hosts.len();
            let mut sample: Vec<String> = s.hosts.iter().map(IpAddr::to_string).collect();
            sample.sort();
            sample.truncate(SAMPLE);
            push(
                ScanKind::HostSweep,
                Severity::Medium,
                format!("Host sweep from {src}"),
                format!("{by} probed {n} hosts in {secs} s."),
                n,
                serde_json::json!({ "targets": sample }),
            );
        }
        if s.arp.len() >= c.arp_threshold as usize {
            let n = s.arp.len();
            let mut sample: Vec<Ipv4Addr> = s.arp.iter().copied().collect();
            sample.sort_unstable();
            sample.truncate(SAMPLE);
            push(
                ScanKind::ArpSweep,
                Severity::Medium,
                format!("ARP sweep from {src}"),
                format!("{by} asked for {n} different addresses on the local network in {secs} s."),
                n,
                serde_json::json!({ "targets": sample }),
            );
        }
        if s.ping.len() >= c.ping_threshold as usize {
            let n = s.ping.len();
            let mut sample: Vec<String> = s.ping.iter().map(IpAddr::to_string).collect();
            sample.sort();
            sample.truncate(SAMPLE);
            push(
                ScanKind::PingSweep,
                Severity::Low,
                format!("Ping sweep from {src}"),
                format!("{by} pinged {n} addresses in {secs} s."),
                n,
                serde_json::json!({ "targets": sample }),
            );
        }
        out
    }

    /// Closes windows that ended before `now`.
    fn roll(&mut self, now: Timestamp, findings: &mut Vec<Finding>) {
        let w = self.window_us();
        let expired: Vec<IpAddr> = self
            .sources
            .iter()
            .filter(|(_, s)| now.micros_since(s.window_start) >= w)
            .map(|(ip, _)| *ip)
            .collect();
        for ip in expired {
            if let Some(s) = self.sources.pop(&ip) {
                findings.extend(self.evaluate(ip, &s, now));
            }
        }
    }

    fn note(
        &mut self,
        ctx: &mut Ctx<'_>,
        src: IpAddr,
        mac: Option<[u8; 6]>,
        f: impl FnOnce(&mut Source),
    ) {
        if self.allow.contains(&src) || ctx.local_addrs.contains(&src) || src.is_unspecified() {
            return;
        }
        let now = ctx.now;
        let w = self.window_us();
        if let Some(s) = self.sources.peek(&src)
            && now.micros_since(s.window_start) >= w
        {
            let s = self.sources.pop(&src).expect("present");
            ctx.findings.extend(self.evaluate(src, &s, now));
        }
        let s = self.source(src, now);
        if mac.is_some() {
            s.mac = mac;
        }
        f(s);
    }
}

impl Analyzer for ScanDetector {
    fn id(&self) -> &'static str {
        TOOL_ID
    }

    fn interests(&self) -> Interests {
        // ALL_IP is needed for NULL scans (no flags, no payload).
        Interests::ALL_IP | Interests::ARP
    }

    fn on_packet(
        &mut self,
        ctx: &mut Ctx<'_>,
        pkt: &ParsedPacket<'_>,
        flow: Option<&mut Flow>,
        outbound: bool,
    ) {
        if pkt.dir == Some(PacketDir::Out) {
            return; // this host is the sender
        }
        match (pkt.net, pkt.l4) {
            (Net::Arp(a), _) => {
                if a.op != 1 || a.sender_ip == a.target_ip || a.sender_ip.is_unspecified() {
                    return; // replies, gratuitous ARP, DHCP probes
                }
                let target = a.target_ip;
                self.note(ctx, IpAddr::V4(a.sender_ip), Some(a.sender_mac), |s| {
                    insert_capped(&mut s.arp, target)
                });
            }
            (Net::Ip { src, dst, .. }, L4::Tcp { dport, flags, .. }) => {
                if flags.has(TcpFlags::ACK) || flags.has(TcpFlags::RST) {
                    return; // established traffic and resets are not probes
                }
                let h = if flags.0 == 0 {
                    hint::NULL
                } else if flags.has(TcpFlags::SYN) {
                    hint::SYN
                } else if flags.has(TcpFlags::FIN)
                    && flags.has(TcpFlags::PSH)
                    && flags.has(TcpFlags::URG)
                {
                    hint::XMAS
                } else if flags.has(TcpFlags::FIN) {
                    hint::FIN
                } else {
                    return;
                };
                self.note(ctx, src, pkt.src_mac, |s| {
                    s.hints |= h;
                    insert_capped(&mut s.ports, (dst, dport));
                    insert_capped(&mut s.hosts, dst);
                });
            }
            (Net::Ip { src, dst, .. }, L4::Udp { dport, .. }) => {
                // Only the first packet of a flow the remote side started.
                let Some(f) = flow else { return };
                if outbound || f.pkts_in + f.pkts_out != 1 || is_broadcast_or_multicast(dst) {
                    return;
                }
                self.note(ctx, src, pkt.src_mac, |s| {
                    s.hints |= hint::UDP;
                    insert_capped(&mut s.ports, (dst, dport));
                    insert_capped(&mut s.hosts, dst);
                });
            }
            (Net::Ip { src, dst, .. }, L4::Icmp { v6, ty, .. }) => {
                let echo = if v6 { ty == 128 } else { ty == 8 };
                if echo {
                    self.note(ctx, src, pkt.src_mac, |s| insert_capped(&mut s.ping, dst));
                }
            }
            _ => {}
        }
    }

    fn on_tick(&mut self, ctx: &mut Ctx<'_>) {
        self.roll(ctx.now, ctx.findings);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::names::NameCache;
    use crate::parse::ArpInfo;
    use crate::source::{IfaceId, LinkType, PacketMeta};

    fn meta(ts: i64) -> PacketMeta {
        PacketMeta {
            ts: Timestamp(ts),
            iface: IfaceId(0),
            caplen: 60,
            origlen: 60,
            link: LinkType::Ethernet,
        }
    }

    fn tcp<'a>(ts: i64, src: [u8; 4], dst: [u8; 4], dport: u16, flags: u8) -> ParsedPacket<'a> {
        ParsedPacket {
            meta: meta(ts),
            dir: None,
            proc: None,
            ifname: None,
            src_mac: Some([2, 0, 0, 0, 0, 9]),
            net_bytes: &[],
            net: Net::Ip {
                src: IpAddr::from(src),
                dst: IpAddr::from(dst),
                proto: 6,
                len: 40,
            },
            l4: L4::Tcp {
                sport: 40000,
                dport,
                flags: TcpFlags(flags),
                seq: 0,
                payload: &[],
            },
        }
    }

    struct Harness {
        names: NameCache,
        dns: Vec<super::super::DnsRecord>,
        findings: Vec<Finding>,
        observations: Vec<crate::analyzer::Observation>,
        local: HashSet<IpAddr>,
    }

    impl Harness {
        fn new() -> Self {
            Self {
                names: NameCache::new(16),
                dns: Vec::new(),
                findings: Vec::new(),
                observations: Vec::new(),
                local: [IpAddr::from([192, 168, 1, 20])].into_iter().collect(),
            }
        }
        fn feed(&mut self, d: &mut ScanDetector, p: &ParsedPacket<'_>) {
            let mut ctx = Ctx {
                now: p.meta.ts,
                names: &mut self.names,
                dns: &mut self.dns,
                findings: &mut self.findings,
                observations: &mut self.observations,
                local_addrs: &self.local,
            };
            d.on_packet(&mut ctx, p, None, false);
        }
        fn tick(&mut self, d: &mut ScanDetector, ts: i64) {
            let mut ctx = Ctx {
                now: Timestamp(ts),
                names: &mut self.names,
                dns: &mut self.dns,
                findings: &mut self.findings,
                observations: &mut self.observations,
                local_addrs: &self.local,
            };
            d.on_tick(&mut ctx);
        }
    }

    const ME: [u8; 4] = [192, 168, 1, 20];
    const SCANNER: [u8; 4] = [192, 168, 1, 66];

    #[test]
    fn syn_scan_of_this_host_is_reported_once_per_window() {
        let mut d = ScanDetector::new(ScanConfig::default());
        let mut h = Harness::new();
        for (i, port) in (1..=60u16).enumerate() {
            let p = tcp(
                1_000_000 + i as i64 * 1000,
                SCANNER,
                ME,
                port,
                TcpFlags::SYN,
            );
            h.feed(&mut d, &p);
            // Retransmitted probes do not add ports.
            h.feed(&mut d, &p);
        }
        h.tick(&mut d, 5_000_000);
        assert!(h.findings.is_empty(), "window still open");
        h.tick(&mut d, 12_000_000);
        assert_eq!(h.findings.len(), 1, "{:?}", h.findings);
        let ps = h
            .findings
            .iter()
            .find(|f| f.key.as_deref() == Some("scan:port_scan:192.168.1.66"))
            .unwrap();
        assert_eq!(ps.severity, Severity::Medium);
        assert_eq!(ps.data["count"], 60);
        assert_eq!(ps.data["probe_types"][0], "syn");
        assert_eq!(ps.data["sample"]["ports"].as_array().unwrap().len(), SAMPLE);
        assert_eq!(ps.data["source_mac"], "02:00:00:00:00:09");
        h.tick(&mut d, 30_000_000);
        assert_eq!(h.findings.len(), 1, "no repeat without new probes");
    }

    #[test]
    fn null_fin_xmas_probes_are_classified() {
        let mut d = ScanDetector::new(ScanConfig::default());
        let mut h = Harness::new();
        let fx = TcpFlags::FIN | TcpFlags::PSH | TcpFlags::URG;
        for port in 1..=30u16 {
            let flags = [0, TcpFlags::FIN, fx][usize::from(port % 3)];
            h.feed(
                &mut d,
                &tcp(1_000_000 + i64::from(port), SCANNER, ME, port, flags),
            );
        }
        h.tick(&mut d, 20_000_000);
        let ps = &h.findings[0];
        let types: Vec<&str> = ps.data["probe_types"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(types, ["null", "fin", "xmas"]);
    }

    #[test]
    fn normal_traffic_is_not_a_scan() {
        let mut d = ScanDetector::new(ScanConfig::default());
        let mut h = Harness::new();
        // A peer opening many connections to one service, plus established
        // traffic to many ports (ACK set), plus this host's own SYNs.
        for i in 0..200i64 {
            h.feed(&mut d, &tcp(1_000_000 + i, SCANNER, ME, 443, TcpFlags::SYN));
            h.feed(
                &mut d,
                &tcp(1_000_000 + i, SCANNER, ME, 1000 + i as u16, TcpFlags::ACK),
            );
            h.feed(
                &mut d,
                &tcp(1_000_000 + i, ME, SCANNER, 2000 + i as u16, TcpFlags::SYN),
            );
        }
        h.tick(&mut d, 20_000_000);
        assert!(h.findings.is_empty(), "{:?}", h.findings);
    }

    #[test]
    fn allowlisted_source_is_ignored() {
        let cfg = ScanConfig {
            allow: vec![IpAddr::from(SCANNER)],
            ..Default::default()
        };
        let mut d = ScanDetector::new(cfg);
        let mut h = Harness::new();
        for port in 1..=100u16 {
            h.feed(&mut d, &tcp(1_000_000, SCANNER, ME, port, TcpFlags::SYN));
        }
        h.tick(&mut d, 20_000_000);
        assert!(h.findings.is_empty());
    }

    #[test]
    fn arp_sweep() {
        let mut d = ScanDetector::new(ScanConfig::default());
        let mut h = Harness::new();
        for i in 1..=40u8 {
            let p = ParsedPacket {
                meta: meta(1_000_000 + i64::from(i)),
                dir: None,
                proc: None,
                ifname: None,
                src_mac: None,
                net_bytes: &[],
                net: Net::Arp(ArpInfo {
                    op: 1,
                    sender_mac: [2, 0, 0, 0, 0, 7],
                    sender_ip: Ipv4Addr::from(SCANNER),
                    target_ip: Ipv4Addr::new(192, 168, 1, i),
                }),
                l4: L4::None,
            };
            h.feed(&mut d, &p);
        }
        h.tick(&mut d, 20_000_000);
        assert_eq!(h.findings.len(), 1);
        assert_eq!(h.findings[0].data["kind"], "arp_sweep");
        assert_eq!(h.findings[0].data["count"], 40);
        assert_eq!(h.findings[0].data["source_mac"], "02:00:00:00:00:07");
    }

    #[test]
    fn source_table_is_bounded() {
        let cfg = ScanConfig {
            max_sources: 32,
            ..Default::default()
        };
        let mut d = ScanDetector::new(cfg);
        let mut h = Harness::new();
        for i in 0..10_000u32 {
            let src = (0x0a00_0000 + i).to_be_bytes();
            h.feed(&mut d, &tcp(1_000_000, src, ME, 22, TcpFlags::SYN));
        }
        assert_eq!(d.sources.len(), 32);
    }
}
