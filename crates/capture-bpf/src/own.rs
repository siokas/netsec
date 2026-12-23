//! Keeps other devices' traffic out of the live capture.
//!
//! Promiscuous mode belongs to the interface, not to one capture: while any program (the AI usage
//! sample among them) holds an interface promiscuous, every other BPF listener on it may receive
//! the foreign frames too, even one that opened it non-promiscuously (`man 4 bpf`). The live
//! sources therefore pass on only what a normal adapter would have delivered: frames from or to
//! the interface's own MAC address, and broadcast and multicast.

use crate::CaptureStats;
use netsec_core::parse::link::{dlt, parse_pktap};
use netsec_core::pool::PacketWriter;
use netsec_core::source::{LinkType, PacketMeta};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

pub type Mac = [u8; 6];

/// Reads the MAC address an interface has now. `None` when it has none or it cannot be read.
pub type MacLookup = Arc<dyn Fn(&str) -> Option<Mac> + Send + Sync>;

/// A MAC address is read again at most this often.
const REREAD: Duration = Duration::from_secs(1);
/// Interfaces remembered. More only appear when names keep changing.
const MAX_INTERFACES: usize = 1024;

struct Known {
    /// The latest address, then the one before it: frames sent just before a private Wi-Fi
    /// address changed are still this Mac's.
    macs: [Option<Mac>; 2],
    read_at: Instant,
}

/// Writes a live source's packets to the pool, without foreign Ethernet frames.
pub(crate) struct OwnFrames {
    lookup: MacLookup,
    stats: Arc<CaptureStats>,
    known: HashMap<Vec<u8>, Known>,
    reread: Duration,
}

impl OwnFrames {
    pub(crate) fn new(lookup: MacLookup, stats: Arc<CaptureStats>) -> Self {
        OwnFrames {
            lookup,
            stats,
            known: HashMap::new(),
            reread: REREAD,
        }
    }

    /// Passes one packet on, or counts it as foreign. `device` is the interface of an Ethernet
    /// capture; a pktap packet names its own.
    pub(crate) fn write(
        &mut self,
        out: &mut PacketWriter,
        meta: PacketMeta,
        device: &str,
        data: &[u8],
    ) {
        let own = match meta.link {
            LinkType::Ethernet => self.is_own(device.as_bytes(), data),
            LinkType::Pktap => match parse_pktap(data) {
                Some((h, frame)) if h.dlt == dlt::EN10MB => self.is_own(h.ifname_trimmed(), frame),
                // No Ethernet header inside, or nothing the parser can read either.
                _ => true,
            },
            // Loopback, tunnels: no addresses, and no other device's traffic.
            LinkType::Null | LinkType::Raw => true,
        };
        if own {
            out.write(meta, data);
        } else {
            self.stats.foreign_dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn is_own(&mut self, iface: &[u8], frame: &[u8]) -> bool {
        let Some((dst, src)) = frame.get(..12).map(|a| a.split_at(6)) else {
            return false;
        };
        // The group bit: broadcast and multicast.
        if dst[0] & 1 == 1 {
            return true;
        }
        let ours = |k: &Known| k.macs.iter().flatten().any(|m| m == dst || m == src);
        if let Some(k) = self.known.get(iface) {
            if ours(k) {
                return true;
            }
            if k.read_at.elapsed() < self.reread {
                return k.macs[0].is_none();
            }
        }
        // First frame of the interface, or its address may have changed.
        let k = self.read_mac(iface);
        // An interface whose address cannot be read is not filtered (and cannot be sampled).
        k.macs[0].is_none() || ours(k)
    }

    fn read_mac(&mut self, iface: &[u8]) -> &Known {
        let mac = (self.lookup)(&String::from_utf8_lossy(iface));
        if self.known.len() >= MAX_INTERFACES {
            self.known.clear();
        }
        let k = self.known.entry(iface.to_vec()).or_insert(Known {
            macs: [None; 2],
            read_at: Instant::now(),
        });
        k.read_at = Instant::now();
        // An address known once stays when it cannot be read now.
        if mac.is_some() && mac != k.macs[0] {
            k.macs = [mac, k.macs[0]];
        }
        k
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use etherparse::PacketBuilder;
    use netsec_core::Timestamp;
    use netsec_core::analyzer::{FingerprintAnalyzer, ScanConfig};
    use netsec_core::flow::FlowTableConfig;
    use netsec_core::pipeline::{Delta, Pipeline};
    use netsec_core::pool;
    use netsec_core::source::IfaceId;
    use std::sync::Mutex;

    const OWN: Mac = [2, 0, 0, 0, 0, 1];
    const NEW: Mac = [2, 0, 0, 0, 0, 2];
    const A: Mac = [2, 0, 0, 0, 0, 0xa];
    const B: Mac = [2, 0, 0, 0, 0, 0xb];
    const BROADCAST: Mac = [0xff; 6];
    const MULTICAST: Mac = [1, 0, 0x5e, 0, 0, 0xfb];

    fn syn(src: Mac, dst: Mac, port: u16) -> Vec<u8> {
        let mut f = Vec::new();
        PacketBuilder::ethernet2(src, dst)
            .ipv4([192, 168, 1, 30], [192, 168, 1, 31], 64)
            .tcp(40_000, port, 1, 1_024)
            .syn()
            .write(&mut f, &[])
            .unwrap();
        f
    }

    fn udp(src: Mac, dst: Mac, sport: u16, payload: &[u8]) -> Vec<u8> {
        let mut f = Vec::new();
        PacketBuilder::ethernet2(src, dst)
            .ipv4([192, 168, 1, 1], [192, 168, 1, 31], 64)
            .udp(sport, 40_000)
            .write(&mut f, payload)
            .unwrap();
        f
    }

    /// The answer `a.test A 93.184.215.14`.
    fn dns_answer() -> Vec<u8> {
        let mut m = vec![0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        let name = b"\x01a\x04test\x00";
        m.extend(name);
        m.extend([0, 1, 0, 1]);
        m.extend(name);
        m.extend([0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 215, 14]);
        m
    }

    /// Other devices' unicast traffic: a port scan, a DNS answer and an LLDP frame sent to one.
    fn foreign() -> Vec<Vec<u8>> {
        let mut v: Vec<_> = (1..=200).map(|port| syn(A, B, port)).collect();
        v.push(udp(A, B, 53, &dns_answer()));
        let mut lldp = [B, A].concat();
        lldp.extend([
            0x88, 0xcc, 2, 7, 4, 2, 0, 0, 0, 0, 0xa, 4, 2, 5, b'1', 6, 2, 0, 60, 0, 0,
        ]);
        v.push(lldp);
        v
    }

    fn pktap(ifname: &str, dlt: u32, frame: &[u8]) -> Vec<u8> {
        let mut h = vec![0u8; 156];
        h[..4].copy_from_slice(&156u32.to_le_bytes());
        h[8..12].copy_from_slice(&dlt.to_le_bytes());
        h[12..12 + ifname.len()].copy_from_slice(ifname.as_bytes());
        h.extend(frame);
        h
    }

    fn lookup(mac: Option<Mac>) -> MacLookup {
        Arc::new(move |name| {
            assert_eq!(name, "en7");
            mac
        })
    }

    struct Live {
        own: OwnFrames,
        stats: Arc<CaptureStats>,
        out: PacketWriter,
        pipeline: Pipeline,
    }

    impl Live {
        fn new(lookup: MacLookup) -> Self {
            let stats = Arc::<CaptureStats>::default();
            let (out, reader) = pool::channel(1_024, 2_048);
            let mut pipeline =
                Pipeline::new(FlowTableConfig::default(), Some(ScanConfig::default()));
            pipeline.register(Box::new(FingerprintAnalyzer::new()));
            pipeline.add_reader(reader);
            Live {
                own: OwnFrames::new(lookup, Arc::clone(&stats)),
                stats,
                out,
                pipeline,
            }
        }

        fn feed(&mut self, link: LinkType, data: &[u8]) {
            let meta = PacketMeta {
                ts: Timestamp::now(),
                iface: IfaceId(0),
                caplen: data.len() as u32,
                origlen: data.len() as u32,
                link,
            };
            self.own.write(&mut self.out, meta, "en7", data);
        }

        /// What the hub gets: flows, DNS events, findings (alerts) and fingerprints.
        fn delta(&mut self) -> Delta {
            self.pipeline.poll(usize::MAX);
            // Past the scan detector's window, so that a scan is reported.
            let now = Timestamp::now().plus_secs(11);
            self.pipeline.tick(now);
            self.pipeline.take_delta(now)
        }

        fn foreign_dropped(&self) -> u64 {
            self.stats.foreign_dropped.load(Ordering::Relaxed)
        }
    }

    #[test]
    fn foreign_unicast_never_reaches_the_pipeline() {
        for link in [LinkType::Ethernet, LinkType::Pktap] {
            let run = |mac| {
                let mut live = Live::new(lookup(mac));
                for f in foreign() {
                    match link {
                        LinkType::Pktap => live.feed(link, &pktap("en7", dlt::EN10MB, &f)),
                        _ => live.feed(link, &f),
                    }
                }
                (live.delta(), live.foreign_dropped())
            };
            let (d, dropped) = run(Some(OWN));
            assert_eq!(d.counters.pkts, 0, "{link:?}");
            assert!(d.upserts.is_empty() && d.dns.is_empty());
            assert!(d.findings.is_empty() && d.observations.is_empty());
            assert_eq!(dropped, foreign().len() as u64);

            // The same frames without the check (own address unknown, as before) are noticed.
            let (d, dropped) = run(None);
            assert!(!d.upserts.is_empty() && !d.dns.is_empty(), "{link:?}");
            assert!(!d.findings.is_empty() && !d.observations.is_empty());
            assert_eq!(dropped, 0);
        }
    }

    #[test]
    fn own_broadcast_and_multicast_frames_pass() {
        let frames = [
            syn(OWN, A, 1),
            syn(A, OWN, 2),
            syn(A, BROADCAST, 3),
            syn(A, MULTICAST, 4),
        ];
        let mut live = Live::new(lookup(Some(OWN)));
        for f in &frames {
            live.feed(LinkType::Ethernet, f);
            live.feed(LinkType::Pktap, &pktap("en7", dlt::EN10MB, f));
        }
        assert_eq!(live.delta().counters.pkts, 8);
        assert_eq!(live.foreign_dropped(), 0);
    }

    #[test]
    fn links_without_ethernet_headers_are_untouched() {
        // The lookup would panic for these: it only knows en7.
        let mut live = Live::new(lookup(Some(OWN)));
        let ip = syn(A, B, 1)[14..].to_vec();
        let null = [&[2, 0, 0, 0][..], &ip].concat();
        live.feed(LinkType::Raw, &ip);
        live.feed(LinkType::Null, &null);
        live.feed(LinkType::Pktap, &pktap("utun3", dlt::RAW, &ip));
        live.feed(LinkType::Pktap, &pktap("lo0", dlt::NULL, &null));
        let d = live.delta();
        assert_eq!((d.counters.pkts, d.counters.parse_errors), (4, 0));
        assert_eq!(live.foreign_dropped(), 0);
    }

    #[test]
    fn a_changed_address_is_noticed_at_once() {
        let mac = Arc::new(Mutex::new(Some(OWN)));
        let reads = Arc::new(Mutex::new(0));
        let (m, n) = (Arc::clone(&mac), Arc::clone(&reads));
        let mut live = Live::new(Arc::new(move |_| {
            *n.lock().unwrap() += 1;
            *m.lock().unwrap()
        }));
        live.own.reread = Duration::ZERO;
        live.feed(LinkType::Ethernet, &syn(OWN, A, 1));
        live.feed(LinkType::Ethernet, &syn(OWN, A, 2));
        assert_eq!(*reads.lock().unwrap(), 1, "own frames cost no lookup");
        *mac.lock().unwrap() = Some(NEW);
        live.feed(LinkType::Ethernet, &syn(NEW, A, 3));
        // Still queued from before the change.
        live.feed(LinkType::Ethernet, &syn(OWN, A, 4));
        *mac.lock().unwrap() = None;
        live.feed(LinkType::Ethernet, &syn(A, B, 5));
        live.feed(LinkType::Ethernet, &syn(NEW, A, 6));
        assert_eq!(live.delta().counters.pkts, 5);
        assert_eq!(live.foreign_dropped(), 1);
    }

    #[test]
    fn foreign_frames_do_not_cause_a_lookup_each() {
        let reads = Arc::new(Mutex::new(0));
        let n = Arc::clone(&reads);
        let mut live = Live::new(Arc::new(move |_| {
            *n.lock().unwrap() += 1;
            Some(OWN)
        }));
        live.own.reread = Duration::from_secs(3_600);
        for f in foreign() {
            live.feed(LinkType::Ethernet, &f);
        }
        assert_eq!(*reads.lock().unwrap(), 1);
    }
}
