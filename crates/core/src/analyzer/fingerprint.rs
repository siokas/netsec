//! Passive device fingerprinting: turns what other devices on the link send
//! on their own into [`Observation`]s keyed by MAC address. Nothing is sent.
//!
//! Sources: TCP SYN and SYN+ACK (p0f-style signature), DHCP client messages,
//! LLDP and CDP frames, SSDP announcements and searches. The readers are in
//! the `netsec-fingerprint` crate; this analyzer decides which packets may
//! be attributed to which MAC address.

use super::{Analyzer, Ctx, Interests, Observation, Slot};
use crate::Timestamp;
use crate::flow::Flow;
use crate::parse::{DiscoveryProto, L4, Net, ParsedPacket, TcpFlags};
use crate::source::PacketDir;
use ahash::AHashMap;
use netsec_fingerprint::{cdp, dhcp, lldp, ssdp, tcp};
use std::hash::{BuildHasher, Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr};

/// IPv4-to-MAC bindings learned from ARP.
const MAX_BINDINGS: usize = 8192;
/// (MAC, slot) pairs remembered to suppress repeats.
const MAX_SEEN: usize = 16_384;
/// Observations waiting for the next delta.
pub const MAX_PENDING: usize = 4096;
/// The same value for a MAC and slot is reported again after this long, so
/// its "last heard" time stays roughly current.
const REPEAT_MICROS: i64 = 600 * 1_000_000;

const DHCP_CLIENT: u16 = 68;
const DHCP_SERVER: u16 = 67;
const SSDP: u16 = 1900;

pub struct FingerprintAnalyzer {
    /// Who answers for an address, according to ARP. A TCP or SSDP packet
    /// is attributed to its frame's source MAC only when ARP names that MAC
    /// for the packet's source address. A packet the router forwarded has
    /// the router's MAC and a foreign address, so it is never attributed.
    bindings: AHashMap<Ipv4Addr, [u8; 6]>,
    /// Hash of the last value reported per MAC and slot, and when.
    seen: AHashMap<([u8; 6], Slot), (u64, Timestamp)>,
    hasher: ahash::RandomState,
}

impl Default for FingerprintAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

fn unicast(mac: [u8; 6]) -> bool {
    mac != [0; 6] && mac[0] & 0x01 == 0
}

impl FingerprintAnalyzer {
    pub fn new() -> Self {
        Self {
            bindings: AHashMap::new(),
            seen: AHashMap::new(),
            hasher: ahash::RandomState::new(),
        }
    }

    /// The frame's source MAC when ARP says it owns `src`.
    fn bound_mac(&self, pkt: &ParsedPacket<'_>, src: Ipv4Addr) -> Option<[u8; 6]> {
        let mac = pkt.src_mac?;
        (self.bindings.get(&src) == Some(&mac)).then_some(mac)
    }

    fn emit(&mut self, ctx: &mut Ctx<'_>, obs: Observation) {
        let mut h = self.hasher.build_hasher();
        obs.text.hash(&mut h);
        obs.guess.hash(&mut h);
        let digest = h.finish();
        let key = (obs.mac, obs.slot);
        if let Some((d, at)) = self.seen.get(&key)
            && *d == digest
            && ctx.now.micros_since(*at) < REPEAT_MICROS
        {
            return;
        }
        if ctx.observations.len() >= MAX_PENDING {
            return; // not remembered, so it is reported when there is room
        }
        // A flood of made-up addresses must not grow the table: start over.
        if self.seen.len() >= MAX_SEEN && !self.seen.contains_key(&key) {
            self.seen.clear();
        }
        self.seen.insert(key, (digest, ctx.now));
        ctx.observations.push(obs);
    }
}

impl Analyzer for FingerprintAnalyzer {
    fn id(&self) -> &'static str {
        "fingerprint.passive"
    }

    fn interests(&self) -> Interests {
        Interests::ARP | Interests::TCP_CONTROL | Interests::UDP | Interests::L2_DISCOVERY
    }

    fn on_packet(
        &mut self,
        ctx: &mut Ctx<'_>,
        pkt: &ParsedPacket<'_>,
        _flow: Option<&mut Flow>,
        _outbound: bool,
    ) {
        if pkt.dir == Some(PacketDir::Out) {
            return; // this Mac is the sender
        }
        let obs = match (pkt.net, pkt.l4) {
            (Net::Arp(a), _) => {
                // The sender speaks for itself: the frame must come from it.
                if !a.sender_ip.is_unspecified()
                    && unicast(a.sender_mac)
                    && pkt.src_mac.is_none_or(|m| m == a.sender_mac)
                {
                    if self.bindings.len() >= MAX_BINDINGS
                        && !self.bindings.contains_key(&a.sender_ip)
                    {
                        self.bindings.clear();
                    }
                    self.bindings.insert(a.sender_ip, a.sender_mac);
                }
                None
            }
            (Net::Discovery(proto), _) => {
                pkt.src_mac
                    .filter(|m| unicast(*m))
                    .and_then(|mac| match proto {
                        DiscoveryProto::Lldp => lldp::observe(mac, pkt.net_bytes),
                        DiscoveryProto::Cdp => cdp::observe(mac, pkt.net_bytes),
                    })
            }
            (
                Net::Ip {
                    src: IpAddr::V4(src),
                    ..
                },
                l4,
            ) => {
                if ctx.local_addrs.contains(&IpAddr::V4(src)) {
                    return; // this Mac is the sender (capture without direction)
                }
                match l4 {
                    L4::Tcp { flags, .. }
                        if flags.has(TcpFlags::SYN) && !flags.has(TcpFlags::RST) =>
                    {
                        self.bound_mac(pkt, src)
                            .and_then(|mac| tcp::observe(mac, pkt.net_bytes))
                    }
                    L4::Udp {
                        sport: DHCP_CLIENT,
                        dport: DHCP_SERVER,
                        payload,
                    } => dhcp::observe(payload).filter(|o| pkt.src_mac == Some(o.mac)),
                    L4::Udp {
                        sport,
                        dport,
                        payload,
                    } if sport == SSDP || dport == SSDP => self
                        .bound_mac(pkt, src)
                        .and_then(|mac| ssdp::observe(mac, payload)),
                    _ => None,
                }
            }
            _ => None,
        };
        if let Some(obs) = obs {
            self.emit(ctx, obs);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flow::FlowTableConfig;
    use crate::pipeline::Pipeline;
    use crate::source::{IfaceId, LinkType, PacketMeta};
    use etherparse::PacketBuilder;

    const ME: [u8; 4] = [192, 168, 1, 10];
    const ME_MAC: [u8; 6] = [0x3c, 0x22, 0xfb, 0, 0, 1];
    const NAS: [u8; 4] = [192, 168, 1, 20];
    const NAS_MAC: [u8; 6] = [0x00, 0x11, 0x32, 0, 0, 2];
    const ROUTER: [u8; 4] = [192, 168, 1, 1];
    const ROUTER_MAC: [u8; 6] = [0x00, 0x1b, 0x54, 0, 0, 3];
    const BROADCAST: [u8; 6] = [0xff; 6];

    fn pipeline() -> Pipeline {
        let mut p = Pipeline::bare(FlowTableConfig::default());
        p.register(Box::new(FingerprintAnalyzer::new()));
        p.set_local_addrs([IpAddr::from(ME)]);
        p
    }

    fn feed(p: &mut Pipeline, ts_secs: i64, frame: &[u8]) {
        let meta = PacketMeta {
            ts: Timestamp::from_secs_micros(ts_secs, 0),
            iface: IfaceId(0),
            caplen: frame.len() as u32,
            origlen: frame.len() as u32,
            link: LinkType::Ethernet,
        };
        p.process(&meta, frame);
    }

    fn take(p: &mut Pipeline) -> Vec<Observation> {
        p.take_delta(Timestamp(0)).observations
    }

    fn arp(mac: [u8; 6], ip: [u8; 4]) -> Vec<u8> {
        let mut f = BROADCAST.to_vec();
        f.extend_from_slice(&mac);
        f.extend_from_slice(&[0x08, 0x06, 0, 1, 0x08, 0, 6, 4, 0, 2]);
        f.extend_from_slice(&mac);
        f.extend_from_slice(&ip);
        f.extend_from_slice(&[0; 6]);
        f.extend_from_slice(&ME);
        f
    }

    /// A Linux-style SYN+ACK from `src_ip`, in a frame from `src_mac`.
    fn synack(src_mac: [u8; 6], src_ip: [u8; 4], dst_ip: [u8; 4]) -> Vec<u8> {
        use etherparse::TcpOptionElement::*;
        let b = PacketBuilder::ethernet2(src_mac, ME_MAC)
            .ipv4(src_ip, dst_ip, 64)
            .tcp(22, 50000, 1, 65160)
            .syn()
            .ack(2)
            .options(&[
                MaximumSegmentSize(1460),
                SelectiveAcknowledgementPermitted,
                Timestamp(7, 9),
                Noop,
                WindowScale(7),
            ])
            .unwrap();
        let mut buf = Vec::new();
        b.write(&mut buf, &[]).unwrap();
        buf
    }

    fn udp(
        src_mac: [u8; 6],
        src: [u8; 4],
        dst: [u8; 4],
        sport: u16,
        dport: u16,
        body: &[u8],
    ) -> Vec<u8> {
        let b = PacketBuilder::ethernet2(src_mac, BROADCAST)
            .ipv4(src, dst, 64)
            .udp(sport, dport);
        let mut buf = Vec::new();
        b.write(&mut buf, body).unwrap();
        buf
    }

    fn dhcp_request(chaddr: [u8; 6]) -> Vec<u8> {
        let mut m = vec![0u8; 240];
        m[0] = 1;
        m[1] = 1;
        m[2] = 6;
        m[28..34].copy_from_slice(&chaddr);
        m[236..240].copy_from_slice(&[0x63, 0x82, 0x53, 0x63]);
        m.extend_from_slice(&[53, 1, 3, 60, 8]);
        m.extend_from_slice(b"MSFT 5.0");
        m.extend_from_slice(&[12, 4]);
        m.extend_from_slice(b"pc-7");
        m.push(255);
        m
    }

    const NOTIFY: &[u8] =
        b"NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nSERVER: Linux/4.4 UPnP/1.0 X/1\r\n\r\n";

    #[test]
    fn arp_bound_synack_is_observed() {
        let mut p = pipeline();
        // Before ARP names the sender, nothing is attributed.
        feed(&mut p, 1, &synack(NAS_MAC, NAS, ME));
        assert!(take(&mut p).is_empty());
        feed(&mut p, 2, &arp(NAS_MAC, NAS));
        feed(&mut p, 3, &synack(NAS_MAC, NAS, ME));
        let obs = take(&mut p);
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].mac, NAS_MAC);
        assert_eq!(obs[0].slot, Slot::TcpSynAck);
        assert_eq!(
            obs[0].text,
            "SYN+ACK 4:64:0:1460:65160,7:mss,sok,ts,nop,ws:df:0"
        );
        assert_eq!(
            obs[0].guess.as_deref(),
            Some("Linux 3.x or newer, or Android")
        );
    }

    #[test]
    fn forwarded_tcp_is_not_attributed() {
        let mut p = pipeline();
        feed(&mut p, 1, &arp(ROUTER_MAC, ROUTER));
        // A server on the internet answers through the router: the frame
        // carries the router's MAC and the server's address.
        feed(&mut p, 2, &synack(ROUTER_MAC, [93, 184, 216, 34], ME));
        assert!(take(&mut p).is_empty());
        // Another host using an address ARP gave to someone else.
        feed(&mut p, 3, &synack(NAS_MAC, ROUTER, ME));
        assert!(take(&mut p).is_empty());
        // The router's own stack is attributed to the router.
        feed(&mut p, 4, &synack(ROUTER_MAC, ROUTER, ME));
        assert_eq!(take(&mut p).len(), 1);
    }

    #[test]
    fn own_packets_are_skipped() {
        let mut p = pipeline();
        feed(&mut p, 1, &arp(ME_MAC, ME));
        feed(&mut p, 2, &synack(ME_MAC, ME, NAS));
        feed(
            &mut p,
            3,
            &udp(ME_MAC, ME, [239, 255, 255, 250], 50000, 1900, NOTIFY),
        );
        assert!(take(&mut p).is_empty());
    }

    #[test]
    fn repeat_is_suppressed_for_ten_minutes() {
        let mut p = pipeline();
        feed(&mut p, 1, &arp(NAS_MAC, NAS));
        feed(&mut p, 2, &synack(NAS_MAC, NAS, ME));
        feed(&mut p, 3, &synack(NAS_MAC, NAS, ME));
        feed(&mut p, 500, &synack(NAS_MAC, NAS, ME));
        assert_eq!(take(&mut p).len(), 1);
        feed(&mut p, 601, &synack(NAS_MAC, NAS, ME));
        assert!(take(&mut p).is_empty());
        feed(&mut p, 603, &synack(NAS_MAC, NAS, ME));
        assert_eq!(take(&mut p).len(), 1);
    }

    #[test]
    fn dhcp_needs_matching_source_mac() {
        let mut p = pipeline();
        let msg = dhcp_request(NAS_MAC);
        // Bridged or relayed by another box: not attributed.
        feed(
            &mut p,
            1,
            &udp(ROUTER_MAC, [0, 0, 0, 0], [255; 4], 68, 67, &msg),
        );
        assert!(take(&mut p).is_empty());
        feed(
            &mut p,
            2,
            &udp(NAS_MAC, [0, 0, 0, 0], [255; 4], 68, 67, &msg),
        );
        let obs = take(&mut p);
        assert_eq!(obs.len(), 1);
        assert_eq!((obs[0].mac, obs[0].slot), (NAS_MAC, Slot::Dhcp));
        assert_eq!(obs[0].guess.as_deref(), Some("Windows"));
        assert_eq!(obs[0].name.as_deref(), Some("pc-7"));
        // A server's reply is not a client message.
        feed(&mut p, 3, &udp(ROUTER_MAC, ROUTER, [255; 4], 67, 68, &msg));
        assert!(take(&mut p).is_empty());
    }

    #[test]
    fn ssdp_needs_an_arp_binding() {
        let mut p = pipeline();
        let f = udp(NAS_MAC, NAS, [239, 255, 255, 250], 1900, 1900, NOTIFY);
        feed(&mut p, 1, &f);
        assert!(take(&mut p).is_empty());
        feed(&mut p, 2, &arp(NAS_MAC, NAS));
        feed(&mut p, 3, &f);
        let obs = take(&mut p);
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].slot, Slot::SsdpServer);
        assert_eq!(obs[0].guess.as_deref(), Some("Linux 4.4"));
    }

    #[test]
    fn lldp_and_cdp_are_observed_from_the_frame_source() {
        let mut p = pipeline();
        let mut lldp = vec![0x01, 0x80, 0xc2, 0, 0, 0x0e];
        lldp.extend_from_slice(&ROUTER_MAC);
        lldp.extend_from_slice(&[0x88, 0xcc, 0x0a, 0x02, b's', b'w', 0, 0]);
        feed(&mut p, 1, &lldp);
        let mut cdp = vec![0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc];
        cdp.extend_from_slice(&ROUTER_MAC);
        cdp.extend_from_slice(&[0x00, 0x16, 0xaa, 0xaa, 0x03, 0x00, 0x00, 0x0c, 0x20, 0x00]);
        cdp.extend_from_slice(&[2, 180, 0, 0, 0, 1, 0, 6, b's', b'w']);
        feed(&mut p, 2, &cdp);
        let obs = take(&mut p);
        assert_eq!(obs.len(), 2);
        assert_eq!((obs[0].mac, obs[0].slot), (ROUTER_MAC, Slot::Lldp));
        assert_eq!(obs[0].text, "system \"sw\"");
        assert_eq!((obs[1].mac, obs[1].slot), (ROUTER_MAC, Slot::Cdp));
        assert_eq!(obs[1].name.as_deref(), Some("sw"));
        // Discovery frames are not parse errors and open no flow.
        assert_eq!(p.counters().parse_errors, 0);
        assert_eq!(p.snapshot(Timestamp(0)).len(), 0);
    }

    #[test]
    fn spoofed_arp_cannot_bind_another_senders_frame() {
        let mut p = pipeline();
        // An ARP reply claiming the NAS address for the NAS MAC, but sent in
        // a frame from another MAC, is not believed.
        let mut forged = arp(NAS_MAC, NAS);
        forged[6..12].copy_from_slice(&ROUTER_MAC);
        feed(&mut p, 1, &forged);
        feed(&mut p, 2, &synack(NAS_MAC, NAS, ME));
        assert!(take(&mut p).is_empty());
    }

    #[test]
    fn tables_are_bounded() {
        let mut a = FingerprintAnalyzer::new();
        let mut names = crate::names::NameCache::new(4);
        let (mut dns, mut findings, mut observations) = (Vec::new(), Vec::new(), Vec::new());
        let local = std::collections::HashSet::new();
        for i in 0..(MAX_BINDINGS as u32 + MAX_SEEN as u32 + 500) {
            let b = i.to_be_bytes();
            let mac = [0x02, 0x00, b[0], b[1], b[2], b[3]];
            let ip = [10, b[1], b[2], b[3]];
            for frame in [arp(mac, ip), synack(mac, ip, ME)] {
                let meta = PacketMeta {
                    ts: Timestamp(i64::from(i)),
                    iface: IfaceId(0),
                    caplen: 0,
                    origlen: 0,
                    link: LinkType::Ethernet,
                };
                let pkt = crate::parse::parse_packet(&meta, &frame).unwrap();
                let mut ctx = Ctx {
                    now: meta.ts,
                    names: &mut names,
                    dns: &mut dns,
                    findings: &mut findings,
                    observations: &mut observations,
                    local_addrs: &local,
                };
                a.on_packet(&mut ctx, &pkt, None, false);
            }
            assert!(a.bindings.len() <= MAX_BINDINGS);
            assert!(a.seen.len() <= MAX_SEEN);
            assert!(observations.len() <= MAX_PENDING);
        }
        assert_eq!(observations.len(), MAX_PENDING);
    }
}
