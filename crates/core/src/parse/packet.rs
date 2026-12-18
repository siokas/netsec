//! L2–L4 parsing into a borrowed [`ParsedPacket`].

use super::link::{self, DiscoveryProto, dlt};
use crate::source::{LinkType, PacketDir, PacketMeta, ProcHint};
use etherparse::{EtherType, LaxNetSlice, LaxSlicedPacket, LinkSlice, TransportSlice};
use std::net::{IpAddr, Ipv4Addr};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TcpFlags(pub u8);

impl TcpFlags {
    pub const FIN: u8 = 0x01;
    pub const SYN: u8 = 0x02;
    pub const RST: u8 = 0x04;
    pub const PSH: u8 = 0x08;
    pub const ACK: u8 = 0x10;
    pub const URG: u8 = 0x20;

    pub fn has(self, f: u8) -> bool {
        self.0 & f != 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArpInfo {
    /// 1 = request, 2 = reply.
    pub op: u16,
    pub sender_mac: [u8; 6],
    pub sender_ip: Ipv4Addr,
    pub target_ip: Ipv4Addr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Net {
    Ip {
        src: IpAddr,
        dst: IpAddr,
        proto: u8,
        len: u32,
    },
    Arp(ArpInfo),
    /// An LLDP or CDP frame; its payload is [`ParsedPacket::net_bytes`].
    Discovery(DiscoveryProto),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum L4<'a> {
    Tcp {
        sport: u16,
        dport: u16,
        flags: TcpFlags,
        seq: u32,
        payload: &'a [u8],
    },
    Udp {
        sport: u16,
        dport: u16,
        payload: &'a [u8],
    },
    Icmp {
        v6: bool,
        ty: u8,
        code: u8,
    },
    /// Other protocol, or a non-first IP fragment.
    None,
}

#[derive(Debug, Clone, Copy)]
pub struct ParsedPacket<'a> {
    pub meta: PacketMeta,
    pub dir: Option<PacketDir>,
    pub proc: Option<ProcHint>,
    /// Interface name from PKTAP, if present.
    pub ifname: Option<&'a [u8]>,
    pub src_mac: Option<[u8; 6]>,
    /// The packet from its network header on: the IP header and everything
    /// after it, or the payload of a discovery frame. Empty for ARP.
    pub net_bytes: &'a [u8],
    pub net: Net,
    pub l4: L4<'a>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    #[error("truncated or malformed link header")]
    Link,
    #[error("unsupported link type {0}")]
    UnsupportedDlt(u32),
    #[error("not IP or ARP")]
    NotIp,
    #[error("malformed network header")]
    Net,
}

pub fn parse_packet<'a>(meta: &PacketMeta, data: &'a [u8]) -> Result<ParsedPacket<'a>, ParseError> {
    let mut out = ParsedPacket {
        meta: *meta,
        dir: None,
        proc: None,
        ifname: None,
        src_mac: None,
        net_bytes: &[],
        net: Net::Ip {
            src: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            dst: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            proto: 0,
            len: 0,
        },
        l4: L4::None,
    };
    let (dlt, frame) = match meta.link {
        LinkType::Ethernet => (dlt::EN10MB, data),
        LinkType::Null => (dlt::NULL, data),
        LinkType::Raw => (dlt::RAW, data),
        LinkType::Pktap => {
            let (h, inner) = link::parse_pktap(data).ok_or(ParseError::Link)?;
            out.dir = h.dir();
            out.proc = h.proc;
            out.ifname = Some(h.ifname_trimmed());
            (h.dlt, inner)
        }
    };
    let sliced = match dlt {
        dlt::EN10MB => {
            if let Some((proto, src, payload)) = link::discovery(frame) {
                out.src_mac = Some(src);
                out.net = Net::Discovery(proto);
                out.net_bytes = payload;
                return Ok(out);
            }
            LaxSlicedPacket::from_ethernet(frame).map_err(|_| ParseError::Link)?
        }
        dlt::NULL => from_ip(link::strip_null(frame, false).ok_or(ParseError::NotIp)?)?,
        dlt::LOOP => from_ip(link::strip_null(frame, true).ok_or(ParseError::NotIp)?)?,
        dlt::RAW | dlt::RAW_ALT | dlt::LINKTYPE_RAW => from_ip(frame)?,
        other => return Err(ParseError::UnsupportedDlt(other)),
    };
    if let Some(LinkSlice::Ethernet2(eth)) = &sliced.link {
        out.src_mac = Some(eth.source());
    }
    match sliced.net {
        Some(LaxNetSlice::Ipv4(v4)) => {
            let h = v4.header();
            out.net_bytes = tail_from(frame, h.slice());
            out.net = Net::Ip {
                src: h.source_addr().into(),
                dst: h.destination_addr().into(),
                proto: v4.payload_ip_number().0,
                len: u32::from(h.total_len()),
            };
        }
        Some(LaxNetSlice::Ipv6(v6)) => {
            let h = v6.header();
            out.net_bytes = tail_from(frame, h.slice());
            out.net = Net::Ip {
                src: h.source_addr().into(),
                dst: h.destination_addr().into(),
                proto: v6.payload().ip_number.0,
                len: 40 + u32::from(h.payload_length()),
            };
        }
        Some(LaxNetSlice::Arp(arp)) => {
            if arp.proto_addr_type() != EtherType::IPV4
                || arp.hw_addr_size() != 6
                || arp.proto_addr_size() != 4
            {
                return Err(ParseError::NotIp);
            }
            let ip4 = |b: &[u8]| Ipv4Addr::new(b[0], b[1], b[2], b[3]);
            let mut mac = [0u8; 6];
            mac.copy_from_slice(arp.sender_hw_addr());
            out.net = Net::Arp(ArpInfo {
                op: arp.operation().0,
                sender_mac: mac,
                sender_ip: ip4(arp.sender_protocol_addr()),
                target_ip: ip4(arp.target_protocol_addr()),
            });
            return Ok(out);
        }
        None => return Err(ParseError::NotIp),
    }
    out.l4 = match sliced.transport {
        Some(TransportSlice::Tcp(t)) => {
            let mut f = 0u8;
            for (on, bit) in [
                (t.fin(), TcpFlags::FIN),
                (t.syn(), TcpFlags::SYN),
                (t.rst(), TcpFlags::RST),
                (t.psh(), TcpFlags::PSH),
                (t.ack(), TcpFlags::ACK),
                (t.urg(), TcpFlags::URG),
            ] {
                if on {
                    f |= bit;
                }
            }
            L4::Tcp {
                sport: t.source_port(),
                dport: t.destination_port(),
                flags: TcpFlags(f),
                seq: t.sequence_number(),
                payload: t.payload(),
            }
        }
        Some(TransportSlice::Udp(u)) => L4::Udp {
            sport: u.source_port(),
            dport: u.destination_port(),
            payload: u.payload(),
        },
        Some(TransportSlice::Icmpv4(i)) => L4::Icmp {
            v6: false,
            ty: i.type_u8(),
            code: i.code_u8(),
        },
        Some(TransportSlice::Icmpv6(i)) => L4::Icmp {
            v6: true,
            ty: i.type_u8(),
            code: i.code_u8(),
        },
        _ => L4::None,
    };
    Ok(out)
}

/// `frame` from the start of `inner`, which is a slice of it. Empty when
/// `inner` lies elsewhere.
fn tail_from<'a>(frame: &'a [u8], inner: &[u8]) -> &'a [u8] {
    (inner.as_ptr() as usize)
        .checked_sub(frame.as_ptr() as usize)
        .and_then(|off| frame.get(off..))
        .unwrap_or(&[])
}

fn from_ip(data: &[u8]) -> Result<LaxSlicedPacket<'_>, ParseError> {
    LaxSlicedPacket::from_ip(data).map_err(|_| ParseError::Net)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Timestamp, source::IfaceId};
    use etherparse::PacketBuilder;

    fn meta(link: LinkType) -> PacketMeta {
        PacketMeta {
            ts: Timestamp(0),
            iface: IfaceId(0),
            caplen: 0,
            origlen: 0,
            link,
        }
    }

    #[test]
    fn ethernet_tcp() {
        let b = PacketBuilder::ethernet2([1, 2, 3, 4, 5, 6], [6, 5, 4, 3, 2, 1])
            .ipv4([10, 0, 0, 1], [10, 0, 0, 2], 64)
            .tcp(50000, 443, 7, 1024)
            .syn();
        let mut buf = Vec::new();
        b.write(&mut buf, b"hi").unwrap();
        let p = parse_packet(&meta(LinkType::Ethernet), &buf).unwrap();
        assert_eq!(p.src_mac, Some([1, 2, 3, 4, 5, 6]));
        match p.l4 {
            L4::Tcp {
                sport,
                dport,
                flags,
                seq,
                payload,
            } => {
                assert_eq!((sport, dport, seq, payload), (50000, 443, 7, &b"hi"[..]));
                assert!(flags.has(TcpFlags::SYN) && !flags.has(TcpFlags::ACK));
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            p.net,
            Net::Ip {
                proto: 6,
                len: 42,
                ..
            }
        ));
    }

    #[test]
    fn net_bytes_starts_at_ip_header() {
        let b = PacketBuilder::ethernet2([1, 2, 3, 4, 5, 6], [6, 5, 4, 3, 2, 1])
            .ipv4([10, 0, 0, 1], [10, 0, 0, 2], 64)
            .tcp(50000, 443, 7, 1024)
            .syn();
        let mut buf = Vec::new();
        b.write(&mut buf, b"hi").unwrap();
        let p = parse_packet(&meta(LinkType::Ethernet), &buf).unwrap();
        assert_eq!(p.net_bytes, &buf[14..]);
        assert_eq!(p.net_bytes[0], 0x45);

        let b = PacketBuilder::ethernet2([1, 2, 3, 4, 5, 6], [6, 5, 4, 3, 2, 1])
            .single_vlan(5.try_into().unwrap())
            .ipv4([10, 0, 0, 1], [10, 0, 0, 2], 64)
            .udp(1, 2);
        let mut tagged = Vec::new();
        b.write(&mut tagged, b"x").unwrap();
        let p = parse_packet(&meta(LinkType::Ethernet), &tagged).unwrap();
        assert_eq!(p.net_bytes, &tagged[18..]);

        let b = PacketBuilder::ipv6([1; 16], [2; 16], 64).udp(1, 2);
        let mut raw = Vec::new();
        b.write(&mut raw, b"x").unwrap();
        let p = parse_packet(&meta(LinkType::Raw), &raw).unwrap();
        assert_eq!(p.net_bytes, &raw[..]);
    }

    #[test]
    fn lldp_and_cdp_frames_parse_as_discovery() {
        let mut lldp = vec![0x01, 0x80, 0xc2, 0, 0, 0x0e, 2, 0, 0, 0, 0, 7, 0x88, 0xcc];
        lldp.extend_from_slice(&[0x0a, 0x02, b's', b'w', 0, 0]);
        let p = parse_packet(&meta(LinkType::Ethernet), &lldp).unwrap();
        assert_eq!(p.net, Net::Discovery(DiscoveryProto::Lldp));
        assert_eq!(p.src_mac, Some([2, 0, 0, 0, 0, 7]));
        assert_eq!(p.net_bytes, &lldp[14..]);
        assert_eq!(p.l4, L4::None);

        let mut cdp = vec![
            0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc, 2, 0, 0, 0, 0, 8, 0x00, 0x0c,
        ];
        cdp.extend_from_slice(&[0xaa, 0xaa, 0x03, 0x00, 0x00, 0x0c, 0x20, 0x00, 2, 180, 0, 0]);
        let p = parse_packet(&meta(LinkType::Ethernet), &cdp).unwrap();
        assert_eq!(p.net, Net::Discovery(DiscoveryProto::Cdp));
        assert_eq!(p.net_bytes, &[2, 180, 0, 0]);

        // Any other non-IP frame is still "not IP".
        let mut other = lldp.clone();
        other[12..14].copy_from_slice(&[0x88, 0x8e]);
        assert!(parse_packet(&meta(LinkType::Ethernet), &other).is_err());
    }

    #[test]
    fn truncated_packet_still_parses_headers() {
        let b = PacketBuilder::ipv6([1; 16], [2; 16], 64).udp(5353, 53);
        let mut buf = Vec::new();
        b.write(&mut buf, &[0u8; 400]).unwrap();
        let p = parse_packet(&meta(LinkType::Raw), &buf[..100]).unwrap();
        assert!(matches!(
            p.l4,
            L4::Udp {
                sport: 5353,
                dport: 53,
                ..
            }
        ));
        assert!(
            matches!(p.net, Net::Ip { len: 448, .. }),
            "length from header, not caplen"
        );
    }

    #[test]
    fn pktap_wrapping_null_loopback() {
        let b = PacketBuilder::ipv4([127, 0, 0, 1], [127, 0, 0, 1], 64).udp(1, 2);
        let mut ip = Vec::new();
        b.write(&mut ip, b"x").unwrap();
        let mut pkt =
            super::super::link::tests::pktap_header(dlt::NULL, "lo0", 2, 77, "curl", 77, "curl");
        pkt.extend_from_slice(&2u32.to_le_bytes());
        pkt.extend_from_slice(&ip);
        let p = parse_packet(&meta(LinkType::Pktap), &pkt).unwrap();
        assert_eq!(p.ifname, Some(&b"lo0"[..]));
        assert_eq!(p.proc.unwrap().pid, 77);
        assert_eq!(p.dir, Some(PacketDir::Out));
        assert!(matches!(
            p.l4,
            L4::Udp {
                sport: 1,
                dport: 2,
                ..
            }
        ));
    }

    #[test]
    fn arp_request() {
        let mut f = vec![0xff; 6];
        f.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0, 0, 1, 0x08, 0x06]);
        f.extend_from_slice(&[0, 1, 0x08, 0, 6, 4, 0, 1]);
        f.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0, 0, 1, 192, 168, 1, 66]);
        f.extend_from_slice(&[0, 0, 0, 0, 0, 0, 192, 168, 1, 10]);
        let p = parse_packet(&meta(LinkType::Ethernet), &f).unwrap();
        match p.net {
            Net::Arp(a) => {
                assert_eq!(a.op, 1);
                assert_eq!(a.sender_ip, Ipv4Addr::new(192, 168, 1, 66));
                assert_eq!(a.target_ip, Ipv4Addr::new(192, 168, 1, 10));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn garbage_is_an_error_not_a_panic() {
        for link in [
            LinkType::Ethernet,
            LinkType::Null,
            LinkType::Raw,
            LinkType::Pktap,
        ] {
            assert!(parse_packet(&meta(link), &[]).is_err());
            assert!(parse_packet(&meta(link), &[0x45, 0, 0]).is_err());
        }
    }
}
