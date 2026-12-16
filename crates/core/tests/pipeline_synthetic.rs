//! End-to-end pipeline test on generated traffic: DNS answer, then a TLS
//! connection whose ClientHello spans two TCP segments.

use etherparse::PacketBuilder;
use netsec_core::Timestamp;
use netsec_core::flow::{Direction, FlowTableConfig, L4Kind};
use netsec_core::pipeline::Pipeline;
use netsec_core::source::{IfaceId, LinkType, PacketMeta};

const ME: [u8; 4] = [192, 168, 1, 20];
const SERVER: [u8; 4] = [93, 184, 215, 14];
const RESOLVER: [u8; 4] = [192, 168, 1, 1];

fn meta(ts: i64, len: usize) -> PacketMeta {
    PacketMeta {
        ts: Timestamp(ts),
        iface: IfaceId(0),
        caplen: len as u32,
        origlen: len as u32,
        link: LinkType::Ethernet,
    }
}

fn dns_answer() -> Vec<u8> {
    let mut m = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
    m.extend_from_slice(b"\x03www\x07example\x03com\x00\x00\x01\x00\x01");
    m.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0x0e, 0x10, 0, 4]);
    m.extend_from_slice(&SERVER);
    m
}

fn client_hello(sni: &str) -> Vec<u8> {
    // SNI + ALPN(h2) + supported_versions(1.3) + 1500 bytes of padding.
    let mut ext = Vec::new();
    let n = sni.as_bytes();
    ext.extend_from_slice(&[0, 0]);
    ext.extend_from_slice(&((n.len() + 5) as u16).to_be_bytes());
    ext.extend_from_slice(&((n.len() + 3) as u16).to_be_bytes());
    ext.push(0);
    ext.extend_from_slice(&(n.len() as u16).to_be_bytes());
    ext.extend_from_slice(n);
    ext.extend_from_slice(&[0, 16, 0, 5, 0, 3, 2, b'h', b'2']);
    ext.extend_from_slice(&[0, 43, 0, 3, 2, 3, 4]);
    ext.extend_from_slice(&[0, 21, 0x05, 0xdc]);
    ext.extend(std::iter::repeat_n(0u8, 1500));
    let mut body = vec![3, 3];
    body.extend_from_slice(&[1u8; 32]);
    body.extend_from_slice(&[0, 0, 2, 0x13, 0x01, 1, 0]);
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);
    let mut hs = vec![1];
    hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend_from_slice(&body);
    let mut rec = vec![0x16, 3, 1];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

#[allow(clippy::too_many_arguments)]
fn tcp(
    src: [u8; 4],
    sport: u16,
    dst: [u8; 4],
    dport: u16,
    seq: u32,
    syn: bool,
    ack: bool,
    payload: &[u8],
) -> Vec<u8> {
    let mut b = PacketBuilder::ethernet2([2; 6], [4; 6])
        .ipv4(src, dst, 64)
        .tcp(sport, dport, seq, 65535);
    if syn {
        b = b.syn();
    }
    if ack {
        b = b.ack(1);
    }
    let mut out = Vec::new();
    b.write(&mut out, payload).unwrap();
    out
}

#[test]
fn dns_then_tls_flow_is_named_and_attributed() {
    let mut p = Pipeline::new(FlowTableConfig::default(), None);
    p.set_local_addrs(["192.168.1.20".parse().unwrap()]);

    let mut dns = Vec::new();
    PacketBuilder::ethernet2([4; 6], [2; 6])
        .ipv4(RESOLVER, ME, 64)
        .udp(53, 61000)
        .write(&mut dns, &dns_answer())
        .unwrap();
    p.process(&meta(1_000, dns.len()), &dns);

    let hello = client_hello("www.example.com");
    let (h1, h2) = hello.split_at(1000);
    let pkts = [
        tcp(ME, 50123, SERVER, 443, 100, true, false, &[]),
        tcp(SERVER, 443, ME, 50123, 900, true, true, &[]),
        tcp(ME, 50123, SERVER, 443, 101, false, true, h1),
        tcp(ME, 50123, SERVER, 443, 101, false, true, h1), // retransmission
        tcp(ME, 50123, SERVER, 443, 1101, false, true, h2),
    ];
    for (i, pk) in pkts.iter().enumerate() {
        p.process(&meta(2_000 + i as i64, pk.len()), pk);
    }

    let d = p.take_delta(Timestamp(10_000));
    assert_eq!(d.counters.parse_errors, 0);
    assert_eq!(d.dns.len(), 1);
    assert_eq!(d.dns[0].response.query, "www.example.com");

    let tls = d
        .upserts
        .iter()
        .find(|f| f.kind == L4Kind::Tcp)
        .expect("tcp flow");
    assert_eq!(tls.direction, Direction::Outbound);
    assert_eq!(tls.remote.1, 443);
    assert_eq!(tls.sni.as_deref(), Some("www.example.com"));
    assert_eq!(tls.alpn.as_slice(), ["h2"]);
    assert_eq!(tls.tls_version, Some(0x0304));
    assert_eq!(tls.dns_name.as_deref(), Some("www.example.com"));
    assert_eq!((tls.pkts_out, tls.pkts_in), (4, 1));
}

#[test]
fn random_bytes_never_panic() {
    use proptest::prelude::*;
    let mut runner = proptest::test_runner::TestRunner::default();
    runner
        .run(&proptest::collection::vec(any::<u8>(), 0..2000), |data| {
            let mut p = Pipeline::new(
                FlowTableConfig::default(),
                Some(netsec_core::analyzer::ScanConfig::default()),
            );
            for link in [
                LinkType::Ethernet,
                LinkType::Null,
                LinkType::Raw,
                LinkType::Pktap,
            ] {
                let m = PacketMeta {
                    link,
                    ..meta(1, data.len())
                };
                p.process(&m, &data);
            }
            Ok(())
        })
        .unwrap();
}
