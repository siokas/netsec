//! Replaces this Mac's addresses in a pcap with documentation addresses so
//! test captures can be committed. Used by `scripts/capture-fixtures.sh`.
//!
//! Usage: scrub_pcap IN OUT [--mac aa:bb:..]... [--ip ADDR]...
//! IPv4 addresses become 192.0.2.10, IPv6 2001:db8::10, MACs 02:00:00:00:00:10.
//! Replacement is a byte-pattern substitution over each whole packet; checksums
//! are not recomputed (the parsers do not verify them).

use pcap_file::pcap::{PcapPacket, PcapReader, PcapWriter};
use std::net::IpAddr;

fn replace_all(buf: &mut [u8], from: &[u8], to: &[u8]) {
    let mut i = 0;
    while i + from.len() <= buf.len() {
        if &buf[i..i + from.len()] == from {
            buf[i..i + from.len()].copy_from_slice(to);
            i += from.len();
        } else {
            i += 1;
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (inp, out) = (&args[0], &args[1]);
    let mut subs: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut it = args[2..].iter();
    while let Some(flag) = it.next() {
        let v = it.next().expect("value after flag");
        match flag.as_str() {
            "--mac" => {
                let mac: Vec<u8> = v
                    .split(':')
                    .map(|h| u8::from_str_radix(h, 16).expect("hex"))
                    .collect();
                assert_eq!(mac.len(), 6, "bad MAC {v}");
                subs.push((mac, vec![0x02, 0, 0, 0, 0, 0x10]));
            }
            "--ip" => match v.parse::<IpAddr>().expect("IP address") {
                IpAddr::V4(a) => subs.push((a.octets().to_vec(), vec![192, 0, 2, 10])),
                IpAddr::V6(a) => {
                    let doc: std::net::Ipv6Addr = "2001:db8::10".parse().unwrap();
                    subs.push((a.octets().to_vec(), doc.octets().to_vec()));
                }
            },
            other => panic!("unknown flag {other}"),
        }
    }
    let mut r = PcapReader::new(std::fs::File::open(inp).expect("open input")).expect("pcap input");
    let mut w = PcapWriter::with_header(
        std::fs::File::create(out).expect("create output"),
        r.header(),
    )
    .expect("write header");
    let mut n = 0;
    while let Some(p) = r.next_packet() {
        let p = p.expect("read packet");
        let mut data = p.data().to_vec();
        for (from, to) in &subs {
            replace_all(&mut data, from, to);
        }
        let pkt = PcapPacket::new(p.timestamp(), p.orig_len(), &data).expect("packet");
        w.write_packet(&pkt).expect("write packet");
        n += 1;
    }
    eprintln!("scrubbed {n} packets -> {out}");
}
