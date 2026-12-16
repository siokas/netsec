//! Writes a demo capture for UI development: about 40 flows from a handful
//! of named processes over 60 seconds, wrapped in PKTAP headers so replay
//! shows per-app attribution. All addresses are documentation/example ones;
//! process ids are fake (>= 90000) so they never match a real process.
//!
//!   cargo run -p netsecd --example demo_pcap -- build/demo.pcap

use etherparse::PacketBuilder;
use pcap_file::DataLink;
use pcap_file::pcap::{PcapHeader, PcapPacket, PcapWriter};
use std::time::Duration;

const ME: [u8; 4] = [192, 168, 1, 20];
const RESOLVER: [u8; 4] = [192, 168, 1, 1];

fn pktap(dlt: u32, ifname: &str, out: bool, pid: i32, comm: &str) -> Vec<u8> {
    let mut h = vec![0u8; 156];
    h[0..4].copy_from_slice(&156u32.to_le_bytes());
    h[4..8].copy_from_slice(&1u32.to_le_bytes());
    h[8..12].copy_from_slice(&dlt.to_le_bytes());
    h[12..12 + ifname.len()].copy_from_slice(ifname.as_bytes());
    h[36..40].copy_from_slice(&(if out { 2u32 } else { 1u32 }).to_le_bytes());
    h[52..56].copy_from_slice(&pid.to_le_bytes());
    let c = &comm.as_bytes()[..comm.len().min(16)];
    h[56..56 + c.len()].copy_from_slice(c);
    h[84..88].copy_from_slice(&pid.to_le_bytes());
    h[88..88 + c.len()].copy_from_slice(c);
    h
}

fn client_hello(sni: &str, alpn: &str) -> Vec<u8> {
    let n = sni.as_bytes();
    let mut ext = vec![0, 0];
    ext.extend_from_slice(&((n.len() + 5) as u16).to_be_bytes());
    ext.extend_from_slice(&((n.len() + 3) as u16).to_be_bytes());
    ext.push(0);
    ext.extend_from_slice(&(n.len() as u16).to_be_bytes());
    ext.extend_from_slice(n);
    let a = alpn.as_bytes();
    ext.extend_from_slice(&[0, 16]);
    ext.extend_from_slice(&((a.len() + 3) as u16).to_be_bytes());
    ext.extend_from_slice(&((a.len() + 1) as u16).to_be_bytes());
    ext.push(a.len() as u8);
    ext.extend_from_slice(a);
    ext.extend_from_slice(&[0, 43, 0, 3, 2, 3, 4]);
    let mut body = vec![3, 3];
    body.extend_from_slice(&[9u8; 32]);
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

fn dns_answer(name: &str, ip: [u8; 4]) -> Vec<u8> {
    let mut m = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
    for label in name.split('.') {
        m.push(label.len() as u8);
        m.extend_from_slice(label.as_bytes());
    }
    m.extend_from_slice(&[0, 0, 1, 0, 1, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0x0e, 0x10, 0, 4]);
    m.extend_from_slice(&ip);
    m
}

/// (process, pid, host, alpn, ip, kilobytes downloaded)
type DemoApp<'a> = (&'a str, i32, &'a str, &'a str, [u8; 4], u32);

struct Out {
    pkts: Vec<(u64, Vec<u8>)>,
}

impl Out {
    fn push(&mut self, ms: u64, pid: i32, comm: &str, outbound: bool, frame: Vec<u8>) {
        let mut p = pktap(1, "en0", outbound, pid, comm);
        p.extend_from_slice(&frame);
        self.pkts.push((ms, p));
    }
}

fn eth() -> etherparse::PacketBuilderStep<etherparse::Ethernet2Header> {
    PacketBuilder::ethernet2([2, 0, 0, 0, 0, 0x20], [2, 0, 0, 0, 0, 1])
}

/// A neighbour scanning this Mac (40 ports) and sweeping the LAN with ARP,
/// so the Alerts page has something to show.
fn add_scans(out: &mut Out) {
    const ME: [u8; 4] = [192, 168, 1, 20];
    const SCANNER: [u8; 4] = [192, 168, 1, 66];
    let scanner_mac = [2, 0, 0, 0, 0, 0x66];
    for (i, port) in [
        21u16, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
    ]
    .into_iter()
    .chain(1000..1025)
    .enumerate()
    {
        let mut f = Vec::new();
        PacketBuilder::ethernet2(scanner_mac, [2, 0, 0, 0, 0, 0x20])
            .ipv4(SCANNER, ME, 64)
            .tcp(51_000, port, 7, 1024)
            .syn()
            .write(&mut f, &[])
            .unwrap();
        out.push(20_000 + i as u64 * 15, 0, "", false, f);
    }
    for host in 1..=40u8 {
        let mut f = vec![0xff; 6];
        f.extend_from_slice(&scanner_mac);
        f.extend_from_slice(&[0x08, 0x06, 0, 1, 0x08, 0x00, 6, 4, 0, 1]);
        f.extend_from_slice(&scanner_mac);
        f.extend_from_slice(&SCANNER);
        f.extend_from_slice(&[0; 6]);
        f.extend_from_slice(&[192, 168, 1, host]);
        out.push(32_000 + u64::from(host) * 20, 0, "", false, f);
    }
}

fn main() {
    let path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "build/demo.pcap".into());
    let apps: &[DemoApp] = &[
        (
            "Safari",
            90001,
            "www.example.com",
            "h2",
            [93, 184, 215, 14],
            900,
        ),
        (
            "Safari",
            90001,
            "cdn.example.net",
            "h2",
            [198, 51, 100, 7],
            2400,
        ),
        (
            "Safari",
            90001,
            "fonts.example.org",
            "h2",
            [198, 51, 100, 9],
            300,
        ),
        (
            "Mail",
            90002,
            "imap.example.com",
            "imap",
            [203, 0, 113, 5],
            600,
        ),
        (
            "Slack",
            90003,
            "api.slack-demo.example",
            "h2",
            [203, 0, 113, 20],
            400,
        ),
        (
            "Slack",
            90003,
            "files.slack-demo.example",
            "h2",
            [203, 0, 113, 21],
            3200,
        ),
        (
            "Music",
            90004,
            "audio.example.net",
            "http/1.1",
            [198, 51, 100, 30],
            5200,
        ),
        (
            "softwareupdated",
            90005,
            "swupdate.example.com",
            "http/1.1",
            [198, 51, 100, 40],
            8000,
        ),
        (
            "curl",
            90006,
            "example.org",
            "http/1.1",
            [192, 0, 2, 80],
            120,
        ),
    ];
    let mut out = Out { pkts: Vec::new() };
    let mut sport = 50_000u16;
    for round in 0..4u64 {
        for (i, (comm, pid, host, alpn, ip, kb)) in apps.iter().enumerate() {
            let t0 = round * 15_000 + i as u64 * 700;
            sport += 1;
            let mut f = Vec::new();
            eth()
                .ipv4(RESOLVER, ME, 64)
                .udp(53, 40_000 + (sport % 20_000))
                .write(&mut f, &dns_answer(host, *ip))
                .unwrap();
            out.push(t0, 90100, "mDNSResponder", false, f);
            let mut f = Vec::new();
            eth()
                .ipv4(ME, *ip, 64)
                .tcp(sport, 443, 1, 65535)
                .syn()
                .write(&mut f, &[])
                .unwrap();
            out.push(t0 + 5, *pid, comm, true, f);
            let mut f = Vec::new();
            eth()
                .ipv4(*ip, ME, 64)
                .tcp(443, sport, 1, 65535)
                .syn()
                .ack(2)
                .write(&mut f, &[])
                .unwrap();
            out.push(t0 + 25, *pid, comm, false, f);
            let mut f = Vec::new();
            eth()
                .ipv4(ME, *ip, 64)
                .tcp(sport, 443, 2, 65535)
                .ack(2)
                .write(&mut f, &client_hello(host, alpn))
                .unwrap();
            out.push(t0 + 30, *pid, comm, true, f);
            // Download spread over ~10 s in 1400-byte segments (thinned: one
            // packet stands for 8 KB by setting a large IP payload length).
            let chunks = (kb / 8).max(1);
            for c in 0..chunks {
                let mut f = Vec::new();
                eth()
                    .ipv4(*ip, ME, 64)
                    .tcp(443, sport, 100 + c * 8192, 65535)
                    .ack(2)
                    .write(&mut f, &vec![0u8; 8192])
                    .unwrap();
                out.push(
                    t0 + 60 + u64::from(c) * 10_000 / u64::from(chunks),
                    *pid,
                    comm,
                    false,
                    f,
                );
            }
            if round < 3 {
                let mut f = Vec::new();
                eth()
                    .ipv4(ME, *ip, 64)
                    .tcp(sport, 443, 3000, 65535)
                    .fin()
                    .ack(2)
                    .write(&mut f, &[])
                    .unwrap();
                out.push(t0 + 11_000, *pid, comm, true, f);
                let mut f = Vec::new();
                eth()
                    .ipv4(*ip, ME, 64)
                    .tcp(443, sport, 9_000_000, 65535)
                    .fin()
                    .ack(3001)
                    .write(&mut f, &[])
                    .unwrap();
                out.push(t0 + 11_020, *pid, comm, false, f);
            }
        }
    }
    add_scans(&mut out);
    out.pkts.sort_by_key(|(t, _)| *t);
    if let Some(dir) = std::path::Path::new(&path).parent() {
        std::fs::create_dir_all(dir).unwrap();
    }
    let hdr = PcapHeader {
        datalink: DataLink::from(258u32),
        snaplen: 65535,
        ..Default::default()
    };
    let mut w = PcapWriter::with_header(std::fs::File::create(&path).unwrap(), hdr).unwrap();
    for (t, p) in &out.pkts {
        let pkt = PcapPacket::new(
            Duration::from_millis(1_700_000_000_000 + t),
            p.len() as u32,
            p,
        )
        .unwrap();
        w.write_packet(&pkt).unwrap();
    }
    eprintln!("wrote {} packets to {path}", out.pkts.len());
}
