//! Phase 1 spike: confirms Apple's pktap works with the `pcap` crate on this
//! Mac and that process metadata comes through.
//!
//!   cargo build -p netsec-capture-bpf --example pktap_spike
//!   sudo target/debug/examples/pktap_spike [count]
//!
//! Prints one line per packet: interface, direction, pid/process
//! (effective process in brackets when delegated), and the 5-tuple.

use netsec_capture_bpf::{PktapSource, link_type};
use netsec_core::Timestamp;
use netsec_core::parse::{L4, Net, parse_packet};
use netsec_core::source::{IfaceId, IfaceNames, LinkType, PacketMeta};
use std::sync::Arc;

fn main() {
    let count: usize = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(30);
    let src = PktapSource::new(Arc::new(IfaceNames::default()), Arc::new(|_| None));
    let mut cap = match src.open() {
        Ok(c) => c,
        Err(e) => {
            eprintln!(
                "pktap failed: {e}\n(run with sudo; if it still fails, the daemon will fall back to per-interface BPF)"
            );
            std::process::exit(1);
        }
    };
    let dlt = cap.get_datalink().0;
    println!("pktap,all opened: linktype {dlt} ({:?})", link_type(dlt));
    let (mut seen, mut with_pid) = (0, 0);
    while seen < count {
        let p = match cap.next_packet() {
            Ok(p) => p,
            Err(pcap::Error::TimeoutExpired) => continue,
            Err(e) => {
                eprintln!("read error: {e}");
                break;
            }
        };
        let meta = PacketMeta {
            ts: Timestamp(0),
            iface: IfaceId(0),
            caplen: p.header.caplen,
            origlen: p.header.len,
            link: LinkType::Pktap,
        };
        seen += 1;
        match parse_packet(&meta, p.data) {
            Ok(pkt) => {
                let ifname = pkt.ifname.map(String::from_utf8_lossy).unwrap_or_default();
                let proc = pkt.proc.map(|h| {
                    with_pid += 1;
                    if h.epid != h.pid {
                        format!(
                            "{}/{} [{}/{}]",
                            h.pid,
                            h.comm.as_str(),
                            h.epid,
                            h.ecomm.as_str()
                        )
                    } else {
                        format!("{}/{}", h.pid, h.comm.as_str())
                    }
                });
                let flow = match (pkt.net, pkt.l4) {
                    (Net::Ip { src, dst, .. }, L4::Tcp { sport, dport, .. }) => {
                        format!("TCP {src}:{sport} -> {dst}:{dport}")
                    }
                    (Net::Ip { src, dst, .. }, L4::Udp { sport, dport, .. }) => {
                        format!("UDP {src}:{sport} -> {dst}:{dport}")
                    }
                    (
                        Net::Ip {
                            src, dst, proto, ..
                        },
                        _,
                    ) => format!("IP/{proto} {src} -> {dst}"),
                    (Net::Arp(a), _) => {
                        format!("ARP op {} {} -> {}", a.op, a.sender_ip, a.target_ip)
                    }
                    // Seeing one of these here means pktap delivers LLDP/CDP frames.
                    (Net::Discovery(proto), _) => {
                        format!("{proto:?} announcement, {} bytes", pkt.net_bytes.len())
                    }
                };
                println!(
                    "{ifname:<8} {:<4} {:<32} {flow}",
                    format!(
                        "{:?}",
                        pkt.dir.map(|d| format!("{d:?}")).unwrap_or_default()
                    )
                    .trim_matches('"'),
                    proc.unwrap_or_else(|| "-".into())
                );
            }
            Err(e) => println!("unparsed ({e}), {} bytes", p.data.len()),
        }
    }
    println!("\n{seen} packets, {with_pid} with process info");
}
