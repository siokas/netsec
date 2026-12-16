//! Hot-path benchmark: parse + flow update + analyzers for a mix of packets.

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use etherparse::PacketBuilder;
use netsec_core::Timestamp;
use netsec_core::flow::FlowTableConfig;
use netsec_core::pipeline::Pipeline;
use netsec_core::source::{IfaceId, LinkType, PacketMeta};

fn packets() -> Vec<Vec<u8>> {
    (0..1024u16)
        .map(|i| {
            let mut out = Vec::new();
            PacketBuilder::ethernet2([2; 6], [4; 6])
                .ipv4([192, 168, 1, 20], [10, 0, (i >> 8) as u8, i as u8], 64)
                .tcp(50000 + (i % 64), 443, u32::from(i), 65535)
                .ack(1)
                .write(&mut out, &[0u8; 1200])
                .unwrap();
            out
        })
        .collect()
}

fn bench(c: &mut Criterion) {
    let pkts = packets();
    let mut g = c.benchmark_group("pipeline");
    g.throughput(Throughput::Elements(pkts.len() as u64));
    g.bench_function("process_1024_tcp", |b| {
        let mut p = Pipeline::new(FlowTableConfig::default(), None);
        p.set_local_addrs(["192.168.1.20".parse().unwrap()]);
        let mut ts = 0i64;
        b.iter(|| {
            for pk in &pkts {
                ts += 1;
                let m = PacketMeta {
                    ts: Timestamp(ts),
                    iface: IfaceId(0),
                    caplen: pk.len() as u32,
                    origlen: pk.len() as u32,
                    link: LinkType::Ethernet,
                };
                p.process(&m, pk);
            }
            let _ = p.take_delta(Timestamp(ts));
        });
    });
    g.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
