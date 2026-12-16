//! Parser tests against real captures recorded on this Mac by
//! `scripts/capture-fixtures.sh` (addresses scrubbed). Set
//! `NETSEC_REQUIRE_FIXTURES=1` to fail instead of skipping when the files are
//! missing (`make test-fixtures` does this).

use netsec_core::Timestamp;
use netsec_core::flow::{FlowTableConfig, L4Kind};
use netsec_core::pipeline::{Delta, Pipeline};
use netsec_core::source::{IfaceId, LinkType, PacketMeta};
use pcap_file::pcap::PcapReader;
use std::path::PathBuf;

fn fixture(name: &str) -> Option<PathBuf> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    if p.exists() {
        return Some(p);
    }
    if std::env::var_os("NETSEC_REQUIRE_FIXTURES").is_some() {
        panic!(
            "missing {}: run `sudo scripts/capture-fixtures.sh`",
            p.display()
        );
    }
    eprintln!(
        "skipping: {} not recorded yet (run `sudo scripts/capture-fixtures.sh`)",
        p.display()
    );
    None
}

fn replay(path: &PathBuf) -> Delta {
    let mut r = PcapReader::new(std::fs::File::open(path).unwrap()).unwrap();
    let link = match u32::from(r.header().datalink) {
        1 => LinkType::Ethernet,
        0 | 108 => LinkType::Null,
        12 | 14 | 101 => LinkType::Raw,
        other => panic!("unexpected link type {other} in {}", path.display()),
    };
    let mut p = Pipeline::new(FlowTableConfig::default(), None);
    // The scrub step rewrites this Mac's addresses to these documentation addresses.
    p.set_local_addrs([
        "192.0.2.10".parse().unwrap(),
        "2001:db8::10".parse().unwrap(),
    ]);
    let mut last = Timestamp(0);
    while let Some(pkt) = r.next_packet() {
        let pkt = pkt.unwrap();
        let ts = Timestamp(pkt.timestamp().as_micros() as i64);
        last = ts;
        let meta = PacketMeta {
            ts,
            iface: IfaceId(0),
            caplen: pkt.len(),
            origlen: pkt.orig_len(),
            link,
        };
        p.process(&meta, pkt.data());
    }
    p.take_delta(last)
}

#[test]
fn tls_hellos_from_real_capture() {
    let Some(path) = fixture("tls.pcap") else {
        return;
    };
    let d = replay(&path);
    assert_eq!(d.counters.parse_errors, 0, "every packet parses");
    let tcp: Vec<_> = d
        .upserts
        .iter()
        .filter(|f| f.kind == L4Kind::Tcp && f.remote.1 == 443)
        .collect();
    assert!(!tcp.is_empty());
    let snis: Vec<_> = tcp.iter().filter_map(|f| f.sni.as_deref()).collect();
    for host in ["example.com", "www.wikipedia.org"] {
        assert!(snis.contains(&host), "SNI {host} not found in {snis:?}");
    }
    let ex = tcp
        .iter()
        .find(|f| f.sni.as_deref() == Some("example.com"))
        .unwrap();
    assert_eq!(
        ex.alpn.as_slice(),
        ["h2"],
        "server picked h2 for example.com"
    );
    let wiki = tcp
        .iter()
        .find(|f| f.sni.as_deref() == Some("www.wikipedia.org"))
        .unwrap();
    assert_eq!(wiki.alpn.as_slice(), ["http/1.1"]);
    for f in &tcp {
        assert!(
            matches!(f.tls_version, Some(0x0303 | 0x0304)),
            "{:?}",
            f.tls_version
        );
        assert!(f.bytes_in > 0 && f.bytes_out > 0);
    }
}

#[test]
fn dns_answers_from_real_capture() {
    let Some(path) = fixture("dns.pcap") else {
        return;
    };
    let d = replay(&path);
    assert_eq!(d.counters.parse_errors, 0);
    let qs: Vec<_> = d
        .dns
        .iter()
        .map(|r| (r.response.query.as_str(), r.response.qtype.as_str()))
        .collect();
    for want in [
        ("example.com", "A"),
        ("example.com", "AAAA"),
        ("www.github.com", "A"),
    ] {
        assert!(qs.contains(&want), "{want:?} not in {qs:?}");
    }
    let gh = d
        .dns
        .iter()
        .find(|r| r.response.query == "www.github.com")
        .unwrap();
    assert!(
        gh.response
            .answers
            .iter()
            .any(|a| matches!(a.data, netsec_core::parse::dns::AnswerData::Cname(_))),
        "www.github.com answers with a CNAME"
    );
    for r in &d.dns {
        assert_eq!(r.server.1, 53);
        assert!(
            !r.response.answers.is_empty(),
            "{} has answers",
            r.response.query
        );
    }
}
