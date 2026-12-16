//! Throwaway spike: can a temporary dynamic-store DNS entry redirect the Mac's
//! default DNS to a loopback relay, and does macOS remove it when we die?
mod store;

use core_foundation::array::CFArray;
use core_foundation::base::{CFType, TCFType};
use core_foundation::dictionary::CFDictionary;
use core_foundation::number::CFNumber;
use core_foundation::string::CFString;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::Duration;
use store::Store;

const SPIKE_KEY: &str = "State:/Network/Service/netsec-spike/DNS";

/// Read the first question of a DNS message: (name, qtype). Returns None for
/// anything malformed, including compression pointers in the question.
fn qname(msg: &[u8]) -> Option<(String, u16)> {
    if msg.len() < 12 || u16::from_be_bytes([msg[4], msg[5]]) < 1 {
        return None;
    }
    let mut i = 12;
    let mut name = String::new();
    loop {
        let len = *msg.get(i)? as usize;
        i += 1;
        if len == 0 {
            break;
        }
        if len & 0xC0 != 0 {
            return None; // pointer or reserved bits: not valid in a question
        }
        let label = msg.get(i..i + len)?;
        i += len;
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(&String::from_utf8_lossy(label));
    }
    let t = msg.get(i..i + 4)?;
    Some((name, u16::from_be_bytes([t[0], t[1]])))
}

/// A reply belongs to a query only if the 16-bit transaction IDs match.
fn reply_matches(query: &[u8], reply: &[u8]) -> bool {
    query.len() >= 2 && reply.len() >= 2 && query[..2] == reply[..2]
}

/// First non-loopback IPv4 address in a DNS server list.
fn upstream_from_dns_dict(addrs: &[String]) -> Option<Ipv4Addr> {
    addrs
        .iter()
        .filter_map(|a| a.parse::<Ipv4Addr>().ok())
        .find(|a| !a.is_loopback() && !a.is_unspecified())
}

fn primary_service(st: &Store) -> Option<String> {
    let v = st.get("State:/Network/Global/IPv4")?;
    store::dict_get(&v, "PrimaryService").and_then(|s| store::as_string(&s))
}

/// DHCP option 6 bytes decoded as IPv4 addresses.
fn dhcp_dns(st: &Store, svc: &str) -> Vec<String> {
    let Some(v) = st.get(&format!("State:/Network/Service/{svc}/DHCP")) else { return Vec::new() };
    let Some(bytes) = store::dict_get(&v, "Option_6").and_then(|d| store::as_bytes(&d)) else { return Vec::new() };
    bytes.chunks_exact(4).map(|c| Ipv4Addr::new(c[0], c[1], c[2], c[3]).to_string()).collect()
}

fn dump() {
    let st = Store::new("dns-override-spike-dump");
    let show = |key: &str| match st.get(key) {
        Some(v) => println!("{key}:\n  {v:?}\n"),
        None => println!("{key}: <absent>\n"),
    };
    show("State:/Network/Global/IPv4");
    show("State:/Network/Global/DNS");
    let Some(p) = primary_service(&st) else {
        println!("no primary service");
        return;
    };
    println!("primary service: {p}\n");
    show(&format!("State:/Network/Service/{p}/DNS"));
    show(&format!("Setup:/Network/Service/{p}/DNS"));
    show(&format!("State:/Network/Service/{p}/DHCP"));
    println!("DHCP option 6 decoded: {:?}\n", dhcp_dns(&st, &p));
    println!("keys matching State:/Network/Service/.*/DNS:");
    for k in st.keys("State:/Network/Service/.*/DNS") {
        println!("  {k}");
    }
}

fn cfs(s: &str) -> CFType {
    CFString::new(s).as_CFType()
}

fn loopback_list() -> CFType {
    CFArray::from_CFTypes(&[CFString::new("127.0.0.1")]).as_CFType()
}

fn build_override(layout: &str, st: &Store, primary: &str) -> (String, CFDictionary<CFType, CFType>) {
    match layout {
        "supplemental" => {
            let pairs = [
                (cfs("ServerAddresses"), loopback_list()),
                (cfs("SupplementalMatchDomains"), CFArray::from_CFTypes(&[CFString::new("")]).as_CFType()),
                (cfs("SupplementalMatchOrders"), CFArray::from_CFTypes(&[CFNumber::from(0i32)]).as_CFType()),
                (cfs("SearchOrder"), CFNumber::from(1i32).as_CFType()),
            ];
            (SPIKE_KEY.to_string(), CFDictionary::from_CFType_pairs(&pairs))
        }
        "replace-primary" => {
            let key = format!("State:/Network/Service/{primary}/DNS");
            let cur = st.get(&key).expect("primary service has no State DNS dict");
            let mut pairs: Vec<(CFType, CFType)> = store::dict_pairs(&cur)
                .into_iter()
                .filter(|(k, _)| k.downcast::<CFString>().map(|s| s.to_string()) != Some("ServerAddresses".into()))
                .collect();
            pairs.push((cfs("ServerAddresses"), loopback_list()));
            (key, CFDictionary::from_CFType_pairs(&pairs))
        }
        other => {
            eprintln!("unknown layout {other}");
            std::process::exit(2);
        }
    }
}

fn fail(msg: &str) -> ! {
    eprintln!("{msg}");
    std::process::exit(1)
}

fn serve(layout: &str, upstream_arg: Option<Ipv4Addr>) {
    store::install_signal_handlers();
    let st = Store::new("dns-override-spike");
    let primary = primary_service(&st).unwrap_or_else(|| fail("no primary service"));

    // Upstream is read BEFORE the override exists, so it can never be ourselves.
    let upstream = upstream_arg
        .or_else(|| {
            let dns = st
                .get(&format!("State:/Network/Service/{primary}/DNS"))
                .and_then(|v| store::dict_get(&v, "ServerAddresses"))
                .map(|a| store::string_array(&a))
                .unwrap_or_default();
            upstream_from_dns_dict(&dns).or_else(|| upstream_from_dns_dict(&dhcp_dns(&st, &primary)))
        })
        .unwrap_or_else(|| fail("no upstream DNS server found; pass --upstream"));
    println!("upstream: {upstream}");

    let listen = UdpSocket::bind("127.0.0.1:53").unwrap_or_else(|e| fail(&format!("bind 127.0.0.1:53: {e}")));
    listen.set_read_timeout(Some(Duration::from_secs(2))).unwrap_or_else(|e| fail(&e.to_string()));
    let up = UdpSocket::bind("0.0.0.0:0").unwrap_or_else(|e| fail(&format!("upstream socket: {e}")));
    up.set_read_timeout(Some(Duration::from_secs(2))).unwrap_or_else(|e| fail(&e.to_string()));
    up.connect(SocketAddr::from((upstream, 53))).unwrap_or_else(|e| fail(&format!("upstream connect: {e}")));

    let (key, value) = build_override(layout, &st, &primary);
    if !st.add_temporary(&key, &value.into_untyped()) {
        fail(&format!("add_temporary failed for {key}: {}", store::last_error()));
    }
    println!("override added: {key}");

    let mut buf = [0u8; 4096];
    loop {
        if store::stop_requested() {
            st.remove(&key);
            println!("override removed: {key}");
            std::process::exit(0);
        }
        let (n, src) = match listen.recv_from(&mut buf) {
            Ok(x) => x,
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut | std::io::ErrorKind::Interrupted) => continue,
            Err(e) => fail(&format!("relay recv: {e}")),
        };
        match qname(&buf[..n]) {
            Some((name, t)) => println!("{t} {name}"),
            None => println!("? <unparsable query, {n} bytes>"),
        }
        if let Err(e) = up.send(&buf[..n]) {
            fail(&format!("relay upstream send: {e}"));
        }
        let query = buf[..n].to_vec();
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        let mut resp = [0u8; 4096];
        loop {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                println!("  (upstream timeout)");
                break;
            }
            up.set_read_timeout(Some(left)).unwrap_or_else(|e| fail(&e.to_string()));
            match up.recv(&mut resp) {
                Ok(m) if reply_matches(&query, &resp[..m]) => {
                    if let Err(e) = listen.send_to(&resp[..m], src) {
                        fail(&format!("relay reply: {e}"));
                    }
                    break;
                }
                Ok(_) => println!("  (discarded reply with mismatched id)"),
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                    println!("  (upstream timeout)");
                    break;
                }
                Err(e) => fail(&format!("relay upstream recv: {e}")),
            }
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("dump") => dump(),
        Some("serve") => {
            let mut layout = None;
            let mut upstream = None;
            let mut it = args[1..].iter();
            while let Some(a) = it.next() {
                match a.as_str() {
                    "--layout" => layout = it.next().cloned(),
                    "--upstream" => {
                        upstream = it.next().and_then(|s| s.parse::<Ipv4Addr>().ok());
                        match upstream {
                            None => fail("--upstream needs an IPv4 address"),
                            Some(ip) if ip.is_loopback() || ip.is_unspecified() => {
                                fail("--upstream must not be loopback or unspecified (the relay would forward to itself)")
                            }
                            Some(_) => {}
                        }
                    }
                    _ => fail(&format!("unknown argument {a}")),
                }
            }
            let layout = layout.unwrap_or_else(|| fail("serve needs --layout <supplemental|replace-primary>"));
            serve(&layout, upstream);
        }
        _ => fail("usage: dns-override-spike dump | serve --layout <supplemental|replace-primary> [--upstream <ip>]"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn qname_reads_question() {
        // id, flags, qd=1, an=ns=ar=0, "example.com" A IN
        let q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
        assert_eq!(qname(q), Some(("example.com".into(), 1)));
    }
    #[test]
    fn qname_rejects_bad_input() {
        assert_eq!(qname(b""), None);
        assert_eq!(qname(b"\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x3fabc"), None); // label runs past end
        assert_eq!(qname(b"\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\xc0\x0c\x00\x01\x00\x01"), None); // pointer in question
    }
    #[test]
    fn reply_matches_checks_id() {
        assert!(reply_matches(b"\x12\x34rest", b"\x12\x34other"));
        assert!(!reply_matches(b"\x12\x34", b"\x12\x35"));
        assert!(!reply_matches(b"\x12", b"\x12\x34"));
    }
    #[test]
    fn upstream_skips_loopback() {
        let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(upstream_from_dns_dict(&a(&["127.0.0.1", "192.168.1.1"])), Some("192.168.1.1".parse().unwrap()));
        assert_eq!(upstream_from_dns_dict(&a(&["::1", "fe80::1"])), None);
        assert_eq!(upstream_from_dns_dict(&a(&[])), None);
    }
}
