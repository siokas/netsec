//! Device names (mDNS, NetBIOS, reverse DNS) and the OS guess.
//!
//! Every parser works on untrusted UDP payloads and must never panic. Stored names are
//! sanitised to printable ASCII and capped at [`NAME_MAX`] characters; services at
//! [`SERVICES_MAX`].

use std::hash::{BuildHasher, Hasher, RandomState};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RData, RecordType};
use serde::{Deserialize, Serialize};
use tokio::net::UdpSocket;
use tokio::time::{Instant, timeout_at};

use crate::probe::PortInfo;
use crate::probe::Service;
use crate::probe::text::sanitize;
use crate::target::Ipv4Net;

/// Longest stored name.
const NAME_MAX: usize = 253;
/// Most stored mDNS services.
const SERVICES_MAX: usize = 16;
/// Largest UDP response read.
const MAX_RESPONSE: usize = 64 * 1024;
/// One deadline for all name queries of a host.
const DEADLINE: Duration = Duration::from_secs(3);
const MDNS_PORT: u16 = 5353;
const NETBIOS_PORT: u16 = 137;
const DNS_PORT: u16 = 53;
const SERVICES_ENUM: &str = "_services._dns-sd._udp.local";

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Names {
    pub mdns: Option<String>,
    pub netbios: Option<String>,
    pub workgroup: Option<String>,
    pub rdns: Option<String>,
    pub services: Vec<String>,
    pub model: Option<String>,
}

/// A fresh, unpredictable transaction ID.
fn random_id() -> u16 {
    let mut h = RandomState::new().build_hasher();
    h.write_u8(0);
    // truncation is the point: any 16 bits of the hash will do
    #[allow(clippy::cast_possible_truncation)]
    {
        h.finish() as u16
    }
}

fn query_bytes(queries: Vec<Query>, recursion_desired: bool) -> Vec<u8> {
    let mut m = Message::new(random_id(), MessageType::Query, OpCode::Query);
    m.metadata.recursion_desired = recursion_desired;
    for q in queries {
        m.add_query(q);
    }
    m.to_vec().unwrap_or_default()
}

fn ptr_question(name: &str) -> Option<Query> {
    let fqdn = if name.ends_with('.') {
        name.to_string()
    } else {
        format!("{name}.")
    };
    // Sent from an ephemeral port, so the responder answers by unicast (RFC 6762 section 6.7).
    Some(Query::query(Name::from_ascii(fqdn).ok()?, RecordType::PTR))
}

/// mDNS service enumeration query (PTR `_services._dns-sd._udp.local`).
pub fn mdns_services_query() -> Vec<u8> {
    query_bytes(ptr_question(SERVICES_ENUM).into_iter().collect(), false)
}

/// One follow-up query for up to 16 service types. Responders put the instances' SRV, TXT and
/// address records in the additional section of their PTR answers, so one question per type
/// brings back all of PTR, SRV and TXT.
pub fn mdns_followup_query(services: &[String]) -> Vec<u8> {
    let qs = services
        .iter()
        .take(SERVICES_MAX)
        .filter_map(|s| ptr_question(s))
        .collect();
    query_bytes(qs, false)
}

fn clean_name(n: &Name) -> String {
    let ascii = n.to_ascii();
    sanitize(ascii.trim_end_matches('.').as_bytes(), NAME_MAX)
}

fn add_service(into: &mut Names, s: String) {
    if !s.is_empty() && into.services.len() < SERVICES_MAX && !into.services.contains(&s) {
        into.services.push(s);
    }
}

/// Merge what an mDNS response says into `into`: services, host name and model. Values already
/// in `into` are kept.
pub fn parse_mdns(resp: &[u8], into: &mut Names) {
    let Ok(msg) = Message::from_vec(resp) else {
        return;
    };
    // (rank, value): SRV target beats A owner; `model=` beats `md=` beats `ty=`
    let mut host: Option<(u8, String)> = None;
    let mut model: Option<(u8, String)> = None;
    let better = |cur: &Option<(u8, String)>, rank: u8| cur.as_ref().is_none_or(|(r, _)| rank > *r);
    for r in msg
        .answers
        .iter()
        .chain(&msg.authorities)
        .chain(&msg.additionals)
    {
        match &r.data {
            RData::PTR(ptr) => {
                let owner = clean_name(&r.name);
                if owner.eq_ignore_ascii_case(SERVICES_ENUM) {
                    add_service(into, clean_name(&ptr.0));
                } else {
                    add_service(into, owner);
                }
            }
            RData::SRV(srv) if better(&host, 2) => host = Some((2, clean_name(&srv.target))),
            RData::A(_) if better(&host, 1) => host = Some((1, clean_name(&r.name))),
            RData::TXT(txt) => {
                for item in txt.txt_data.iter() {
                    let Some(eq) = item.iter().position(|b| *b == b'=') else {
                        continue;
                    };
                    let rank = match item[..eq].to_ascii_lowercase().as_slice() {
                        b"model" => 3,
                        b"md" => 2,
                        b"ty" => 1,
                        _ => continue,
                    };
                    let value = sanitize(&item[eq + 1..], NAME_MAX);
                    if !value.is_empty() && better(&model, rank) {
                        model = Some((rank, value));
                    }
                }
            }
            _ => {}
        }
    }
    if into.mdns.is_none() {
        into.mdns = host.map(|(_, h)| h).filter(|h| !h.is_empty());
    }
    if into.model.is_none() {
        into.model = model.map(|(_, m)| m);
    }
}

/// NBSTAT (node status) request for the wildcard name `*` (RFC 1002 section 4.2.18).
pub fn nbstat_query() -> Vec<u8> {
    let mut q = Vec::with_capacity(50);
    q.extend_from_slice(&random_id().to_be_bytes());
    q.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0, 0]); // flags, QDCOUNT=1, other counts 0
    q.push(0x20);
    q.extend_from_slice(b"CK"); // '*' (0x2A) half-ASCII encoded
    q.extend(std::iter::repeat_n(b'A', 30)); // 15 NUL pad bytes
    q.push(0);
    q.extend_from_slice(&[0x00, 0x21, 0x00, 0x01]); // type NBSTAT, class IN
    q
}

fn be16(b: &[u8], i: usize) -> Option<usize> {
    Some(usize::from(u16::from_be_bytes([
        *b.get(i)?,
        *b.get(i + 1)?,
    ])))
}

/// Index just past the (possibly compressed) name that starts at `i`.
fn skip_name(b: &[u8], mut i: usize) -> Option<usize> {
    loop {
        let len = usize::from(*b.get(i)?);
        match len & 0xC0 {
            0 if len == 0 => return Some(i + 1),
            0 => i += 1 + len,
            0xC0 => return Some(i + 2),
            _ => return None,
        }
    }
}

/// Computer name and workgroup from an NBSTAT response. The computer name is the unique name
/// with suffix 0x00, the workgroup the group name with suffix 0x00.
pub fn parse_nbstat(resp: &[u8]) -> Option<(String, Option<String>)> {
    let questions = be16(resp, 4)?;
    if be16(resp, 6)? == 0 {
        return None;
    }
    let mut i = 12;
    for _ in 0..questions {
        i = skip_name(resp, i)? + 4;
    }
    i = skip_name(resp, i)?;
    if be16(resp, i)? != 0x21 {
        return None;
    }
    i += 8; // type, class, ttl
    let _rdlen = be16(resp, i)?;
    i += 2;
    let count = usize::from(*resp.get(i)?);
    i += 1;
    let (mut name, mut group) = (None, None);
    for k in 0..count {
        let Some(e) = resp.get(i + k * 18..i + k * 18 + 18) else {
            break;
        };
        if e[15] != 0x00 {
            continue;
        }
        let raw = &e[..15];
        let end = raw
            .iter()
            .rposition(|b| *b != b' ' && *b != 0)
            .map_or(0, |p| p + 1);
        let text = sanitize(&raw[..end], NAME_MAX);
        if text.is_empty() {
            continue;
        }
        let is_group = e[16] & 0x80 != 0;
        let slot = if is_group { &mut group } else { &mut name };
        slot.get_or_insert(text);
    }
    name.map(|n| (n, group))
}

/// `nameserver` addresses of a resolv.conf text. Entries that are not plain IP addresses
/// (for example scoped IPv6) are skipped.
pub fn parse_resolv_conf(text: &str) -> Vec<IpAddr> {
    text.lines()
        .take(1000)
        .filter_map(|line| {
            let line = line.split(['#', ';']).next().unwrap_or("");
            let mut words = line.split_whitespace();
            if words.next()? != "nameserver" {
                return None;
            }
            words.next()?.parse().ok()
        })
        .collect()
}

/// DNS servers listed in `/etc/resolv.conf`.
pub fn dns_servers() -> Vec<IpAddr> {
    std::fs::read_to_string("/etc/resolv.conf")
        .map(|t| parse_resolv_conf(&t))
        .unwrap_or_default()
}

/// The resolver that may be asked for reverse names of hosts on `net`: the first IPv4
/// resolver inside `net` itself (normally the router). A public, IPv6, VPN or other-network
/// resolver would learn every address scanned, so with none on `net` reverse DNS is skipped.
pub fn rdns_server(servers: &[IpAddr], net: Ipv4Net) -> Option<Ipv4Addr> {
    servers.iter().find_map(|s| match s {
        IpAddr::V4(a) if net.contains(*a) => Some(*a),
        _ => None,
    })
}

/// Reverse lookup (PTR) query for `ip`.
pub fn ptr_query(ip: Ipv4Addr) -> Vec<u8> {
    let [a, b, c, d] = ip.octets();
    let q = Name::from_ascii(format!("{d}.{c}.{b}.{a}.in-addr.arpa."))
        .map(|n| Query::query(n, RecordType::PTR));
    query_bytes(q.into_iter().collect(), true)
}

/// First PTR answer of a response, as a sanitised name without the trailing dot.
pub fn parse_ptr(resp: &[u8]) -> Option<String> {
    let msg = Message::from_vec(resp).ok()?;
    msg.answers.iter().find_map(|r| match &r.data {
        RData::PTR(p) => Some(clean_name(&p.0)).filter(|n| !n.is_empty()),
        _ => None,
    })
}

/// Send one datagram and wait for the reply from `target` itself (same address and port) that
/// carries the query's transaction ID. Everything else is ignored until `deadline`.
async fn udp_exchange(target: SocketAddr, query: &[u8], deadline: Instant) -> Option<Vec<u8>> {
    if query.len() < 2 {
        return None;
    }
    let bind = if target.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let sock = UdpSocket::bind(bind).await.ok()?;
    sock.send_to(query, target).await.ok()?;
    let mut buf = vec![0u8; MAX_RESPONSE];
    loop {
        let (n, from) = timeout_at(deadline, sock.recv_from(&mut buf))
            .await
            .ok()?
            .ok()?;
        if from == target && n >= 2 && buf[..2] == query[..2] {
            return Some(buf[..n].to_vec());
        }
    }
}

async fn mdns_names(ip: Ipv4Addr, deadline: Instant) -> Names {
    let target = SocketAddr::new(ip.into(), MDNS_PORT);
    let mut names = Names::default();
    let Some(first) = udp_exchange(target, &mdns_services_query(), deadline).await else {
        return names;
    };
    parse_mdns(&first, &mut names);
    if !names.services.is_empty() {
        let q = mdns_followup_query(&names.services);
        if let Some(more) = udp_exchange(target, &q, deadline).await {
            parse_mdns(&more, &mut names);
        }
    }
    names
}

async fn netbios_names(ip: Ipv4Addr, deadline: Instant) -> Option<(String, Option<String>)> {
    let target = SocketAddr::new(ip.into(), NETBIOS_PORT);
    parse_nbstat(&udp_exchange(target, &nbstat_query(), deadline).await?)
}

async fn reverse_dns(ip: Ipv4Addr, server: Ipv4Addr, deadline: Instant) -> Option<String> {
    let target = SocketAddr::new(server.into(), DNS_PORT);
    parse_ptr(&udp_exchange(target, &ptr_query(ip), deadline).await?)
}

/// Look up the names of one host: mDNS, NetBIOS and reverse DNS, concurrently, all within one
/// 3 s deadline. Reverse DNS goes only to `dns`, the resolver chosen by [`rdns_server`]; with
/// `None` it is skipped.
pub async fn resolve_names(ip: Ipv4Addr, dns: Option<Ipv4Addr>) -> Names {
    let deadline = Instant::now() + DEADLINE;
    let rdns = async {
        match dns {
            Some(server) => reverse_dns(ip, server, deadline).await,
            None => None,
        }
    };
    let (mut names, nb, rdns) =
        tokio::join!(mdns_names(ip, deadline), netbios_names(ip, deadline), rdns);
    if let Some((name, workgroup)) = nb {
        names.netbios = Some(name);
        names.workgroup = workgroup;
    }
    names.rdns = rdns;
    names
}

const SSH_DISTROS: [&str; 10] = [
    "Ubuntu", "Debian", "Raspbian", "FreeBSD", "Fedora", "CentOS", "Alpine", "OpenWrt", "Arch",
    "Red Hat",
];

/// Whether `word` occurs in `text` with no letter or digit right before or after it, so
/// `arch` matches "Arch-1" but not "search" or "march".
fn contains_word(text: &str, word: &str) -> bool {
    let b = text.as_bytes();
    text.match_indices(word).any(|(i, _)| {
        let end = i + word.len();
        let before = i.checked_sub(1).and_then(|j| b.get(j));
        let after = b.get(end);
        !before.is_some_and(u8::is_ascii_alphanumeric)
            && !after.is_some_and(u8::is_ascii_alphanumeric)
    })
}

fn ssh_distro(p: &PortInfo) -> Option<(&'static str, String)> {
    if p.service != Service::Ssh {
        return None;
    }
    let text = p.version.as_deref().or(p.banner.as_deref())?;
    let lower = text.to_ascii_lowercase();
    let tag = if lower.contains("for_windows") {
        "Windows"
    } else {
        SSH_DISTROS
            .iter()
            .find(|d| contains_word(&lower, &d.to_ascii_lowercase()))?
    };
    Some((tag, format!("SSH banner on port {}: {text}", p.port)))
}

fn model_guess(model: &str) -> String {
    let os = if model.starts_with("Mac") || model.starts_with("iMac") {
        Some("macOS")
    } else if ["iPhone", "iPad", "iPod"]
        .iter()
        .any(|p| model.starts_with(p))
    {
        Some("iOS")
    } else if model.starts_with("AppleTV") {
        Some("tvOS")
    } else {
        None
    };
    os.map_or_else(|| model.to_string(), |os| format!("{os} ({model})"))
}

/// A one-line OS guess and the evidence behind it. Preference: SSH distribution tag, NetBIOS
/// (Windows or Samba), mDNS model, HTTP `Server`. `None` when there is no evidence.
pub fn os_guess(names: &Names, ports: &[PortInfo]) -> Option<(String, Vec<String>)> {
    let mut guesses: Vec<String> = Vec::new();
    let mut evidence: Vec<String> = Vec::new();
    if let Some((tag, ev)) = ports.iter().find_map(ssh_distro) {
        guesses.push(tag.to_string());
        evidence.push(ev);
    }
    if let Some(nb) = &names.netbios {
        // Samba (NAS boxes, Linux servers) answers NetBIOS too.
        guesses.push("Windows or Samba".to_string());
        evidence.push(format!("NetBIOS name {nb}"));
    }
    if let Some(model) = &names.model {
        guesses.push(model_guess(model));
        evidence.push(format!("mDNS model {model}"));
    }
    let server = ports.iter().find_map(|p| {
        let s = p
            .http
            .as_ref()?
            .server
            .as_deref()
            .filter(|s| !s.is_empty())?;
        Some((p.port, s))
    });
    if let Some((port, server)) = server {
        guesses.push(server.to_string());
        evidence.push(format!("HTTP Server header on port {port}: {server}"));
    }
    let evidence = evidence
        .iter()
        .map(|e| sanitize(e.as_bytes(), NAME_MAX + 64))
        .collect();
    Some((sanitize(guesses.first()?.as_bytes(), NAME_MAX), evidence))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::{HttpInfo, Service};
    use hickory_proto::op::{Message, MessageType, OpCode};
    use hickory_proto::rr::rdata::{A, PTR, SRV, TXT};
    use hickory_proto::rr::{Name, RData, Record, RecordType};

    fn name(s: &str) -> Name {
        Name::from_ascii(s).unwrap()
    }

    fn response(id: u16) -> Message {
        Message::new(id, MessageType::Response, OpCode::Query)
    }

    fn txt(items: &[&[u8]]) -> TXT {
        TXT::try_new(items.iter().map(|i| i.to_vec())).unwrap()
    }

    fn rec(n: &str, data: RData) -> Record {
        Record::from_rdata(name(n), 120, data)
    }

    fn mdns_fixture() -> Vec<u8> {
        let mut m = response(7);
        m.add_answer(rec(
            "_services._dns-sd._udp.local.",
            RData::PTR(PTR(name("_device-info._tcp.local."))),
        ));
        m.add_answer(rec(
            "_services._dns-sd._udp.local.",
            RData::PTR(PTR(name("_ssh._tcp.local."))),
        ));
        m.add_answer(rec(
            "Mac._device-info._tcp.local.",
            RData::TXT(txt(&[b"model=MacBookPro18,1", b"x=y"])),
        ));
        m.add_additional(rec(
            "Mac._ssh._tcp.local.",
            RData::SRV(SRV::new(0, 0, 22, name("macbook.local."))),
        ));
        m.add_additional(rec(
            "macbook.local.",
            RData::A(A(Ipv4Addr::new(192, 168, 1, 20))),
        ));
        m.to_vec().unwrap()
    }

    #[test]
    fn parse_mdns_model() {
        let mut n = Names::default();
        parse_mdns(&mdns_fixture(), &mut n);
        assert_eq!(n.model.as_deref(), Some("MacBookPro18,1"));
        assert_eq!(n.mdns.as_deref(), Some("macbook.local"));
        assert_eq!(n.services, ["_device-info._tcp.local", "_ssh._tcp.local"]);
    }

    #[test]
    fn parse_mdns_model_key_priority_and_printer_keys() {
        let mut m = response(1);
        m.add_answer(rec(
            "a._ipp._tcp.local.",
            RData::TXT(txt(&[b"ty=Brother HL-L2350DW"])),
        ));
        m.add_answer(rec(
            "b._device-info._tcp.local.",
            RData::TXT(txt(&[b"MD=Fallback"])),
        ));
        let mut n = Names::default();
        parse_mdns(&m.to_vec().unwrap(), &mut n);
        assert_eq!(n.model.as_deref(), Some("Fallback"));
        let mut m = response(1);
        m.add_answer(rec(
            "a._ipp._tcp.local.",
            RData::TXT(txt(&[b"ty=Brother HL-L2350DW"])),
        ));
        let mut n = Names::default();
        parse_mdns(&m.to_vec().unwrap(), &mut n);
        assert_eq!(n.model.as_deref(), Some("Brother HL-L2350DW"));
    }

    #[test]
    fn parse_mdns_caps_and_sanitises() {
        let mut m = response(1);
        for i in 0..40 {
            m.add_answer(rec(
                "_services._dns-sd._udp.local.",
                RData::PTR(PTR(name(&format!("_s{i}._tcp.local.")))),
            ));
        }
        m.add_answer(rec(
            "x.local.",
            RData::TXT(txt(&[b"model=Evil\x1b[31m\xff"])),
        ));
        let mut n = Names::default();
        parse_mdns(&m.to_vec().unwrap(), &mut n);
        assert_eq!(n.services.len(), 16);
        assert_eq!(n.model.as_deref(), Some("Evil.[31m."));
        // existing values are kept
        parse_mdns(&mdns_fixture(), &mut n);
        assert_eq!(n.model.as_deref(), Some("Evil.[31m."));
        assert_eq!(n.services.len(), 16);
    }

    #[test]
    fn mdns_queries_are_well_formed() {
        let q = Message::from_vec(&mdns_services_query()).unwrap();
        assert_eq!(q.queries.len(), 1);
        assert_eq!(q.queries[0].query_type(), RecordType::PTR);
        assert_eq!(
            q.queries[0].name().to_ascii().to_lowercase(),
            "_services._dns-sd._udp.local."
        );
        let svcs: Vec<String> = (0..20).map(|i| format!("_s{i}._tcp.local")).collect();
        let q = Message::from_vec(&mdns_followup_query(&svcs)).unwrap();
        assert_eq!(q.queries.len(), 16);
        let q = Message::from_vec(&mdns_followup_query(&["bad name!!..".into()])).unwrap();
        assert!(q.queries.len() <= 1);
    }

    fn nb_entry(name: &str, suffix: u8, flags: u16) -> Vec<u8> {
        let mut e = name.as_bytes().to_vec();
        e.resize(15, b' ');
        e.push(suffix);
        e.extend_from_slice(&flags.to_be_bytes());
        e
    }

    fn nb_response(entries: &[Vec<u8>]) -> Vec<u8> {
        let mut r = vec![0x12, 0x34, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0];
        r.push(0x20);
        r.extend_from_slice(b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
        r.push(0);
        r.extend_from_slice(&[0, 0x21, 0, 1, 0, 0, 0, 0]);
        let rdlen = 1 + entries.len() * 18 + 46;
        r.extend_from_slice(&(rdlen as u16).to_be_bytes());
        r.push(entries.len() as u8);
        for e in entries {
            r.extend_from_slice(e);
        }
        r.extend_from_slice(&[0u8; 46]); // statistics
        r
    }

    #[test]
    fn nbstat_query_shape() {
        let q = nbstat_query();
        assert_eq!(q.len(), 50);
        assert_eq!(&q[4..6], &[0, 1]);
        assert_eq!(q[12], 0x20);
        assert_eq!(&q[13..45], b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
        assert_eq!(&q[45..], &[0, 0, 0x21, 0, 1]);
    }

    #[test]
    fn parse_nbstat_name_workgroup() {
        let r = nb_response(&[
            nb_entry("OFFICE-PC", 0x00, 0x0400),
            nb_entry("WORKGROUP", 0x00, 0x8400),
            nb_entry("OFFICE-PC", 0x20, 0x0400),
            nb_entry("WORKGROUP", 0x1e, 0x8400),
        ]);
        assert_eq!(
            parse_nbstat(&r),
            Some(("OFFICE-PC".into(), Some("WORKGROUP".into())))
        );
        // no workgroup entry
        let r = nb_response(&[nb_entry("NAS", 0x00, 0x0400)]);
        assert_eq!(parse_nbstat(&r), Some(("NAS".into(), None)));
        // no unique name at all
        let r = nb_response(&[nb_entry("WORKGROUP", 0x00, 0x8400)]);
        assert_eq!(parse_nbstat(&r), None);
    }

    #[test]
    fn parse_nbstat_sanitises() {
        let r = nb_response(&[nb_entry("A\x01\u{7f}B", 0x00, 0x0400)]);
        assert!(
            parse_nbstat(&r)
                .unwrap()
                .0
                .bytes()
                .all(|b| (0x20..=0x7e).contains(&b))
        );
    }

    #[test]
    fn parse_nbstat_truncation_sweep() {
        let r = nb_response(&[
            nb_entry("OFFICE-PC", 0x00, 0x0400),
            nb_entry("WORKGROUP", 0x00, 0x8400),
        ]);
        for n in 0..r.len() {
            let _ = parse_nbstat(&r[..n]);
        }
        for b in 0..=255u8 {
            let mut g = r.clone();
            for x in g.iter_mut().skip(12) {
                *x = b;
            }
            let _ = parse_nbstat(&g);
        }
        // claims 255 names but carries none
        let mut g = nb_response(&[]);
        let idx = g.len() - 46 - 1;
        g[idx] = 255;
        assert_eq!(parse_nbstat(&g), None);
    }

    #[test]
    fn parse_mdns_truncation_sweep() {
        let r = mdns_fixture();
        for n in 0..r.len() {
            let mut names = Names::default();
            parse_mdns(&r[..n], &mut names);
        }
        for b in 0..=255u8 {
            let mut g = r.clone();
            for x in g.iter_mut().skip(12) {
                *x = b;
            }
            parse_mdns(&g, &mut Names::default());
        }
    }

    #[test]
    fn rdns_only_to_a_resolver_inside_the_network() {
        let net: Ipv4Net = "192.168.1.0/24".parse().unwrap();
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        // The router on the scanned network is used.
        assert_eq!(
            rdns_server(&[ip("192.168.1.1")], net),
            Some(Ipv4Addr::new(192, 168, 1, 1))
        );
        // Public, IPv6 and other private (VPN, other LAN) resolvers are skipped.
        for s in ["8.8.8.8", "1.1.1.1", "fe80::1", "2001:db8::53", "10.8.0.1"] {
            assert_eq!(rdns_server(&[ip(s)], net), None, "{s}");
        }
        // The first one inside the network wins, wherever it is listed.
        assert_eq!(
            rdns_server(
                &[
                    ip("1.1.1.1"),
                    ip("10.8.0.1"),
                    ip("192.168.1.53"),
                    ip("192.168.1.1")
                ],
                net
            ),
            Some(Ipv4Addr::new(192, 168, 1, 53))
        );
        assert_eq!(rdns_server(&[], net), None);
    }

    #[test]
    fn resolv_conf_parsing() {
        let text = "# comment\nsearch lan\nnameserver 192.168.1.1\nnameserver   fe80::1%en0\n\
                    nameserver 2001:db8::1 # trailing\nnameserver garbage\nnameserver\n\
                    options ndots:1\n  nameserver\t10.0.0.1\nnameservers 1.2.3.4\n";
        assert_eq!(
            parse_resolv_conf(text),
            [
                "192.168.1.1".parse::<IpAddr>().unwrap(),
                "2001:db8::1".parse().unwrap(),
                "10.0.0.1".parse().unwrap()
            ]
        );
        assert!(parse_resolv_conf("").is_empty());
        assert!(parse_resolv_conf("\u{0}\u{ff}nameserver").is_empty());
    }

    #[test]
    fn ptr_roundtrip() {
        let q = Message::from_vec(&ptr_query(Ipv4Addr::new(192, 168, 1, 20))).unwrap();
        assert_eq!(q.queries[0].query_type(), RecordType::PTR);
        assert_eq!(q.queries[0].name().to_ascii(), "20.1.168.192.in-addr.arpa.");
        let mut m = response(q.metadata.id);
        m.add_query(q.queries[0].clone());
        m.add_answer(rec(
            "20.1.168.192.in-addr.arpa.",
            RData::PTR(PTR(name("laptop.lan."))),
        ));
        assert_eq!(
            parse_ptr(&m.to_vec().unwrap()).as_deref(),
            Some("laptop.lan")
        );
        assert_eq!(parse_ptr(&response(1).to_vec().unwrap()), None);
    }

    #[test]
    fn parse_ptr_truncation_sweep() {
        let mut m = response(1);
        m.add_answer(rec(
            "20.1.168.192.in-addr.arpa.",
            RData::PTR(PTR(name("laptop.lan."))),
        ));
        let r = m.to_vec().unwrap();
        for n in 0..r.len() {
            let _ = parse_ptr(&r[..n]);
        }
        let _ = parse_ptr(&[0xff; 600]);
    }

    #[test]
    fn query_ids_vary() {
        let ids: std::collections::HashSet<[u8; 2]> = (0..8)
            .map(|_| {
                let q = nbstat_query();
                [q[0], q[1]]
            })
            .collect();
        assert!(ids.len() > 1);
    }

    fn pi(p: u16, service: Service, version: Option<&str>) -> PortInfo {
        PortInfo {
            port: p,
            service,
            version: version.map(Into::into),
            banner: None,
            http: None,
            tls: None,
            smb: None,
            rdp: None,
            redis: None,
        }
    }

    #[test]
    fn os_guess_ubuntu_from_ssh() {
        let ports = [pi(22, Service::Ssh, Some("OpenSSH_9.6p1 Ubuntu-3ubuntu13"))];
        let (g, ev) = os_guess(&Names::default(), &ports).unwrap();
        assert_eq!(g, "Ubuntu");
        assert!(ev.iter().any(|e| e.contains("Ubuntu-3ubuntu13")));
    }

    #[test]
    fn os_guess_windows_from_netbios() {
        let n = Names {
            netbios: Some("OFFICE-PC".into()),
            ..Names::default()
        };
        let (g, ev) = os_guess(&n, &[]).unwrap();
        // NetBIOS alone cannot tell Windows from a Samba server (NAS, Linux).
        assert_eq!(g, "Windows or Samba");
        assert!(ev.iter().any(|e| e.contains("OFFICE-PC")));
    }

    #[test]
    fn distro_tags_match_whole_words() {
        let guess = |v: &str| os_guess(&Names::default(), &[pi(22, Service::Ssh, Some(v))]);
        assert_eq!(guess("OpenSSH_9.6 research-build"), None);
        assert_eq!(guess("OpenSSH_9.6 march2024"), None);
        assert_eq!(guess("OpenSSH_9.6 searchd"), None);
        assert_eq!(guess("OpenSSH_9.6 Arch-1").unwrap().0, "Arch");
        assert_eq!(guess("OpenSSH_9.6 arch").unwrap().0, "Arch");
        assert_eq!(guess("OpenSSH_9.3 FreeBSD-20230719").unwrap().0, "FreeBSD");
        assert_eq!(guess("OpenSSH_8.0 Red Hat 8").unwrap().0, "Red Hat");
        // A tag only inside another word further on does not count; a whole one later does.
        assert_eq!(
            guess("OpenSSH_9.6p1 xubuntux Ubuntu-3").unwrap().0,
            "Ubuntu"
        );
    }

    #[test]
    fn os_guess_from_mdns_model_and_http() {
        let n = Names {
            model: Some("MacBookPro18,1".into()),
            ..Names::default()
        };
        let (g, _) = os_guess(&n, &[]).unwrap();
        assert_eq!(g, "macOS (MacBookPro18,1)");
        let n = Names {
            model: Some("Brother HL-L2350DW".into()),
            ..Names::default()
        };
        assert_eq!(os_guess(&n, &[]).unwrap().0, "Brother HL-L2350DW");
        let mut p = pi(80, Service::Http, None);
        p.http = Some(HttpInfo {
            status: 200,
            server: Some("lighttpd/1.4".into()),
            title: None,
            auth_scheme: None,
            location: None,
            password_form: false,
        });
        let (g, ev) = os_guess(&Names::default(), &[p]).unwrap();
        assert_eq!(g, "lighttpd/1.4");
        assert!(ev[0].contains("lighttpd/1.4"));
    }

    #[test]
    fn os_guess_priority_and_none() {
        let n = Names {
            netbios: Some("PC".into()),
            model: Some("MacBookPro18,1".into()),
            ..Names::default()
        };
        let ports = [pi(22, Service::Ssh, Some("OpenSSH_9.2p1 Debian-2"))];
        let (g, ev) = os_guess(&n, &ports).unwrap();
        assert_eq!(g, "Debian");
        assert_eq!(ev.len(), 3);
        assert_eq!(os_guess(&Names::default(), &[]), None);
        assert_eq!(
            os_guess(
                &Names::default(),
                &[pi(22, Service::Ssh, Some("OpenSSH_9.6"))]
            ),
            None
        );
    }

    #[tokio::test]
    async fn udp_replies_from_wrong_source_or_id_are_ignored() {
        use tokio::net::UdpSocket;
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = target.local_addr().unwrap();
        let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let q = nbstat_query();
        let t = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (_, from) = target.recv_from(&mut buf).await.unwrap();
            let id = [buf[0], buf[1]];
            // wrong source
            other.send_to(&[id[0], id[1], 1, 2], from).await.unwrap();
            // wrong id
            target
                .send_to(&[id[0] ^ 0xff, id[1], 3, 4], from)
                .await
                .unwrap();
            // right
            target.send_to(&[id[0], id[1], 5, 6], from).await.unwrap();
        });
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        let got = udp_exchange(addr, &q, deadline).await.unwrap();
        assert_eq!(&got[2..], &[5, 6]);
        t.await.unwrap();
        // nobody answers: None at the deadline
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(200);
        assert!(
            udp_exchange(silent.local_addr().unwrap(), &q, deadline)
                .await
                .is_none()
        );
    }
}
