//! p0f-style signatures of TCP SYN and SYN+ACK packets (IPv4).
//!
//! The signature is `ver:ittl:olen:mss:wsize,scale:olayout:quirks:pclass`,
//! the notation p0f v3 uses. The rules it is matched against are in
//! `data/tcp.fp`, a small table kept by hand.

use crate::{Observation, Slot};
use std::fmt;
use std::sync::OnceLock;

const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const FIN: u8 = 0x01;
const ACK: u8 = 0x10;
/// A TCP header has room for 40 option bytes.
const MAX_LAYOUT_ITEMS: usize = 40;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpSig {
    /// Initial TTL: the TTL seen, rounded up to 32, 64, 128 or 255.
    pub ittl: u8,
    /// Length of the IP options.
    pub olen: u8,
    pub mss: Option<u16>,
    pub wsize: u16,
    pub scale: Option<u8>,
    /// TCP option layout, for example `mss,nop,ws,nop,nop,sok`.
    pub olayout: String,
    /// Comma-separated quirks: `df`, `id+`, `id-`, `ecn`, `ts1-`, `ts2+`,
    /// `opt+`, `exws`.
    pub quirks: String,
    /// The packet carries data.
    pub payload: bool,
}

impl fmt::Display for TcpSig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "4:{}:{}:", self.ittl, self.olen)?;
        match self.mss {
            Some(m) => write!(f, "{m}:")?,
            None => write!(f, "*:")?,
        }
        write!(f, "{},", self.wsize)?;
        match self.scale {
            Some(s) => write!(f, "{s}")?,
            None => write!(f, "*")?,
        }
        write!(
            f,
            ":{}:{}:{}",
            self.olayout,
            self.quirks,
            if self.payload { "+" } else { "0" }
        )
    }
}

fn initial_ttl(ttl: u8) -> u8 {
    match ttl {
        0..=32 => 32,
        33..=64 => 64,
        65..=128 => 128,
        _ => 255,
    }
}

fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(at)?, *b.get(at + 1)?]))
}

/// The signature of an IPv4 packet that carries a TCP SYN (`false`) or
/// SYN+ACK (`true`). `None` for anything else, and for truncated or
/// malformed headers.
pub fn signature(ip: &[u8]) -> Option<(bool, TcpSig)> {
    let vihl = *ip.first()?;
    if vihl >> 4 != 4 {
        return None;
    }
    let ihl = usize::from(vihl & 0x0f) * 4;
    if ihl < 20 || *ip.get(9)? != 6 {
        return None;
    }
    let frag = be16(ip, 6)?;
    // A later fragment has no TCP header; a first fragment is not trusted.
    if frag & 0x3fff != 0 {
        return None;
    }
    let df = frag & 0x4000 != 0;
    let id = be16(ip, 4)?;
    let tos = *ip.get(1)?;
    let ttl = *ip.get(8)?;
    let total = usize::from(be16(ip, 2)?);

    let tcp = ip.get(ihl..)?;
    let flags = *tcp.get(13)?;
    if flags & SYN == 0 || flags & (RST | FIN) != 0 {
        return None;
    }
    let synack = flags & ACK != 0;
    let doff = usize::from(*tcp.get(12)? >> 4) * 4;
    if doff < 20 {
        return None;
    }
    let wsize = be16(tcp, 14)?;
    let opts = tcp.get(20..doff)?;

    let mut layout: Vec<String> = Vec::new();
    let mut quirks: Vec<&str> = Vec::new();
    if df {
        quirks.push("df");
        if id != 0 {
            quirks.push("id+");
        }
    } else if id == 0 {
        quirks.push("id-");
    }
    if tos & 0x03 != 0 {
        quirks.push("ecn");
    }
    let (mut mss, mut scale) = (None, None);
    let mut i = 0;
    while i < opts.len() {
        if layout.len() >= MAX_LAYOUT_ITEMS {
            return None;
        }
        let kind = opts[i];
        match kind {
            0 => {
                let pad = &opts[i + 1..];
                layout.push(format!("eol+{}", pad.len()));
                if pad.iter().any(|b| *b != 0) {
                    quirks.push("opt+");
                }
                break;
            }
            1 => {
                layout.push("nop".into());
                i += 1;
                continue;
            }
            _ => {}
        }
        let len = usize::from(*opts.get(i + 1)?);
        if len < 2 {
            return None;
        }
        let body = opts.get(i + 2..i + len)?;
        match (kind, body.len()) {
            (2, 2) => {
                mss = Some(u16::from_be_bytes([body[0], body[1]]));
                layout.push("mss".into());
            }
            (3, 1) => {
                scale = Some(body[0]);
                if body[0] > 14 {
                    quirks.push("exws");
                }
                layout.push("ws".into());
            }
            (4, 0) => layout.push("sok".into()),
            (5, _) => layout.push("sack".into()),
            (8, 8) => {
                if body[..4] == [0; 4] {
                    quirks.push("ts1-");
                }
                if !synack && body[4..] != [0; 4] {
                    quirks.push("ts2+");
                }
                layout.push("ts".into());
            }
            _ => layout.push(format!("?{kind}")),
        }
        i += len;
    }
    Some((
        synack,
        TcpSig {
            ittl: initial_ttl(ttl),
            olen: u8::try_from(ihl - 20).ok()?,
            mss,
            wsize,
            scale,
            olayout: layout.join(","),
            quirks: quirks.join(","),
            payload: total > ihl + doff,
        },
    ))
}

#[derive(Debug, PartialEq, Eq)]
enum Wsize {
    Any,
    Exact(u16),
    MssTimes(u16),
}

#[derive(Debug)]
struct Rule {
    label: String,
    broad: bool,
    ittl: Option<u8>,
    olen: Option<u8>,
    mss: Option<u16>,
    wsize: Wsize,
    scale: Option<u8>,
    olayout: Option<String>,
    quirks: Option<String>,
    payload: Option<bool>,
}

fn any_or<T>(s: &str, f: impl FnOnce(&str) -> Option<T>) -> Option<Option<T>> {
    if s == "*" { Some(None) } else { f(s).map(Some) }
}

impl Rule {
    fn parse(label: &str, sig: &str) -> Option<Rule> {
        let f: Vec<&str> = sig.split(':').collect();
        let [ver, ittl, olen, mss, win, olayout, quirks, pclass] = f.as_slice() else {
            return None;
        };
        if *ver != "4" && *ver != "*" {
            return None;
        }
        let (wsize, scale) = win.split_once(',')?;
        let wsize = match wsize {
            "*" => Wsize::Any,
            w => match w.strip_prefix("mss*") {
                Some(n) => Wsize::MssTimes(n.parse().ok()?),
                None => Wsize::Exact(w.parse().ok()?),
            },
        };
        let (label, broad) = match label.strip_prefix("g:") {
            Some(l) => (l, true),
            None => (label, false),
        };
        if label.is_empty() {
            return None;
        }
        Some(Rule {
            label: label.to_string(),
            broad,
            ittl: any_or(ittl, |s| s.parse().ok())?,
            olen: any_or(olen, |s| s.parse().ok())?,
            mss: any_or(mss, |s| s.parse().ok())?,
            wsize,
            scale: any_or(scale, |s| s.parse().ok())?,
            olayout: any_or(olayout, |s| Some(s.to_string()))?,
            quirks: any_or(quirks, |s| Some(s.to_string()))?,
            payload: any_or(pclass, |s| match s {
                "0" => Some(false),
                "+" => Some(true),
                _ => None,
            })?,
        })
    }

    fn matches(&self, s: &TcpSig) -> bool {
        let wsize = match self.wsize {
            Wsize::Any => true,
            Wsize::Exact(w) => s.wsize == w,
            Wsize::MssTimes(n) => s
                .mss
                .is_some_and(|m| u32::from(m) * u32::from(n) == u32::from(s.wsize)),
        };
        wsize
            && self.ittl.is_none_or(|v| v == s.ittl)
            && self.olen.is_none_or(|v| v == s.olen)
            && self.mss.is_none_or(|v| Some(v) == s.mss)
            && self.scale.is_none_or(|v| Some(v) == s.scale)
            && self.olayout.as_deref().is_none_or(|v| v == s.olayout)
            && self.quirks.as_deref().is_none_or(|v| v == s.quirks)
            && self.payload.is_none_or(|v| v == s.payload)
    }
}

#[derive(Debug, Default)]
struct Rules {
    syn: Vec<Rule>,
    synack: Vec<Rule>,
    /// Lines that could not be read (0 for the bundled file; tested).
    rejected: usize,
}

fn parse_rules(text: &str) -> Rules {
    let mut rules = Rules::default();
    let mut section: Option<bool> = None;
    let mut label: Option<&str> = None;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match line {
            "[syn]" => section = Some(false),
            "[synack]" => section = Some(true),
            _ => {
                let Some((key, value)) = line.split_once('=') else {
                    rules.rejected += 1;
                    continue;
                };
                match (key.trim(), section) {
                    ("label", _) => label = Some(value.trim()),
                    ("sig", Some(synack)) => {
                        match label.and_then(|l| Rule::parse(l, value.trim())) {
                            Some(r) if synack => rules.synack.push(r),
                            Some(r) => rules.syn.push(r),
                            None => rules.rejected += 1,
                        }
                    }
                    _ => rules.rejected += 1,
                }
            }
        }
    }
    rules
}

fn rules() -> &'static Rules {
    static RULES: OnceLock<Rules> = OnceLock::new();
    RULES.get_or_init(|| parse_rules(include_str!("../data/tcp.fp")))
}

/// The label of the first rule that matches, and whether it is a broad one.
pub fn classify(synack: bool, sig: &TcpSig) -> Option<(&'static str, bool)> {
    let r = rules();
    let list = if synack { &r.synack } else { &r.syn };
    list.iter()
        .find(|rule| rule.matches(sig))
        .map(|rule| (rule.label.as_str(), rule.broad))
}

/// The observation for an IPv4 packet sent by `mac`, when it is a SYN or
/// SYN+ACK.
pub fn observe(mac: [u8; 6], ip: &[u8]) -> Option<Observation> {
    let (synack, sig) = signature(ip)?;
    let hit = classify(synack, &sig);
    Some(Observation {
        mac,
        slot: if synack {
            Slot::TcpSynAck
        } else {
            Slot::TcpSyn
        },
        text: format!("{} {sig}", if synack { "SYN+ACK" } else { "SYN" }),
        guess: hit.map(|(label, _)| label.to_string()),
        name: None,
        broad: hit.is_some_and(|(_, broad)| broad),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use proptest::prelude::*;

    pub const MSS: &[u8] = &[2, 4, 0x05, 0xb4];
    pub const NOP: &[u8] = &[1];
    pub const WS6: &[u8] = &[3, 3, 6];
    pub const WS7: &[u8] = &[3, 3, 7];
    pub const WS8: &[u8] = &[3, 3, 8];
    pub const SOK: &[u8] = &[4, 2];
    pub const TS: &[u8] = &[8, 10, 0, 0, 0, 9, 0, 0, 0, 0];
    pub const EOL: &[u8] = &[0];

    /// An IPv4 + TCP packet with the given TTL, DF bit, flags, window and options.
    pub fn packet(ttl: u8, df: bool, flags: u8, window: u16, opts: &[&[u8]]) -> Vec<u8> {
        let mut o: Vec<u8> = opts.concat();
        while !o.len().is_multiple_of(4) {
            o.push(0);
        }
        let total = 20 + 20 + o.len();
        let mut p = vec![0x45, 0];
        p.extend_from_slice(&(total as u16).to_be_bytes());
        p.extend_from_slice(&[0x12, 0x34]);
        p.extend_from_slice(&[if df { 0x40 } else { 0 }, 0]);
        p.extend_from_slice(&[ttl, 6, 0, 0]);
        p.extend_from_slice(&[192, 168, 1, 20, 192, 168, 1, 10]);
        p.extend_from_slice(&[0xc0, 0x00, 0x01, 0xbb]);
        p.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0]);
        p.push((((20 + o.len()) / 4) as u8) << 4);
        p.push(flags);
        p.extend_from_slice(&window.to_be_bytes());
        p.extend_from_slice(&[0, 0, 0, 0]);
        p.extend_from_slice(&o);
        p
    }

    const MAC: [u8; 6] = [0x3c, 0x22, 0xfb, 1, 2, 3];

    #[test]
    fn bundled_rules_all_parse() {
        let r = rules();
        assert_eq!(r.rejected, 0);
        assert!(r.syn.len() >= 7 && r.synack.len() >= 6);
    }

    #[test]
    fn linux_syn() {
        let p = packet(64, true, SYN, 64240, &[MSS, SOK, TS, NOP, WS7]);
        let o = observe(MAC, &p).unwrap();
        assert_eq!(o.slot, Slot::TcpSyn);
        assert_eq!(o.text, "SYN 4:64:0:1460:64240,7:mss,sok,ts,nop,ws:df,id+:0");
        assert_eq!(o.guess.as_deref(), Some("Linux 3.x or newer, or Android"));
        assert!(!o.broad);
    }

    #[test]
    fn apple_synack() {
        let p = packet(
            64,
            true,
            SYN | ACK,
            65535,
            &[MSS, NOP, WS6, NOP, NOP, TS, SOK, EOL],
        );
        let o = observe(MAC, &p).unwrap();
        assert_eq!(o.slot, Slot::TcpSynAck);
        assert_eq!(
            o.text,
            "SYN+ACK 4:64:0:1460:65535,6:mss,nop,ws,nop,nop,ts,sok,eol+1:df,id+:0"
        );
        assert_eq!(
            o.guess.as_deref(),
            Some("macOS, iOS or another Apple system")
        );
    }

    #[test]
    fn windows_exact_and_broad() {
        let p = packet(128, true, SYN | ACK, 65535, &[MSS, NOP, WS8, NOP, NOP, SOK]);
        let o = observe(MAC, &p).unwrap();
        assert_eq!(o.guess.as_deref(), Some("Windows 7 or newer"));
        assert!(!o.broad);
        // TTL 128 with a layout no exact rule knows: the broad rule.
        let p = packet(128, true, SYN | ACK, 8192, &[MSS]);
        let o = observe(MAC, &p).unwrap();
        assert_eq!(o.guess.as_deref(), Some("Windows"));
        assert!(o.broad);
    }

    #[test]
    fn ttl_is_rounded_up() {
        // One hop away from a Linux host: still initial TTL 64.
        let p = packet(63, true, SYN, 29200, &[MSS, SOK, TS, NOP, WS7]);
        assert_eq!(signature(&p).unwrap().1.ittl, 64);
        assert_eq!(initial_ttl(200), 255);
        assert_eq!(initial_ttl(20), 32);
    }

    #[test]
    fn unknown_layout_has_no_guess() {
        let p = packet(64, false, SYN, 1024, &[MSS]);
        let o = observe(MAC, &p).unwrap();
        assert_eq!(o.text, "SYN 4:64:0:1460:1024,*:mss::0");
        assert_eq!(o.guess, None);
    }

    #[test]
    fn only_syn_packets_have_a_signature() {
        assert!(signature(&packet(64, true, ACK, 1024, &[])).is_none());
        assert!(signature(&packet(64, true, SYN | RST, 1024, &[])).is_none());
        assert!(signature(&packet(64, true, SYN | FIN, 1024, &[])).is_none());
        // UDP.
        let mut p = packet(64, true, SYN, 1024, &[MSS]);
        p[9] = 17;
        assert!(signature(&p).is_none());
        // A later fragment.
        let mut p = packet(64, true, SYN, 1024, &[MSS]);
        p[7] = 8;
        assert!(signature(&p).is_none());
    }

    #[test]
    fn malformed_options_are_refused() {
        // Option length 0 would loop forever; length past the header is cut off.
        assert!(signature(&packet(64, true, SYN, 1024, &[&[2, 0, 0, 0]])).is_none());
        assert!(signature(&packet(64, true, SYN, 1024, &[&[2, 9, 0, 0]])).is_none());
        // Truncated inside the options.
        let p = packet(64, true, SYN, 1024, &[MSS, SOK, TS, NOP, WS7]);
        assert!(signature(&p[..p.len() - 3]).is_none());
        assert!(signature(&[]).is_none());
    }

    #[test]
    fn rule_wsize_forms() {
        let r = Rule::parse("x", "4:64:0:*:mss*20,7:*:*:0").unwrap();
        let (_, s) = signature(&packet(64, true, SYN, 29200, &[MSS, WS7])).unwrap();
        assert!(r.matches(&s));
        let (_, s) = signature(&packet(64, true, SYN, 29201, &[MSS, WS7])).unwrap();
        assert!(!r.matches(&s));
        assert!(Rule::parse("x", "4:64:0:*:65535:*:*:0").is_none());
        assert!(Rule::parse("x", "6:64:0:*:*,*:*:*:0").is_none());
        assert!(Rule::parse("g:", "4:64:0:*:*,*:*:*:0").is_none());
    }

    proptest! {
        #[test]
        fn tcp_never_panics(data in proptest::collection::vec(any::<u8>(), 0..120)) {
            let _ = observe(MAC, &data);
        }

        #[test]
        fn tcp_never_panics_on_mutated_syn(at in 0usize..60, v in any::<u8>(), cut in 0usize..60) {
            let mut p = packet(64, true, SYN, 65535, &[MSS, NOP, WS6, NOP, NOP, TS, SOK, EOL]);
            let n = p.len();
            p[at % n] = v;
            p.truncate(n - cut % n);
            if let Some(o) = observe(MAC, &p) {
                prop_assert!(o.text.len() <= crate::TEXT_MAX);
            }
        }
    }
}
