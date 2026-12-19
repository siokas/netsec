//! Certificate transparency through crt.sh: hostnames of a domain seen in
//! public certificate logs, and certificates about to lapse.
//!
//! The answer is hostile input of up to 16 MiB: it is read entry by entry and
//! filtered as it is read (only names of the domain are held, in a bounded
//! map), a cut answer keeps its whole entries, names examined are capped per
//! entry and in all, and at most 500 names are kept.

use std::collections::BTreeMap;

use netsec_proto::v1::Severity;
use serde::Deserialize;

use super::{CHECK_CT, ExternalFinding};
use crate::cvedb::nvd::parse_ts_ms;
use crate::engagement::valid_dns_name;
use crate::report::date;

/// Most hostnames kept per domain.
pub const MAX_HOSTNAMES: usize = 500;
/// Longest crt.sh answer read.
pub const CRTSH_MAX_BODY: usize = 16 * 1024 * 1024;
/// Most names of one certificate examined.
pub const MAX_NAMES_PER_ENTRY: usize = 1_000;
/// Most names examined in one answer.
pub const MAX_NAMES_EXAMINED: usize = 200_000;
/// Names listed in the `hostnames` evidence.
const LISTED: usize = 50;
/// Most `expiry` findings per domain.
const MAX_EXPIRY: usize = 20;
const DAY_MS: i64 = 86_400_000;

#[derive(Deserialize)]
struct RawEntry {
    #[serde(default)]
    name_value: Option<String>,
    #[serde(default)]
    not_before: Option<String>,
    #[serde(default)]
    not_after: Option<String>,
}

const NOT_A_LIST: &str = "the crt.sh answer is not a JSON list of certificates";

fn skip_ws(b: &[u8], mut pos: usize) -> usize {
    while b.get(pos).is_some_and(u8::is_ascii_whitespace) {
        pos += 1;
    }
    pos
}

/// Hostnames of one domain: name -> (not_before, not_after) of its newest
/// certificate (largest not_before).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Hostnames {
    pub names: BTreeMap<String, (i64, i64)>,
    /// More than [`MAX_HOSTNAMES`] names were seen, a cap on the names examined
    /// was hit, or the answer was not read whole. A cut list resolves nothing.
    pub truncated: bool,
}

/// The name as kept, if it is `domain` or under it: trimmed, lower-cased,
/// one trailing dot dropped, a leading `*.` kept as written.
fn keep_name(raw: &str, domain: &str) -> Option<String> {
    let t = raw.trim();
    let n = t.strip_suffix('.').unwrap_or(t).to_ascii_lowercase();
    let bare = n.strip_prefix("*.").unwrap_or(&n);
    let under = bare == domain
        || bare
            .strip_suffix(domain)
            .is_some_and(|head| head.ends_with('.'));
    (valid_dns_name(bare) && under).then_some(n)
}

/// Names of one entry kept as they are read; the map never grows past
/// `4 * MAX_HOSTNAMES + 1` names. False when a cap on names examined was hit.
fn add_entry(
    names: &mut BTreeMap<String, (i64, i64)>,
    examined: &mut usize,
    domain: &str,
    raw: RawEntry,
) -> bool {
    let (Some(nb), Some(na)) = (
        raw.not_before.as_deref().and_then(parse_ts_ms),
        raw.not_after.as_deref().and_then(parse_ts_ms),
    ) else {
        return true;
    };
    let dates = (nb, na);
    let value = raw.name_value.unwrap_or_default();
    for (i, raw_name) in value.split('\n').enumerate() {
        if i >= MAX_NAMES_PER_ENTRY || *examined >= MAX_NAMES_EXAMINED {
            return false;
        }
        *examined += 1;
        let Some(n) = keep_name(raw_name, domain) else {
            continue;
        };
        let slot = names.entry(n).or_insert(dates);
        if dates > *slot {
            *slot = dates;
        }
        // Bounded memory: only the first names in sorted order can be
        // kept, so the rest is dropped as it grows.
        if names.len() > 4 * MAX_HOSTNAMES {
            while names.len() > MAX_HOSTNAMES + 1 {
                names.pop_last();
            }
        }
    }
    true
}

/// Reads a JSON array entry by entry and keeps only the hostnames of
/// `domain` (see [`keep_name`]), each with its newest certificate's dates.
/// A `cut` body yields the whole entries before the cut, marked truncated; an
/// unfinished body that was not cut is an error. Entries whose dates do not
/// parse are skipped. At most [`MAX_NAMES_PER_ENTRY`] names per entry and
/// [`MAX_NAMES_EXAMINED`] in all are examined; past either cap reading stops
/// and the list is marked truncated. The error text carries nothing from the body.
pub fn parse_crtsh(body: &[u8], cut: bool, domain: &str) -> Result<Hostnames, String> {
    let mut names: BTreeMap<String, (i64, i64)> = BTreeMap::new();
    let mut examined = 0usize;
    let finish = |mut names: BTreeMap<String, (i64, i64)>, complete: bool| {
        let mut more = false;
        while names.len() > MAX_HOSTNAMES {
            names.pop_last();
            more = true;
        }
        Hostnames {
            names,
            truncated: more || !complete,
        }
    };
    let partial = |names| {
        if cut {
            Ok(finish(names, false))
        } else {
            Err(NOT_A_LIST.to_string())
        }
    };
    let mut pos = skip_ws(body, 0);
    if body.get(pos) != Some(&b'[') {
        return Err(NOT_A_LIST.into());
    }
    pos += 1;
    let mut first = true;
    loop {
        pos = skip_ws(body, pos);
        match body.get(pos) {
            None => return partial(names),
            Some(b']') => {
                if skip_ws(body, pos + 1) != body.len() {
                    return Err(NOT_A_LIST.into());
                }
                return Ok(finish(names, true));
            }
            Some(b',') if !first => {
                pos = skip_ws(body, pos + 1);
                if pos >= body.len() {
                    return partial(names);
                }
            }
            Some(_) if first => {}
            Some(_) => return Err(NOT_A_LIST.into()),
        }
        first = false;
        let rest = body.get(pos..).unwrap_or(&[]);
        let mut it = serde_json::Deserializer::from_slice(rest).into_iter::<RawEntry>();
        match it.next() {
            Some(Ok(raw)) => {
                pos += it.byte_offset();
                if !add_entry(&mut names, &mut examined, domain, raw) {
                    // A cap was hit: what was read so far, marked cut.
                    return Ok(finish(names, false));
                }
            }
            Some(Err(e)) if e.is_eof() => return partial(names),
            _ => return Err(NOT_A_LIST.into()),
        }
    }
}

pub fn ct_findings(domain: &str, h: &Hostnames, now_ms: i64) -> Vec<ExternalFinding> {
    let d = domain;
    let mut out = Vec::new();
    let n = h.names.len();
    if n == 0 {
        return out;
    }
    let mut listed: Vec<&str> = h.names.keys().take(LISTED).map(String::as_str).collect();
    let more = n.saturating_sub(LISTED);
    let mut evidence = String::from("Hostnames: ");
    evidence.push_str(&listed.join(", "));
    if more > 0 {
        evidence.push_str(&format!(" and {more} more"));
    }
    evidence.push('.');
    if h.truncated {
        evidence.push_str(&format!(
            "\nThe list may be incomplete: it was cut at {MAX_HOSTNAMES} hostnames, or the crt.sh answer was not read in full."
        ));
    }
    listed.clear();
    out.push(ExternalFinding::raised(
        CHECK_CT,
        d,
        d,
        "hostnames",
        Severity::Info,
        format!("{n} hostnames of {d} appear in public certificate logs"),
        evidence,
        "Confirm that each hostname is known and still needed.\nRemove DNS records and services that are no longer used.\nMake sure each one still in use is patched and monitored.".into(),
    ));
    let lo = now_ms - 30 * DAY_MS;
    let hi = now_ms + 14 * DAY_MS;
    let mut lapsing: Vec<(&String, i64, i64)> = h
        .names
        .iter()
        .filter(|(_, (_, na))| (lo..=hi).contains(na))
        .map(|(name, (nb, na))| (name, *nb, *na))
        .collect();
    lapsing.sort_by(|a, b| (a.2, a.0).cmp(&(b.2, b.0)));
    for (name, nb, na) in lapsing.into_iter().take(MAX_EXPIRY) {
        let when = if na < now_ms { "expired" } else { "expires" };
        out.push(ExternalFinding::raised(
            CHECK_CT,
            d,
            name,
            "expiry",
            Severity::Low,
            format!("Certificate for {name} {when} on {}", date(na)),
            format!(
                "Newest certificate in the public logs: valid {} to {}. A renewal may not be logged yet.",
                date(nb),
                date(na)
            ),
            format!("Check the certificate that {name} serves now and renew it if it is the one in the logs.\nIf {name} is no longer used, remove its DNS record and the service."),
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cvedb::nvd::parse_ts_ms;
    use netsec_proto::v1::Severity;

    const D: &str = "example.com";

    fn entry(names: &str, nb: &str, na: &str) -> String {
        serde_json::json!({
            "issuer_ca_id": 1,
            "name_value": names,
            "not_before": nb,
            "not_after": na,
            "id": 42
        })
        .to_string()
    }

    fn body(entries: &[String]) -> Vec<u8> {
        format!("[{}]", entries.join(",")).into_bytes()
    }

    fn answer(entries: &[String]) -> Hostnames {
        parse_crtsh(&body(entries), false, D).unwrap()
    }

    fn now() -> i64 {
        parse_ts_ms("2026-12-19").unwrap()
    }

    #[test]
    fn keeps_the_domain_and_its_subdomains() {
        let a = answer(&[entry(
            "example.com\nwww.example.com\n*.example.com\nother.org\nevil-example.com\nWWW.Example.com.",
            "2026-01-01T00:00:00",
            "2027-01-01T00:00:00",
        )]);
        let h = a;
        assert_eq!(
            h.names.keys().collect::<Vec<_>>(),
            ["*.example.com", "example.com", "www.example.com"]
        );
        assert!(!h.truncated);
    }

    #[test]
    fn cut_answer_keeps_whole_entries() {
        let e: Vec<String> = (0..3)
            .map(|i| entry(&format!("h{i}.example.com"), "2026-01-01", "2027-01-01"))
            .collect();
        let full = body(&e);
        let cut_at = full.len() - e[2].len() / 2;
        let a = parse_crtsh(&full[..cut_at], true, D).unwrap();
        assert_eq!(a.names.len(), 2);
        assert!(a.truncated);
        let a = parse_crtsh(&full, false, D).unwrap();
        assert_eq!(a.names.len(), 3);
        assert!(!a.truncated);
        let a = parse_crtsh(b"[]", false, D).unwrap();
        assert!(a.names.is_empty());
        assert!(!a.truncated);
        let a = parse_crtsh(b"  [ ]  ", false, D).unwrap();
        assert!(!a.truncated);
        assert!(parse_crtsh(b"<html>", false, D).is_err());
        assert!(parse_crtsh(b"<html>", true, D).is_err());
        assert!(parse_crtsh(b"", false, D).is_err());
        // Not cut, yet unfinished: an error, not a short answer.
        assert!(parse_crtsh(&full[..cut_at], false, D).is_err());
        assert!(parse_crtsh(b"[{}, 5]", false, D).is_err());
        assert!(parse_crtsh(b"[{}] trailing", false, D).is_err());
        // Deep nesting does not overflow the stack.
        let deep = format!("[{}{}]", "[".repeat(100_000), "]".repeat(100_000));
        assert!(parse_crtsh(deep.as_bytes(), false, D).is_err());
        // Error text carries nothing from the body.
        let e = parse_crtsh(b"<script>x</script>", false, D).unwrap_err();
        assert!(!e.contains("script"), "{e}");
    }

    #[test]
    fn entries_with_bad_dates_are_skipped() {
        let a = answer(&[
            entry("a.example.com", "yesterday", "2027-01-01"),
            entry("b.example.com", "2026-01-01", "2027-01-01"),
        ]);
        assert_eq!(a.names.keys().collect::<Vec<_>>(), ["b.example.com"]);
    }

    #[test]
    fn more_than_500_names_are_cut() {
        let names: Vec<String> = (0..501).map(|i| format!("h{i:03}.example.com")).collect();
        let a = answer(&[entry(&names.join("\n"), "2026-01-01", "2027-01-01")]);
        assert_eq!(a.names.len(), 500);
        assert!(a.truncated);
        // An incomplete answer is marked truncated too.
        let b = body(&[entry("x.example.com", "2026-01-01", "2027-01-01")]);
        assert!(parse_crtsh(&b[..b.len() - 1], true, D).unwrap().truncated);
    }

    #[test]
    fn hostile_names_are_dropped() {
        let long = format!("{}.example.com", "a".repeat(300));
        let a = answer(&[entry(
            &format!(
                "a b.example.com\nx\u{0}.example.com\n{long}\n*.*.example.com\nok.example.com"
            ),
            "2026-01-01",
            "2027-01-01",
        )]);
        assert_eq!(a.names.keys().collect::<Vec<_>>(), ["ok.example.com"]);
    }

    fn hosts(v: &[(&str, &str, &str)]) -> Hostnames {
        let entries: Vec<String> = v.iter().map(|(n, b, a)| entry(n, b, a)).collect();
        answer(&entries)
    }

    #[test]
    fn hostile_body_stays_bounded_and_is_cut() {
        // One entry of millions of tiny names: only names of the domain are
        // held, and the per-entry cap stops the read.
        let tiny = "a\n".repeat(2_000_000);
        let h = parse_crtsh(&body(&[entry(&tiny, "2026-01-01", "2027-01-01")]), false, D).unwrap();
        assert!(h.names.is_empty());
        assert!(h.truncated);
        // Many entries under the per-entry cap: the total cap stops the read.
        let per = "x.example.com\n".repeat(MAX_NAMES_PER_ENTRY - 1);
        let e = entry(&per, "2026-01-01", "2027-01-01");
        let n = MAX_NAMES_EXAMINED / (MAX_NAMES_PER_ENTRY - 1) + 2;
        let h = parse_crtsh(&body(&vec![e; n]), false, D).unwrap();
        assert_eq!(h.names.keys().collect::<Vec<_>>(), ["x.example.com"]);
        assert!(h.truncated);
        // Distinct names of the domain across entries: at most 500 kept.
        let many: Vec<String> = (0..3000)
            .map(|i| entry(&format!("h{i:04}.example.com"), "2026-01-01", "2027-01-01"))
            .collect();
        let h = parse_crtsh(&body(&many), false, D).unwrap();
        assert_eq!(h.names.len(), MAX_HOSTNAMES);
        assert!(h.truncated);
        // Exactly at the per-entry cap is whole.
        let names: Vec<String> = (0..MAX_NAMES_PER_ENTRY)
            .map(|i| format!("h{i}.example.com"))
            .collect();
        let h = parse_crtsh(
            &body(&[entry(&names.join("\n"), "2026-01-01", "2027-01-01")]),
            false,
            D,
        )
        .unwrap();
        assert_eq!(h.names.len(), MAX_HOSTNAMES);
        let few: Vec<String> = (0..10).map(|i| format!("h{i}.example.com")).collect();
        let h = parse_crtsh(
            &body(&[entry(&few.join("\n"), "2026-01-01", "2027-01-01")]),
            false,
            D,
        )
        .unwrap();
        assert!(!h.truncated);
    }

    #[test]
    fn expiry_window() {
        let exp = |f: &[ExternalFinding]| {
            f.iter()
                .filter(|x| x.condition == "expiry")
                .map(|x| x.title.clone())
                .collect::<Vec<_>>()
        };
        let f = ct_findings(
            D,
            &hosts(&[("www.example.com", "2026-09-25", "2026-12-25")]),
            now(),
        );
        let e: Vec<&ExternalFinding> = f.iter().filter(|x| x.condition == "expiry").collect();
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].severity, Severity::Low);
        assert_eq!(e[0].target, "www.example.com");
        assert_eq!(e[0].entry, D);
        assert!(
            e[0].title.contains("expires on 2026-12-25"),
            "{}",
            e[0].title
        );
        assert!(e[0].evidence.contains("A renewal may not be logged yet."));
        let f = ct_findings(
            D,
            &hosts(&[("www.example.com", "2026-08-25", "2026-11-25")]),
            now(),
        );
        assert!(exp(&f)[0].contains("expired on 2026-11-25"));
        let f = ct_findings(
            D,
            &hosts(&[("www.example.com", "2026-08-10", "2026-11-10")]),
            now(),
        );
        assert!(exp(&f).is_empty());
        let f = ct_findings(
            D,
            &hosts(&[("www.example.com", "2026-11-01", "2027-02-01")]),
            now(),
        );
        assert!(exp(&f).is_empty());
        let f = ct_findings(
            D,
            &hosts(&[
                ("www.example.com", "2026-09-25", "2026-12-25"),
                ("www.example.com", "2026-12-01", "2027-06-01"),
            ]),
            now(),
        );
        assert!(exp(&f).is_empty());
        let many: Vec<(String, &str, &str)> = (0..25)
            .map(|i| (format!("h{i}.example.com"), "2026-09-25", "2026-12-25"))
            .collect();
        let v: Vec<(&str, &str, &str)> =
            many.iter().map(|(n, b, a)| (n.as_str(), *b, *a)).collect();
        assert_eq!(exp(&ct_findings(D, &hosts(&v), now())).len(), 20);
    }

    #[test]
    fn hostnames_info() {
        let f = ct_findings(
            D,
            &hosts(&[(
                "example.com\nwww.example.com\nmail.example.com",
                "2026-01-01",
                "2027-06-01",
            )]),
            now(),
        );
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::Info);
        assert_eq!(f[0].condition, "hostnames");
        assert_eq!(f[0].target, D);
        assert_eq!(
            f[0].title,
            "3 hostnames of example.com appear in public certificate logs"
        );
        assert_eq!(f[0].remediation.lines().count(), 3);
        assert!(ct_findings(D, &hosts(&[]), now()).is_empty());
        let names: Vec<String> = (0..60).map(|i| format!("h{i:02}.example.com")).collect();
        let f = ct_findings(
            D,
            &hosts(&[(&names.join("\n"), "2026-01-01", "2027-06-01")]),
            now(),
        );
        assert!(f[0].evidence.contains("and 10 more"), "{}", f[0].evidence);
    }
}
