//! Shodan InternetDB: what the internet already knows about a public address.
//!
//! The answer is hostile input of up to 64 KiB: lists and strings are capped,
//! CVE ids are kept only in their exact form, and nothing is claimed beyond
//! what Shodan says.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use netsec_proto::v1::Severity;
use serde::Deserialize;

use super::{CHECK_EXPOSURE, ExternalFinding};

/// Longest InternetDB answer read.
pub const INTERNETDB_MAX_BODY: usize = 64 * 1024;
const MAX_PORTS: usize = 200;
const MAX_STRINGS: usize = 100;
const MAX_STRING_LEN: usize = 255;
/// Most CVE ids kept (and looked up in the known-exploited list).
const MAX_CVES: usize = 1_000;
/// CVE ids listed in the evidence.
const LISTED_CVES: usize = 30;

/// What InternetDB lists for one address, capped.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InternetDb {
    pub ports: Vec<u16>,
    pub cpes: Vec<String>,
    pub hostnames: Vec<String>,
    pub tags: Vec<String>,
    pub vulns: Vec<String>,
}

#[derive(Deserialize)]
struct Raw {
    #[serde(default)]
    ports: Vec<u16>,
    #[serde(default)]
    cpes: Vec<String>,
    #[serde(default)]
    hostnames: Vec<String>,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    vulns: Vec<String>,
}

fn clean(v: Vec<String>) -> Vec<String> {
    v.into_iter()
        .filter(|s| !s.is_empty() && s.len() <= MAX_STRING_LEN && !s.chars().any(char::is_control))
        .take(MAX_STRINGS)
        .collect()
}

/// `CVE-` four digits `-` four or more digits.
fn cve_id(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() <= 32
        && b.starts_with(b"CVE-")
        && b.get(4..8)
            .is_some_and(|y| y.iter().all(u8::is_ascii_digit))
        && b.get(8) == Some(&b'-')
        && b.get(9..)
            .is_some_and(|n| n.len() >= 4 && n.iter().all(u8::is_ascii_digit))
}

/// The error text carries nothing from the body.
pub fn parse_internetdb(body: &[u8]) -> Result<InternetDb, String> {
    let raw: Raw = serde_json::from_slice(body)
        .map_err(|_| "the InternetDB answer is not the expected JSON".to_string())?;
    let mut ports = raw.ports;
    ports.sort_unstable();
    ports.dedup();
    ports.truncate(MAX_PORTS);
    Ok(InternetDb {
        ports,
        cpes: clean(raw.cpes),
        hostnames: clean(raw.hostnames),
        tags: clean(raw.tags),
        // Exact CVE ids first, then the cap: every kept id is looked up in the
        // known-exploited list; only the evidence lists fewer.
        vulns: raw
            .vulns
            .into_iter()
            .filter(|v| cve_id(v))
            .take(MAX_CVES)
            .collect(),
    })
}

fn list(v: &[String]) -> String {
    if v.is_empty() {
        "none".into()
    } else {
        v.join(", ")
    }
}

/// `kev`: the listed CVE ids the local CVE store flags as known exploited.
pub fn exposure_findings(
    address: Ipv4Addr,
    db: &InternetDb,
    kev: &BTreeSet<String>,
) -> Vec<ExternalFinding> {
    let a = address.to_string();
    let mut out = Vec::new();
    if !db.ports.is_empty() || !db.hostnames.is_empty() || !db.tags.is_empty() {
        let ports: Vec<String> = db.ports.iter().map(ToString::to_string).collect();
        out.push(ExternalFinding::raised(
            CHECK_EXPOSURE,
            &a,
            &a,
            "listing",
            Severity::Info,
            format!("Shodan lists {} open ports on {a}", db.ports.len()),
            format!(
                "Ports: {}\nHostnames: {}\nTags: {}\nSoftware (CPE): {}\nShodan says it refreshes this data weekly; it may be out of date.",
                list(&ports),
                list(&db.hostnames),
                list(&db.tags),
                list(&db.cpes)
            ),
            "Confirm that each listed port should be reachable from the internet.\nClose the ports that need not be public at the firewall.".into(),
        ));
    }
    let ids: BTreeSet<&String> = db.vulns.iter().collect();
    if !ids.is_empty() {
        let n = ids.len();
        let shown: Vec<&str> = ids.iter().take(LISTED_CVES).map(|s| s.as_str()).collect();
        let mut evidence = format!(
            "Shodan associates these CVEs with the software it saw; not verified by netsec: {}",
            shown.join(", ")
        );
        if n > LISTED_CVES {
            evidence.push_str(&format!(" and {} more", n - LISTED_CVES));
        }
        let known: Vec<&str> = ids
            .iter()
            .filter(|id| kev.contains(id.as_str()))
            .map(|s| s.as_str())
            .collect();
        let severity = if known.is_empty() {
            Severity::Medium
        } else {
            evidence.push_str(&format!(
                " Listed as known exploited (CISA KEV): {}.",
                known.join(", ")
            ));
            Severity::High
        };
        out.push(ExternalFinding::raised(
            CHECK_EXPOSURE,
            &a,
            &a,
            "vulns",
            severity,
            format!("Shodan associates {n} CVEs with {a}"),
            evidence,
            "Confirm which software and version the address actually runs.\nFor each CVE that applies, install the vendor's fix or take the service off the internet.\nIf the service need not be public, close the port at the firewall.".into(),
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use netsec_proto::v1::Severity::*;

    const BODY: &str = r#"{"cpes":["cpe:/a:openbsd:openssh:8.2"],"hostnames":["mail.example.com"],"ip":"1.1.1.1","ports":[22,443],"tags":["vpn"],"vulns":["CVE-2023-38408","CVE-2020-15778"]}"#;
    const A: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);

    fn conds(f: &[ExternalFinding]) -> Vec<(String, Severity)> {
        f.iter()
            .map(|x| (x.condition.clone(), x.severity))
            .collect()
    }

    #[test]
    fn listing_and_vulns() {
        let db = parse_internetdb(BODY.as_bytes()).unwrap();
        let f = exposure_findings(A, &db, &BTreeSet::new());
        assert_eq!(
            conds(&f),
            [("listing".to_string(), Info), ("vulns".to_string(), Medium)]
        );
        assert_eq!(f[0].title, "Shodan lists 2 open ports on 1.1.1.1");
        assert_eq!(f[1].title, "Shodan associates 2 CVEs with 1.1.1.1");
        assert!(f[1].evidence.starts_with("Shodan associates these CVEs with the software it saw; not verified by netsec: CVE-2020-15778, CVE-2023-38408"), "{}", f[1].evidence);
        assert_eq!(f[0].target, "1.1.1.1");
        assert_eq!(f[0].entry, "1.1.1.1");
        assert_eq!(f[1].remediation.lines().count(), 3);
        let kev: BTreeSet<String> = ["CVE-2023-38408".to_string()].into();
        let f = exposure_findings(A, &db, &kev);
        assert_eq!(f[1].severity, High);
        assert!(
            f[1].evidence
                .ends_with(" Listed as known exploited (CISA KEV): CVE-2023-38408.")
        );
        // Nothing listed: nothing raised.
        let db = parse_internetdb(br#"{"ip":"1.1.1.1"}"#).unwrap();
        assert!(exposure_findings(A, &db, &BTreeSet::new()).is_empty());
    }

    #[test]
    fn more_than_30_cves_are_counted() {
        let ids: Vec<String> = (0..31)
            .map(|i| format!("\"CVE-2020-{:04}\"", 1000 + i))
            .collect();
        let body = format!(r#"{{"vulns":[{}]}}"#, ids.join(","));
        let db = parse_internetdb(body.as_bytes()).unwrap();
        let f = exposure_findings(A, &db, &BTreeSet::new());
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].title, "Shodan associates 31 CVEs with 1.1.1.1");
        assert!(f[0].evidence.ends_with(" and 1 more"), "{}", f[0].evidence);
        assert!(!f[0].evidence.contains("CVE-2020-1030"));
    }

    #[test]
    fn known_exploited_cve_past_the_listed_ones_counts() {
        let mut ids: Vec<String> = (0..149)
            .map(|i| format!("\"CVE-2020-{:04}\"", 1000 + i))
            .collect();
        ids.insert(0, "\"junk\"".into());
        ids.push("\"CVE-2024-99999\"".into());
        let body = format!(r#"{{"vulns":[{}]}}"#, ids.join(","));
        let db = parse_internetdb(body.as_bytes()).unwrap();
        assert_eq!(db.vulns.len(), 150);
        let kev: BTreeSet<String> = ["CVE-2024-99999".to_string()].into();
        let f = exposure_findings(A, &db, &kev);
        assert_eq!(f[0].severity, High);
        assert_eq!(f[0].title, "Shodan associates 150 CVEs with 1.1.1.1");
        assert!(f[0].evidence.contains(" and 120 more"), "{}", f[0].evidence);
        assert!(
            f[0].evidence
                .ends_with(" Listed as known exploited (CISA KEV): CVE-2024-99999.")
        );
    }

    #[test]
    fn hostile_fields() {
        let db =
            parse_internetdb(br#"{"vulns":["<script>","CVE-2020-1","CVE-2020-12345x"]}"#).unwrap();
        assert!(db.vulns.is_empty());
        assert!(exposure_findings(A, &db, &BTreeSet::new()).is_empty());
        assert!(parse_internetdb(br#"{"ports":["x"]}"#).is_err());
        assert!(parse_internetdb(br#"{"ports":[70000]}"#).is_err());
        assert!(parse_internetdb(b"<html>").is_err());
        let e = parse_internetdb(br#"{"ports":["<script>"]}"#).unwrap_err();
        assert!(!e.contains("script"), "{e}");
        let long = "h".repeat(300);
        let many: Vec<String> = (0..150).map(|i| format!("\"t{i}\"")).collect();
        let body = format!(
            r#"{{"hostnames":["{long}","ok.example.com","bad\u0007name"],"tags":[{}],"ports":[{}]}}"#,
            many.join(","),
            (0..300)
                .map(|i| i.to_string())
                .collect::<Vec<_>>()
                .join(",")
        );
        let db = parse_internetdb(body.as_bytes()).unwrap();
        assert_eq!(db.hostnames, ["ok.example.com"]);
        assert_eq!(db.tags.len(), 100);
        assert_eq!(db.ports.len(), 200);
    }
}
