//! CPE normalisation and version → CVE matching.

use super::CveStore;
use crate::error::AssessError;
use netsec_proto::v1::Severity;
use serde::{Deserialize, Serialize};

/// How sure we are that a CVE applies to the observed service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    Potential,
    Likely,
    Confirmed,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CveMatch {
    pub cve_id: String,
    pub cvss: Option<f32>,
    pub severity: Severity,
    pub kev: bool,
    pub confidence: Confidence,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epss: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epss_percentile: Option<f32>,
    /// First version outside the matched affected range (its exclusive upper bound).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed_in: Option<String>,
    /// Last affected version, when the matched range ends inclusively.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_affected: Option<String>,
}

/// (banner prefix, vendor, product). Longer/more specific prefixes first.
const ALIASES: &[(&str, &str, &str)] = &[
    ("apache tomcat", "apache", "tomcat"),
    ("apache httpd", "apache", "http_server"),
    ("apache", "apache", "http_server"),
    ("httpd", "apache", "http_server"),
    ("nginx", "nginx", "nginx"),
    ("openssh", "openbsd", "openssh"),
    ("openssl", "openssl", "openssl"),
    ("lighttpd", "lighttpd", "lighttpd"),
    ("proftpd", "proftpd", "proftpd"),
    ("vsftpd", "beasts", "vsftpd"),
    ("postfix", "postfix", "postfix"),
    ("exim", "exim", "exim"),
    ("dovecot", "dovecot", "dovecot"),
    ("mariadb", "mariadb", "mariadb"),
    ("postgresql", "postgresql", "postgresql"),
    ("samba", "samba", "samba"),
];

/// Map banner/product text to a `(vendor, product)` CPE pair, if known.
pub fn normalize(product: &str) -> Option<(String, String)> {
    let p = product.trim().to_ascii_lowercase();
    ALIASES.iter().find_map(|(key, vendor, prod)| {
        let rest = p.strip_prefix(key)?;
        let boundary = rest
            .chars()
            .next()
            .is_none_or(|c| !c.is_ascii_alphanumeric());
        boundary.then(|| ((*vendor).to_string(), (*prod).to_string()))
    })
}

fn parse(v: &str) -> Option<Vec<u64>> {
    v.trim().split('.').map(|c| c.parse::<u64>().ok()).collect()
}

fn cmp(a: &[u64], b: &[u64]) -> std::cmp::Ordering {
    for i in 0..a.len().max(b.len()) {
        let o = a.get(i).unwrap_or(&0).cmp(b.get(i).unwrap_or(&0));
        if o.is_ne() {
            return o;
        }
    }
    std::cmp::Ordering::Equal
}

/// Whether version `a` is newer than `b`; false when either cannot be parsed.
pub fn newer(a: &str, b: &str) -> bool {
    matches!((parse(a), parse(b)), (Some(a), Some(b)) if cmp(&a, &b).is_gt())
}

/// Whether `v` lies within the range. Unparseable versions or bounds never
/// match, nor does a range with no bounds at all.
pub fn version_in_range(
    v: &str,
    start: Option<&str>,
    start_incl: bool,
    end: Option<&str>,
    end_incl: bool,
) -> bool {
    if start.is_none() && end.is_none() {
        return false;
    }
    let Some(v) = parse(v) else { return false };
    if let Some(s) = start {
        let Some(s) = parse(s) else { return false };
        let o = cmp(&v, &s);
        if o.is_lt() || (o.is_eq() && !start_incl) {
            return false;
        }
    }
    if let Some(e) = end {
        let Some(e) = parse(e) else { return false };
        let o = cmp(&v, &e);
        if o.is_gt() || (o.is_eq() && !end_incl) {
            return false;
        }
    }
    true
}

/// CVEs whose affected range contains `version` for the CPE `vendor` and `product`.
pub fn match_cves(
    store: &CveStore,
    vendor: &str,
    product: &str,
    version: &str,
) -> Result<Vec<CveMatch>, AssessError> {
    let mut out: Vec<CveMatch> = Vec::new();
    for (cve, r) in store.candidates(vendor, product)? {
        if !version_in_range(
            version,
            r.version_start.as_deref(),
            r.start_incl,
            r.version_end.as_deref(),
            r.end_incl,
        ) || out.iter().any(|m| m.cve_id == cve.id)
        {
            continue;
        }
        out.push(CveMatch {
            cve_id: cve.id,
            cvss: cve.cvss,
            severity: cve.severity,
            kev: cve.kev,
            confidence: Confidence::Potential,
            epss: cve.epss,
            epss_percentile: cve.epss_percentile,
            fixed_in: r.version_end.clone().filter(|_| !r.end_incl),
            last_affected: r.version_end.clone().filter(|_| r.end_incl),
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cvedb::{CpeRange, CveRow};

    #[test]
    fn version_edges() {
        assert!(!version_in_range(
            "2.4.49",
            Some("2.4.0"),
            true,
            Some("2.4.49"),
            false
        ));
        assert!(version_in_range(
            "2.4.49",
            Some("2.4.0"),
            true,
            Some("2.4.49"),
            true
        ));
        // start inclusive / exclusive
        assert!(version_in_range("2.4.0", Some("2.4.0"), true, None, false));
        assert!(!version_in_range(
            "2.4.0",
            Some("2.4.0"),
            false,
            None,
            false
        ));
        // open ends
        assert!(version_in_range("9.9.9", Some("1.0"), true, None, false));
        assert!(version_in_range("0.1", None, false, Some("1.0"), false));
        // numeric, not lexicographic; unequal lengths
        assert!(version_in_range("2.10", Some("2.9"), true, None, false));
        assert!(version_in_range(
            "2.4",
            Some("2.4.0"),
            true,
            Some("2.4.0"),
            true
        ));
        // unparseable
        assert!(!version_in_range("garbage", Some("1"), true, None, false));
        assert!(!version_in_range("8.2p1", None, false, Some("9"), false));
        assert!(!version_in_range("", None, false, Some("9"), false));
        assert!(!version_in_range("1.0", Some("x"), true, None, false));
        // all-None range never matches
        assert!(!version_in_range("1.0", None, false, None, false));
    }

    #[test]
    fn normalize_aliases() {
        assert_eq!(
            normalize("Apache/2.4.49"),
            Some(("apache".into(), "http_server".into()))
        );
        assert_eq!(normalize("nginx"), Some(("nginx".into(), "nginx".into())));
        assert_eq!(
            normalize("OpenSSH_8.2p1"),
            Some(("openbsd".into(), "openssh".into()))
        );
        assert_eq!(normalize("totally unknown banner"), None);
        assert_eq!(normalize("nginxfoo"), None);
    }

    fn seeded() -> CveStore {
        let mut s = CveStore::open_in_memory().unwrap();
        let cve = CveRow {
            id: "CVE-2021-41773".into(),
            published_ms: 1,
            modified_ms: 2,
            cvss: Some(9.8),
            severity: Severity::Critical,
            summary: "s".into(),
            kev: true,
            kev_added_ms: Some(3),
            epss: None,
            epss_percentile: None,
        };
        let cpe = CpeRange {
            cve_id: "CVE-2021-41773".into(),
            vendor: "apache".into(),
            product: "http_server".into(),
            version_start: None,
            version_end: Some("2.4.50".into()),
            start_incl: true,
            end_incl: false,
        };
        s.upsert(&[cve], &[cpe]).unwrap();
        s
    }

    #[test]
    fn match_returns_cve() {
        let s = seeded();
        let m = match_cves(&s, "apache", "http_server", "2.4.49").unwrap();
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].cve_id, "CVE-2021-41773");
        assert_eq!(m[0].confidence, Confidence::Potential);
        assert!(m[0].kev);
        assert!(
            match_cves(&s, "apache", "http_server", "2.5.0")
                .unwrap()
                .is_empty()
        );
        assert!(
            match_cves(&s, "unknown", "thing", "2.4.49")
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn match_carries_epss() {
        let mut s = seeded();
        s.set_epss(&[crate::cvedb::epss::EpssRow {
            cve_id: "CVE-2021-41773".into(),
            score: 0.5,
            percentile: 0.9,
        }])
        .unwrap();
        let m = match_cves(&s, "apache", "http_server", "2.4.49").unwrap();
        assert_eq!(m[0].epss, Some(0.5));
        assert_eq!(m[0].epss_percentile, Some(0.9));
    }

    #[test]
    fn confidence_serde_lowercase() {
        assert_eq!(
            serde_json::to_string(&Confidence::Likely).unwrap(),
            "\"likely\""
        );
    }
}
