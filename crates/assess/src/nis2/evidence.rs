//! The eight evidence rules: what netsec's stored results say about each automatic control.
//! Absent data is `NotAssessed`, never `Met`.

use netsec_proto::v1::{DeviceRisk, Severity};
use serde::{Deserialize, Serialize};

use super::Status;
use crate::external::{ExternalFinding, ExternalRecord};
use crate::report::date;
use crate::run::StoredFinding;

const DAY_MS: i64 = 86_400_000;
/// A network scan older than this makes the inventory only partly current.
pub const INVENTORY_FRESH_MS: i64 = 90 * DAY_MS;
/// An assessment older than this makes a clean result only partly reliable.
pub const ASSESSMENT_FRESH_MS: i64 = 30 * DAY_MS;

const INSECURE: [&str; 5] = [
    "telnet.open",
    "smb.v1",
    "smb.signing_not_required",
    "rdp.no_nla",
    "redis.no_auth",
];
const IMPORTED: &str = " (imported, not verified by netsec)";

/// One scanned network of the engagement.
#[derive(Debug, Clone)]
pub struct ScannedNetwork {
    pub cidr: String,
    pub scanned_ms: i64,
    pub devices: u32,
    pub risks: Vec<DeviceRisk>,
}

/// Everything the rules look at, assembled by the caller.
pub struct Snapshot<'a> {
    pub now_ms: i64,
    pub networks: Vec<ScannedNetwork>,
    pub assessment_ms: Option<i64>,
    pub findings: &'a [StoredFinding],
    pub has_domains: bool,
    pub has_public_addresses: bool,
    pub external: Option<&'a ExternalRecord>,
}

/// The outcome of one rule.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AutoResult {
    pub status: Status,
    pub evidence: Vec<String>,
    pub as_of_ms: Option<i64>,
}

fn result(status: Status, evidence: Vec<String>, as_of_ms: Option<i64>) -> AutoResult {
    AutoResult {
        status,
        evidence,
        as_of_ms,
    }
}

fn not_assessed(why: &str) -> AutoResult {
    result(Status::NotAssessed, vec![why.into()], None)
}

fn finding_line(f: &StoredFinding) -> String {
    let mut s = format!(
        "{} ({}) on {}",
        f.finding.title, f.finding.check_id, f.finding.device_ip
    );
    if f.only_imported() {
        s.push_str(IMPORTED);
    }
    s
}

fn open(f: &&StoredFinding) -> bool {
    f.state != "resolved"
}

fn is_insecure(id: &str) -> bool {
    INSECURE.contains(&id) || id.ends_with(".no_auth")
}

/// Evaluates one rule id from [`super::catalogue::RULES`].
pub fn evaluate(rule: &str, s: &Snapshot) -> AutoResult {
    match rule {
        "assets.inventory" => inventory(s),
        "vuln.kev" => vuln_kev(s),
        "vuln.high" => vuln_high(s),
        "access.default_creds" => default_creds(s),
        "comms.insecure" => comms_insecure(s),
        "email.spoofing" => external_rule(
            s,
            s.has_domains,
            "no domains in scope",
            |id| matches!(id, "ext.spf" | "ext.dmarc" | "ext.dkim"),
            true,
        ),
        "crypto.certs" => external_rule(
            s,
            s.has_domains,
            "no domains in scope",
            |id| id == "ext.ct",
            false,
        ),
        "exposure.public" => external_rule(
            s,
            s.has_public_addresses,
            "no public addresses in scope",
            |id| id == "ext.exposure",
            true,
        ),
        _ => not_assessed("unknown rule"),
    }
}

fn inventory(s: &Snapshot) -> AutoResult {
    let Some(n) = s.networks.iter().max_by_key(|n| n.scanned_ms) else {
        return not_assessed("no network scanned");
    };
    let line = format!(
        "{}: scanned {}, {} devices",
        n.cidr,
        date(n.scanned_ms),
        n.devices
    );
    let status = if s.now_ms - n.scanned_ms <= INVENTORY_FRESH_MS {
        Status::Met
    } else {
        Status::PartlyMet
    };
    result(status, vec![line], Some(n.scanned_ms))
}

/// Clean-result status from the age of the assessment.
fn fresh_status(s: &Snapshot, at: i64) -> Status {
    if s.now_ms - at <= ASSESSMENT_FRESH_MS {
        Status::Met
    } else {
        Status::PartlyMet
    }
}

fn clean_line(at: i64) -> String {
    format!("No open findings; assessment of {}", date(at))
}

fn vuln_kev(s: &Snapshot) -> AutoResult {
    let Some(at) = s.assessment_ms else {
        return not_assessed("no assessment run");
    };
    let hits: Vec<String> = s
        .findings
        .iter()
        .filter(open)
        .filter(|f| f.finding.kev)
        .map(finding_line)
        .collect();
    if !hits.is_empty() {
        return result(Status::NotMet, hits, Some(at));
    }
    result(
        fresh_status(s, at),
        vec![format!(
            "No open known-exploited vulnerabilities; assessment of {}",
            date(at)
        )],
        Some(at),
    )
}

fn vuln_high(s: &Snapshot) -> AutoResult {
    let Some(at) = s.assessment_ms else {
        return not_assessed("no assessment run");
    };
    let open_f: Vec<&StoredFinding> = s
        .findings
        .iter()
        .filter(open)
        .filter(|f| f.finding.severity >= Severity::Low)
        .collect();
    let lines = |min: Severity| -> Vec<String> {
        open_f
            .iter()
            .filter(|f| f.finding.severity >= min)
            .map(|f| finding_line(f))
            .collect()
    };
    if open_f.iter().any(|f| f.finding.severity >= Severity::High) {
        return result(Status::NotMet, lines(Severity::High), Some(at));
    }
    if !open_f.is_empty() {
        return result(Status::PartlyMet, lines(Severity::Low), Some(at));
    }
    result(fresh_status(s, at), vec![clean_line(at)], Some(at))
}

fn default_creds(s: &Snapshot) -> AutoResult {
    let Some(at) = s.assessment_ms else {
        return not_assessed("no assessment run");
    };
    let hits: Vec<String> = s
        .findings
        .iter()
        .filter(open)
        .filter(|f| f.finding.check_id == "cred.exposure")
        .map(finding_line)
        .collect();
    if !hits.is_empty() {
        return result(Status::NotMet, hits, Some(at));
    }
    result(
        fresh_status(s, at),
        vec![format!(
            "No open credential exposure; assessment of {}",
            date(at)
        )],
        Some(at),
    )
}

fn comms_insecure(s: &Snapshot) -> AutoResult {
    let Some(newest) = s.networks.iter().map(|n| n.scanned_ms).max() else {
        return not_assessed("no network scanned");
    };
    let mut hits = Vec::new();
    for n in &s.networks {
        for r in n.risks.iter().filter(|r| r.state != "resolved") {
            if is_insecure(&r.check_id) {
                hits.push(format!("{} ({}) in {}", r.title, r.check_id, n.cidr));
            }
        }
    }
    if hits.is_empty() {
        result(
            Status::Met,
            vec![format!(
                "No open insecure-protocol risks; scan of {}",
                date(newest)
            )],
            Some(newest),
        )
    } else {
        result(Status::NotMet, hits, Some(newest))
    }
}

/// Shared shape of the three external rules. `high_is_not_met`: open findings below High
/// give `PartlyMet`, High and above `NotMet`; otherwise any open finding is `PartlyMet`.
fn external_rule(
    s: &Snapshot,
    in_scope: bool,
    missing_scope: &str,
    wanted: impl Fn(&str) -> bool,
    high_is_not_met: bool,
) -> AutoResult {
    if !in_scope {
        return not_assessed(missing_scope);
    }
    let Some(run) = s.external.filter(|r| r.state == "done") else {
        return not_assessed("no finished external run");
    };
    let at = run.finished_ms.unwrap_or(run.started_ms);
    let hits: Vec<&ExternalFinding> = run
        .findings
        .iter()
        .filter(|f| f.state == "open" && wanted(&f.check_id))
        .collect();
    if hits.is_empty() {
        return result(
            Status::Met,
            vec![format!("No open findings; external run of {}", date(at))],
            Some(at),
        );
    }
    let lines = hits
        .iter()
        .map(|f| format!("{} ({}) on {}", f.title, f.check_id, f.target))
        .collect();
    let status = if high_is_not_met && hits.iter().any(|f| f.severity >= Severity::High) {
        Status::NotMet
    } else {
        Status::PartlyMet
    };
    result(status, lines, Some(at))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::AssessFinding;
    use crate::cvedb::r#match::Confidence;
    use crate::nis2::catalogue::RULES;
    use crate::run::Part;

    const NOW: i64 = 1_800_000_000_000;

    fn snap<'a>() -> Snapshot<'a> {
        Snapshot {
            now_ms: NOW,
            networks: vec![],
            assessment_ms: None,
            findings: &[],
            has_domains: false,
            has_public_addresses: false,
            external: None,
        }
    }

    fn net(age_days: i64, risks: Vec<DeviceRisk>) -> ScannedNetwork {
        ScannedNetwork {
            cidr: "10.0.0.0/24".into(),
            scanned_ms: NOW - age_days * DAY_MS,
            devices: 23,
            risks,
        }
    }

    fn risk(id: &str, state: &str) -> DeviceRisk {
        DeviceRisk {
            check_id: id.into(),
            port: None,
            severity: Severity::High,
            title: "t".into(),
            evidence: "e".into(),
            remediation: "r".into(),
            state: state.into(),
            first_seen_ms: 0,
            last_seen_ms: 0,
        }
    }

    fn af(check: &str, sev: Severity, kev: bool) -> AssessFinding {
        AssessFinding {
            check_id: check.into(),
            port: None,
            severity: sev,
            title: "Title".into(),
            evidence: "ev".into(),
            remediation: "r".into(),
            device_ip: "10.0.0.5".into(),
            device_mac: "aa:bb:cc:dd:ee:ff".into(),
            cve_id: None,
            cvss: None,
            kev,
            confidence: Confidence::Likely,
            sources: vec![check.into()],
            epss: None,
            epss_percentile: None,
            cves: vec![],
        }
    }

    fn sf(check: &str, sev: Severity, kev: bool, state: &str) -> StoredFinding {
        StoredFinding {
            finding: af(check, sev, kev),
            state: state.into(),
            first_seen_ms: 0,
            last_seen_ms: 0,
            parts: vec![],
        }
    }

    fn with<'a>(findings: &'a [StoredFinding], age_days: i64) -> Snapshot<'a> {
        Snapshot {
            assessment_ms: Some(NOW - age_days * DAY_MS),
            findings,
            ..snap()
        }
    }

    fn ext(state: &str, findings: Vec<(&str, Severity, &str)>) -> ExternalRecord {
        ExternalRecord {
            engagement_id: "e".into(),
            started_ms: NOW - DAY_MS,
            finished_ms: Some(NOW - DAY_MS),
            state: state.into(),
            steps: vec![],
            hostnames: vec![],
            findings: findings
                .into_iter()
                .map(|(id, sev, st)| ExternalFinding {
                    check_id: id.into(),
                    target: "example.com".into(),
                    entry: String::new(),
                    condition: String::new(),
                    severity: sev,
                    title: "Ext".into(),
                    evidence: String::new(),
                    remediation: String::new(),
                    state: st.into(),
                    first_seen_ms: 0,
                    last_seen_ms: 0,
                })
                .collect(),
        }
    }

    #[test]
    fn empty_snapshot_is_not_assessed_for_every_rule() {
        for r in RULES {
            assert_eq!(evaluate(r, &snap()).status, Status::NotAssessed, "{r}");
        }
        assert_eq!(evaluate("nope", &snap()).evidence, vec!["unknown rule"]);
    }

    #[test]
    fn inventory_fresh_met_old_partly() {
        let mut s = snap();
        s.networks = vec![net(89, vec![])];
        let r = evaluate("assets.inventory", &s);
        assert_eq!(r.status, Status::Met);
        assert!(r.evidence[0].contains("10.0.0.0/24") && r.evidence[0].contains("23 devices"));
        s.networks = vec![net(91, vec![])];
        assert_eq!(evaluate("assets.inventory", &s).status, Status::PartlyMet);
    }

    #[test]
    fn open_kev_is_not_met_and_resolved_kev_is_ignored() {
        let f = [sf("cve.match", Severity::High, true, "open")];
        assert_eq!(evaluate("vuln.kev", &with(&f, 1)).status, Status::NotMet);
        let f = [sf("cve.match", Severity::High, true, "resolved")];
        assert_eq!(evaluate("vuln.kev", &with(&f, 1)).status, Status::Met);
        assert_eq!(
            evaluate("vuln.kev", &with(&f, 31)).status,
            Status::PartlyMet
        );
        let f = [sf("cve.match", Severity::High, true, "acknowledged")];
        assert_eq!(evaluate("vuln.kev", &with(&f, 1)).status, Status::NotMet);
    }

    #[test]
    fn high_finding_not_met_medium_partly() {
        let f = [sf("a", Severity::Critical, false, "open")];
        assert_eq!(evaluate("vuln.high", &with(&f, 1)).status, Status::NotMet);
        let f = [sf("a", Severity::Medium, false, "open")];
        assert_eq!(
            evaluate("vuln.high", &with(&f, 1)).status,
            Status::PartlyMet
        );
        let f = [sf("a", Severity::Low, false, "open")];
        assert_eq!(
            evaluate("vuln.high", &with(&f, 1)).status,
            Status::PartlyMet
        );
        let f = [
            sf("a", Severity::Info, false, "open"),
            sf("b", Severity::High, false, "resolved"),
        ];
        assert_eq!(evaluate("vuln.high", &with(&f, 1)).status, Status::Met);
        assert_eq!(
            evaluate("vuln.high", &with(&f, 31)).status,
            Status::PartlyMet
        );
        assert_eq!(evaluate("vuln.high", &snap()).status, Status::NotAssessed);
    }

    #[test]
    fn default_creds_open_not_met() {
        let f = [sf("cred.exposure", Severity::High, false, "open")];
        assert_eq!(
            evaluate("access.default_creds", &with(&f, 1)).status,
            Status::NotMet
        );
        let f = [sf("cred.exposure", Severity::High, false, "resolved")];
        assert_eq!(
            evaluate("access.default_creds", &with(&f, 1)).status,
            Status::Met
        );
        assert_eq!(
            evaluate("access.default_creds", &with(&f, 40)).status,
            Status::PartlyMet
        );
    }

    #[test]
    fn insecure_protocol_risk_not_met_resolved_ignored() {
        let mut s = snap();
        s.networks = vec![net(1, vec![risk("smb.v1", "open")])];
        assert_eq!(evaluate("comms.insecure", &s).status, Status::NotMet);
        s.networks = vec![net(1, vec![risk("smb.v1", "resolved")])];
        assert_eq!(evaluate("comms.insecure", &s).status, Status::Met);
        s.networks = vec![net(1, vec![risk("x.no_auth", "open")])];
        assert_eq!(evaluate("comms.insecure", &s).status, Status::NotMet);
        s.networks = vec![net(1, vec![risk("other", "open")])];
        assert_eq!(evaluate("comms.insecure", &s).status, Status::Met);
    }

    #[test]
    fn email_without_domains_not_assessed_even_with_run() {
        let rec = ext("done", vec![]);
        let mut s = snap();
        s.external = Some(&rec);
        assert_eq!(evaluate("email.spoofing", &s).status, Status::NotAssessed);
        s.has_domains = true;
        assert_eq!(evaluate("email.spoofing", &s).status, Status::Met);
    }

    #[test]
    fn email_high_not_met_medium_partly_none_met() {
        let mut s = snap();
        s.has_domains = true;
        let rec = ext("done", vec![("ext.dmarc", Severity::High, "open")]);
        s.external = Some(&rec);
        assert_eq!(evaluate("email.spoofing", &s).status, Status::NotMet);
        let rec = ext("done", vec![("ext.spf", Severity::Medium, "open")]);
        s.external = Some(&rec);
        assert_eq!(evaluate("email.spoofing", &s).status, Status::PartlyMet);
        let rec = ext(
            "done",
            vec![
                ("ext.dmarc", Severity::High, "resolved"),
                ("ext.ct", Severity::High, "open"),
            ],
        );
        s.external = Some(&rec);
        assert_eq!(evaluate("email.spoofing", &s).status, Status::Met);
    }

    #[test]
    fn failed_external_run_is_not_assessed() {
        let rec = ext("failed", vec![]);
        let mut s = snap();
        s.has_domains = true;
        s.has_public_addresses = true;
        s.external = Some(&rec);
        for r in ["email.spoofing", "crypto.certs", "exposure.public"] {
            assert_eq!(evaluate(r, &s).status, Status::NotAssessed, "{r}");
        }
    }

    #[test]
    fn crypto_certs_open_is_partly() {
        let mut s = snap();
        s.has_domains = true;
        let rec = ext("done", vec![("ext.ct", Severity::Critical, "open")]);
        s.external = Some(&rec);
        assert_eq!(evaluate("crypto.certs", &s).status, Status::PartlyMet);
    }

    #[test]
    fn exposure_by_severity() {
        let mut s = snap();
        s.has_public_addresses = true;
        let rec = ext("done", vec![]);
        s.external = Some(&rec);
        assert_eq!(evaluate("exposure.public", &s).status, Status::Met);
        let rec = ext("done", vec![("ext.exposure", Severity::Low, "open")]);
        s.external = Some(&rec);
        assert_eq!(evaluate("exposure.public", &s).status, Status::PartlyMet);
        let rec = ext("done", vec![("ext.exposure", Severity::High, "open")]);
        s.external = Some(&rec);
        assert_eq!(evaluate("exposure.public", &s).status, Status::NotMet);
    }

    #[test]
    fn imported_finding_marked_in_evidence() {
        let mut f = sf("cve.match", Severity::High, true, "open");
        f.parts = vec![Part {
            party: "import.nessus".into(),
            finding: f.finding.clone(),
        }];
        let fs = [f];
        let r = evaluate("vuln.kev", &with(&fs, 1));
        assert_eq!(r.status, Status::NotMet);
        assert!(r.evidence[0].ends_with("(imported, not verified by netsec)"));
        // A netsec-owned finding carries no marker.
        let fs = [sf("cve.match", Severity::High, true, "open")];
        assert!(!evaluate("vuln.kev", &with(&fs, 1)).evidence[0].contains("imported"));
    }
}
