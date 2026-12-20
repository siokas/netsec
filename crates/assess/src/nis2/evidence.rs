//! The eight evidence rules: what netsec's stored results say about each automatic control.
//!
//! The binding rule: an automatic control is never `Met` from data that was not read, and the
//! evidence is this engagement's. Absent data is `NotAssessed`. Open findings count from any
//! source (an unfinished run, an import); a clean result needs a finished netsec run, a
//! completed device scan of a linked network, or an external step that ended `ok`.

use netsec_proto::v1::{DeviceRisk, Severity};
use serde::{Deserialize, Serialize};

use super::Status;
use crate::external::{
    CHECK_CT, CHECK_DKIM, CHECK_DMARC, CHECK_EXPOSURE, CHECK_SPF, ExternalFinding, ExternalRecord,
    STEP_CT, STEP_EMAIL, STEP_EXPOSURE, StepState,
};
use crate::import::ImportRecord;
use crate::report::date;
use crate::run::{Assessment, StoredFinding};

const DAY_MS: i64 = 86_400_000;
/// A network scan older than this makes the inventory only partly current.
pub const INVENTORY_FRESH_MS: i64 = 90 * DAY_MS;
/// An assessment older than this makes a clean result only partly reliable.
pub const ASSESSMENT_FRESH_MS: i64 = 30 * DAY_MS;
/// The device rules' line when the engagement has no linked inventory network.
pub const NO_LINKED_SCAN: &str =
    "No device scan is linked to this engagement: run a device assessment for it";

const INSECURE: [&str; 5] = [
    "telnet.open",
    "smb.v1",
    "smb.signing_not_required",
    "rdp.no_nla",
    "redis.no_auth",
];
const IMPORTED: &str = " (imported, not verified by netsec)";
/// The status a Devices scan has when it ran to the end.
pub const SCAN_COMPLETED: &str = "completed";

/// One open device risk and the address of the device that has it.
#[derive(Debug, Clone)]
pub struct HostRisk {
    pub ip: String,
    pub risk: DeviceRisk,
}

/// One Devices inventory network linked to the engagement (an assessment run used it).
#[derive(Debug, Clone)]
pub struct ScannedNetwork {
    pub cidr: String,
    /// When the latest scan finished, or started when it did not finish.
    pub scanned_ms: i64,
    /// The latest scan's status: `completed`, `running`, `cancelled` or `failed`.
    pub scan_status: String,
    /// Devices inside the engagement's scope, this Mac left out.
    pub devices: u32,
    /// Risks of those devices only.
    pub risks: Vec<HostRisk>,
    /// Every in-scope device's risks were read. `false` (a read failed, or the device list
    /// was cut): a clean result for this network is not known.
    pub risks_complete: bool,
}

impl ScannedNetwork {
    /// The latest scan ran to the end.
    pub fn finished(&self) -> bool {
        self.scan_status == SCAN_COMPLETED
    }
}

/// Everything the rules look at, assembled by the caller.
pub struct Snapshot<'a> {
    pub now_ms: i64,
    /// The inventory networks linked to the engagement, nothing else.
    pub networks: Vec<ScannedNetwork>,
    /// The engagement's stored assessment (a netsec run, or imports only).
    pub assessment: Option<&'a Assessment>,
    /// CVE and KEV data are loaded: without them a clean vulnerability result is not known.
    pub cve_data: bool,
    pub has_domains: bool,
    pub has_public_addresses: bool,
    pub external: Option<&'a ExternalRecord>,
    /// The engagement's import records (sources only).
    pub imports: &'a [ImportRecord],
}

impl Snapshot<'_> {
    /// The assessment when netsec itself ran (not an import-only record).
    fn netsec_run(&self) -> Option<&Assessment> {
        self.assessment.filter(|a| !a.import_only)
    }

    fn findings(&self) -> &[StoredFinding] {
        self.assessment.map_or(&[], |a| a.findings.as_slice())
    }

    /// In-scope devices of the linked networks whose latest scan completed.
    fn in_scope_devices(&self) -> Option<u32> {
        let done: Vec<&ScannedNetwork> = self.networks.iter().filter(|n| n.finished()).collect();
        (!done.is_empty()).then(|| done.iter().map(|n| n.devices).sum())
    }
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

fn run_at(a: &Assessment) -> i64 {
    a.finished_ms.unwrap_or(a.started_ms)
}

/// `Met` when `at` is within `fresh_ms` of now, else `PartlyMet` with the age suffix.
fn by_age(now_ms: i64, at: i64, fresh_ms: i64) -> (Status, String) {
    if now_ms - at <= fresh_ms {
        (Status::Met, String::new())
    } else {
        (
            Status::PartlyMet,
            format!(" (older than {} days)", fresh_ms / DAY_MS),
        )
    }
}

/// One finding's line and its date: an imported-only finding is dated by its import (when the
/// tool last reported it), a netsec one by the netsec run.
fn finding_line(f: &StoredFinding, run: Option<i64>) -> (String, i64) {
    let imported = f.only_imported();
    let (source, at) = match run {
        Some(at) if !imported => ("Assessment", at),
        _ if imported => ("Import", f.last_seen_ms),
        _ => ("Assessment", f.last_seen_ms),
    };
    let mut s = format!(
        "{source} {}: {} ({}) on {}",
        date(at),
        f.finding.title,
        f.finding.check_id,
        f.finding.device_ip
    );
    if imported {
        s.push_str(IMPORTED);
    }
    (s, at)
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
            ExternalRule {
                in_scope: s.has_domains,
                missing_scope: "no domains in scope",
                step: STEP_EMAIL,
                what: "email-spoofing",
                checks: &[CHECK_SPF, CHECK_DMARC, CHECK_DKIM],
                high_is_not_met: true,
            },
        ),
        "crypto.certs" => external_rule(
            s,
            ExternalRule {
                in_scope: s.has_domains,
                missing_scope: "no domains in scope",
                step: STEP_CT,
                what: "certificate",
                checks: &[CHECK_CT],
                high_is_not_met: false,
            },
        ),
        "exposure.public" => external_rule(
            s,
            ExternalRule {
                in_scope: s.has_public_addresses,
                missing_scope: "no public addresses in scope",
                step: STEP_EXPOSURE,
                what: "public-exposure",
                checks: &[CHECK_EXPOSURE],
                high_is_not_met: true,
            },
        ),
        _ => not_assessed("unknown rule"),
    }
}

fn scan_unfinished_line(n: &ScannedNetwork) -> String {
    format!(
        "Devices scan of {} started {}: {}, not finished",
        n.cidr,
        date(n.scanned_ms),
        n.scan_status
    )
}

fn no_devices_line(n: &ScannedNetwork) -> String {
    format!(
        "Devices scan of {} on {}: no devices inside the engagement's scope; not assessed for this network",
        n.cidr,
        date(n.scanned_ms)
    )
}

fn inventory(s: &Snapshot) -> AutoResult {
    if s.networks.is_empty() {
        return not_assessed(NO_LINKED_SCAN);
    }
    let mut nets: Vec<&ScannedNetwork> = s.networks.iter().collect();
    nets.sort_by_key(|n| std::cmp::Reverse(n.scanned_ms));
    let mut lines = Vec::new();
    let mut newest: Option<i64> = None;
    for n in nets {
        if !n.finished() {
            lines.push(scan_unfinished_line(n));
        } else if n.devices == 0 {
            lines.push(no_devices_line(n));
        } else {
            let (_, age) = by_age(s.now_ms, n.scanned_ms, INVENTORY_FRESH_MS);
            lines.push(format!(
                "Devices scan of {} on {}: {} devices in scope{age}",
                n.cidr,
                date(n.scanned_ms),
                n.devices
            ));
            newest = newest.max(Some(n.scanned_ms));
        }
    }
    match newest {
        None => result(Status::NotAssessed, lines, None),
        Some(at) => result(by_age(s.now_ms, at, INVENTORY_FRESH_MS).0, lines, Some(at)),
    }
}

/// Open findings as a result: every line dated by its own source.
fn hits_result(s: &Snapshot, status: Status, hits: &[&StoredFinding]) -> AutoResult {
    let run = s.netsec_run().map(run_at);
    let mut as_of = None;
    let lines = hits
        .iter()
        .map(|f| {
            let (line, at) = finding_line(f, run);
            as_of = as_of.max(Some(at));
            line
        })
        .collect();
    result(status, lines, as_of)
}

/// No open finding of the rule: `Met` only from a finished netsec run (with CVE data when
/// `needs_cve`), `PartlyMet` when that run is old, else `NotAssessed` saying why.
fn clean_result(s: &Snapshot, what: &str, needs_cve: bool) -> AutoResult {
    let Some(a) = s.netsec_run() else {
        return not_assessed(if s.assessment.is_some() {
            "no netsec assessment run (imported results only)"
        } else {
            "no assessment run"
        });
    };
    let at = run_at(a);
    if a.state != "done" {
        return result(
            Status::NotAssessed,
            vec![format!(
                "Assessment {}: the run was {} before it finished; no clean result",
                date(at),
                a.state
            )],
            Some(at),
        );
    }
    if needs_cve && !s.cve_data {
        return result(
            Status::NotAssessed,
            vec![format!(
                "Assessment {}: no vulnerability data was loaded when this view was built; update the CVE database",
                date(at)
            )],
            Some(at),
        );
    }
    if a.devices_assessed == Some(0) {
        return result(
            Status::NotAssessed,
            vec![format!(
                "Assessment {}: the run covered no devices inside the scope; no clean result",
                date(at)
            )],
            Some(at),
        );
    }
    let findings = s.findings();
    let open_n = findings.iter().filter(open).count();
    let coverage = match (a.devices_assessed, s.in_scope_devices()) {
        (Some(n), Some(of)) => format!("{n} of {of} devices assessed"),
        (Some(n), None) => format!("{n} devices assessed"),
        (None, _) => "device coverage not recorded".to_string(),
    };
    let (status, age) = by_age(s.now_ms, at, ASSESSMENT_FRESH_MS);
    result(
        status,
        vec![format!(
            "Assessment {}: no open {what}; {open_n} open of {} findings; {coverage}{age}",
            date(at),
            findings.len()
        )],
        Some(at),
    )
}

fn vuln_kev(s: &Snapshot) -> AutoResult {
    let hits: Vec<&StoredFinding> = s
        .findings()
        .iter()
        .filter(open)
        .filter(|f| f.finding.kev)
        .collect();
    if !hits.is_empty() {
        return hits_result(s, Status::NotMet, &hits);
    }
    clean_result(s, "known-exploited vulnerabilities", true)
}

fn vuln_high(s: &Snapshot) -> AutoResult {
    let open_f: Vec<&StoredFinding> = s
        .findings()
        .iter()
        .filter(open)
        .filter(|f| f.finding.severity >= Severity::Low)
        .collect();
    let at_least = |min: Severity| -> Vec<&StoredFinding> {
        open_f
            .iter()
            .copied()
            .filter(|f| f.finding.severity >= min)
            .collect()
    };
    if open_f.iter().any(|f| f.finding.severity >= Severity::High) {
        return hits_result(s, Status::NotMet, &at_least(Severity::High));
    }
    if !open_f.is_empty() {
        return hits_result(s, Status::PartlyMet, &open_f);
    }
    clean_result(s, "findings of Low or higher", true)
}

fn default_creds(s: &Snapshot) -> AutoResult {
    let hits: Vec<&StoredFinding> = s
        .findings()
        .iter()
        .filter(open)
        .filter(|f| f.finding.check_id == "cred.exposure")
        .collect();
    if !hits.is_empty() {
        return hits_result(s, Status::NotMet, &hits);
    }
    clean_result(s, "credential exposure", false)
}

fn comms_insecure(s: &Snapshot) -> AutoResult {
    if s.networks.is_empty() {
        return not_assessed(NO_LINKED_SCAN);
    }
    let mut hits = Vec::new();
    let mut hit_oldest: Option<i64> = None;
    let mut open_n = 0;
    let mut total = 0;
    for n in &s.networks {
        total += n.risks.len();
        for h in n.risks.iter().filter(|h| h.risk.state != "resolved") {
            open_n += 1;
            if is_insecure(&h.risk.check_id) {
                hits.push(format!(
                    "Devices scan of {} on {}: {} ({}) on {}",
                    n.cidr,
                    date(n.scanned_ms),
                    h.risk.title,
                    h.risk.check_id,
                    h.ip
                ));
                hit_oldest = Some(hit_oldest.map_or(n.scanned_ms, |o: i64| o.min(n.scanned_ms)));
            }
        }
    }
    if !hits.is_empty() {
        return result(Status::NotMet, hits, hit_oldest);
    }
    // The result is only as fresh as the stalest scan it read.
    let oldest = s.networks.iter().map(|n| n.scanned_ms).min();
    let gaps: Vec<String> = s
        .networks
        .iter()
        .filter_map(|n| {
            if !n.finished() {
                Some(scan_unfinished_line(n))
            } else if !n.risks_complete {
                Some(format!(
                    "Devices scan of {} on {}: device risks could not be read in full",
                    n.cidr,
                    date(n.scanned_ms)
                ))
            } else if n.devices == 0 {
                Some(no_devices_line(n))
            } else {
                None
            }
        })
        .collect();
    if !gaps.is_empty() {
        return result(Status::NotAssessed, gaps, oldest);
    }
    let oldest = oldest.unwrap_or(s.now_ms);
    let (status, age) = by_age(s.now_ms, oldest, INVENTORY_FRESH_MS);
    let line = format!(
        "Devices scan of {} network(s), oldest {}: no open insecure-protocol risks; {open_n} open of {total} risks{age}",
        s.networks.len(),
        date(oldest)
    );
    result(status, vec![line], Some(oldest))
}

/// One external rule: its scope, its step of the run and its own checks.
struct ExternalRule<'c> {
    in_scope: bool,
    missing_scope: &'static str,
    step: &'static str,
    /// Names the findings in the clean line ("no open certificate findings").
    what: &'static str,
    checks: &'c [&'c str],
    /// Open findings below High give `PartlyMet`, High and above `NotMet`; otherwise any
    /// open finding is `PartlyMet`.
    high_is_not_met: bool,
}

fn step_name(step: &str) -> &str {
    match step {
        STEP_EMAIL => "email checks",
        STEP_CT => "certificate transparency",
        STEP_EXPOSURE => "exposure checks",
        other => other,
    }
}

/// Shared shape of the three external rules. A missing or skipped step is never judged; a
/// failed one is judged only by its open findings; only an `ok` step of a finished run is
/// clean.
fn external_rule(s: &Snapshot, r: ExternalRule) -> AutoResult {
    if !r.in_scope {
        return not_assessed(r.missing_scope);
    }
    let Some(run) = s.external else {
        return not_assessed("no external run");
    };
    let at = run.finished_ms.unwrap_or(run.started_ms);
    let not_run = |why: &str| {
        result(
            Status::NotAssessed,
            vec![format!(
                "External checks {}: {} not run: {why}",
                date(at),
                step_name(r.step)
            )],
            Some(at),
        )
    };
    let Some(step) = run.steps.iter().find(|x| x.step == r.step) else {
        return not_run("no result recorded for this step");
    };
    let message = step.message.as_deref().unwrap_or("no reason recorded");
    if step.state == StepState::Skipped {
        return not_run(message);
    }
    let own: Vec<&ExternalFinding> = run
        .findings
        .iter()
        .filter(|f| r.checks.contains(&f.check_id.as_str()))
        .collect();
    let hits: Vec<&&ExternalFinding> = own.iter().filter(|f| f.state == "open").collect();
    if !hits.is_empty() {
        let lines = hits
            .iter()
            .map(|f| {
                format!(
                    "External checks {}: {} ({}) on {}",
                    date(at),
                    f.title,
                    f.check_id,
                    f.target
                )
            })
            .collect();
        let status = if r.high_is_not_met && hits.iter().any(|f| f.severity >= Severity::High) {
            Status::NotMet
        } else {
            Status::PartlyMet
        };
        return result(status, lines, Some(at));
    }
    if run.state != "done" {
        return result(
            Status::NotAssessed,
            vec![format!(
                "External checks {}: the run was {} before it finished; no clean result",
                date(at),
                run.state
            )],
            Some(at),
        );
    }
    if step.state == StepState::Failed {
        return result(
            Status::NotAssessed,
            vec![format!(
                "External checks {}: {} failed: {message}",
                date(at),
                step_name(r.step)
            )],
            Some(at),
        );
    }
    result(
        Status::Met,
        vec![format!(
            "External checks {}: no open {w} findings; 0 open of {} {w} findings",
            date(at),
            own.len(),
            w = r.what
        )],
        Some(at),
    )
}

/// The sources the automatic results were read from, one line each: the linked device scans,
/// the netsec assessment, the external run and each import.
pub fn sources(s: &Snapshot) -> Vec<String> {
    let mut out = Vec::new();
    let mut nets: Vec<&ScannedNetwork> = s.networks.iter().collect();
    nets.sort_by_key(|n| std::cmp::Reverse(n.scanned_ms));
    for n in nets {
        if n.finished() {
            out.push(format!(
                "Devices scan of {} on {}: {} devices in scope",
                n.cidr,
                date(n.scanned_ms),
                n.devices
            ));
        } else {
            out.push(scan_unfinished_line(n));
        }
    }
    if let Some(a) = s.netsec_run() {
        out.push(format!(
            "netsec assessment on {} ({})",
            date(run_at(a)),
            a.state
        ));
    }
    if let Some(x) = s.external {
        let n = |st: StepState| x.steps.iter().filter(|p| p.state == st).count();
        out.push(format!(
            "External checks on {} ({}): {} steps ok, {} skipped, {} failed",
            date(x.finished_ms.unwrap_or(x.started_ms)),
            x.state,
            n(StepState::Ok),
            n(StepState::Skipped),
            n(StepState::Failed)
        ));
    }
    let mut imports: Vec<&ImportRecord> = s.imports.iter().collect();
    imports.sort_by_key(|r| r.imported_ms);
    for r in imports {
        out.push(format!(
            "{} import of {} on {}",
            r.label.tool.label(),
            r.label.file_name,
            date(r.imported_ms)
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::AssessFinding;
    use crate::cvedb::r#match::Confidence;
    use crate::external::StepStatus;
    use crate::import::{Counts, FileLabel, Tool};
    use crate::nis2::catalogue::RULES;
    use crate::run::Part;

    const NOW: i64 = 1_800_000_000_000;

    fn snap<'a>() -> Snapshot<'a> {
        Snapshot {
            now_ms: NOW,
            networks: vec![],
            assessment: None,
            cve_data: true,
            has_domains: false,
            has_public_addresses: false,
            external: None,
            imports: &[],
        }
    }

    fn net(age_days: i64, risks: Vec<DeviceRisk>) -> ScannedNetwork {
        ScannedNetwork {
            cidr: "10.0.0.0/24".into(),
            scanned_ms: NOW - age_days * DAY_MS,
            scan_status: SCAN_COMPLETED.into(),
            devices: 23,
            risks: risks
                .into_iter()
                .map(|risk| HostRisk {
                    ip: "10.0.0.7".into(),
                    risk,
                })
                .collect(),
            risks_complete: true,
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

    /// A finding as netsec's own run stores it (one `netsec` part unless resolved).
    fn sf(check: &str, sev: Severity, kev: bool, state: &str) -> StoredFinding {
        let finding = af(check, sev, kev);
        StoredFinding {
            parts: if state == "resolved" {
                vec![]
            } else {
                vec![Part {
                    party: "netsec".into(),
                    finding: finding.clone(),
                }]
            },
            finding,
            state: state.into(),
            first_seen_ms: 0,
            last_seen_ms: 0,
        }
    }

    /// A finding only an import reported, last reported `age_days` ago.
    fn imported(check: &str, sev: Severity, kev: bool, age_days: i64) -> StoredFinding {
        let mut f = sf(check, sev, kev, "open");
        f.parts = vec![Part {
            party: "import.nessus".into(),
            finding: f.finding.clone(),
        }];
        f.last_seen_ms = NOW - age_days * DAY_MS;
        f
    }

    fn asm(findings: Vec<StoredFinding>, age_days: i64, state: &str) -> Assessment {
        Assessment {
            engagement_id: "e".into(),
            started_ms: NOW - age_days * DAY_MS - 60_000,
            finished_ms: Some(NOW - age_days * DAY_MS),
            state: state.into(),
            findings,
            epss_info: None,
            import_only: false,
            network_keys: vec!["k".into()],
            devices_assessed: Some(20),
        }
    }

    fn with(a: &Assessment) -> Snapshot<'_> {
        Snapshot {
            assessment: Some(a),
            networks: vec![net(1, vec![])],
            ..snap()
        }
    }

    fn step(name: &str, state: StepState, message: Option<&str>) -> StepStatus {
        StepStatus {
            step: name.into(),
            state,
            message: message.map(str::to_string),
            at_ms: NOW - DAY_MS,
        }
    }

    /// A run whose steps all ended `ok`, as a full external run records them.
    fn ext(state: &str, findings: Vec<(&str, Severity, &str)>) -> ExternalRecord {
        ext_steps(
            state,
            findings,
            vec![
                step(STEP_EMAIL, StepState::Ok, None),
                step(STEP_CT, StepState::Ok, None),
                step(STEP_EXPOSURE, StepState::Ok, None),
            ],
        )
    }

    fn ext_steps(
        state: &str,
        findings: Vec<(&str, Severity, &str)>,
        steps: Vec<StepStatus>,
    ) -> ExternalRecord {
        ExternalRecord {
            engagement_id: "e".into(),
            started_ms: NOW - DAY_MS,
            finished_ms: Some(NOW - DAY_MS),
            state: state.into(),
            steps,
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
        // The device rules say what to do.
        for r in ["assets.inventory", "comms.insecure"] {
            assert_eq!(evaluate(r, &snap()).evidence, [NO_LINKED_SCAN], "{r}");
        }
    }

    #[test]
    fn inventory_fresh_met_old_partly() {
        let mut s = snap();
        s.networks = vec![net(89, vec![])];
        let r = evaluate("assets.inventory", &s);
        assert_eq!(r.status, Status::Met);
        assert!(r.evidence[0].contains("10.0.0.0/24") && r.evidence[0].contains("23 devices"));
        assert!(!r.evidence[0].contains("older than"));
        s.networks = vec![net(91, vec![])];
        let r = evaluate("assets.inventory", &s);
        assert_eq!(r.status, Status::PartlyMet);
        assert!(r.evidence[0].ends_with("(older than 90 days)"), "{r:?}");
    }

    #[test]
    fn inventory_uses_newest_network_and_lists_all() {
        let mut old = net(200, vec![]);
        old.cidr = "192.168.1.0/24".into();
        old.devices = 5;
        let mut s = snap();
        s.networks = vec![old, net(10, vec![])];
        let r = evaluate("assets.inventory", &s);
        assert_eq!(r.status, Status::Met);
        assert_eq!(r.as_of_ms, Some(NOW - 10 * DAY_MS));
        assert_eq!(r.evidence.len(), 2);
        assert!(r.evidence[0].contains("10.0.0.0/24") && r.evidence[0].contains("23 devices"));
        assert!(r.evidence[1].contains("192.168.1.0/24") && r.evidence[1].contains("5 devices"));
    }

    #[test]
    fn unfinished_scan_is_never_clean() {
        // R-I1: a cancelled or running scan gives neither freshness nor a clean result.
        let mut s = snap();
        let mut n = net(1, vec![]);
        n.scan_status = "cancelled".into();
        s.networks = vec![n];
        let r = evaluate("assets.inventory", &s);
        assert_eq!(r.status, Status::NotAssessed, "{r:?}");
        assert!(r.evidence[0].contains("cancelled, not finished"), "{r:?}");
        assert_eq!(evaluate("comms.insecure", &s).status, Status::NotAssessed);
        // Its open hits still count.
        let mut n = net(1, vec![risk("telnet.open", "open")]);
        n.scan_status = "running".into();
        s.networks = vec![n];
        assert_eq!(evaluate("comms.insecure", &s).status, Status::NotMet);
    }

    #[test]
    fn network_without_in_scope_devices_is_not_assessed() {
        // R-I1: a scan that found nothing inside the scope says nothing about the client.
        let mut empty = net(1, vec![]);
        empty.devices = 0;
        let mut s = snap();
        s.networks = vec![empty.clone()];
        let r = evaluate("assets.inventory", &s);
        assert_eq!(r.status, Status::NotAssessed);
        assert!(r.evidence[0].contains("no devices inside the engagement's scope"));
        assert_eq!(evaluate("comms.insecure", &s).status, Status::NotAssessed);
        // Another, useful network still makes the inventory; the empty one keeps its line.
        s.networks = vec![empty, net(5, vec![])];
        let r = evaluate("assets.inventory", &s);
        assert_eq!(r.status, Status::Met);
        assert_eq!(r.evidence.len(), 2);
        // ...but the insecure-protocol result is not complete.
        assert_eq!(evaluate("comms.insecure", &s).status, Status::NotAssessed);
    }

    #[test]
    fn insecure_risk_on_older_network_carries_its_own_date_and_ip() {
        let mut old = net(60, vec![risk("telnet.open", "open")]);
        old.cidr = "192.168.1.0/24".into();
        let mut s = snap();
        s.networks = vec![net(1, vec![]), old];
        let r = evaluate("comms.insecure", &s);
        assert_eq!(r.status, Status::NotMet);
        assert_eq!(r.as_of_ms, Some(NOW - 60 * DAY_MS));
        assert!(r.evidence[0].contains("192.168.1.0/24"));
        assert!(r.evidence[0].contains(&date(NOW - 60 * DAY_MS)));
        assert!(r.evidence[0].ends_with("on 10.0.0.7"), "{r:?}");
    }

    #[test]
    fn insecure_clean_but_old_scan_is_partly() {
        let mut s = snap();
        s.networks = vec![net(1, vec![]), net(100, vec![])];
        let r = evaluate("comms.insecure", &s);
        assert_eq!(r.status, Status::PartlyMet);
        assert!(r.evidence[0].ends_with("(older than 90 days)"), "{r:?}");
        s.networks = vec![net(1, vec![])];
        assert_eq!(evaluate("comms.insecure", &s).status, Status::Met);
    }

    #[test]
    fn evidence_lines_carry_source_date_and_counts() {
        let a = asm(
            vec![
                sf("a", Severity::Info, false, "open"),
                sf("b", Severity::High, false, "resolved"),
            ],
            1,
            "done",
        );
        let r = evaluate("vuln.high", &with(&a));
        assert!(r.evidence[0].starts_with(&format!("Assessment {}:", date(NOW - DAY_MS))));
        assert!(r.evidence[0].contains("1 open of 2 findings"));
        // Device coverage on a clean line.
        assert!(r.evidence[0].contains("20 of 23 devices assessed"), "{r:?}");
        let a = asm(
            vec![sf("cve.match", Severity::High, true, "open")],
            1,
            "done",
        );
        let r = evaluate("vuln.kev", &with(&a));
        assert!(r.evidence[0].starts_with(&format!("Assessment {}:", date(NOW - DAY_MS))));
        let mut s = snap();
        s.has_domains = true;
        let rec = ext("done", vec![("ext.spf", Severity::Low, "open")]);
        s.external = Some(&rec);
        assert!(
            evaluate("email.spoofing", &s).evidence[0]
                .starts_with(&format!("External checks {}:", date(NOW - DAY_MS)))
        );
    }

    #[test]
    fn open_kev_is_not_met_and_resolved_kev_is_ignored() {
        let run = |f: StoredFinding, age| asm(vec![f], age, "done");
        let a = run(sf("cve.match", Severity::High, true, "open"), 1);
        assert_eq!(evaluate("vuln.kev", &with(&a)).status, Status::NotMet);
        let a = run(sf("cve.match", Severity::High, true, "resolved"), 1);
        assert_eq!(evaluate("vuln.kev", &with(&a)).status, Status::Met);
        let a = run(sf("cve.match", Severity::High, true, "resolved"), 31);
        let r = evaluate("vuln.kev", &with(&a));
        assert_eq!(r.status, Status::PartlyMet);
        assert!(r.evidence[0].ends_with("(older than 30 days)"), "{r:?}");
        let a = run(sf("cve.match", Severity::High, true, "acknowledged"), 1);
        assert_eq!(evaluate("vuln.kev", &with(&a)).status, Status::NotMet);
    }

    #[test]
    fn high_finding_not_met_medium_partly() {
        let one = |f: StoredFinding| asm(vec![f], 1, "done");
        let a = one(sf("a", Severity::Critical, false, "open"));
        assert_eq!(evaluate("vuln.high", &with(&a)).status, Status::NotMet);
        let a = one(sf("a", Severity::Medium, false, "open"));
        assert_eq!(evaluate("vuln.high", &with(&a)).status, Status::PartlyMet);
        let a = one(sf("a", Severity::Low, false, "open"));
        assert_eq!(evaluate("vuln.high", &with(&a)).status, Status::PartlyMet);
        let clean = vec![
            sf("a", Severity::Info, false, "open"),
            sf("b", Severity::High, false, "resolved"),
        ];
        let a = asm(clean.clone(), 1, "done");
        assert_eq!(evaluate("vuln.high", &with(&a)).status, Status::Met);
        let a = asm(clean, 31, "done");
        assert_eq!(evaluate("vuln.high", &with(&a)).status, Status::PartlyMet);
        assert_eq!(evaluate("vuln.high", &snap()).status, Status::NotAssessed);
    }

    #[test]
    fn default_creds_open_not_met() {
        let one = |f: StoredFinding, age| asm(vec![f], age, "done");
        let a = one(sf("cred.exposure", Severity::High, false, "open"), 1);
        assert_eq!(
            evaluate("access.default_creds", &with(&a)).status,
            Status::NotMet
        );
        let a = one(sf("cred.exposure", Severity::High, false, "resolved"), 1);
        assert_eq!(
            evaluate("access.default_creds", &with(&a)).status,
            Status::Met
        );
        let a = one(sf("cred.exposure", Severity::High, false, "resolved"), 40);
        assert_eq!(
            evaluate("access.default_creds", &with(&a)).status,
            Status::PartlyMet
        );
    }

    #[test]
    fn cancelled_assessment_is_never_clean_but_keeps_hits() {
        // R-I1.
        let a = asm(vec![], 1, "cancelled");
        for rule in ["vuln.kev", "vuln.high", "access.default_creds"] {
            let r = evaluate(rule, &with(&a));
            assert_eq!(r.status, Status::NotAssessed, "{rule}: {r:?}");
            assert!(
                r.evidence[0].contains("cancelled before it finished"),
                "{r:?}"
            );
        }
        let a = asm(
            vec![sf("cve.match", Severity::Critical, true, "open")],
            1,
            "cancelled",
        );
        assert_eq!(evaluate("vuln.kev", &with(&a)).status, Status::NotMet);
        assert_eq!(evaluate("vuln.high", &with(&a)).status, Status::NotMet);
    }

    #[test]
    fn run_that_assessed_no_devices_is_never_clean() {
        // A finished run over 0 in-scope devices read nothing.
        let mut a = asm(vec![], 1, "done");
        a.devices_assessed = Some(0);
        for rule in ["vuln.kev", "vuln.high", "access.default_creds"] {
            let r = evaluate(rule, &with(&a));
            assert_eq!(r.status, Status::NotAssessed, "{rule}: {r:?}");
            assert!(
                r.evidence[0].contains("covered no devices inside the scope"),
                "{r:?}"
            );
        }
    }

    #[test]
    fn empty_cve_data_is_never_clean_for_vulnerabilities() {
        // R-I1: no CVE/KEV data loaded means "no vulnerabilities found" was not read.
        let a = asm(vec![], 1, "done");
        let mut s = with(&a);
        s.cve_data = false;
        for rule in ["vuln.kev", "vuln.high"] {
            let r = evaluate(rule, &s);
            assert_eq!(r.status, Status::NotAssessed, "{rule}");
            assert!(r.evidence[0].contains("no vulnerability data was loaded"));
        }
        // Credential checks do not use the CVE database.
        assert_eq!(evaluate("access.default_creds", &s).status, Status::Met);
        // Open findings still count.
        let a = asm(
            vec![sf("cve.match", Severity::High, true, "open")],
            1,
            "done",
        );
        let mut s = with(&a);
        s.cve_data = false;
        assert_eq!(evaluate("vuln.kev", &s).status, Status::NotMet);
    }

    #[test]
    fn imported_findings_count_without_a_netsec_run() {
        // R-I2: an import-only record: open findings judge, nothing is clean.
        let mut a = asm(
            vec![
                imported("cve.match", Severity::High, true, 3),
                imported("cred.exposure", Severity::Medium, false, 3),
            ],
            3,
            "done",
        );
        a.import_only = true;
        let s = Snapshot {
            assessment: Some(&a),
            ..snap()
        };
        let r = evaluate("vuln.kev", &s);
        assert_eq!(r.status, Status::NotMet, "{r:?}");
        assert!(
            r.evidence[0].starts_with(&format!("Import {}:", date(NOW - 3 * DAY_MS))),
            "{r:?}"
        );
        assert!(r.evidence[0].ends_with("(imported, not verified by netsec)"));
        assert_eq!(r.as_of_ms, Some(NOW - 3 * DAY_MS));
        assert_eq!(evaluate("vuln.high", &s).status, Status::NotMet);
        assert_eq!(evaluate("access.default_creds", &s).status, Status::NotMet);
        // Without an open finding, an import-only record is not a clean result.
        a.findings.clear();
        let s = Snapshot {
            assessment: Some(&a),
            ..snap()
        };
        for rule in ["vuln.kev", "vuln.high", "access.default_creds"] {
            let r = evaluate(rule, &s);
            assert_eq!(r.status, Status::NotAssessed, "{rule}");
            assert!(r.evidence[0].contains("imported results only"));
        }
    }

    #[test]
    fn imported_finding_in_a_netsec_record_is_dated_by_its_import() {
        let a = asm(
            vec![imported("cve.match", Severity::High, true, 10)],
            1,
            "done",
        );
        let r = evaluate("vuln.kev", &with(&a));
        assert_eq!(r.status, Status::NotMet);
        assert!(r.evidence[0].starts_with(&format!("Import {}:", date(NOW - 10 * DAY_MS))));
        assert!(r.evidence[0].ends_with("(imported, not verified by netsec)"));
        // A netsec-owned finding carries no marker and the run's date.
        let a = asm(
            vec![sf("cve.match", Severity::High, true, "open")],
            1,
            "done",
        );
        let r = evaluate("vuln.kev", &with(&a));
        assert!(!r.evidence[0].contains("imported"));
        assert!(r.evidence[0].starts_with(&format!("Assessment {}:", date(NOW - DAY_MS))));
    }

    #[test]
    fn incomplete_risks_without_hits_are_not_assessed() {
        let mut part = net(1, vec![]);
        part.cidr = "192.168.1.0/24".into();
        part.risks_complete = false;
        let mut s = snap();
        s.networks = vec![net(2, vec![]), part];
        let r = evaluate("comms.insecure", &s);
        assert_eq!(r.status, Status::NotAssessed);
        assert_eq!(
            r.evidence,
            [format!(
                "Devices scan of 192.168.1.0/24 on {}: device risks could not be read in full",
                date(NOW - DAY_MS)
            )]
        );
    }

    #[test]
    fn incomplete_risks_with_a_hit_are_not_met() {
        let mut part = net(1, vec![risk("smb.v1", "open")]);
        part.risks_complete = false;
        let mut s = snap();
        s.networks = vec![part];
        assert_eq!(evaluate("comms.insecure", &s).status, Status::NotMet);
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
    fn public_exposure_without_addresses_not_assessed_even_with_run() {
        let rec = ext("done", vec![("ext.exposure", Severity::High, "open")]);
        let mut s = snap();
        s.has_domains = true;
        s.external = Some(&rec);
        let r = evaluate("exposure.public", &s);
        assert_eq!(r.status, Status::NotAssessed);
        assert_eq!(r.evidence, ["no public addresses in scope"]);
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
    fn clean_external_line_counts_its_own_findings() {
        // R-I6: never a hardcoded "0 open"; the rule's own checks are counted.
        let mut s = snap();
        s.has_domains = true;
        let rec = ext(
            "done",
            vec![
                ("ext.ct", Severity::Low, "resolved"),
                ("ext.ct", Severity::Low, "resolved"),
                ("ext.spf", Severity::High, "open"),
            ],
        );
        s.external = Some(&rec);
        let r = evaluate("crypto.certs", &s);
        assert_eq!(r.status, Status::Met);
        assert_eq!(
            r.evidence,
            [format!(
                "External checks {}: no open certificate findings; 0 open of 2 certificate findings",
                date(NOW - DAY_MS)
            )]
        );
    }

    #[test]
    fn external_step_skipped_is_not_assessed() {
        // R-C2: InternetDB is off by default, so the exposure step is skipped.
        let rec = ext_steps(
            "done",
            vec![],
            vec![
                step(STEP_EMAIL, StepState::Ok, None),
                step(STEP_CT, StepState::Skipped, Some("crt.sh lookups are off")),
                step(
                    STEP_EXPOSURE,
                    StepState::Skipped,
                    Some("InternetDB lookups are off"),
                ),
            ],
        );
        let mut s = snap();
        s.has_domains = true;
        s.has_public_addresses = true;
        s.external = Some(&rec);
        let r = evaluate("exposure.public", &s);
        assert_eq!(r.status, Status::NotAssessed);
        assert_eq!(
            r.evidence,
            [format!(
                "External checks {}: exposure checks not run: InternetDB lookups are off",
                date(NOW - DAY_MS)
            )]
        );
        assert_eq!(evaluate("crypto.certs", &s).status, Status::NotAssessed);
        assert_eq!(evaluate("email.spoofing", &s).status, Status::Met);
        // A record without the step at all is not judged either.
        let rec = ext_steps("done", vec![], vec![]);
        s.external = Some(&rec);
        for r in ["email.spoofing", "crypto.certs", "exposure.public"] {
            let res = evaluate(r, &s);
            assert_eq!(res.status, Status::NotAssessed, "{r}");
            assert!(res.evidence[0].contains("not run"), "{res:?}");
        }
    }

    #[test]
    fn external_step_failed_with_and_without_hits() {
        let failed = || {
            vec![
                step(STEP_EMAIL, StepState::Failed, Some("DNS timed out")),
                step(STEP_CT, StepState::Ok, None),
                step(STEP_EXPOSURE, StepState::Ok, None),
            ]
        };
        let mut s = snap();
        s.has_domains = true;
        // Failed, with an open finding: the finding still judges.
        let rec = ext_steps(
            "done",
            vec![("ext.dmarc", Severity::High, "open")],
            failed(),
        );
        s.external = Some(&rec);
        assert_eq!(evaluate("email.spoofing", &s).status, Status::NotMet);
        // Failed, nothing open: not assessed, with the failure.
        let rec = ext_steps(
            "done",
            vec![("ext.dmarc", Severity::High, "resolved")],
            failed(),
        );
        s.external = Some(&rec);
        let r = evaluate("email.spoofing", &s);
        assert_eq!(r.status, Status::NotAssessed);
        assert_eq!(
            r.evidence,
            [format!(
                "External checks {}: email checks failed: DNS timed out",
                date(NOW - DAY_MS)
            )]
        );
        // Ok with a hit; ok and clean.
        let rec = ext("done", vec![("ext.ct", Severity::Low, "open")]);
        s.external = Some(&rec);
        assert_eq!(evaluate("crypto.certs", &s).status, Status::PartlyMet);
        let rec = ext("done", vec![]);
        s.external = Some(&rec);
        assert_eq!(evaluate("crypto.certs", &s).status, Status::Met);
    }

    #[test]
    fn unfinished_external_run_is_never_clean() {
        for state in ["failed", "cancelled"] {
            let rec = ext(state, vec![]);
            let mut s = snap();
            s.has_domains = true;
            s.has_public_addresses = true;
            s.external = Some(&rec);
            for r in ["email.spoofing", "crypto.certs", "exposure.public"] {
                assert_eq!(evaluate(r, &s).status, Status::NotAssessed, "{state} {r}");
            }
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
    fn sources_list_each_source_once() {
        let a = asm(vec![sf("a", Severity::High, false, "open")], 2, "done");
        let rec = ext_steps(
            "done",
            vec![("ext.spf", Severity::High, "open")],
            vec![
                step(STEP_EMAIL, StepState::Ok, None),
                step(STEP_CT, StepState::Failed, Some("x")),
                step(STEP_EXPOSURE, StepState::Skipped, Some("y")),
            ],
        );
        let imports = [ImportRecord {
            label: FileLabel {
                tool: Tool::Nessus,
                file_name: "scan.nessus".into(),
                file_sha256: "00".into(),
                scanner: None,
                scan_started_ms: None,
                scan_ended_ms: None,
            },
            imported_ms: NOW - 5 * DAY_MS,
            min_severity: Severity::Low,
            counts: Counts::default(),
        }];
        let mut cancelled = net(3, vec![]);
        cancelled.cidr = "10.1.0.0/24".into();
        cancelled.scan_status = "cancelled".into();
        let s = Snapshot {
            networks: vec![net(1, vec![]), cancelled],
            assessment: Some(&a),
            external: Some(&rec),
            imports: &imports,
            ..snap()
        };
        assert_eq!(
            sources(&s),
            [
                format!(
                    "Devices scan of 10.0.0.0/24 on {}: 23 devices in scope",
                    date(NOW - DAY_MS)
                ),
                format!(
                    "Devices scan of 10.1.0.0/24 started {}: cancelled, not finished",
                    date(NOW - 3 * DAY_MS)
                ),
                format!("netsec assessment on {} (done)", date(NOW - 2 * DAY_MS)),
                format!(
                    "External checks on {} (done): 1 steps ok, 1 skipped, 1 failed",
                    date(NOW - DAY_MS)
                ),
                format!("Nessus import of scan.nessus on {}", date(NOW - 5 * DAY_MS)),
            ]
        );
        assert!(sources(&snap()).is_empty());
    }
}
