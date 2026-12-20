//! Imported results into an engagement's assessment: the commit of a staged import, the
//! rematch of stored Nmap hosts after a CVE database update, and the removal of a tool's
//! results. Pure and synchronous (`CveStore` is not `Sync`); inputs are never mutated.

use std::collections::{BTreeMap, BTreeSet};

use netsec_proto::v1::Severity;

use super::convert::{imported_finding, refresh_from_store, try_match_port};
use super::{EngagementImports, FileLabel, ImportedHost, Tool};
use crate::checks::AssessFinding;
use crate::cvedb::CveStore;
use crate::engagement::Engagement;
use crate::gate::import_in_scope;
use crate::run::{Assessment, StoredFinding, finding_key, sort_findings};

/// The check id of CVE findings matched by version (here: from imported Nmap services).
const CVE_MATCH: &str = "cve.match";

/// The new assessment and how many findings were added, updated, resolved and deleted.
#[derive(Debug, Clone, PartialEq)]
pub struct Outcome {
    pub assessment: Assessment,
    pub added: u32,
    pub updated: u32,
    pub resolved: u32,
    pub removed: u32,
    /// CVE matching failed (a store error), so `cve.match` parts were left as they were.
    pub match_failed: bool,
}

/// Commit of a staged import. `hosts` are already scope-filtered. For each host in the file,
/// the tool's parts are replaced by what the file (and, for Nmap, matching) yields now.
///
/// Without `store`, with a store that holds no CVE at all, or when matching fails on a store
/// error (`match_failed`), an Nmap import matches nothing, so the tool's existing `cve.match`
/// parts are kept as they are. Fresh findings below `min_severity` are left out; a part that
/// is not reproduced and is below `min_severity` is deleted with its finding when no other
/// party reports it, never resolved.
#[allow(clippy::too_many_arguments)]
pub fn apply_import(
    engagement_id: &str,
    existing: Option<&Assessment>,
    tool: Tool,
    hosts: &[ImportedHost],
    file: &FileLabel,
    min_severity: Severity,
    store: Option<&CveStore>,
    now_ms: i64,
) -> Outcome {
    let mut findings = keyed(existing);
    // An empty store would "unmatch" everything: it counts as no store.
    let store = store.filter(|s| s.counts().map_or(true, |c| c.cves > 0));
    let (mut fresh, matched, match_failed) = match (tool, store) {
        (Tool::Nmap, Some(s)) => match match_hosts(s, hosts, file) {
            Some(v) => (v, true, false),
            None => (Vec::new(), false, true),
        },
        (Tool::Nmap, None) => (Vec::new(), false, false),
        (Tool::Nessus, _) => (Vec::new(), true, false),
    };
    for h in hosts {
        for f in &h.findings {
            fresh.push(imported_finding(h, f, file, store));
        }
    }
    fresh.retain(|f| f.severity >= min_severity);
    fill_macs(&mut fresh, &findings);
    let covered: BTreeSet<String> = hosts.iter().map(|h| h.ip.to_string()).collect();
    let counts = replace_parts(
        &mut findings,
        tool.party(),
        &covered,
        |f| matched || f.check_id != CVE_MATCH,
        fresh,
        min_severity,
        now_ms,
    );
    let assessment = match existing {
        Some(a) => with_findings(a, findings),
        None => Assessment {
            engagement_id: engagement_id.into(),
            started_ms: now_ms,
            finished_ms: Some(now_ms),
            state: "done".into(),
            findings: sorted(findings),
            epss_info: None,
            import_only: true,
            network_keys: vec![],
            devices_assessed: None,
        },
    };
    outcome(assessment, counts, match_failed)
}

/// Recomputes the "cve.match" parts of the stored Nmap hosts inside `eng`'s scope and
/// refreshes every import part (of an address in scope) from its `cves`. Other parts are
/// untouched; hosts and parts out of scope are left as they are.
///
/// Each host is matched with its own import's label and minimum severity (a host stored
/// before those were kept uses the newest Nmap record's): fresh findings below the minimum
/// are left out, and a `cve.match` part that is no longer matched is deleted when below the
/// minimum, else resolved. When matching fails on a store error the `cve.match` parts are
/// left as they were (`match_failed`).
pub fn rematch(
    existing: &Assessment,
    imports: &EngagementImports,
    eng: &Engagement,
    store: &CveStore,
    now_ms: i64,
) -> Outcome {
    let in_scope = |ip: &str| {
        ip.parse()
            .is_ok_and(|a: std::net::Ipv4Addr| import_in_scope(eng, a))
    };
    let mut findings = keyed(Some(existing));
    let newest = imports.newest(Tool::Nmap);
    let mut matched: Vec<(&ImportedHost, Severity, Vec<AssessFinding>)> = Vec::new();
    for h in imports.hosts(Tool::Nmap) {
        if !import_in_scope(eng, h.ip) {
            continue;
        }
        let (label, min) = match (&h.label, h.min_severity, newest) {
            (Some(l), Some(m), _) => (l, m),
            (Some(l), None, Some(r)) => (l, r.min_severity),
            (None, m, Some(r)) => (&r.label, m.unwrap_or(r.min_severity)),
            (Some(l), None, None) => (l, Severity::Info),
            (None, _, None) => continue,
        };
        let Some(mut fresh) = match_hosts(store, std::slice::from_ref(h), label) else {
            return refreshed(existing, findings, store, &in_scope, (0, 0, 0, 0), true);
        };
        fresh.retain(|f| f.severity >= min);
        matched.push((h, min, fresh));
    }
    let mut counts = (0, 0, 0, 0);
    for (h, min, mut fresh) in matched {
        fill_macs(&mut fresh, &findings);
        let covered: BTreeSet<String> = [h.ip.to_string()].into();
        let (a, u, r, d) = replace_parts(
            &mut findings,
            Tool::Nmap.party(),
            &covered,
            |f| f.check_id == CVE_MATCH,
            fresh,
            min,
            now_ms,
        );
        counts = (counts.0 + a, counts.1 + u, counts.2 + r, counts.3 + d);
    }
    refreshed(existing, findings, store, &in_scope, counts, false)
}

/// Step two of `rematch`: every import part with CVE ids is refreshed from the store; a
/// finding with a changed part is re-derived and counted as updated.
fn refreshed(
    existing: &Assessment,
    mut findings: BTreeMap<String, StoredFinding>,
    store: &CveStore,
    in_scope: &dyn Fn(&str) -> bool,
    (added, mut updated, resolved, removed): (u32, u32, u32, u32),
    match_failed: bool,
) -> Outcome {
    let import_parties = [Tool::Nmap.party(), Tool::Nessus.party()];
    for s in findings.values_mut() {
        let refreshed: Vec<(String, AssessFinding)> = s
            .parts
            .iter()
            .filter(|p| {
                import_parties.contains(&p.party.as_str())
                    && !p.finding.cves.is_empty()
                    && in_scope(&p.finding.device_ip)
            })
            .filter_map(|p| {
                let mut f = p.finding.clone();
                refresh_from_store(&mut f, store).then(|| (p.party.clone(), f))
            })
            .collect();
        if refreshed.is_empty() {
            continue;
        }
        for (party, f) in refreshed {
            s.set_part(&party, f);
        }
        updated += 1;
    }
    outcome(
        with_findings(existing, findings),
        (added, updated, resolved, removed),
        match_failed,
    )
}

/// CVE findings for every port of `hosts`; `None` when any lookup fails.
fn match_hosts(
    store: &CveStore,
    hosts: &[ImportedHost],
    file: &FileLabel,
) -> Option<Vec<AssessFinding>> {
    let mut out = Vec::new();
    for h in hosts {
        for p in &h.ports {
            out.extend(try_match_port(store, h, p, file).ok()?);
        }
    }
    Some(out)
}

/// Takes the tool's part out of every finding; a finding with no part left is deleted. A
/// resolved finding (no parts) whose text came in part from the tool (its `sources` name the
/// tool's party) is deleted too, so no finding names the tool or its files afterwards.
pub fn remove_tool(existing: &Assessment, tool: Tool) -> Outcome {
    let party = tool.party();
    let mut findings = keyed(Some(existing));
    let (mut updated, mut removed) = (0, 0);
    findings.retain(|_, s| {
        if s.parts.is_empty() {
            if s.finding.sources.iter().any(|x| x == party) {
                removed += 1;
                return false;
            }
            return true;
        }
        if s.remove_part(party).is_none() {
            return true;
        }
        if s.parts.is_empty() {
            removed += 1;
            false
        } else {
            updated += 1;
            true
        }
    });
    outcome(
        with_findings(existing, findings),
        (0, updated, 0, removed),
        false,
    )
}

/// The assessment's findings by key, each normalised (a finding from before parts existed
/// that is not resolved becomes netsec's part).
fn keyed(existing: Option<&Assessment>) -> BTreeMap<String, StoredFinding> {
    existing
        .map(|a| {
            a.findings
                .iter()
                .map(|s| {
                    let mut s = s.clone();
                    s.normalise();
                    (finding_key(&s.finding), s)
                })
                .collect()
        })
        .unwrap_or_default()
}

/// A fresh finding without a MAC takes the one an existing finding of its address has.
fn fill_macs(fresh: &mut [AssessFinding], findings: &BTreeMap<String, StoredFinding>) {
    let mut macs: BTreeMap<&str, &str> = BTreeMap::new();
    for x in findings.values().map(|s| &s.finding) {
        if !x.device_mac.is_empty() {
            macs.entry(&x.device_ip).or_insert(&x.device_mac);
        }
    }
    for f in fresh.iter_mut().filter(|f| f.device_mac.is_empty()) {
        if let Some(mac) = macs.get(f.device_ip.as_str()) {
            f.device_mac = (*mac).to_string();
        }
    }
}

/// Replaces `party`'s parts on the `covered` addresses by `fresh` (the first of a key wins).
/// A reproduced part is set again (a resolved finding reopens, an acknowledged one stays
/// acknowledged). A part that `governs` selects and that is not reproduced is removed; when
/// no part is left the finding is deleted if that part is below `min`, else resolved.
/// Returns (added, updated, resolved, removed).
fn replace_parts(
    findings: &mut BTreeMap<String, StoredFinding>,
    party: &str,
    covered: &BTreeSet<String>,
    governs: impl Fn(&AssessFinding) -> bool,
    fresh: Vec<AssessFinding>,
    min: Severity,
    now_ms: i64,
) -> (u32, u32, u32, u32) {
    let mut ours: BTreeMap<String, AssessFinding> = BTreeMap::new();
    for f in fresh {
        ours.entry(finding_key(&f)).or_insert(f);
    }
    let (mut added, mut updated, mut resolved, mut removed) = (0, 0, 0, 0);
    for (k, f) in ours.iter() {
        match findings.get_mut(k) {
            Some(s) => {
                s.set_part(party, f.clone());
                s.last_seen_ms = now_ms;
                updated += 1;
            }
            None => {
                let mut s = StoredFinding {
                    finding: f.clone(),
                    state: "open".into(),
                    first_seen_ms: now_ms,
                    last_seen_ms: now_ms,
                    parts: vec![],
                };
                s.set_part(party, f.clone());
                findings.insert(k.clone(), s);
                added += 1;
            }
        }
    }
    findings.retain(|k, s| {
        if ours.contains_key(k) {
            return true;
        }
        let Some(p) = s.parts.iter().find(|p| p.party == party) else {
            return true;
        };
        if !covered.contains(&p.finding.device_ip) || !governs(&p.finding) {
            return true;
        }
        let Some(gone) = s.remove_part(party) else {
            return true;
        };
        if !s.parts.is_empty() {
            updated += 1;
            true
        } else if gone.severity < min {
            removed += 1;
            false
        } else {
            resolved += 1;
            true
        }
    });
    (added, updated, resolved, removed)
}

fn sorted(findings: BTreeMap<String, StoredFinding>) -> Vec<StoredFinding> {
    let mut v: Vec<StoredFinding> = findings.into_values().collect();
    sort_findings(&mut v);
    v
}

/// `a` with `findings`; its times, state, `import_only` and `epss_info` are kept.
fn with_findings(a: &Assessment, findings: BTreeMap<String, StoredFinding>) -> Assessment {
    Assessment {
        engagement_id: a.engagement_id.clone(),
        started_ms: a.started_ms,
        finished_ms: a.finished_ms,
        state: a.state.clone(),
        findings: sorted(findings),
        epss_info: a.epss_info.clone(),
        import_only: a.import_only,
        network_keys: a.network_keys.clone(),
        devices_assessed: a.devices_assessed,
    }
}

fn outcome(
    assessment: Assessment,
    (added, updated, resolved, removed): (u32, u32, u32, u32),
    match_failed: bool,
) -> Outcome {
    Outcome {
        assessment,
        added,
        updated,
        resolved,
        removed,
        match_failed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cvedb::r#match::Confidence;
    use crate::cvedb::{CpeRange, CveRow};
    use crate::import::{ImportRecord, ImportedFinding, ImportedPort, Proto};
    use crate::run::{PARTY_NETSEC, Part};

    const APACHE_CVE: &str = "CVE-2021-41773";

    fn row(id: &str, kev: bool) -> CveRow {
        CveRow {
            id: id.into(),
            published_ms: 1,
            modified_ms: 1,
            cvss: Some(7.5),
            severity: Severity::High,
            summary: "x".into(),
            kev,
            kev_added_ms: kev.then_some(2),
            epss: None,
            epss_percentile: None,
        }
    }

    fn seeded() -> CveStore {
        let mut s = CveStore::open_in_memory().unwrap();
        s.upsert(
            &[row(APACHE_CVE, true)],
            &[CpeRange {
                cve_id: APACHE_CVE.into(),
                vendor: "apache".into(),
                product: "http_server".into(),
                version_start: Some("2.4.49".into()),
                version_end: Some("2.4.49".into()),
                start_incl: true,
                end_incl: true,
            }],
        )
        .unwrap();
        s
    }

    fn label(tool: Tool, name: &str) -> FileLabel {
        FileLabel {
            tool,
            file_name: name.into(),
            file_sha256: "0".repeat(64),
            scanner: None,
            scan_started_ms: Some(1_700_000_000_000),
            scan_ended_ms: None,
        }
    }

    fn apache_port() -> ImportedPort {
        ImportedPort {
            port: 80,
            proto: Proto::Tcp,
            service: "http".into(),
            product: Some("Apache httpd".into()),
            version: None,
            cpes: vec!["cpe:/a:apache:http_server:2.4.49".into()],
            banner: None,
            http_server: None,
            http_title: None,
        }
    }

    fn item(reference: &str, sev: Severity, cves: &[&str]) -> ImportedFinding {
        ImportedFinding {
            port: Some(443),
            proto: Some(Proto::Tcp),
            reference: reference.into(),
            title: format!("Plugin {reference}"),
            severity: sev,
            confidence: Confidence::Likely,
            cvss: None,
            cves: cves.iter().map(|c| (*c).into()).collect(),
            synopsis: None,
            solution: None,
        }
    }

    fn host(last: u8, ports: Vec<ImportedPort>, findings: Vec<ImportedFinding>) -> ImportedHost {
        ImportedHost {
            ip: std::net::Ipv4Addr::new(10, 0, 0, last),
            mac: "aa:bb:cc:dd:ee:ff".into(),
            names: vec![],
            ports,
            findings,
            label: None,
            min_severity: None,
        }
    }

    fn eng(scope: &str) -> Engagement {
        Engagement {
            id: "e1".into(),
            client: "Acme".into(),
            scope: vec![scope.parse().unwrap()],
            authorised_by: "x".into(),
            authorisation_note: None,
            starts_ms: 0,
            ends_ms: 10,
            intrusive: vec![],
            created_ms: 0,
            state: crate::engagement::EngagementState::Active,
            domains: vec![],
            public_addresses: vec![],
        }
    }

    fn device_run() -> Assessment {
        Assessment {
            engagement_id: "e1".into(),
            started_ms: 10,
            finished_ms: Some(20),
            state: "done".into(),
            findings: vec![],
            epss_info: Some("epss".into()),
            import_only: false,
            network_keys: vec![],
            devices_assessed: None,
        }
    }

    /// netsec's own CVE finding for Apache on 10.0.0.5:80.
    fn netsec_apache() -> StoredFinding {
        let f = AssessFinding {
            check_id: "cve.match".into(),
            port: Some(80),
            severity: Severity::High,
            title: "Apache httpd 2.4.49 is affected by CVE-2021-41773".into(),
            evidence: "ev-netsec".into(),
            remediation: "r".into(),
            device_ip: "10.0.0.5".into(),
            device_mac: "aa:bb:cc:dd:ee:ff".into(),
            cve_id: Some(APACHE_CVE.into()),
            cvss: Some(7.5),
            kev: true,
            confidence: Confidence::Potential,
            sources: vec!["cve.match".into()],
            epss: None,
            epss_percentile: None,
            cves: vec![],
        };
        StoredFinding {
            finding: f.clone(),
            state: "open".into(),
            first_seen_ms: 10,
            last_seen_ms: 20,
            parts: vec![Part {
                party: PARTY_NETSEC.into(),
                finding: f,
            }],
        }
    }

    fn nessus(
        existing: Option<&Assessment>,
        hosts: &[ImportedHost],
        file: &str,
        min: Severity,
        now: i64,
    ) -> Outcome {
        apply_import(
            "e1",
            existing,
            Tool::Nessus,
            hosts,
            &label(Tool::Nessus, file),
            min,
            None,
            now,
        )
    }

    fn find<'a>(a: &'a Assessment, ip: &str, check: &str) -> &'a StoredFinding {
        a.findings
            .iter()
            .find(|s| s.finding.device_ip == ip && s.finding.check_id == check)
            .unwrap()
    }

    fn record(tool: Tool, name: &str, at: i64) -> ImportRecord {
        ImportRecord {
            label: label(tool, name),
            imported_ms: at,
            min_severity: Severity::Low,
            counts: crate::import::Counts::default(),
        }
    }

    #[test]
    fn first_import_creates_an_import_only_assessment() {
        let out = nessus(
            None,
            &[host(5, vec![], vec![item("100", Severity::High, &[])])],
            "a.nessus",
            Severity::Low,
            500,
        );
        let a = &out.assessment;
        assert_eq!(a.engagement_id, "e1");
        assert!(a.import_only);
        assert_eq!((a.started_ms, a.finished_ms), (500, Some(500)));
        assert_eq!(a.state, "done");
        assert_eq!(a.findings.len(), 1);
        let s = &a.findings[0];
        assert_eq!(s.state, "open");
        assert_eq!((s.first_seen_ms, s.last_seen_ms), (500, 500));
        assert!(s.only_imported());
        assert_eq!(s.finding.check_id, "import.nessus/100");
        assert_eq!(
            (out.added, out.updated, out.resolved, out.removed),
            (1, 0, 0, 0)
        );
    }

    #[test]
    fn import_keeps_a_device_runs_times() {
        let mut prior = device_run();
        prior.findings.push(netsec_apache());
        let out = nessus(
            Some(&prior),
            &[host(5, vec![], vec![item("100", Severity::High, &[])])],
            "a.nessus",
            Severity::Low,
            500,
        );
        let a = &out.assessment;
        assert_eq!((a.started_ms, a.finished_ms), (10, Some(20)));
        assert_eq!(a.state, "done");
        assert!(!a.import_only);
        assert_eq!(a.epss_info.as_deref(), Some("epss"));
        assert_eq!(a.findings.len(), 2);
        // The input is not changed.
        assert_eq!(prior.findings.len(), 1);
    }

    #[test]
    fn nmap_cve_joins_netsecs_finding() {
        let mut prior = device_run();
        prior.findings.push(netsec_apache());
        let store = seeded();
        let out = apply_import(
            "e1",
            Some(&prior),
            Tool::Nmap,
            &[host(5, vec![apache_port()], vec![])],
            &label(Tool::Nmap, "scan.xml"),
            Severity::Low,
            Some(&store),
            500,
        );
        let a = &out.assessment;
        assert_eq!(a.findings.len(), 1);
        assert_eq!(a.findings[0].parts.len(), 2);
        assert!(
            a.findings[0]
                .finding
                .sources
                .contains(&"import.nmap".into())
        );
        assert!(a.findings[0].finding.evidence.starts_with("ev-netsec\n"));
        assert_eq!(a.findings[0].first_seen_ms, 10);
        assert_eq!(a.findings[0].last_seen_ms, 500);
        assert_eq!(out.updated, 1);
        assert_eq!(out.added, 0);
    }

    #[test]
    fn newer_file_resolves_only_hosts_it_contains() {
        let one = nessus(
            None,
            &[
                host(5, vec![], vec![item("100", Severity::High, &[])]),
                host(6, vec![], vec![item("100", Severity::High, &[])]),
            ],
            "file1.nessus",
            Severity::Low,
            100,
        );
        let two = nessus(
            Some(&one.assessment),
            &[host(5, vec![], vec![])],
            "file2.nessus",
            Severity::Low,
            200,
        );
        let a = &two.assessment;
        let state_of = |ip: &str| {
            find(a, &format!("10.0.0{ip}"), "import.nessus/100")
                .state
                .clone()
        };
        assert_eq!(state_of(".5"), "resolved");
        assert_eq!(state_of(".6"), "open");
        assert!(find(a, "10.0.0.5", "import.nessus/100").parts.is_empty());
        assert_eq!(
            (two.added, two.updated, two.resolved, two.removed),
            (0, 0, 1, 0)
        );
    }

    #[test]
    fn reimport_replaces_the_evidence_line() {
        let h = [host(5, vec![], vec![item("100", Severity::High, &[])])];
        let one = nessus(None, &h, "file1.nessus", Severity::Low, 100);
        let two = nessus(
            Some(&one.assessment),
            &h,
            "file2.nessus",
            Severity::Low,
            200,
        );
        let s = &two.assessment.findings[0];
        assert_eq!(s.parts.len(), 1);
        assert_eq!(s.finding.evidence.matches("file2.nessus").count(), 1);
        assert!(!s.finding.evidence.contains("file1.nessus"));
        assert_eq!((s.first_seen_ms, s.last_seen_ms), (100, 200));
        assert_eq!((two.added, two.updated), (0, 1));
    }

    #[test]
    fn higher_minimum_deletes_lower_findings() {
        let one = nessus(
            None,
            &[host(
                5,
                vec![],
                vec![
                    item("1", Severity::Low, &[]),
                    item("2", Severity::High, &[]),
                ],
            )],
            "file1.nessus",
            Severity::Low,
            100,
        );
        assert_eq!(one.assessment.findings.len(), 2);
        // Staging keeps only findings at or above the new minimum.
        let out = nessus(
            Some(&one.assessment),
            &[host(5, vec![], vec![item("2", Severity::High, &[])])],
            "file1.nessus",
            Severity::High,
            200,
        );
        let a = &out.assessment;
        assert_eq!(a.findings.len(), 1);
        assert_eq!(a.findings[0].finding.check_id, "import.nessus/2");
        assert_eq!(out.removed, 1);
        assert_eq!(out.resolved, 0);
    }

    #[test]
    fn nessus_file_never_touches_nmap_parts() {
        let store = seeded();
        let nmap = apply_import(
            "e1",
            None,
            Tool::Nmap,
            &[host(
                5,
                vec![apache_port()],
                vec![item("http-vuln-x", Severity::Medium, &[])],
            )],
            &label(Tool::Nmap, "scan.xml"),
            Severity::Low,
            Some(&store),
            100,
        );
        assert_eq!(nmap.assessment.findings.len(), 2);
        let out = nessus(
            Some(&nmap.assessment),
            &[host(5, vec![], vec![])],
            "a.nessus",
            Severity::Critical,
            200,
        );
        assert_eq!(out.assessment.findings, nmap.assessment.findings);
        assert_eq!(
            (out.added, out.updated, out.resolved, out.removed),
            (0, 0, 0, 0)
        );
    }

    #[test]
    fn nmap_without_a_store_keeps_its_cve_parts() {
        let store = seeded();
        let h = [host(
            5,
            vec![apache_port()],
            vec![item("http-vuln-x", Severity::Medium, &[])],
        )];
        let file = label(Tool::Nmap, "scan.xml");
        let one = apply_import(
            "e1",
            None,
            Tool::Nmap,
            &h,
            &file,
            Severity::Low,
            Some(&store),
            100,
        );
        let mut no_script = h.clone();
        no_script[0].findings.clear();
        let out = apply_import(
            "e1",
            Some(&one.assessment),
            Tool::Nmap,
            &no_script,
            &file,
            Severity::Low,
            None,
            200,
        );
        let a = &out.assessment;
        let cve = a
            .findings
            .iter()
            .find(|s| s.finding.cve_id.as_deref() == Some(APACHE_CVE))
            .unwrap();
        assert_eq!(cve.state, "open");
        assert!(cve.has_part("import.nmap"));
        assert_eq!(
            find(a, "10.0.0.5", "import.nmap/http-vuln-x").state,
            "resolved"
        );
        assert_eq!(
            (out.added, out.updated, out.resolved, out.removed),
            (0, 0, 1, 0)
        );
    }

    #[test]
    fn missing_mac_is_filled_from_the_engagement() {
        let mut prior = device_run();
        prior.findings.push(netsec_apache());
        let mut h = host(5, vec![], vec![item("100", Severity::High, &[])]);
        h.mac = String::new();
        let mut other = host(7, vec![], vec![item("100", Severity::High, &[])]);
        other.mac = String::new();
        let out = nessus(Some(&prior), &[h, other], "a.nessus", Severity::Low, 500);
        let a = &out.assessment;
        assert_eq!(
            find(a, "10.0.0.5", "import.nessus/100").finding.device_mac,
            "aa:bb:cc:dd:ee:ff"
        );
        assert_eq!(
            find(a, "10.0.0.7", "import.nessus/100").finding.device_mac,
            ""
        );
    }

    #[test]
    fn rematch_adds_a_cve_published_since() {
        let empty = CveStore::open_in_memory().unwrap();
        let h = [host(5, vec![apache_port()], vec![])];
        let one = apply_import(
            "e1",
            None,
            Tool::Nmap,
            &h,
            &label(Tool::Nmap, "old.xml"),
            Severity::Low,
            Some(&empty),
            100,
        );
        assert!(one.assessment.findings.is_empty());
        let mut imports = crate::import::EngagementImports {
            engagement_id: "e1".into(),
            ..Default::default()
        };
        imports.absorb(Tool::Nmap, &h, record(Tool::Nmap, "old.xml", 100));
        imports.absorb(Tool::Nmap, &h, record(Tool::Nmap, "new.xml", 150));
        imports.absorb(Tool::Nessus, &[], record(Tool::Nessus, "n.nessus", 160));
        let out = rematch(
            &one.assessment,
            &imports,
            &eng("10.0.0.0/24"),
            &seeded(),
            300,
        );
        let a = &out.assessment;
        assert_eq!(a.findings.len(), 1);
        let s = &a.findings[0];
        assert_eq!(s.finding.cve_id.as_deref(), Some(APACHE_CVE));
        assert!(s.has_part("import.nmap"));
        assert!(s.finding.evidence.contains("new.xml"));
        assert_eq!((s.first_seen_ms, s.last_seen_ms), (300, 300));
        assert_eq!((a.started_ms, a.finished_ms), (100, Some(100)));
        assert!(a.import_only);
        assert_eq!(
            (out.added, out.updated, out.resolved, out.removed),
            (1, 0, 0, 0)
        );
        // A second rematch reproduces it: nothing new.
        let again = rematch(a, &imports, &eng("10.0.0.0/24"), &seeded(), 400);
        assert_eq!((again.added, again.updated, again.resolved), (0, 1, 0));
    }

    #[test]
    fn rematch_leaves_script_findings_but_refreshes_them() {
        let mut store = CveStore::open_in_memory().unwrap();
        store
            .upsert(
                &[row("CVE-2099-0001", false), row("CVE-2099-0002", false)],
                &[],
            )
            .unwrap();
        let script = item("http-vuln-x", Severity::Medium, &["CVE-2099-0001"]);
        let plugin = item("100", Severity::Low, &["CVE-2099-0002"]);
        let nm = [host(5, vec![], vec![script])];
        let ne = [host(5, vec![], vec![plugin])];
        let one = apply_import(
            "e1",
            None,
            Tool::Nmap,
            &nm,
            &label(Tool::Nmap, "scan.xml"),
            Severity::Low,
            Some(&store),
            100,
        );
        let two = nessus(Some(&one.assessment), &ne, "a.nessus", Severity::Low, 110);
        let mut prior = two.assessment.clone();
        for s in &mut prior.findings {
            s.state = "acknowledged".into();
        }
        let mut imports = crate::import::EngagementImports {
            engagement_id: "e1".into(),
            ..Default::default()
        };
        imports.absorb(Tool::Nmap, &nm, record(Tool::Nmap, "scan.xml", 100));
        imports.absorb(Tool::Nessus, &ne, record(Tool::Nessus, "a.nessus", 110));

        // Nothing changed in the store: nothing updated.
        let same = rematch(&prior, &imports, &eng("10.0.0.0/24"), &store, 200);
        assert_eq!(same.assessment.findings, prior.findings);
        assert_eq!(
            (same.added, same.updated, same.resolved, same.removed),
            (0, 0, 0, 0)
        );

        store
            .set_kev(&[("CVE-2099-0001".into(), 5), ("CVE-2099-0002".into(), 5)])
            .unwrap();
        let out = rematch(&prior, &imports, &eng("10.0.0.0/24"), &store, 300);
        let a = &out.assessment;
        assert_eq!(a.findings.len(), 2);
        let s = find(a, "10.0.0.5", "import.nmap/http-vuln-x");
        assert_eq!(s.state, "acknowledged");
        assert!(s.finding.kev);
        assert_eq!(s.finding.severity, Severity::High);
        let n = find(a, "10.0.0.5", "import.nessus/100");
        assert_eq!(n.state, "acknowledged");
        assert!(n.finding.kev);
        assert_eq!(n.finding.severity, Severity::Low);
        assert_eq!(
            (out.added, out.updated, out.resolved, out.removed),
            (0, 2, 0, 0)
        );
        // Most severe first.
        assert_eq!(a.findings[0].finding.check_id, "import.nmap/http-vuln-x");
    }

    #[test]
    fn remove_tool_takes_the_file_name_out() {
        let mut prior = device_run();
        prior.findings.push(netsec_apache());
        let store = seeded();
        let nm = apply_import(
            "e1",
            Some(&prior),
            Tool::Nmap,
            &[host(5, vec![apache_port()], vec![])],
            &label(Tool::Nmap, "scan.xml"),
            Severity::Low,
            Some(&store),
            100,
        );
        let ne = nessus(
            Some(&nm.assessment),
            &[host(5, vec![], vec![item("100", Severity::High, &[])])],
            "a.nessus",
            Severity::Low,
            110,
        );
        let out = remove_tool(&ne.assessment, Tool::Nmap);
        let a = &out.assessment;
        assert_eq!(a.findings.len(), 2);
        let shared = find(a, "10.0.0.5", "cve.match");
        assert_eq!(shared.state, "open");
        assert_eq!(shared.parts.len(), 1);
        assert!(shared.has_part(PARTY_NETSEC));
        assert!(!shared.finding.evidence.contains("scan.xml"));
        assert!(!shared.finding.sources.contains(&"import.nmap".into()));
        assert_eq!(
            (out.added, out.updated, out.resolved, out.removed),
            (0, 1, 0, 0)
        );

        let out = remove_tool(a, Tool::Nessus);
        assert_eq!(out.assessment.findings.len(), 1);
        assert_eq!(
            (out.added, out.updated, out.resolved, out.removed),
            (0, 0, 0, 1)
        );
        assert_eq!(
            (out.assessment.started_ms, out.assessment.finished_ms),
            (10, Some(20))
        );
        assert_eq!(out.assessment.epss_info.as_deref(), Some("epss"));
    }

    #[test]
    fn acknowledged_state_survives_a_reimport() {
        let h = [host(5, vec![], vec![item("100", Severity::High, &[])])];
        let one = nessus(None, &h, "file1.nessus", Severity::Low, 100);
        let mut prior = one.assessment.clone();
        prior.findings[0].state = "acknowledged".into();
        let two = nessus(Some(&prior), &h, "file2.nessus", Severity::Low, 200);
        assert_eq!(two.assessment.findings[0].state, "acknowledged");
        assert_eq!(two.updated, 1);
    }

    fn apache_range(id: &str) -> CpeRange {
        CpeRange {
            cve_id: id.into(),
            vendor: "apache".into(),
            product: "http_server".into(),
            version_start: Some("2.4.49".into()),
            version_end: Some("2.4.49".into()),
            start_incl: true,
            end_incl: true,
        }
    }

    #[test]
    fn a_store_error_keeps_cve_parts_open() {
        let path = std::env::temp_dir().join(format!("netsec-apply-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let mut store = CveStore::open(&path).unwrap();
        store
            .upsert(&[row(APACHE_CVE, true)], &[apache_range(APACHE_CVE)])
            .unwrap();
        let h = [host(
            5,
            vec![apache_port()],
            vec![item("http-vuln-x", Severity::Medium, &[])],
        )];
        let file = label(Tool::Nmap, "scan.xml");
        let one = apply_import(
            "e1",
            None,
            Tool::Nmap,
            &h,
            &file,
            Severity::Low,
            Some(&store),
            100,
        );
        assert!(!one.match_failed);
        assert_eq!(one.assessment.findings.len(), 2);
        let raw = rusqlite::Connection::open(&path).unwrap();
        raw.execute("DROP TABLE cve", []).unwrap();

        let mut no_script = h.clone();
        no_script[0].findings.clear();
        let out = apply_import(
            "e1",
            Some(&one.assessment),
            Tool::Nmap,
            &no_script,
            &file,
            Severity::Low,
            Some(&store),
            200,
        );
        assert!(out.match_failed);
        let a = &out.assessment;
        let cve = find(a, "10.0.0.5", "cve.match");
        assert_eq!(cve.state, "open");
        assert!(cve.has_part("import.nmap"));
        assert_eq!(cve.last_seen_ms, 100);
        assert_eq!(
            find(a, "10.0.0.5", "import.nmap/http-vuln-x").state,
            "resolved"
        );
        assert_eq!(
            (out.added, out.updated, out.resolved, out.removed),
            (0, 0, 1, 0)
        );

        let mut imports = crate::import::EngagementImports {
            engagement_id: "e1".into(),
            ..Default::default()
        };
        imports.absorb(Tool::Nmap, &h, record(Tool::Nmap, "scan.xml", 100));
        let re = rematch(&one.assessment, &imports, &eng("10.0.0.0/24"), &store, 300);
        assert!(re.match_failed);
        assert_eq!(re.assessment.findings, one.assessment.findings);
        assert_eq!(
            (re.added, re.updated, re.resolved, re.removed),
            (0, 0, 0, 0)
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn remove_tool_deletes_its_resolved_findings() {
        let one = nessus(
            None,
            &[host(5, vec![], vec![item("100", Severity::High, &[])])],
            "file1.nessus",
            Severity::Low,
            100,
        );
        let two = nessus(
            Some(&one.assessment),
            &[host(5, vec![], vec![])],
            "file2.nessus",
            Severity::Low,
            200,
        );
        assert_eq!(two.assessment.findings[0].state, "resolved");
        let mut prior = two.assessment.clone();
        prior.findings.push(netsec_apache());
        let out = remove_tool(&prior, Tool::Nessus);
        let a = &out.assessment;
        assert_eq!(a.findings.len(), 1);
        for s in &a.findings {
            assert!(!s.finding.sources.iter().any(|x| x.contains("nessus")));
            assert!(!s.finding.evidence.contains(".nessus"));
            assert!(!s.finding.evidence.contains("Nessus"));
        }
        assert_eq!(
            (out.added, out.updated, out.resolved, out.removed),
            (0, 0, 0, 1)
        );
    }

    #[test]
    fn rematch_keeps_the_minimum_severity() {
        let mut low = row("CVE-2099-0001", false);
        low.severity = Severity::Low;
        let mut store = CveStore::open_in_memory().unwrap();
        store
            .upsert(
                &[row(APACHE_CVE, true), low],
                &[apache_range(APACHE_CVE), apache_range("CVE-2099-0001")],
            )
            .unwrap();
        let h = [host(5, vec![apache_port()], vec![])];
        let file = label(Tool::Nmap, "scan.xml");
        let one = apply_import(
            "e1",
            None,
            Tool::Nmap,
            &h,
            &file,
            Severity::High,
            Some(&store),
            100,
        );
        assert_eq!(one.assessment.findings.len(), 1);
        let mut imports = crate::import::EngagementImports {
            engagement_id: "e1".into(),
            ..Default::default()
        };
        let mut rec = record(Tool::Nmap, "scan.xml", 100);
        rec.min_severity = Severity::High;
        imports.absorb(Tool::Nmap, &h, rec);
        let out = rematch(&one.assessment, &imports, &eng("10.0.0.0/24"), &store, 200);
        let a = &out.assessment;
        assert_eq!(a.findings.len(), 1);
        assert_eq!(a.findings[0].finding.cve_id.as_deref(), Some(APACHE_CVE));
        assert_eq!(
            (out.added, out.updated, out.resolved, out.removed),
            (0, 1, 0, 0)
        );
        assert!(!out.match_failed);
    }

    const MEDIUM_CVE: &str = "CVE-2099-0005";
    const LOW_CVE: &str = "CVE-2099-0001";

    /// Apache 2.4.49 is affected by a High (known-exploited), a Medium and a Low CVE.
    fn three_severities() -> CveStore {
        let mut medium = row(MEDIUM_CVE, false);
        medium.severity = Severity::Medium;
        let mut low = row(LOW_CVE, false);
        low.severity = Severity::Low;
        let mut store = CveStore::open_in_memory().unwrap();
        store
            .upsert(
                &[row(APACHE_CVE, true), medium, low],
                &[
                    apache_range(APACHE_CVE),
                    apache_range(MEDIUM_CVE),
                    apache_range(LOW_CVE),
                ],
            )
            .unwrap();
        store
    }

    fn nmap_import(
        existing: Option<&Assessment>,
        hosts: &[ImportedHost],
        file: &str,
        min: Severity,
        store: &CveStore,
        now: i64,
    ) -> Outcome {
        apply_import(
            "e1",
            existing,
            Tool::Nmap,
            hosts,
            &label(Tool::Nmap, file),
            min,
            Some(store),
            now,
        )
    }

    fn nmap_record(name: &str, at: i64, min: Severity) -> ImportRecord {
        let mut r = record(Tool::Nmap, name, at);
        r.min_severity = min;
        r
    }

    fn by_cve<'a>(a: &'a Assessment, ip: &str, cve: &str) -> Option<&'a StoredFinding> {
        a.findings
            .iter()
            .find(|s| s.finding.device_ip == ip && s.finding.cve_id.as_deref() == Some(cve))
    }

    #[test]
    fn rematch_keeps_each_hosts_file_and_minimum() {
        let store = three_severities();
        let a_hosts = [host(5, vec![apache_port()], vec![])];
        let b_hosts = [host(6, vec![], vec![])];
        let one = nmap_import(None, &a_hosts, "A.xml", Severity::Medium, &store, 100);
        let two = nmap_import(
            Some(&one.assessment),
            &b_hosts,
            "B.xml",
            Severity::High,
            &store,
            200,
        );
        let mut imports = crate::import::EngagementImports::default();
        imports.absorb(
            Tool::Nmap,
            &a_hosts,
            nmap_record("A.xml", 100, Severity::Medium),
        );
        imports.absorb(
            Tool::Nmap,
            &b_hosts,
            nmap_record("B.xml", 200, Severity::High),
        );
        let out = rematch(&two.assessment, &imports, &eng("10.0.0.0/24"), &store, 300);
        let a = &out.assessment;
        let medium = by_cve(a, "10.0.0.5", MEDIUM_CVE).unwrap();
        assert_eq!(medium.state, "open");
        assert!(medium.finding.evidence.contains("A.xml"));
        let high = by_cve(a, "10.0.0.5", APACHE_CVE).unwrap();
        assert_eq!(high.state, "open");
        assert!(high.finding.evidence.contains("A.xml"));
        for s in a
            .findings
            .iter()
            .filter(|s| s.finding.device_ip == "10.0.0.5")
        {
            assert!(!s.finding.evidence.contains("B.xml"), "{:?}", s.finding);
        }
        assert!(by_cve(a, "10.0.0.5", LOW_CVE).is_none());
        assert_eq!(
            (out.added, out.updated, out.resolved, out.removed),
            (0, 2, 0, 0)
        );
    }

    #[test]
    fn rematch_deletes_a_cve_part_below_the_hosts_minimum() {
        let store = three_severities();
        let h = [host(5, vec![apache_port()], vec![])];
        let one = nmap_import(None, &h, "scan.xml", Severity::Low, &store, 100);
        assert_eq!(one.assessment.findings.len(), 3);
        // The host is now stored from an import at minimum Medium.
        let mut imports = crate::import::EngagementImports::default();
        imports.absorb(
            Tool::Nmap,
            &h,
            nmap_record("scan.xml", 100, Severity::Medium),
        );
        let out = rematch(&one.assessment, &imports, &eng("10.0.0.0/24"), &store, 200);
        let a = &out.assessment;
        assert!(by_cve(a, "10.0.0.5", LOW_CVE).is_none());
        assert_eq!(a.findings.len(), 2);
        assert!(a.findings.iter().all(|s| s.state == "open"));
        assert_eq!(
            (out.added, out.updated, out.resolved, out.removed),
            (0, 2, 0, 1)
        );
    }

    #[test]
    fn rematch_of_a_host_stored_without_a_label_uses_the_newest_record() {
        let store = three_severities();
        let h = [host(5, vec![apache_port()], vec![])];
        let one = nmap_import(None, &h, "old.xml", Severity::Low, &store, 100);
        let mut imports = crate::import::EngagementImports::default();
        imports.absorb(Tool::Nmap, &h, nmap_record("old.xml", 100, Severity::Low));
        imports.absorb(
            Tool::Nmap,
            &[],
            nmap_record("new.xml", 150, Severity::Medium),
        );
        for x in &mut imports.nmap_hosts {
            x.label = None;
            x.min_severity = None;
        }
        let out = rematch(&one.assessment, &imports, &eng("10.0.0.0/24"), &store, 200);
        let a = &out.assessment;
        assert_eq!(a.findings.len(), 2);
        assert!(by_cve(a, "10.0.0.5", LOW_CVE).is_none());
        assert!(
            a.findings
                .iter()
                .all(|s| s.finding.evidence.contains("new.xml"))
        );
        assert_eq!(out.removed, 1);
    }

    #[test]
    fn rematch_skips_hosts_out_of_scope() {
        let empty = CveStore::open_in_memory().unwrap();
        let h = [host(5, vec![apache_port()], vec![])];
        let one = nmap_import(None, &h, "scan.xml", Severity::Low, &empty, 100);
        assert!(one.assessment.findings.is_empty());
        let mut imports = crate::import::EngagementImports::default();
        imports.absorb(Tool::Nmap, &h, nmap_record("scan.xml", 100, Severity::Low));
        // The scope was narrowed after the import; a CVE was published since.
        let out = rematch(
            &one.assessment,
            &imports,
            &eng("10.0.1.0/24"),
            &seeded(),
            200,
        );
        assert!(out.assessment.findings.is_empty());
        assert_eq!(
            (out.added, out.updated, out.resolved, out.removed),
            (0, 0, 0, 0)
        );
        // In scope, the same rematch finds it.
        let out = rematch(
            &one.assessment,
            &imports,
            &eng("10.0.0.0/24"),
            &seeded(),
            200,
        );
        assert_eq!(out.added, 1);
    }

    #[test]
    fn rematch_leaves_parts_out_of_scope_unrefreshed() {
        let mut store = CveStore::open_in_memory().unwrap();
        store.upsert(&[row(LOW_CVE, false)], &[]).unwrap();
        let ne = [host(
            5,
            vec![],
            vec![item("100", Severity::Low, &[LOW_CVE])],
        )];
        let one = nessus(None, &ne, "a.nessus", Severity::Low, 100);
        let mut imports = crate::import::EngagementImports::default();
        imports.absorb(Tool::Nessus, &ne, record(Tool::Nessus, "a.nessus", 100));
        store.set_kev(&[(LOW_CVE.into(), 5)]).unwrap();
        let out = rematch(&one.assessment, &imports, &eng("10.0.1.0/24"), &store, 200);
        assert_eq!(out.assessment.findings, one.assessment.findings);
        assert_eq!(out.updated, 0);
    }

    #[test]
    fn an_empty_cve_store_counts_as_none_at_commit() {
        let h = [host(5, vec![apache_port()], vec![])];
        let one = nmap_import(None, &h, "scan.xml", Severity::Low, &seeded(), 100);
        assert_eq!(one.assessment.findings.len(), 1);
        let empty = CveStore::open_in_memory().unwrap();
        let out = nmap_import(
            Some(&one.assessment),
            &h,
            "scan.xml",
            Severity::Low,
            &empty,
            200,
        );
        let cve = find(&out.assessment, "10.0.0.5", "cve.match");
        assert_eq!(cve.state, "open");
        assert!(cve.has_part("import.nmap"));
        assert!(!out.match_failed);
        assert_eq!(
            (out.added, out.updated, out.resolved, out.removed),
            (0, 0, 0, 0)
        );
    }

    #[test]
    fn known_exploited_script_finding_passes_a_high_minimum() {
        let h = [host(
            5,
            vec![],
            vec![item(
                "http-vuln-cve2021-41773",
                Severity::Medium,
                &[APACHE_CVE],
            )],
        )];
        let out = nmap_import(None, &h, "scan.xml", Severity::High, &seeded(), 100);
        let s = find(
            &out.assessment,
            "10.0.0.5",
            "import.nmap/http-vuln-cve2021-41773",
        );
        assert_eq!(s.finding.severity, Severity::High);
        assert!(s.finding.kev);
        // Without the KEV listing it is Medium and left out.
        let plain = [host(
            5,
            vec![],
            vec![item("http-vuln-x", Severity::Medium, &[])],
        )];
        let out = nmap_import(None, &plain, "scan.xml", Severity::High, &seeded(), 100);
        assert!(out.assessment.findings.is_empty());
    }
}
