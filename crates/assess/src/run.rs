//! The assessment run: walks devices x ports x checks, asks the gate before every check, runs
//! the allowed ones and merges the findings into a stored, de-duplicated assessment.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::net::Ipv4Addr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use netsec_proto::v1::DeviceDetail;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::audit::AuditLog;
use crate::checks::{AssessFinding, Check, CheckCtx, Connector};
use crate::cvedb::CveStore;
use crate::engagement::Engagement;
use crate::error::AssessError;
use crate::gate::{GateDecision, NetworkContext, gate};

/// The party of netsec's own checks; imports are `import.<tool>`.
pub const PARTY_NETSEC: &str = "netsec";

/// What one reporting party says about a finding.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Part {
    pub party: String,
    pub finding: AssessFinding,
}

/// `state` is `open | acknowledged | resolved`. `finding` is derived from `parts` (one per
/// reporting party); a finding that is not resolved has at least one part, a resolved one
/// none, and then `finding` keeps the text it had when its last part went.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoredFinding {
    #[serde(flatten)]
    pub finding: AssessFinding,
    pub state: String,
    pub first_seen_ms: i64,
    pub last_seen_ms: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parts: Vec<Part>,
}

impl StoredFinding {
    /// Sets (or replaces) `party`'s part and re-derives `finding`; reopens a resolved finding.
    pub fn set_part(&mut self, party: &str, f: AssessFinding) {
        match self.parts.iter_mut().find(|p| p.party == party) {
            Some(p) => p.finding = f,
            None => {
                self.parts.push(Part {
                    party: party.into(),
                    finding: f,
                });
                self.parts.sort_by(|a, b| party_order(&a.party, &b.party));
            }
        }
        self.finding = derive(&self.parts);
        if self.state == "resolved" {
            self.state = "open".into();
        }
    }

    /// Takes `party`'s part out. With parts left `finding` is re-derived; with none left the
    /// finding is resolved and `finding` stays as it was.
    pub fn remove_part(&mut self, party: &str) -> Option<AssessFinding> {
        let i = self.parts.iter().position(|p| p.party == party)?;
        let gone = self.parts.remove(i).finding;
        if self.parts.is_empty() {
            self.state = "resolved".into();
        } else {
            self.finding = derive(&self.parts);
        }
        Some(gone)
    }

    pub fn has_part(&self, party: &str) -> bool {
        self.parts.iter().any(|p| p.party == party)
    }

    /// Reported only by imported results, not by netsec's own checks.
    pub fn only_imported(&self) -> bool {
        !self.parts.is_empty() && !self.has_part(PARTY_NETSEC)
    }

    /// A finding from before parts existed that is not resolved becomes netsec's part.
    pub(crate) fn normalise(&mut self) {
        if self.parts.is_empty() && self.state != "resolved" {
            self.parts.push(Part {
                party: PARTY_NETSEC.into(),
                finding: self.finding.clone(),
            });
        }
    }
}

/// `netsec`, then `import.nmap`, then `import.nessus`, then any other party by name.
fn party_order(a: &str, b: &str) -> std::cmp::Ordering {
    fn rank(p: &str) -> u8 {
        match p {
            PARTY_NETSEC => 0,
            "import.nmap" => 1,
            "import.nessus" => 2,
            _ => 3,
        }
    }
    rank(a).cmp(&rank(b)).then_with(|| a.cmp(b))
}

/// The visible finding from its parts: the first party (in `party_order`) is the base and the
/// others fold in. A part's own `check_id` joins `sources` only for the `netsec` part.
///
/// # Panics
/// When `parts` is empty (a finding with no parts is resolved and is not derived).
pub fn derive(parts: &[Part]) -> AssessFinding {
    let mut sorted: Vec<&Part> = parts.iter().collect();
    sorted.sort_by(|a, b| party_order(&a.party, &b.party));
    let mut it = sorted.into_iter();
    let first = it.next().expect("derive needs at least one part");
    let mut base = first.finding.clone();
    if first.party == PARTY_NETSEC && !base.sources.contains(&base.check_id) {
        base.sources.push(base.check_id.clone());
    }
    for p in it {
        fold_from(&mut base, p.finding.clone(), p.party == PARTY_NETSEC);
    }
    base
}

/// `state` is `running | done | cancelled`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Assessment {
    pub engagement_id: String,
    pub started_ms: i64,
    pub finished_ms: Option<i64>,
    pub state: String,
    pub findings: Vec<StoredFinding>,
    /// Header line of the EPSS file the scores came from, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epss_info: Option<String>,
    /// Created by an import; no device run yet. Cleared by `merge`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub import_only: bool,
    /// Devices inventory networks (their keys) netsec assessment runs of this engagement
    /// used. NIS2 evidence reads only these networks. Empty in files written before.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub network_keys: Vec<String>,
    /// Devices the last netsec run was asked to assess; `None` before it was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub devices_assessed: Option<u32>,
}

impl Assessment {
    /// Adds an inventory network key once.
    pub fn link_network(&mut self, key: &str) {
        if !key.is_empty() && !self.network_keys.iter().any(|k| k == key) {
            self.network_keys.push(key.to_string());
        }
    }
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// Persisted assessments, one per engagement.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct Assessments {
    assessments: Vec<Assessment>,
}

impl Assessments {
    /// A missing file yields an empty set. A finding written before parts existed that is not
    /// resolved gets one `netsec` part equal to its finding.
    pub fn load(path: &Path) -> Result<Self, AssessError> {
        let mut all: Self = match std::fs::read(path) {
            Ok(b) => serde_json::from_slice(&b)
                .map_err(|e| AssessError::Parse(format!("assessments: {e}")))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(e.into()),
        };
        for a in &mut all.assessments {
            a.findings.iter_mut().for_each(StoredFinding::normalise);
        }
        Ok(all)
    }

    /// Atomic write (temp file + rename, mode 0600).
    pub fn save(&self, path: &Path) -> Result<(), AssessError> {
        let body = serde_json::to_vec_pretty(self)
            .map_err(|e| AssessError::Parse(format!("assessments: {e}")))?;
        let tmp = path.with_extension("json.tmp");
        {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)?;
            f.write_all(&body)?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    pub fn get(&self, engagement_id: &str) -> Option<&Assessment> {
        self.assessments
            .iter()
            .find(|a| a.engagement_id == engagement_id)
    }

    pub fn get_mut(&mut self, engagement_id: &str) -> Option<&mut Assessment> {
        self.assessments
            .iter_mut()
            .find(|a| a.engagement_id == engagement_id)
    }

    /// Replaces the engagement's assessment, or adds it.
    pub fn upsert_run(&mut self, a: Assessment) {
        match self
            .assessments
            .iter_mut()
            .find(|x| x.engagement_id == a.engagement_id)
        {
            Some(slot) => *slot = a,
            None => self.assessments.push(a),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunProgress {
    Device {
        done: usize,
        total: usize,
    },
    /// One-line summary of a finding as it is produced.
    Finding(String),
}

/// What the run did, per check id (never a finding; gate denials are only counted/traced).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RunSummary {
    pub ran: BTreeMap<String, usize>,
    pub skipped: BTreeMap<String, usize>,
    /// Which (device ip, port, check id) ran, for check-scoped resolution.
    pub ran_on: RanSet,
}

/// Identity of a finding across checks and runs.
pub fn finding_key(f: &AssessFinding) -> String {
    let port = f.port.unwrap_or(0);
    match &f.cve_id {
        Some(cve) => format!("{}|{}|cve|{}", f.device_ip, port, cve),
        None => format!("{}|{}|check|{}", f.device_ip, port, f.check_id),
    }
}

/// Folds `inc` into `base` (same key): highest confidence/severity/cvss/kev, evidence appended,
/// sources unioned; title and remediation come from the higher-confidence finding when it
/// has them (a verify check confirms a finding without restating either).
fn fold(base: &mut AssessFinding, inc: AssessFinding) {
    fold_from(base, inc, true);
}

/// `fold`, adding `inc.check_id` to `sources` only when `own_check_id` is set.
fn fold_from(base: &mut AssessFinding, inc: AssessFinding, own_check_id: bool) {
    if inc.confidence > base.confidence {
        if !inc.title.is_empty() {
            base.title = inc.title.clone();
        }
        if !inc.remediation.is_empty() {
            base.remediation = inc.remediation.clone();
        }
    }
    base.confidence = base.confidence.max(inc.confidence);
    if inc.severity > base.severity {
        base.severity = inc.severity;
    }
    base.cvss = match (base.cvss, inc.cvss) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    };
    base.kev |= inc.kev;
    if inc.epss.is_some() {
        base.epss = inc.epss;
        base.epss_percentile = inc.epss_percentile;
    }
    if !inc.evidence.is_empty() && !base.evidence.contains(&inc.evidence) {
        if !base.evidence.is_empty() {
            base.evidence.push('\n');
        }
        base.evidence.push_str(&inc.evidence);
    }
    for s in inc.sources {
        if !base.sources.contains(&s) {
            base.sources.push(s);
        }
    }
    for c in inc.cves {
        if !base.cves.contains(&c) {
            base.cves.push(c);
        }
    }
    if own_check_id && !base.sources.contains(&inc.check_id) {
        base.sources.push(inc.check_id);
    }
}

pub(crate) fn sort_findings(v: &mut [StoredFinding]) {
    v.sort_by(|a, b| {
        b.finding
            .severity
            .cmp(&a.finding.severity)
            .then_with(|| finding_key(&a.finding).cmp(&finding_key(&b.finding)))
    });
}

/// `(device_ip, port, check_id)` triples of checks that actually ran.
pub type RanSet = BTreeSet<(String, u16, String)>;

/// The check that produces a finding: CVE rows come from `cve.match` (`verify.*` only escalates).
fn base_check(f: &AssessFinding) -> &str {
    if f.cve_id.is_some() {
        "cve.match"
    } else if f
        .check_id
        .strip_prefix(crate::nuclei::check::CHECK_ID)
        .is_some_and(|rest| rest.starts_with('/'))
    {
        // One finding per template (`nuclei.http/<template id>`), all from one check.
        crate::nuclei::check::CHECK_ID
    } else {
        &f.check_id
    }
}

/// Pure merge of a fresh run into the previous assessment (or none). The run's findings are
/// netsec's part: each one folds, in order, into the previous `netsec` part of its key (or
/// starts one) and is set with `set_part`. A prior `netsec` part that was not reproduced is
/// removed only when its base check ran for the same device and port (`ran`), which resolves
/// the finding when no other party reports it; otherwise it is carried forward unchanged. Parts
/// of other parties are never touched. Pass an empty `ran` for a cancelled run: it resolves
/// nothing.
pub fn merge(
    engagement_id: &str,
    existing: Option<&Assessment>,
    fresh: Vec<AssessFinding>,
    ran: &RanSet,
    started_ms: i64,
    now_ms: i64,
) -> Assessment {
    let mut map: BTreeMap<String, StoredFinding> = existing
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
        .unwrap_or_default();
    // This run's part per key: the previous netsec part, with the run's findings folded in.
    let mut ours: BTreeMap<String, AssessFinding> = BTreeMap::new();
    for f in fresh {
        let k = finding_key(&f);
        match ours.get_mut(&k) {
            Some(base) => fold(base, f),
            None => {
                let prev = map
                    .get(&k)
                    .and_then(|s| s.parts.iter().find(|p| p.party == PARTY_NETSEC))
                    .map(|p| p.finding.clone());
                let base = match prev {
                    Some(mut base) => {
                        fold(&mut base, f);
                        base
                    }
                    None => {
                        let mut f = f;
                        if !f.sources.contains(&f.check_id) {
                            f.sources.push(f.check_id.clone());
                        }
                        f
                    }
                };
                ours.insert(k, base);
            }
        }
    }
    for (k, f) in ours.iter() {
        match map.get_mut(k) {
            Some(s) => {
                s.set_part(PARTY_NETSEC, f.clone());
                s.last_seen_ms = now_ms;
            }
            None => {
                let mut s = StoredFinding {
                    finding: f.clone(),
                    state: "open".into(),
                    first_seen_ms: now_ms,
                    last_seen_ms: now_ms,
                    parts: vec![],
                };
                s.set_part(PARTY_NETSEC, f.clone());
                map.insert(k.clone(), s);
            }
        }
    }
    for (k, s) in map.iter_mut() {
        if ours.contains_key(k) {
            continue;
        }
        let Some(p) = s.parts.iter().find(|p| p.party == PARTY_NETSEC) else {
            continue;
        };
        let f = &p.finding;
        let key = (
            f.device_ip.clone(),
            f.port.unwrap_or_default(),
            base_check(f).to_string(),
        );
        if ran.contains(&key) {
            s.remove_part(PARTY_NETSEC);
        }
    }
    let mut findings: Vec<StoredFinding> = map.into_values().collect();
    sort_findings(&mut findings);
    Assessment {
        engagement_id: engagement_id.into(),
        started_ms,
        finished_ms: Some(now_ms),
        state: "done".into(),
        findings,
        epss_info: None,
        import_only: false,
        network_keys: existing.map(|a| a.network_keys.clone()).unwrap_or_default(),
        devices_assessed: existing.and_then(|a| a.devices_assessed),
    }
}

/// Passive = does not intrusively probe and sends no traffic.
fn sends_traffic(c: &dyn Check) -> bool {
    c.intrusive() || !c.sends().starts_with("nothing")
}

fn opted_in(eng: &Engagement, c: &dyn Check) -> bool {
    let id = c.id();
    let family = id.split('.').next().unwrap_or(id);
    eng.intrusive
        .iter()
        .any(|x| x == id || (x == family && id.contains('.')))
}

/// Frees what the Recog module built lazily when an assessment run ends.
struct ReleaseRecog;

impl Drop for ReleaseRecog {
    fn drop(&mut self) {
        crate::recog::release();
        crate::nuclei::release();
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn run_assessment_detailed(
    devices: Vec<DeviceDetail>,
    checks: &[Box<dyn Check>],
    eng: &Engagement,
    attached: Option<&NetworkContext>,
    inv_key: &str,
    store: &CveStore,
    connector: &dyn Connector,
    audit: &AuditLog,
    now: &(dyn Fn() -> i64 + Sync),
    progress: &(dyn Fn(RunProgress) + Sync),
    cancel: &CancellationToken,
    existing: Option<&Assessment>,
) -> (Assessment, RunSummary) {
    // The compiled Recog patterns cost about 66 MB: free them on every way out of this run
    // (finished, cancelled, or the future dropped).
    let _release_recog = ReleaseRecog;
    let started = now();
    let total = devices.len();
    let mut found = Vec::new();
    let mut summary = RunSummary::default();
    let mut cancelled = false;
    'devices: for (i, dev) in devices.iter().enumerate() {
        if cancel.is_cancelled() {
            cancelled = true;
            break;
        }
        let target = dev.summary.ip.parse::<Ipv4Addr>().ok();
        for port in &dev.ports {
            for c in checks {
                if cancel.is_cancelled() {
                    cancelled = true;
                    break 'devices;
                }
                if !c.applies(dev, port) {
                    continue;
                }
                let allowed = match target {
                    Some(t) => {
                        gate(
                            eng,
                            t,
                            now(),
                            c.intrusive(),
                            sends_traffic(c.as_ref()),
                            opted_in(eng, c.as_ref()),
                            attached,
                            inv_key,
                        ) == GateDecision::Allow
                    }
                    None => false,
                };
                if !allowed {
                    tracing::debug!(check = c.id(), ip = %dev.summary.ip, port = port.port, "skipped by gate");
                    *summary.skipped.entry(c.id().into()).or_default() += 1;
                    continue;
                }
                let ctx = CheckCtx {
                    dev,
                    port,
                    store,
                    connector,
                    now_ms: now(),
                    audit,
                    engagement_id: &eng.id,
                    cancel: cancel.clone(),
                };
                let fs = c.run(&ctx).await;
                *summary.ran.entry(c.id().into()).or_default() += 1;
                summary
                    .ran_on
                    .insert((dev.summary.ip.clone(), port.port, c.id().into()));
                for f in &fs {
                    progress(RunProgress::Finding(format!(
                        "{} {}: {}",
                        f.device_ip, f.check_id, f.title
                    )));
                }
                found.extend(fs);
            }
        }
        progress(RunProgress::Device { done: i + 1, total });
    }
    let end = now();
    let none = RanSet::new();
    let ran = if cancelled { &none } else { &summary.ran_on };
    let mut a = merge(&eng.id, existing, found, ran, started, end);
    // Every stored score comes from the store's current EPSS file (one score date in the
    // report), also for findings this run did not see. No score in the store: keep the value.
    for s in &mut a.findings {
        let Some(cve) = s.finding.cve_id.as_deref() else {
            continue;
        };
        if let Ok(Some(row)) = store.get(cve)
            && row.epss.is_some()
        {
            s.finding.epss = row.epss;
            s.finding.epss_percentile = row.epss_percentile;
            for p in &mut s.parts {
                p.finding.epss = row.epss;
                p.finding.epss_percentile = row.epss_percentile;
            }
        }
    }
    a.epss_info = store
        .meta_get(crate::cvedb::epss::META_EPSS_INFO)
        .ok()
        .flatten();
    a.link_network(inv_key);
    // Devices inside the scope: the gate skips every check on the others.
    let in_scope = devices
        .iter()
        .filter_map(|d| d.summary.ip.parse::<Ipv4Addr>().ok())
        .filter(|ip| eng.scope.iter().any(|n| n.contains(*ip)))
        .count();
    a.devices_assessed = Some(u32::try_from(in_scope).unwrap_or(u32::MAX));
    if cancelled {
        a.state = "cancelled".into();
    }
    (a, summary)
}

#[allow(clippy::too_many_arguments)]
pub async fn run_assessment(
    devices: Vec<DeviceDetail>,
    checks: &[Box<dyn Check>],
    eng: &Engagement,
    attached: Option<&NetworkContext>,
    inv_key: &str,
    store: &CveStore,
    connector: &dyn Connector,
    audit: &AuditLog,
    now: &(dyn Fn() -> i64 + Sync),
    progress: &(dyn Fn(RunProgress) + Sync),
    cancel: &CancellationToken,
) -> Assessment {
    run_assessment_detailed(
        devices, checks, eng, attached, inv_key, store, connector, audit, now, progress, cancel,
        None,
    )
    .await
    .0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::builtin_checks;
    use crate::checks::testutil::{FakeConnector, dev, port};
    use crate::cvedb::r#match::Confidence;
    use crate::cvedb::{CpeRange, CveRow};
    use crate::engagement::EngagementState;
    use netsec_proto::v1::Severity;

    fn f(check: &str, port: u16, cve: Option<&str>, conf: Confidence) -> AssessFinding {
        AssessFinding {
            check_id: check.into(),
            port: Some(port),
            severity: Severity::Medium,
            title: "t".into(),
            evidence: format!("ev-{check}"),
            remediation: "r".into(),
            device_ip: "10.0.0.5".into(),
            device_mac: "aa:bb:cc:dd:ee:ff".into(),
            cve_id: cve.map(Into::into),
            cvss: None,
            kev: false,
            confidence: conf,
            sources: vec![check.into()],
            epss: None,
            epss_percentile: None,
            cves: vec![],
        }
    }

    /// A stored finding as `Assessments::load` gives it: one `netsec` part unless resolved.
    fn stored(f: AssessFinding, state: &str, first: i64, last: i64) -> StoredFinding {
        let parts = if state == "resolved" {
            vec![]
        } else {
            vec![Part {
                party: PARTY_NETSEC.into(),
                finding: f.clone(),
            }]
        };
        StoredFinding {
            finding: f,
            state: state.into(),
            first_seen_ms: first,
            last_seen_ms: last,
            parts,
        }
    }

    fn prior(findings: Vec<StoredFinding>) -> Assessment {
        Assessment {
            engagement_id: "e1".into(),
            started_ms: 1,
            finished_ms: Some(2),
            state: "done".into(),
            findings,
            epss_info: None,
            import_only: false,
            network_keys: vec![],
            devices_assessed: None,
        }
    }

    #[test]
    fn key_shapes() {
        assert_eq!(
            finding_key(&f("cve.match", 80, Some("CVE-1"), Confidence::Potential)),
            "10.0.0.5|80|cve|CVE-1"
        );
        assert_eq!(
            finding_key(&f("cred.exposure", 80, None, Confidence::Potential)),
            "10.0.0.5|80|check|cred.exposure"
        );
    }

    #[test]
    fn cve_finding_keyed_by_cve() {
        let old = prior(vec![stored(
            f("cve.match", 80, Some("CVE-1"), Confidence::Potential),
            "open",
            10,
            20,
        )]);
        let mut hi = f(
            "verify.http.unauth",
            80,
            Some("CVE-1"),
            Confidence::Confirmed,
        );
        hi.severity = Severity::High;
        hi.cvss = Some(7.5);
        hi.kev = true;
        let fresh = vec![f("cve.match", 80, Some("CVE-1"), Confidence::Potential), hi];
        let a = merge("e1", Some(&old), fresh, &RanSet::new(), 100, 200);
        assert_eq!(a.findings.len(), 1);
        let s = &a.findings[0];
        assert_eq!(s.finding.confidence, Confidence::Confirmed);
        assert!(s.finding.sources.contains(&"cve.match".to_string()));
        assert!(
            s.finding
                .sources
                .contains(&"verify.http.unauth".to_string())
        );
        assert!(s.finding.evidence.contains("ev-cve.match"));
        assert!(s.finding.evidence.contains("ev-verify.http.unauth"));
        assert_eq!(s.finding.severity, Severity::High);
        assert_eq!(s.finding.cvss, Some(7.5));
        assert!(s.finding.kev);
        assert_eq!((s.first_seen_ms, s.last_seen_ms), (10, 200));
    }

    #[test]
    fn config_finding_keyed_by_check() {
        let a = merge(
            "e1",
            None,
            vec![
                f("cred.exposure", 80, None, Confidence::Potential),
                f("other.check", 80, None, Confidence::Potential),
            ],
            &RanSet::new(),
            1,
            2,
        );
        assert_eq!(a.findings.len(), 2);
    }

    #[test]
    fn resolved_when_gone() {
        let old = prior(vec![
            stored(
                f("cve.match", 80, Some("CVE-1"), Confidence::Potential),
                "open",
                10,
                20,
            ),
            stored(
                f("cve.match", 22, Some("CVE-2"), Confidence::Potential),
                "open",
                10,
                20,
            ),
        ]);
        let ran: RanSet = [
            ("10.0.0.5".to_string(), 80, "cve.match".to_string()),
            ("10.0.0.5".to_string(), 22, "cve.match".to_string()),
        ]
        .into();
        let a = merge(
            "e1",
            Some(&old),
            vec![f("cve.match", 22, Some("CVE-2"), Confidence::Potential)],
            &ran,
            100,
            200,
        );
        let gone = a
            .findings
            .iter()
            .find(|s| s.finding.port == Some(80))
            .unwrap();
        assert_eq!(gone.state, "resolved");
        assert_eq!((gone.first_seen_ms, gone.last_seen_ms), (10, 20));
        let seen = a
            .findings
            .iter()
            .find(|s| s.finding.port == Some(22))
            .unwrap();
        assert_eq!((seen.state.as_str(), seen.last_seen_ms), ("open", 200));
    }

    #[test]
    fn acknowledged_sticks() {
        let old = prior(vec![stored(
            f("cve.match", 80, Some("CVE-1"), Confidence::Potential),
            "acknowledged",
            10,
            20,
        )]);
        let a = merge(
            "e1",
            Some(&old),
            vec![f("cve.match", 80, Some("CVE-1"), Confidence::Potential)],
            &RanSet::new(),
            100,
            200,
        );
        assert_eq!(a.findings[0].state, "acknowledged");
    }

    fn confirmed_prior() -> Assessment {
        let mut c = f(
            "verify.http.unauth",
            80,
            Some("CVE-1"),
            Confidence::Confirmed,
        );
        c.title = "confirmed title".into();
        c.sources = vec!["cve.match".into(), "verify.http.unauth".into()];
        c.evidence = "ev-verify".into();
        prior(vec![stored(c, "open", 10, 20)])
    }

    #[test]
    fn fresh_potential_does_not_downgrade_prior_confirmed() {
        let old = confirmed_prior();
        let ran: RanSet = [("10.0.0.5".to_string(), 80, "cve.match".to_string())].into();
        let a = merge(
            "e1",
            Some(&old),
            vec![f("cve.match", 80, Some("CVE-1"), Confidence::Potential)],
            &ran,
            100,
            200,
        );
        assert_eq!(a.findings.len(), 1);
        let s = &a.findings[0];
        assert_eq!(s.finding.confidence, Confidence::Confirmed);
        assert_eq!(s.state, "open");
        assert!(s.finding.evidence.contains("ev-verify"));
        assert!(s.finding.evidence.contains("ev-cve.match"));
        assert_eq!(s.finding.title, "confirmed title");
    }

    #[test]
    fn verify_not_running_never_resolves_cve_row() {
        let old = confirmed_prior();
        // verify ran nowhere; cve.match did not reproduce but also did not run.
        let a = merge("e1", Some(&old), vec![], &RanSet::new(), 100, 200);
        assert_eq!(a.findings[0].state, "open");
        assert_eq!(a.findings[0].last_seen_ms, 20);
        // verify "ran" without reproducing does not resolve a CVE row either.
        let ran: RanSet = [("10.0.0.5".to_string(), 80, "verify.http.unauth".to_string())].into();
        let a = merge("e1", Some(&old), vec![], &ran, 100, 200);
        assert_eq!(a.findings[0].state, "open");
    }

    #[test]
    fn carried_forward_when_check_did_not_run() {
        let old = prior(vec![stored(
            f("cve.match", 80, Some("CVE-1"), Confidence::Potential),
            "open",
            10,
            20,
        )]);
        let a = merge("e1", Some(&old), vec![], &RanSet::new(), 100, 200);
        assert_eq!(a.findings, old.findings);
    }

    #[test]
    fn fold_takes_wording_from_higher_confidence() {
        let mut lo = f("cve.match", 80, Some("CVE-1"), Confidence::Potential);
        lo.title = "may be affected".into();
        let mut hi = f(
            "verify.http.unauth",
            80,
            Some("CVE-1"),
            Confidence::Confirmed,
        );
        hi.title = "is affected".into();
        let a = merge("e1", None, vec![lo, hi], &RanSet::new(), 1, 2);
        assert_eq!(a.findings[0].finding.title, "is affected");
    }

    #[test]
    fn sorted_by_severity_then_key() {
        let mut hi = f("c", 3, None, Confidence::Potential);
        hi.severity = Severity::Critical;
        let a = merge(
            "e1",
            None,
            vec![
                f("b", 2, None, Confidence::Potential),
                f("a", 1, None, Confidence::Potential),
                hi,
            ],
            &RanSet::new(),
            1,
            2,
        );
        assert_eq!(a.findings[0].finding.severity, Severity::Critical);
        assert!(finding_key(&a.findings[1].finding) < finding_key(&a.findings[2].finding));
    }

    #[test]
    fn assessments_roundtrip() {
        let dir = std::env::temp_dir().join(format!("netsec-assess-run-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("assessments.json");
        let mut s = Assessments::load(&p).unwrap();
        assert!(s.get("e1").is_none());
        let a = merge(
            "e1",
            None,
            vec![f("cve.match", 80, Some("CVE-1"), Confidence::Potential)],
            &RanSet::new(),
            1,
            2,
        );
        let mut a = a;
        a.engagement_id = "e1".into();
        s.upsert_run(a.clone());
        s.upsert_run(a.clone());
        s.save(&p).unwrap();
        let back = Assessments::load(&p).unwrap();
        assert_eq!(back.get("e1"), Some(&a));
        assert_eq!(back.assessments.len(), 1);
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    // ---- run_assessment against fakes ----

    const KEY: &str = "10.0.0.0/24@aa:aa:aa:aa:aa:aa";

    fn eng(scope: &str, intrusive: Vec<&str>) -> Engagement {
        Engagement {
            id: "e1".into(),
            client: "c".into(),
            scope: vec![scope.parse().unwrap()],
            authorised_by: "x".into(),
            authorisation_note: None,
            starts_ms: 0,
            ends_ms: i64::MAX,
            intrusive: intrusive.into_iter().map(Into::into).collect(),
            created_ms: 0,
            state: EngagementState::Active,
            domains: vec![],
            public_addresses: vec![],
        }
    }

    fn net() -> NetworkContext {
        NetworkContext {
            cidr: "10.0.0.0/24".parse().unwrap(),
            gateway_mac: "aa:aa:aa:aa:aa:aa".into(),
            our_ip: "10.0.0.2".parse().unwrap(),
        }
    }

    fn store() -> CveStore {
        let mut s = CveStore::open_in_memory().unwrap();
        s.upsert(
            &[CveRow {
                id: "CVE-2021-41773".into(),
                published_ms: 1,
                modified_ms: 1,
                cvss: Some(7.5),
                severity: Severity::High,
                summary: "path traversal".into(),
                kev: true,
                kev_added_ms: Some(2),
                epss: None,
                epss_percentile: None,
            }],
            &[CpeRange {
                cve_id: "CVE-2021-41773".into(),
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

    fn apache_dev() -> DeviceDetail {
        let mut p = port(80, "http");
        p.version = Some("Apache httpd 2.4.49".into());
        p.http = Some(netsec_proto::v1::PortHttp {
            status: 200,
            server: None,
            title: None,
            auth_scheme: None,
            location: None,
            password_form: false,
        });
        dev(vec![p])
    }

    struct Env {
        audit: AuditLog,
        dir: std::path::PathBuf,
    }
    impl Env {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("netsec-run-{tag}-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            Self {
                audit: AuditLog::new(dir.join("audit.jsonl")),
                dir,
            }
        }
    }
    impl Drop for Env {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.dir).ok();
        }
    }

    async fn go(
        eng: &Engagement,
        attached: Option<&NetworkContext>,
        conn: &FakeConnector,
        env: &Env,
    ) -> (Assessment, RunSummary) {
        run_assessment_detailed(
            vec![apache_dev()],
            &builtin_checks(),
            eng,
            attached,
            KEY,
            &store(),
            conn,
            &env.audit,
            &|| 1_000,
            &|_| {},
            &CancellationToken::new(),
            None,
        )
        .await
    }

    /// Findings of a run, without the timestamps and bookkeeping that differ per run.
    fn findings_of(a: &Assessment) -> Vec<(String, Option<String>, String, String)> {
        let mut v: Vec<_> = a
            .findings
            .iter()
            .map(|s| {
                (
                    s.finding.check_id.clone(),
                    s.finding.cve_id.clone(),
                    s.finding.title.clone(),
                    s.finding.evidence.clone(),
                )
            })
            .collect();
        v.sort();
        v
    }

    #[tokio::test]
    async fn a_run_after_a_run_gives_the_same_findings() {
        // Each run ends by releasing the Recog patterns; the next one must rebuild them.
        let env = Env::new("release");
        let conn = FakeConnector {
            forbid: true,
            ..Default::default()
        };
        let e = eng("10.0.0.0/24", vec![]);
        let (first, _) = go(&e, None, &conn, &env).await;
        let (second, _) = go(&e, None, &conn, &env).await;
        assert!(!first.findings.is_empty());
        assert_eq!(findings_of(&first), findings_of(&second));
        // Releasing between runs by hand changes nothing either.
        crate::recog::release();
        let (third, _) = go(&e, None, &conn, &env).await;
        assert_eq!(findings_of(&first), findings_of(&third));
    }

    #[tokio::test]
    async fn a_cancelled_run_releases_and_the_next_run_is_whole() {
        let env = Env::new("release-cancel");
        let conn = FakeConnector {
            forbid: true,
            ..Default::default()
        };
        let e = eng("10.0.0.0/24", vec![]);
        let token = CancellationToken::new();
        token.cancel();
        let (cancelled, _) = run_assessment_detailed(
            vec![apache_dev()],
            &builtin_checks(),
            &e,
            None,
            KEY,
            &store(),
            &conn,
            &env.audit,
            &|| 1_000,
            &|_| {},
            &token,
            None,
        )
        .await;
        assert_eq!(cancelled.state, "cancelled");
        let (a, _) = go(&e, None, &conn, &env).await;
        let (b, _) = go(&e, None, &conn, &env).await;
        assert!(!a.findings.is_empty());
        assert_eq!(findings_of(&a), findings_of(&b));
    }

    #[tokio::test]
    async fn out_of_scope_skips_everything() {
        let env = Env::new("scope");
        let conn = FakeConnector {
            forbid: true,
            ..Default::default()
        };
        let n = net();
        let (a, s) = go(
            &eng("192.168.9.0/24", vec!["verify"]),
            Some(&n),
            &conn,
            &env,
        )
        .await;
        assert!(a.findings.is_empty());
        assert!(s.ran.is_empty());
        assert!(!s.skipped.is_empty());
    }

    #[tokio::test]
    async fn passive_runs_without_attachment() {
        let env = Env::new("passive");
        let conn = FakeConnector {
            forbid: true,
            ..Default::default()
        };
        let (a, s) = go(&eng("10.0.0.0/24", vec![]), None, &conn, &env).await;
        assert!(s.ran.contains_key("cve.match"));
        assert!(
            a.findings
                .iter()
                .any(|x| x.finding.cve_id.as_deref() == Some("CVE-2021-41773"))
        );
        assert!(!s.ran.contains_key("verify.http.unauth"));
        assert!(s.skipped.contains_key("verify.http.unauth"));
    }

    #[tokio::test]
    async fn intrusive_not_opted_in_is_skipped() {
        let env = Env::new("optin");
        let conn = FakeConnector {
            forbid: true,
            ..Default::default()
        };
        let n = net();
        let (_, s) = go(&eng("10.0.0.0/24", vec![]), Some(&n), &conn, &env).await;
        assert!(!s.ran.contains_key("verify.http.unauth"));
        assert!(conn.calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn opted_in_verify_folds_into_cve_match() {
        let env = Env::new("fold");
        let conn = FakeConnector {
            get_reply: b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.49 (Unix)\r\n\r\nhi".to_vec(),
            ..Default::default()
        };
        let n = net();
        let (a, s) = go(
            &eng("10.0.0.0/24", vec!["verify.http.unauth"]),
            Some(&n),
            &conn,
            &env,
        )
        .await;
        assert!(s.ran.contains_key("verify.http.unauth"));
        let rows: Vec<_> = a
            .findings
            .iter()
            .filter(|x| x.finding.cve_id.as_deref() == Some("CVE-2021-41773"))
            .collect();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].finding.confidence, Confidence::Confirmed);
        assert!(rows[0].finding.sources.contains(&"cve.match".to_string()));
        assert!(
            rows[0]
                .finding
                .sources
                .contains(&"verify.http.unauth".to_string())
        );
    }

    async fn go_with(
        eng: &Engagement,
        devices: Vec<DeviceDetail>,
        existing: Option<&Assessment>,
        attached: Option<&NetworkContext>,
        conn: &FakeConnector,
        env: &Env,
    ) -> (Assessment, RunSummary) {
        run_assessment_detailed(
            devices,
            &builtin_checks(),
            eng,
            attached,
            KEY,
            &store(),
            conn,
            &env.audit,
            &|| 1_000,
            &|_| {},
            &CancellationToken::new(),
            existing,
        )
        .await
    }

    fn cve_prior(cve: &str, conf: Confidence, check: &str) -> Assessment {
        let mut p = f(check, 80, Some(cve), conf);
        p.evidence = format!("ev-{check}");
        prior(vec![stored(p, "open", 10, 20)])
    }

    #[tokio::test]
    async fn skipped_verify_keeps_prior_confirmed() {
        let env = Env::new("keepconf");
        let conn = FakeConnector {
            forbid: true,
            ..Default::default()
        };
        let old = cve_prior(
            "CVE-2021-41773",
            Confidence::Confirmed,
            "verify.http.unauth",
        );
        let n = net();
        let (a, s) = go_with(
            &eng("10.0.0.0/24", vec![]),
            vec![apache_dev()],
            Some(&old),
            Some(&n),
            &conn,
            &env,
        )
        .await;
        assert!(!s.ran.contains_key("verify.http.unauth"));
        assert_eq!(a.findings.len(), 1);
        let x = &a.findings[0];
        assert_eq!(x.finding.confidence, Confidence::Confirmed);
        assert_eq!(x.state, "open");
        assert!(x.finding.evidence.contains("ev-verify.http.unauth"));
    }

    #[tokio::test]
    async fn out_of_scope_device_carries_prior_forward() {
        let env = Env::new("carry");
        let conn = FakeConnector {
            forbid: true,
            ..Default::default()
        };
        let old = cve_prior("CVE-2021-41773", Confidence::Potential, "cve.match");
        let (a, _) = go_with(
            &eng("192.168.9.0/24", vec![]),
            vec![apache_dev()],
            Some(&old),
            None,
            &conn,
            &env,
        )
        .await;
        assert_eq!(a.findings, old.findings);
    }

    #[tokio::test]
    async fn ran_and_gone_is_resolved() {
        let env = Env::new("resolve");
        let conn = FakeConnector {
            forbid: true,
            ..Default::default()
        };
        let old = cve_prior("CVE-1999-0001", Confidence::Potential, "cve.match");
        let (a, s) = go_with(
            &eng("10.0.0.0/24", vec![]),
            vec![apache_dev()],
            Some(&old),
            None,
            &conn,
            &env,
        )
        .await;
        assert!(s.ran.contains_key("cve.match"));
        let gone = a
            .findings
            .iter()
            .find(|x| x.finding.cve_id.as_deref() == Some("CVE-1999-0001"))
            .unwrap();
        assert_eq!(gone.state, "resolved");
        assert!(a.findings.iter().any(|x| x.finding.cve_id.as_deref() == Some("CVE-2021-41773") && x.state == "open"));
    }

    fn server_dev(server: &str) -> DeviceDetail {
        let mut p = port(80, "http");
        p.http = Some(netsec_proto::v1::PortHttp {
            status: 200,
            server: Some(server.into()),
            title: None,
            auth_scheme: None,
            location: None,
            password_form: false,
        });
        dev(vec![p])
    }

    #[tokio::test]
    async fn recog_finding_resolves_when_the_server_header_hides_the_version() {
        let env = Env::new("hide-version");
        let conn = FakeConnector {
            forbid: true,
            ..Default::default()
        };
        let e = eng("10.0.0.0/24", vec![]);
        let (first, _) = go_with(
            &e,
            vec![server_dev("Apache/2.4.49")],
            None,
            None,
            &conn,
            &env,
        )
        .await;
        let row = first
            .findings
            .iter()
            .find(|x| x.finding.cve_id.as_deref() == Some("CVE-2021-41773"))
            .unwrap();
        assert!(row.finding.sources.contains(&"recog".to_string()));
        assert_eq!(row.state, "open");
        let (second, s) = go_with(
            &e,
            vec![server_dev("Apache")],
            Some(&first),
            None,
            &conn,
            &env,
        )
        .await;
        assert!(
            s.ran_on
                .contains(&("10.0.0.5".into(), 80, "cve.match".into()))
        );
        let row = second
            .findings
            .iter()
            .find(|x| x.finding.cve_id.as_deref() == Some("CVE-2021-41773"))
            .unwrap();
        assert_eq!(row.state, "resolved");
    }

    #[tokio::test]
    async fn unrecognised_version_resolves_an_older_finding() {
        let env = Env::new("foo-version");
        let conn = FakeConnector {
            forbid: true,
            ..Default::default()
        };
        let old = cve_prior("CVE-2021-41773", Confidence::Potential, "cve.match");
        let mut p = port(80, "http");
        p.version = Some("Foo 2.0".into());
        let (a, s) = go_with(
            &eng("10.0.0.0/24", vec![]),
            vec![dev(vec![p])],
            Some(&old),
            None,
            &conn,
            &env,
        )
        .await;
        assert!(s.ran.contains_key("cve.match"));
        assert_eq!(a.findings.len(), 1);
        assert_eq!(a.findings[0].state, "resolved");
    }

    #[tokio::test]
    async fn family_opt_in_allows_verify_and_audits_engagement() {
        let env = Env::new("family");
        let conn = FakeConnector {
            get_reply: b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.49\r\n\r\n".to_vec(),
            ..Default::default()
        };
        let n = net();
        let (_, s) = go_with(
            &eng("10.0.0.0/24", vec!["verify"]),
            vec![apache_dev()],
            None,
            Some(&n),
            &conn,
            &env,
        )
        .await;
        assert!(s.ran.contains_key("verify.http.unauth"));
        assert!(
            conn.calls
                .lock()
                .unwrap()
                .iter()
                .any(|c| c.starts_with("get 80"))
        );
        let lines = crate::audit::read_all(&env.audit.path).unwrap();
        assert!(!lines.is_empty());
        assert!(lines.iter().all(|l| l.engagement_id == "e1"));
    }

    #[tokio::test]
    async fn mid_run_cancel_leaves_prior_unchanged() {
        let env = Env::new("midcancel");
        let conn = FakeConnector {
            forbid: true,
            ..Default::default()
        };
        let old = cve_prior("CVE-1999-0001", Confidence::Potential, "cve.match");
        let mut d2 = apache_dev();
        d2.summary.ip = "10.0.0.6".into();
        let cancel = CancellationToken::new();
        let c2 = cancel.clone();
        let a = run_assessment_detailed(
            vec![apache_dev(), d2],
            &builtin_checks(),
            &eng("10.0.0.0/24", vec![]),
            None,
            KEY,
            &store(),
            &conn,
            &env.audit,
            &|| 1_000,
            &move |p| {
                if matches!(p, RunProgress::Device { done: 1, .. }) {
                    c2.cancel();
                }
            },
            &cancel,
            Some(&old),
        )
        .await
        .0;
        assert_eq!(a.state, "cancelled");
        let kept = a
            .findings
            .iter()
            .find(|x| x.finding.cve_id.as_deref() == Some("CVE-1999-0001"))
            .unwrap();
        assert_eq!(kept.state, "open");
        assert_eq!(kept.last_seen_ms, 20);
    }

    #[test]
    fn fold_takes_newest_epss() {
        let mut base = f("cve.match", 80, Some("CVE-1"), Confidence::Potential);
        base.epss = Some(0.9);
        base.epss_percentile = Some(0.99);
        let mut inc = f("cve.match", 80, Some("CVE-1"), Confidence::Potential);
        inc.epss = Some(0.2);
        inc.epss_percentile = Some(0.5);
        fold(&mut base, inc);
        assert_eq!((base.epss, base.epss_percentile), (Some(0.2), Some(0.5)));

        let mut base = f("cve.match", 80, Some("CVE-1"), Confidence::Potential);
        base.epss = Some(0.9);
        base.epss_percentile = Some(0.99);
        let inc = f("cve.match", 80, Some("CVE-1"), Confidence::Potential);
        fold(&mut base, inc);
        assert_eq!((base.epss, base.epss_percentile), (Some(0.9), Some(0.99)));
    }

    #[test]
    fn stored_finding_gets_new_epss_on_rerun() {
        let mut old_f = f("cve.match", 80, Some("CVE-1"), Confidence::Potential);
        old_f.epss = Some(0.9);
        old_f.epss_percentile = Some(0.99);
        let old = prior(vec![stored(old_f, "open", 10, 20)]);
        let mut fresh = f("cve.match", 80, Some("CVE-1"), Confidence::Potential);
        fresh.epss = Some(0.2);
        fresh.epss_percentile = Some(0.5);
        let a = merge("e1", Some(&old), vec![fresh], &RanSet::new(), 100, 200);
        assert_eq!(a.findings.len(), 1);
        assert_eq!(a.findings[0].finding.epss, Some(0.2));
        assert_eq!(a.findings[0].finding.epss_percentile, Some(0.5));
    }

    #[test]
    fn confirming_finding_without_text_keeps_title_and_steps() {
        let mut base = f("cve.match", 80, Some("CVE-1"), Confidence::Potential);
        base.title = "X 1.0 is affected by CVE-1".into();
        base.remediation = "Check.\nUpgrade X to 1.1 or later.".into();
        let mut inc = base.clone();
        inc.title = String::new();
        inc.remediation = String::new();
        inc.confidence = Confidence::Confirmed;
        fold(&mut base, inc);
        assert_eq!(base.confidence, Confidence::Confirmed);
        assert_eq!(base.title, "X 1.0 is affected by CVE-1");
        assert_eq!(base.remediation, "Check.\nUpgrade X to 1.1 or later.");
    }

    #[test]
    fn assessments_file_from_before_epss_loads() {
        let json = r#"{"assessments":[{"engagement_id":"e1","started_ms":1,"finished_ms":2,
            "state":"done","findings":[{"check_id":"cve.match","port":80,"severity":"high",
            "title":"t","evidence":"e","remediation":"r","device_ip":"10.0.0.5",
            "device_mac":"aa","cve_id":"CVE-1","cvss":7.5,"kev":false,"confidence":"potential",
            "sources":["cve.match"],"state":"open","first_seen_ms":1,"last_seen_ms":2}]}]}"#;
        let all: Assessments = serde_json::from_str(json).unwrap();
        let a = &all.assessments[0];
        assert_eq!(a.epss_info, None);
        assert_eq!(a.findings[0].finding.epss, None);
        assert_eq!(a.findings[0].finding.epss_percentile, None);
    }

    #[tokio::test]
    async fn run_stamps_epss_info() {
        let env = Env::new("epssinfo");
        let mut st = store();
        let info = "#model_version:v1,score_date:2026-12-16T00:00:00+0000";
        st.meta_set(crate::cvedb::epss::META_EPSS_INFO, info)
            .unwrap();
        let a = run_assessment_detailed(
            vec![apache_dev()],
            &builtin_checks(),
            &eng("10.0.0.0/24", vec![]),
            None,
            KEY,
            &st,
            &FakeConnector::default(),
            &env.audit,
            &|| 1_000,
            &|_| {},
            &CancellationToken::new(),
            None,
        )
        .await
        .0;
        assert_eq!(a.epss_info.as_deref(), Some(info));
    }

    #[tokio::test]
    async fn run_refreshes_epss_of_findings_not_seen() {
        let env = Env::new("epssrefresh");
        let mut st = store();
        st.set_epss(&[crate::cvedb::epss::EpssRow {
            cve_id: "CVE-2021-41773".into(),
            score: 0.2,
            percentile: 0.5,
        }])
        .unwrap();
        // Two stored findings on a device this run does not cover: one whose CVE has a new
        // score in the store, one whose CVE has none (its value stays).
        let mut scored = f(
            "cve.match",
            80,
            Some("CVE-2021-41773"),
            Confidence::Potential,
        );
        scored.device_ip = "10.0.0.99".into();
        scored.epss = Some(0.9);
        scored.epss_percentile = Some(0.99);
        let mut unscored = f(
            "cve.match",
            80,
            Some("CVE-1999-0001"),
            Confidence::Potential,
        );
        unscored.device_ip = "10.0.0.99".into();
        unscored.epss = Some(0.7);
        unscored.epss_percentile = Some(0.8);
        let old = prior(vec![
            stored(scored, "open", 10, 20),
            stored(unscored, "open", 10, 20),
        ]);
        let a = run_assessment_detailed(
            vec![apache_dev()],
            &builtin_checks(),
            &eng("10.0.0.0/24", vec![]),
            None,
            KEY,
            &st,
            &FakeConnector {
                forbid: true,
                ..Default::default()
            },
            &env.audit,
            &|| 1_000,
            &|_| {},
            &CancellationToken::new(),
            Some(&old),
        )
        .await
        .0;
        let of = |ip: &str, cve: &str| {
            a.findings
                .iter()
                .find(|x| x.finding.device_ip == ip && x.finding.cve_id.as_deref() == Some(cve))
                .unwrap()
                .finding
                .clone()
        };
        let x = of("10.0.0.99", "CVE-2021-41773");
        assert_eq!((x.epss, x.epss_percentile), (Some(0.2), Some(0.5)));
        let y = of("10.0.0.99", "CVE-1999-0001");
        assert_eq!((y.epss, y.epss_percentile), (Some(0.7), Some(0.8)));
    }

    #[tokio::test]
    async fn cancelled_before_start_runs_nothing() {
        let env = Env::new("cancel");
        let conn = FakeConnector {
            forbid: true,
            ..Default::default()
        };
        let c = CancellationToken::new();
        c.cancel();
        let a = run_assessment(
            vec![apache_dev()],
            &builtin_checks(),
            &eng("10.0.0.0/24", vec![]),
            None,
            KEY,
            &store(),
            &conn,
            &env.audit,
            &|| 1,
            &|_| {},
            &c,
        )
        .await;
        assert_eq!(a.state, "cancelled");
        assert!(a.findings.is_empty());
    }

    // ---- findings stored per party ----

    fn part(party: &str, f: AssessFinding) -> Part {
        Part {
            party: party.into(),
            finding: f,
        }
    }

    fn nmap_cve(cve: &str) -> AssessFinding {
        let mut x = f("cve.match", 80, Some(cve), Confidence::Likely);
        x.sources = vec!["import.nmap".into()];
        x.evidence = "ev-nmap".into();
        x
    }

    #[test]
    fn current_assessments_json_loads() {
        let json = r#"{"assessments":[{"engagement_id":"e1","started_ms":1,"finished_ms":2,
            "state":"done","findings":[
            {"check_id":"cve.match","port":80,"severity":"high","title":"open one",
             "evidence":"e","remediation":"r","device_ip":"10.0.0.5","device_mac":"aa",
             "cve_id":"CVE-1","cvss":7.5,"kev":false,"confidence":"potential",
             "sources":["cve.match"],"epss":0.5,"epss_percentile":0.9,
             "state":"open","first_seen_ms":1,"last_seen_ms":2},
            {"check_id":"cred.exposure","port":21,"severity":"medium","title":"gone one",
             "evidence":"e","remediation":"r","device_ip":"10.0.0.5","device_mac":"aa",
             "cve_id":null,"cvss":null,"kev":false,"confidence":"likely",
             "sources":["cred.exposure"],"state":"resolved","first_seen_ms":1,"last_seen_ms":2}
            ],"epss_info":"x"}]}"#;
        let env = Env::new("load-current");
        let path = env.dir.join("assessments.json");
        std::fs::write(&path, json).unwrap();
        let a = Assessments::load(&path).unwrap();
        let f = &a.get("e1").unwrap().findings;
        assert_eq!(f[0].parts.len(), 1);
        assert_eq!(f[0].parts[0].party, PARTY_NETSEC);
        assert_eq!(f[0].parts[0].finding, f[0].finding);
        assert!(f[0].finding.cves.is_empty());
        assert!(f[1].parts.is_empty());
        assert_eq!(f[1].state, "resolved");
        assert!(!a.get("e1").unwrap().import_only);
    }

    #[test]
    fn device_run_does_not_resolve_an_imported_part() {
        let mut s = stored(
            f("cve.match", 80, Some("CVE-1"), Confidence::Potential),
            "open",
            10,
            20,
        );
        s.set_part("import.nmap", nmap_cve("CVE-1"));
        assert!(s.has_part(PARTY_NETSEC) && s.has_part("import.nmap"));
        let ran: RanSet = [("10.0.0.5".to_string(), 80, "cve.match".to_string())].into();
        let a = merge("e1", Some(&prior(vec![s])), vec![], &ran, 100, 200);
        assert_eq!(a.findings.len(), 1);
        let s = &a.findings[0];
        assert_eq!(s.state, "open");
        assert!(!s.has_part(PARTY_NETSEC));
        assert!(s.has_part("import.nmap"));
        assert!(s.only_imported());
        assert!(!s.finding.sources.contains(&"cve.match".to_string()));
        assert_eq!(s.finding.evidence, "ev-nmap");
        assert_eq!(s.last_seen_ms, 20);
    }

    #[test]
    fn last_part_removed_resolves_and_keeps_the_text() {
        let mut x = f("cred.exposure", 21, None, Confidence::Likely);
        x.title = "kept title".into();
        let mut s = stored(x.clone(), "open", 10, 20);
        let before = s.finding.clone();
        assert_eq!(s.remove_part(PARTY_NETSEC), Some(x));
        assert_eq!(s.state, "resolved");
        assert!(s.parts.is_empty());
        assert_eq!(s.finding, before);
        assert_eq!(s.finding.title, "kept title");
        assert_eq!(s.remove_part(PARTY_NETSEC), None);
        assert_eq!(s.state, "resolved");
    }

    #[test]
    fn set_part_reopens_a_resolved_finding() {
        let mut s = stored(
            f("cve.match", 80, Some("CVE-1"), Confidence::Potential),
            "resolved",
            10,
            20,
        );
        assert!(s.parts.is_empty());
        s.set_part("import.nessus", nmap_cve("CVE-1"));
        assert_eq!(s.state, "open");
        assert_eq!(s.parts.len(), 1);
        assert_eq!(s.finding.evidence, "ev-nmap");
        assert!(s.only_imported());
        // An acknowledged finding stays acknowledged.
        let mut a = stored(
            f("cve.match", 80, Some("CVE-1"), Confidence::Potential),
            "acknowledged",
            10,
            20,
        );
        a.set_part("import.nmap", nmap_cve("CVE-1"));
        assert_eq!(a.state, "acknowledged");
        assert!(!a.only_imported());
    }

    #[test]
    fn derive_takes_highest_severity_and_orders_evidence() {
        let mut a = f("cve.match", 80, Some("CVE-1"), Confidence::Potential);
        a.evidence = "A".into();
        let mut b = nmap_cve("CVE-1");
        b.severity = Severity::High;
        b.evidence = "B".into();
        // Order of the parts given does not matter: netsec is always the base.
        let d = derive(&[part("import.nmap", b), part(PARTY_NETSEC, a)]);
        assert_eq!(d.severity, Severity::High);
        assert_eq!(d.confidence, Confidence::Likely);
        assert_eq!(d.evidence, "A\nB");
        assert_eq!(d.sources, ["cve.match", "import.nmap"]);
    }

    #[test]
    fn derive_adds_check_id_to_sources_only_for_netsec() {
        let mut x = f("import.nessus/19506", 0, None, Confidence::Likely);
        x.sources = vec!["import.nessus".into()];
        let parts = vec![part("import.nessus", x)];
        assert_eq!(derive(&parts).sources, ["import.nessus"]);
        let mut n = f("cred.exposure", 0, None, Confidence::Likely);
        n.sources = vec![];
        assert_eq!(derive(&[part(PARTY_NETSEC, n)]).sources, ["cred.exposure"]);
    }

    #[test]
    fn old_assessment_loads_without_network_keys_and_merge_keeps_them() {
        let a: Assessment = serde_json::from_value(serde_json::json!({
            "engagement_id": "e1", "started_ms": 1, "finished_ms": 2,
            "state": "done", "findings": []
        }))
        .unwrap();
        assert!(a.network_keys.is_empty() && a.devices_assessed.is_none());
        let v = serde_json::to_value(&a).unwrap();
        assert!(v.get("network_keys").is_none() && v.get("devices_assessed").is_none());
        let mut old = prior(vec![]);
        old.link_network("k1");
        old.link_network("k1");
        old.devices_assessed = Some(3);
        assert_eq!(old.network_keys, ["k1"]);
        let a = merge("e1", Some(&old), vec![], &RanSet::new(), 5, 6);
        assert_eq!(a.network_keys, ["k1"]);
        assert_eq!(a.devices_assessed, Some(3));
    }

    #[test]
    fn merge_clears_import_only() {
        let mut old = prior(vec![]);
        old.import_only = true;
        let a = merge("e1", Some(&old), vec![], &RanSet::new(), 100, 200);
        assert!(!a.import_only);
    }

    #[test]
    fn device_run_adds_its_part_next_to_an_import() {
        let mut s = stored(nmap_cve("CVE-1"), "open", 10, 20);
        s.parts = vec![part("import.nmap", nmap_cve("CVE-1"))];
        let fresh = f("cve.match", 80, Some("CVE-1"), Confidence::Potential);
        let a = merge(
            "e1",
            Some(&prior(vec![s])),
            vec![fresh],
            &RanSet::new(),
            100,
            200,
        );
        let s = &a.findings[0];
        assert!(s.has_part(PARTY_NETSEC) && s.has_part("import.nmap"));
        assert!(!s.only_imported());
        assert_eq!(s.finding.evidence, "ev-cve.match\nev-nmap");
        assert_eq!(s.finding.confidence, Confidence::Likely);
        assert_eq!((s.first_seen_ms, s.last_seen_ms), (10, 200));
    }

    fn nuclei_checks() -> Vec<Box<dyn Check>> {
        use crate::nuclei::tests::{tpl, word};
        let ts = vec![tpl(
            "git-config",
            netsec_proto::v1::Severity::Medium,
            &["/.git/config"],
            vec![word(&["[core]"])],
        )];
        vec![Box::new(crate::nuclei::NucleiHttp::with(
            std::sync::Arc::new(crate::nuclei::Compiled::new(ts)),
            10,
        ))]
    }

    async fn go_nuclei(
        eng: &Engagement,
        conn: &FakeConnector,
        env: &Env,
        existing: Option<&Assessment>,
    ) -> (Assessment, RunSummary) {
        let n = net();
        run_assessment_detailed(
            vec![apache_dev()],
            &nuclei_checks(),
            eng,
            Some(&n),
            KEY,
            &store(),
            conn,
            &env.audit,
            &|| 1_000,
            &|_| {},
            &CancellationToken::new(),
            existing,
        )
        .await
    }

    #[tokio::test]
    async fn nuclei_is_skipped_until_opted_in() {
        let env = Env::new("nuclei-off");
        let conn = FakeConnector {
            forbid: true,
            ..Default::default()
        };
        let (a, s) = go_nuclei(&eng("10.0.0.0/24", vec![]), &conn, &env, None).await;
        assert_eq!(s.skipped.get("nuclei.http"), Some(&1));
        assert!(a.findings.is_empty());
    }

    #[tokio::test]
    async fn nuclei_finding_is_stored_per_template_and_resolved_when_gone() {
        let env = Env::new("nuclei-on");
        let hit = FakeConnector {
            get_reply: b"HTTP/1.1 200 OK\r\n\r\n[core]\n".to_vec(),
            ..Default::default()
        };
        // The family id opts the check in.
        let e = eng("10.0.0.0/24", vec!["nuclei"]);
        let (a, s) = go_nuclei(&e, &hit, &env, None).await;
        assert_eq!(s.ran.get("nuclei.http"), Some(&1));
        assert_eq!(a.findings.len(), 1);
        assert_eq!(
            finding_key(&a.findings[0].finding),
            "10.0.0.5|80|check|nuclei.http/git-config"
        );
        assert_eq!(a.findings[0].state, "open");

        let miss = FakeConnector {
            get_reply: b"HTTP/1.1 404 Not Found\r\n\r\nno".to_vec(),
            ..Default::default()
        };
        let (b, _) = go_nuclei(&e, &miss, &env, Some(&a)).await;
        assert_eq!(b.findings.len(), 1);
        assert_eq!(b.findings[0].state, "resolved");

        // Not opted in on a later run: the finding is carried forward, not resolved.
        let off = FakeConnector {
            forbid: true,
            ..Default::default()
        };
        let (c, _) = go_nuclei(&eng("10.0.0.0/24", vec![]), &off, &env, Some(&a)).await;
        assert_eq!(c.findings[0].state, "open");
    }
}
