//! The assessment run: walks devices x ports x checks, asks the gate before every check, runs
//! the allowed ones and merges the findings into a stored, de-duplicated assessment.

use std::collections::{BTreeMap, HashMap};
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

/// `open | acknowledged | resolved`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoredFinding {
    #[serde(flatten)]
    pub finding: AssessFinding,
    pub state: String,
    pub first_seen_ms: i64,
    pub last_seen_ms: i64,
}

/// `state` is `running | done | cancelled`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Assessment {
    pub engagement_id: String,
    pub started_ms: i64,
    pub finished_ms: Option<i64>,
    pub state: String,
    pub findings: Vec<StoredFinding>,
}

/// Persisted assessments, one per engagement.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct Assessments {
    assessments: Vec<Assessment>,
}

impl Assessments {
    /// A missing file yields an empty set.
    pub fn load(path: &Path) -> Result<Self, AssessError> {
        match std::fs::read(path) {
            Ok(b) => serde_json::from_slice(&b)
                .map_err(|e| AssessError::Parse(format!("assessments: {e}"))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.into()),
        }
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
}

/// Identity of a finding across checks and runs.
pub fn finding_key(f: &AssessFinding) -> String {
    let port = f.port.map(|p| p.to_string()).unwrap_or_default();
    match &f.cve_id {
        Some(cve) => format!("{}|{}|cve|{}", f.device_ip, port, cve),
        None => format!("{}|{}|check|{}", f.device_ip, port, f.check_id),
    }
}

/// Folds `inc` into `base` (same key): highest confidence/severity/cvss/kev, evidence appended,
/// sources unioned.
fn fold(base: &mut AssessFinding, inc: AssessFinding) {
    base.confidence = base.confidence.max(inc.confidence);
    if inc.severity > base.severity {
        base.severity = inc.severity;
    }
    base.cvss = match (base.cvss, inc.cvss) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    };
    base.kev |= inc.kev;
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
    if !base.sources.contains(&inc.check_id) {
        base.sources.push(inc.check_id);
    }
}

/// Collapses findings sharing a key into one row each, first-seen order.
fn dedupe(fresh: Vec<AssessFinding>) -> Vec<(String, AssessFinding)> {
    let mut order: Vec<(String, AssessFinding)> = Vec::new();
    let mut idx: HashMap<String, usize> = HashMap::new();
    for mut f in fresh {
        if !f.sources.contains(&f.check_id) {
            f.sources.push(f.check_id.clone());
        }
        let k = finding_key(&f);
        match idx.get(&k) {
            Some(&i) => fold(&mut order[i].1, f),
            None => {
                idx.insert(k.clone(), order.len());
                order.push((k, f));
            }
        }
    }
    order
}

fn sort_findings(v: &mut [StoredFinding]) {
    v.sort_by(|a, b| {
        b.finding
            .severity
            .cmp(&a.finding.severity)
            .then_with(|| finding_key(&a.finding).cmp(&finding_key(&b.finding)))
    });
}

fn merge_inner(
    existing: Option<&Assessment>,
    fresh: Vec<AssessFinding>,
    started_ms: i64,
    now_ms: i64,
    complete: bool,
) -> Assessment {
    let engagement_id = existing
        .map(|a| a.engagement_id.clone())
        .unwrap_or_default();
    let mut prior: HashMap<String, &StoredFinding> = existing
        .map(|a| {
            a.findings
                .iter()
                .map(|s| (finding_key(&s.finding), s))
                .collect()
        })
        .unwrap_or_default();
    let mut out = Vec::new();
    for (k, f) in dedupe(fresh) {
        let (state, first) = match prior.remove(&k) {
            // An acknowledgement sticks; a resolved finding that recurs reopens.
            Some(p) if p.state == "acknowledged" => ("acknowledged", p.first_seen_ms),
            Some(p) => ("open", p.first_seen_ms),
            None => ("open", now_ms),
        };
        out.push(StoredFinding {
            finding: f,
            state: state.into(),
            first_seen_ms: first,
            last_seen_ms: now_ms,
        });
    }
    // Not seen this time: resolved (kept as-is when the run was cut short).
    for (_, p) in prior {
        let mut p = p.clone();
        if complete {
            p.state = "resolved".into();
        }
        out.push(p);
    }
    sort_findings(&mut out);
    Assessment {
        engagement_id,
        started_ms,
        finished_ms: Some(now_ms),
        state: "done".into(),
        findings: out,
    }
}

/// Pure merge of a fresh run into the previous assessment (or none).
pub fn merge(
    existing: Option<&Assessment>,
    fresh: Vec<AssessFinding>,
    started_ms: i64,
    now_ms: i64,
) -> Assessment {
    merge_inner(existing, fresh, started_ms, now_ms, true)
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
    let started = now();
    let total = devices.len();
    let mut found = Vec::new();
    let mut summary = RunSummary::default();
    let mut cancelled = false;
    'devices: for (i, dev) in devices.iter().enumerate() {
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
                };
                let fs = c.run(&ctx).await;
                *summary.ran.entry(c.id().into()).or_default() += 1;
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
    let mut a = merge_inner(existing, found, started, end, !cancelled);
    a.engagement_id = eng.id.clone();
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
        }
    }

    fn stored(f: AssessFinding, state: &str, first: i64, last: i64) -> StoredFinding {
        StoredFinding {
            finding: f,
            state: state.into(),
            first_seen_ms: first,
            last_seen_ms: last,
        }
    }

    fn prior(findings: Vec<StoredFinding>) -> Assessment {
        Assessment {
            engagement_id: "e1".into(),
            started_ms: 1,
            finished_ms: Some(2),
            state: "done".into(),
            findings,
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
        let a = merge(Some(&old), fresh, 100, 200);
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
            None,
            vec![
                f("cred.exposure", 80, None, Confidence::Potential),
                f("other.check", 80, None, Confidence::Potential),
            ],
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
        let a = merge(
            Some(&old),
            vec![f("cve.match", 22, Some("CVE-2"), Confidence::Potential)],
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
            Some(&old),
            vec![f("cve.match", 80, Some("CVE-1"), Confidence::Potential)],
            100,
            200,
        );
        assert_eq!(a.findings[0].state, "acknowledged");
    }

    #[test]
    fn sorted_by_severity_then_key() {
        let mut hi = f("c", 3, None, Confidence::Potential);
        hi.severity = Severity::Critical;
        let a = merge(
            None,
            vec![
                f("b", 2, None, Confidence::Potential),
                f("a", 1, None, Confidence::Potential),
                hi,
            ],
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
            None,
            vec![f("cve.match", 80, Some("CVE-1"), Confidence::Potential)],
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
}
