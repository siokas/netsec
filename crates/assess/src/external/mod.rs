//! External posture: checks of the customer's public domains and addresses
//! made only through third parties (DNS resolvers, crt.sh, Shodan
//! InternetDB). Nothing here sends a packet to the customer's own hosts.
//!
//! Every byte from the network is hostile input: answers are capped, parsed
//! without panics and never followed without bounds.

pub mod ct;
pub mod dns;
pub mod email;
pub mod exposure;
pub mod http;
pub mod run;
#[cfg(test)]
pub(crate) mod testkit;

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::Duration;

use netsec_proto::v1::Severity;
use serde::{Deserialize, Serialize};

use crate::error::AssessError;

pub use run::{ExternalEnv, run_external};

pub const CHECK_SPF: &str = "ext.spf";
pub const CHECK_DMARC: &str = "ext.dmarc";
pub const CHECK_DKIM: &str = "ext.dkim";
pub const CHECK_CT: &str = "ext.ct";
pub const CHECK_EXPOSURE: &str = "ext.exposure";

/// crt.sh's JSON answer for a domain (undocumented by crt.sh; a config value).
pub const DEFAULT_CRTSH_URL: &str = "https://crt.sh/?Identity={domain}&deduplicate=Y&output=json";
/// Shodan InternetDB's answer for an address.
pub const DEFAULT_INTERNETDB_URL: &str = "https://internetdb.shodan.io/{address}";

/// Common DKIM selectors tried for every domain (selectors cannot be listed).
pub const DKIM_SELECTORS: [&str; 20] = [
    "default",
    "selector1",
    "selector2",
    "google",
    "k1",
    "k2",
    "k3",
    "s1",
    "s2",
    "mail",
    "dkim",
    "smtp",
    "email",
    "key1",
    "key2",
    "mandrill",
    "zoho",
    "protonmail",
    "fm1",
    "sig1",
];

/// One external finding. `entry` is the engagement domain or address it
/// belongs to (a hostname finding's entry is its domain); `condition` makes
/// the key `<target>|<check_id>|<condition>`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExternalFinding {
    pub check_id: String,
    pub target: String,
    pub entry: String,
    pub condition: String,
    pub severity: Severity,
    pub title: String,
    pub evidence: String,
    pub remediation: String,
    /// `"open"` or `"resolved"`.
    pub state: String,
    pub first_seen_ms: i64,
    pub last_seen_ms: i64,
}

impl ExternalFinding {
    /// A fresh finding: state `"open"`, times 0 (the merge sets them).
    #[allow(clippy::too_many_arguments)]
    pub fn raised(
        check_id: &str,
        entry: &str,
        target: &str,
        condition: &str,
        severity: Severity,
        title: String,
        evidence: String,
        remediation: String,
    ) -> Self {
        Self {
            check_id: check_id.into(),
            target: target.into(),
            entry: entry.into(),
            condition: condition.into(),
            severity,
            title,
            evidence,
            remediation,
            state: "open".into(),
            first_seen_ms: 0,
            last_seen_ms: 0,
        }
    }
}

/// What one check did for one target. `error: None` means every lookup it
/// needed answered.
#[derive(Debug, Default)]
pub struct CheckOutcome {
    pub findings: Vec<ExternalFinding>,
    pub error: Option<String>,
}

pub const STEP_EMAIL: &str = "email";
pub const STEP_CT: &str = "ct";
pub const STEP_EXPOSURE: &str = "exposure";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StepState {
    Ok,
    Failed,
    Skipped,
}

/// How one step of a run ended.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StepStatus {
    pub step: String,
    pub state: StepState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// When the step ended.
    pub at_ms: i64,
}

/// Hostnames of one domain from the certificate logs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DomainHostnames {
    pub domain: String,
    pub names: Vec<String>,
    #[serde(default)]
    pub truncated: bool,
    pub updated_ms: i64,
}

/// The stored result of an engagement's latest external run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExternalRecord {
    pub engagement_id: String,
    pub started_ms: i64,
    pub finished_ms: Option<i64>,
    /// `"done"`, `"cancelled"` or `"failed"`.
    pub state: String,
    pub steps: Vec<StepStatus>,
    pub hostnames: Vec<DomainHostnames>,
    pub findings: Vec<ExternalFinding>,
}

/// `external.json`: one record per engagement.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExternalStore {
    records: Vec<ExternalRecord>,
}

impl ExternalStore {
    /// A missing file is an empty store; a damaged one is `Err(Parse)`.
    pub fn load(path: &Path) -> Result<Self, AssessError> {
        match std::fs::read(path) {
            Ok(b) => {
                serde_json::from_slice(&b).map_err(|e| AssessError::Parse(format!("external: {e}")))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.into()),
        }
    }

    /// Atomic write (temp file + rename, mode 0600). A stale temp file is
    /// removed first, so its mode never carries over.
    pub fn save(&self, path: &Path) -> Result<(), AssessError> {
        let body = serde_json::to_vec_pretty(self)
            .map_err(|e| AssessError::Parse(format!("external: {e}")))?;
        let tmp = path.with_extension("json.tmp");
        match std::fs::remove_file(&tmp) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)?;
            f.write_all(&body)?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    pub fn get(&self, engagement_id: &str) -> Option<&ExternalRecord> {
        self.records
            .iter()
            .find(|r| r.engagement_id == engagement_id)
    }

    /// Replaces the engagement's record, or adds it.
    pub fn upsert(&mut self, r: ExternalRecord) {
        match self
            .records
            .iter_mut()
            .find(|x| x.engagement_id == r.engagement_id)
        {
            Some(x) => *x = r,
            None => self.records.push(r),
        }
    }
}

/// The finding's entry (the domain or public address it was raised for) is
/// still on the engagement. Findings for entries taken off are dropped by the
/// next run and never shown in the report.
pub fn entry_on_engagement(eng: &crate::engagement::Engagement, entry: &str) -> bool {
    eng.domains.iter().any(|d| d == entry)
        || eng
            .public_addresses
            .iter()
            .any(|a| entry.parse::<std::net::Ipv4Addr>() == Ok(*a))
}

/// `"<target>|<check_id>|<condition>"`.
pub fn external_key(f: &ExternalFinding) -> String {
    format!("{}|{}|{}", f.target, f.check_id, f.condition)
}

/// Prior findings seed the result; a fresh one replaces severity, title,
/// evidence and remediation and is open again (first seen kept). A prior one
/// not raised again becomes `"resolved"` only if `(check_id, entry)` is in
/// `ok`, that is its check finished for that target in this run. Sorted by
/// severity (highest first), then target, then check id.
pub fn merge_external(
    existing: &[ExternalFinding],
    fresh: Vec<ExternalFinding>,
    ok: &BTreeSet<(String, String)>,
    now_ms: i64,
) -> Vec<ExternalFinding> {
    let mut map: BTreeMap<String, ExternalFinding> = existing
        .iter()
        .map(|f| (external_key(f), f.clone()))
        .collect();
    let mut raised: BTreeSet<String> = BTreeSet::new();
    for f in fresh {
        let key = external_key(&f);
        let first = map.get(&key).map_or(now_ms, |p| p.first_seen_ms);
        raised.insert(key.clone());
        map.insert(
            key,
            ExternalFinding {
                state: "open".into(),
                first_seen_ms: first,
                last_seen_ms: now_ms,
                ..f
            },
        );
    }
    for (key, f) in &mut map {
        if !raised.contains(key) && ok.contains(&(f.check_id.clone(), f.entry.clone())) {
            f.state = "resolved".into();
        }
    }
    let mut out: Vec<ExternalFinding> = map.into_values().collect();
    out.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.target.cmp(&b.target))
            .then_with(|| a.check_id.cmp(&b.check_id))
            .then_with(|| a.condition.cmp(&b.condition))
    });
    out
}

/// What the daemon's `[external]` config hands to a run.
#[derive(Debug, Clone)]
pub struct ExternalSettings {
    pub crtsh: bool,
    pub crtsh_url: String,
    pub internetdb: bool,
    pub internetdb_url: String,
    /// Selectors tried after [`DKIM_SELECTORS`].
    pub dkim_selectors: Vec<String>,
    /// Least time between two requests to one HTTPS service.
    pub pace: Duration,
}

impl Default for ExternalSettings {
    fn default() -> Self {
        Self {
            crtsh: true,
            crtsh_url: DEFAULT_CRTSH_URL.into(),
            internetdb: false,
            internetdb_url: DEFAULT_INTERNETDB_URL.into(),
            dkim_selectors: Vec::new(),
            pace: Duration::from_secs(1),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn tmp(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("netsec-ext-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("external.json")
    }

    fn finding(entry: &str, cond: &str) -> ExternalFinding {
        ExternalFinding::raised(
            CHECK_SPF,
            entry,
            entry,
            cond,
            Severity::Medium,
            format!("No SPF record for {entry}"),
            "e".into(),
            "r".into(),
        )
    }

    fn record() -> ExternalRecord {
        let mut f = finding("example.com", "missing");
        f.first_seen_ms = 10;
        f.last_seen_ms = 10;
        ExternalRecord {
            engagement_id: "e1".into(),
            started_ms: 10,
            finished_ms: Some(20),
            state: "done".into(),
            steps: vec![StepStatus {
                step: STEP_EMAIL.into(),
                state: StepState::Ok,
                message: None,
                at_ms: 15,
            }],
            hostnames: vec![DomainHostnames {
                domain: "example.com".into(),
                names: vec!["www.example.com".into()],
                truncated: false,
                updated_ms: 15,
            }],
            findings: vec![f],
        }
    }

    #[test]
    fn store_round_trip_is_private() {
        let path = tmp("rt");
        let mut s = ExternalStore::default();
        s.upsert(record());
        let mut again = record();
        again.state = "cancelled".into();
        s.upsert(again.clone());
        s.save(&path).unwrap();
        let loaded = ExternalStore::load(&path).unwrap();
        assert_eq!(loaded, s);
        assert_eq!(loaded.get("e1"), Some(&again));
        assert_eq!(loaded.get("e2"), None);
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn stale_temp_file_does_not_widen_the_mode() {
        let path = tmp("stale");
        let stale = path.with_extension("json.tmp");
        std::fs::write(&stale, "old").unwrap();
        std::fs::set_permissions(&stale, std::fs::Permissions::from_mode(0o644)).unwrap();
        ExternalStore::default().save(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert!(!stale.exists());
        assert_eq!(
            ExternalStore::load(&path).unwrap(),
            ExternalStore::default()
        );
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn missing_store_is_empty() {
        let p = std::env::temp_dir().join("netsec-external-does-not-exist.json");
        assert_eq!(ExternalStore::load(&p).unwrap(), ExternalStore::default());
    }

    #[test]
    fn damaged_store_is_an_error() {
        let path = tmp("bad");
        std::fs::write(&path, "{").unwrap();
        assert!(matches!(
            ExternalStore::load(&path),
            Err(AssessError::Parse(_))
        ));
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn key_format() {
        assert_eq!(
            external_key(&finding("example.com", "missing")),
            "example.com|ext.spf|missing"
        );
    }

    #[test]
    fn merge_keeps_first_seen_and_reopens() {
        let mut prior = finding("example.com", "missing");
        prior.state = "resolved".into();
        prior.first_seen_ms = 5;
        prior.last_seen_ms = 6;
        let mut fresh = finding("example.com", "missing");
        fresh.title = "new title".into();
        let out = merge_external(&[prior], vec![fresh], &BTreeSet::new(), 100);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].state, "open");
        assert_eq!(out[0].first_seen_ms, 5);
        assert_eq!(out[0].last_seen_ms, 100);
        assert_eq!(out[0].title, "new title");
        // A new finding gets both times.
        let out = merge_external(
            &[],
            vec![finding("example.org", "missing")],
            &BTreeSet::new(),
            7,
        );
        assert_eq!((out[0].first_seen_ms, out[0].last_seen_ms), (7, 7));
    }

    #[test]
    fn merge_resolves_only_ok_entries() {
        let mut a = finding("example.com", "missing");
        let mut b = finding("example.org", "missing");
        a.first_seen_ms = 1;
        b.first_seen_ms = 1;
        let ok: BTreeSet<(String, String)> =
            [(CHECK_SPF.to_string(), "example.com".to_string())].into();
        let out = merge_external(&[a, b], vec![], &ok, 50);
        let state = |t: &str| out.iter().find(|f| f.target == t).unwrap().state.clone();
        assert_eq!(state("example.com"), "resolved");
        assert_eq!(state("example.org"), "open");
        // A resolved finding keeps its last-seen time.
        assert_eq!(
            out.iter()
                .find(|f| f.target == "example.com")
                .unwrap()
                .last_seen_ms,
            0
        );
    }

    #[test]
    fn merge_sorts_by_severity_then_target() {
        let mut low = finding("a.com", "ptr");
        low.severity = Severity::Low;
        let mut high = finding("z.com", "all_pass");
        high.severity = Severity::High;
        let med = finding("b.com", "missing");
        let out = merge_external(&[], vec![low, med, high], &BTreeSet::new(), 1);
        let t: Vec<&str> = out.iter().map(|f| f.target.as_str()).collect();
        assert_eq!(t, ["z.com", "b.com", "a.com"]);
    }

    #[test]
    fn settings_defaults() {
        let s = ExternalSettings::default();
        assert!(s.crtsh);
        assert!(!s.internetdb);
        assert_eq!(s.crtsh_url, DEFAULT_CRTSH_URL);
        assert_eq!(s.internetdb_url, DEFAULT_INTERNETDB_URL);
        assert!(s.dkim_selectors.is_empty());
        assert_eq!(s.pace, std::time::Duration::from_secs(1));
    }
}
