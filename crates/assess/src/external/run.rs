//! The external run: the steps `email`, `ct` and `exposure` in order, each
//! target through the gate, one audit entry per check per target, and the
//! resolution rule (only checks that finished for a target resolve).

use std::collections::BTreeSet;
use std::path::Path;

use tokio_util::sync::CancellationToken;

use super::ct::{CRTSH_MAX_BODY, ct_findings, parse_crtsh};
use super::dns::{LookupError, Resolver};
use super::email::{check_dkim, check_dmarc, check_mx, check_spf};
use super::exposure::{INTERNETDB_MAX_BODY, exposure_findings, parse_internetdb};
use super::http::{Fetch, FetchError, Pacer, service_host, url_for};
use super::{
    CHECK_CT, CHECK_DKIM, CHECK_DMARC, CHECK_EXPOSURE, CHECK_SPF, CheckOutcome, DomainHostnames,
    ExternalFinding, ExternalRecord, ExternalSettings, STEP_CT, STEP_EMAIL, STEP_EXPOSURE,
    StepState, StepStatus, entry_on_engagement, external_key, merge_external,
};
use crate::audit::{AuditEntry, AuditLog};
use crate::cvedb::kev_listed;
use crate::engagement::Engagement;
use crate::gate::{DenyReason, ExternalTarget, GateDecision, external_gate};

/// What a run talks to. Every field is a seam for tests.
pub struct ExternalEnv<'a> {
    pub resolver: &'a dyn Resolver,
    pub fetch: &'a dyn Fetch,
    /// The local CVE store, read only for the KEV flag (may be missing).
    pub cve_path: &'a Path,
    pub audit: &'a AuditLog,
    pub now: &'a (dyn Fn() -> i64 + Sync),
    pub progress: &'a (dyn Fn(String) + Sync),
    pub cancel: &'a CancellationToken,
}

const CANCELLED: &str = "cancelled";
const RUN_CANCELLED: &str = "run cancelled";
const AUDIT_FAILED: &str = "the audit log could not be written";
const NO_DOMAINS: &str = "no domains on the engagement";
const NO_ADDRESSES: &str = "no public addresses on the engagement";
const CRTSH_OFF: &str = "switched off in the daemon's config (external.crtsh = false)";
const INTERNETDB_OFF: &str = "switched off in the daemon's config (external.internetdb = false)";

/// Why a run stopped early.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stop {
    Cancelled,
    Audit,
}

/// How a step ended.
enum StepEnd {
    Done,
    Skipped(&'static str),
    Failed(String),
    Stopped(Stop),
}

/// One step's bookkeeping: lookups made, failures, and the `(check, entry)`
/// pairs that finished.
#[derive(Default)]
struct Tally {
    total: usize,
    failed: usize,
    first: Option<String>,
    denied: Option<String>,
    ok: BTreeSet<(String, String)>,
}

impl Tally {
    fn failure(&mut self, target: &str, error: &str) {
        self.total += 1;
        self.failed += 1;
        self.first
            .get_or_insert_with(|| format!("{target}: {error}"));
    }

    fn success(&mut self, check: &str, entry: &str) {
        self.total += 1;
        self.ok.insert((check.to_string(), entry.to_string()));
    }

    fn outcome(&mut self, check: &str, entry: &str, o: &CheckOutcome) {
        match &o.error {
            None => self.success(check, entry),
            Some(e) => self.failure(entry, e),
        }
    }

    fn end(&self) -> StepEnd {
        if let Some(d) = &self.denied {
            return StepEnd::Failed(format!("not authorised: {d}"));
        }
        match &self.first {
            Some(first) => StepEnd::Failed(format!(
                "{} of {} lookups failed; {first}",
                self.failed, self.total
            )),
            None => StepEnd::Done,
        }
    }
}

fn deny_text(r: DenyReason, target: &str) -> String {
    match r {
        DenyReason::NotActive => "the engagement is closed".into(),
        DenyReason::OutOfWindow => "the engagement window was not open when the run started".into(),
        _ => format!("{target} is not on the engagement"),
    }
}

struct Run<'a, 'e> {
    eng: &'a Engagement,
    settings: &'a ExternalSettings,
    env: &'a ExternalEnv<'e>,
    started: i64,
    fresh: Vec<ExternalFinding>,
    hostnames: Vec<DomainHostnames>,
}

impl Run<'_, '_> {
    /// The gate for one target; on a denial the tally notes it and nothing is sent.
    fn allowed(&self, t: &mut Tally, target: ExternalTarget<'_>, text: &str) -> bool {
        match external_gate(self.eng, target, self.started) {
            GateDecision::Allow => true,
            GateDecision::Deny(r) => {
                t.denied.get_or_insert_with(|| deny_text(r, text));
                false
            }
        }
    }

    fn audit(&self, check: &str, target: &str, sent: String) -> Result<(), Stop> {
        let e = AuditEntry {
            ts_ms: (self.env.now)(),
            engagement_id: self.eng.id.clone(),
            target: target.to_string(),
            check_id: check.to_string(),
            intrusive: false,
            sent,
        };
        self.env.audit.append(&e).map_err(|e| {
            tracing::error!(error = %e, "external run: cannot write the audit log");
            Stop::Audit
        })
    }

    fn dns_audit(&self, check: &str, domain: &str) -> Result<(), Stop> {
        let sent = self.env.resolver.take_usage().sent_text();
        self.audit(check, domain, sent)
    }

    async fn email(&mut self, t: &mut Tally) -> Result<(), Stop> {
        let r = self.env.resolver;
        let cancel = self.env.cancel;
        for d in &self.eng.domains {
            if cancel.is_cancelled() {
                return Err(Stop::Cancelled);
            }
            if !self.allowed(t, ExternalTarget::Domain(d), d) {
                continue;
            }
            (self.env.progress)(format!("email: {d}"));
            let _ = r.take_usage();
            let has_mx = check_mx(r, d).await.ok();
            let spf = check_spf(r, d, has_mx, cancel).await;
            self.dns_audit(CHECK_SPF, d)?;
            if spf.error.as_deref() == Some(CANCELLED) {
                return Err(Stop::Cancelled);
            }
            t.outcome(CHECK_SPF, d, &spf);
            self.fresh.extend(spf.findings);
            let dmarc = check_dmarc(r, d, has_mx).await;
            self.dns_audit(CHECK_DMARC, d)?;
            t.outcome(CHECK_DMARC, d, &dmarc);
            self.fresh.extend(dmarc.findings);
            let dkim = check_dkim(r, d, &self.settings.dkim_selectors, cancel).await;
            self.dns_audit(CHECK_DKIM, d)?;
            if dkim.error.as_deref() == Some(CANCELLED) {
                return Err(Stop::Cancelled);
            }
            t.outcome(CHECK_DKIM, d, &dkim);
            self.fresh.extend(dkim.findings);
        }
        Ok(())
    }

    async fn ct(&mut self, t: &mut Tally) -> Result<(), Stop> {
        let mut pacer = Pacer::new(self.settings.pace);
        let host = service_host(&self.settings.crtsh_url);
        for d in &self.eng.domains {
            if self.env.cancel.is_cancelled() {
                return Err(Stop::Cancelled);
            }
            if !self.allowed(t, ExternalTarget::Domain(d), d) {
                continue;
            }
            (self.env.progress)(format!("ct: {d}"));
            pacer.wait().await;
            let url = url_for(&self.settings.crtsh_url, "{domain}", d);
            let got = self.env.fetch.get(&url, CRTSH_MAX_BODY).await;
            self.audit(CHECK_CT, d, format!("1 HTTPS request to {host}"))?;
            let h = match got {
                Err(e) => {
                    t.failure(d, &e.to_string());
                    continue;
                }
                Ok(c) => match parse_crtsh(&c.body, c.cut, d) {
                    Err(m) => {
                        t.failure(d, &m);
                        continue;
                    }
                    Ok(h) => h,
                },
            };
            self.fresh.extend(ct_findings(d, &h, self.started));
            let whole = !h.truncated;
            self.hostnames.retain(|x| x.domain != *d);
            self.hostnames.push(DomainHostnames {
                domain: d.clone(),
                names: h.names.into_keys().collect(),
                truncated: h.truncated,
                updated_ms: (self.env.now)(),
            });
            if whole {
                t.success(CHECK_CT, d);
            } else {
                // Read, but not whole: nothing of it may resolve.
                t.total += 1;
            }
        }
        Ok(())
    }

    async fn exposure(&mut self, t: &mut Tally) -> Result<(), Stop> {
        let mut pacer = Pacer::new(self.settings.pace);
        let host = service_host(&self.settings.internetdb_url);
        for a in &self.eng.public_addresses {
            let text = a.to_string();
            if self.env.cancel.is_cancelled() {
                return Err(Stop::Cancelled);
            }
            if !self.allowed(t, ExternalTarget::Address(*a), &text) {
                continue;
            }
            (self.env.progress)(format!("exposure: {text}"));
            pacer.wait().await;
            let url = url_for(&self.settings.internetdb_url, "{address}", &text);
            let got = self.env.fetch.get(&url, INTERNETDB_MAX_BODY).await;
            self.audit(CHECK_EXPOSURE, &text, format!("1 HTTPS request to {host}"))?;
            match got {
                // Taken as "no data for this address" (not confirmed by Shodan).
                Err(FetchError::Status(404)) => t.success(CHECK_EXPOSURE, &text),
                Err(e) => t.failure(&text, &e.to_string()),
                Ok(c) if c.cut => t.failure(&text, "the answer is larger than 64 KiB"),
                Ok(c) => match parse_internetdb(&c.body) {
                    Err(m) => t.failure(&text, &m),
                    Ok(db) => {
                        let kev = kev_listed(self.env.cve_path, &db.vulns);
                        self.fresh.extend(exposure_findings(*a, &db, &kev));
                        t.success(CHECK_EXPOSURE, &text);
                    }
                },
            }
        }
        Ok(())
    }
}

fn status(step: &str, state: StepState, message: Option<String>, at_ms: i64) -> StepStatus {
    StepStatus {
        step: step.into(),
        state,
        message,
        at_ms,
    }
}

/// Runs the three steps for `eng`. Never fails as a whole: each step ends
/// `ok`, `failed` or `skipped`, and the record says how the run ended.
pub async fn run_external(
    eng: &Engagement,
    settings: &ExternalSettings,
    env: &ExternalEnv<'_>,
    existing: Option<&ExternalRecord>,
) -> ExternalRecord {
    let started = (env.now)();
    let mut run = Run {
        eng,
        settings,
        env,
        started,
        fresh: Vec::new(),
        hostnames: existing.map(|e| e.hostnames.clone()).unwrap_or_default(),
    };
    let mut ok: BTreeSet<(String, String)> = BTreeSet::new();
    let mut steps = Vec::new();
    let mut stop: Option<Stop> = None;
    for step in [STEP_EMAIL, STEP_CT, STEP_EXPOSURE] {
        if let Some(s) = stop {
            let why = if s == Stop::Cancelled {
                RUN_CANCELLED
            } else {
                AUDIT_FAILED
            };
            steps.push(status(
                step,
                StepState::Skipped,
                Some(why.into()),
                (env.now)(),
            ));
            continue;
        }
        let mut t = Tally::default();
        let end = if env.cancel.is_cancelled() {
            StepEnd::Stopped(Stop::Cancelled)
        } else {
            match step {
                STEP_EMAIL if eng.domains.is_empty() => StepEnd::Skipped(NO_DOMAINS),
                STEP_EMAIL if !env.resolver.has_servers() => {
                    StepEnd::Failed(LookupError::NoResolver.to_string())
                }
                STEP_EMAIL => match run.email(&mut t).await {
                    Ok(()) => t.end(),
                    Err(s) => StepEnd::Stopped(s),
                },
                STEP_CT if eng.domains.is_empty() => StepEnd::Skipped(NO_DOMAINS),
                STEP_CT if !settings.crtsh => StepEnd::Skipped(CRTSH_OFF),
                STEP_CT => match run.ct(&mut t).await {
                    Ok(()) => t.end(),
                    Err(s) => StepEnd::Stopped(s),
                },
                _ if eng.public_addresses.is_empty() => StepEnd::Skipped(NO_ADDRESSES),
                _ if !settings.internetdb => StepEnd::Skipped(INTERNETDB_OFF),
                _ => match run.exposure(&mut t).await {
                    Ok(()) => t.end(),
                    Err(s) => StepEnd::Stopped(s),
                },
            }
        };
        let at = (env.now)();
        match end {
            StepEnd::Done => {
                ok.append(&mut t.ok);
                steps.push(status(step, StepState::Ok, None, at));
            }
            StepEnd::Failed(m) => {
                // The targets that finished still count.
                ok.append(&mut t.ok);
                steps.push(status(step, StepState::Failed, Some(m), at));
            }
            StepEnd::Skipped(m) => steps.push(status(step, StepState::Skipped, Some(m.into()), at)),
            StepEnd::Stopped(s) => {
                let m = if s == Stop::Cancelled {
                    CANCELLED
                } else {
                    AUDIT_FAILED
                };
                steps.push(status(step, StepState::Failed, Some(m.into()), at));
                stop = Some(s);
            }
        }
    }
    // Findings of domains and addresses taken off the engagement are dropped:
    // they are out of scope now, neither open nor resolved.
    let prior: Vec<ExternalFinding> = existing
        .map(|e| e.findings.as_slice())
        .unwrap_or(&[])
        .iter()
        .filter(|f| entry_on_engagement(eng, &f.entry))
        .cloned()
        .collect();
    // A key is raised at most once per run (a domain listed once, a check once per domain).
    let mut seen = BTreeSet::new();
    run.fresh.retain(|f| seen.insert(external_key(f)));
    let findings = merge_external(&prior, run.fresh, &ok, (env.now)());
    let mut hostnames = run.hostnames;
    hostnames.retain(|h| eng.domains.contains(&h.domain));
    ExternalRecord {
        engagement_id: eng.id.clone(),
        started_ms: started,
        finished_ms: Some((env.now)()),
        state: match stop {
            None => "done",
            Some(Stop::Cancelled) => "cancelled",
            Some(Stop::Audit) => "failed",
        }
        .into(),
        steps,
        hostnames,
        findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engagement::EngagementState;
    use crate::external::testkit::{CannedFetch, CannedResolver, body, records};
    use crate::external::{CHECK_CT, CHECK_EXPOSURE, CHECK_SPF, DEFAULT_CRTSH_URL};
    use netsec_proto::v1::Severity;
    use std::path::PathBuf;
    use std::sync::Mutex;
    use std::time::Duration;

    const NOW: i64 = 1_800_000_000_000;
    const IDB: &str = "https://internetdb.shodan.io/1.1.1.1";

    fn crt_url() -> String {
        url_for(DEFAULT_CRTSH_URL, "{domain}", "example.com")
    }

    fn eng() -> Engagement {
        Engagement {
            id: "e1".into(),
            client: "Acme Ltd".into(),
            scope: vec![],
            authorised_by: "J. Doe".into(),
            authorisation_note: None,
            starts_ms: NOW - 1000,
            ends_ms: NOW + 1000,
            intrusive: vec![],
            created_ms: NOW - 2000,
            state: EngagementState::Active,
            domains: vec!["example.com".into()],
            public_addresses: vec![],
        }
    }

    fn settings(crtsh: bool, internetdb: bool) -> ExternalSettings {
        ExternalSettings {
            crtsh,
            internetdb,
            pace: Duration::ZERO,
            ..ExternalSettings::default()
        }
    }

    struct Dir(PathBuf);
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn dir(name: &str) -> Dir {
        let d = std::env::temp_dir().join(format!("netsec-extrun-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Dir(d)
    }

    struct Out {
        rec: ExternalRecord,
        audit: Vec<crate::AuditEntry>,
        progress: Vec<String>,
    }

    async fn run(
        name: &str,
        e: &Engagement,
        s: &ExternalSettings,
        r: &CannedResolver,
        f: &CannedFetch,
        existing: Option<&ExternalRecord>,
        cancel: &CancellationToken,
    ) -> Out {
        let d = dir(name);
        let audit = AuditLog::new(d.0.join("audit.log"));
        let progress = Mutex::new(Vec::new());
        let push = |p: String| progress.lock().unwrap().push(p);
        let now = || NOW;
        let env = ExternalEnv {
            resolver: r,
            fetch: f,
            cve_path: &d.0.join("cve.db"),
            audit: &audit,
            now: &now,
            progress: &push,
            cancel,
        };
        let rec = run_external(e, s, &env, existing).await;
        Out {
            rec,
            audit: crate::audit::read_all(&audit.path).unwrap(),
            progress: progress.into_inner().unwrap(),
        }
    }

    fn steps(r: &ExternalRecord) -> Vec<(String, StepState, Option<String>)> {
        r.steps
            .iter()
            .map(|s| (s.step.clone(), s.state, s.message.clone()))
            .collect()
    }

    fn step<'a>(r: &'a ExternalRecord, name: &str) -> &'a StepStatus {
        r.steps.iter().find(|s| s.step == name).unwrap()
    }

    fn prior(target: &str, check: &str, cond: &str, entry: &str) -> ExternalRecord {
        let mut f = ExternalFinding::raised(
            check,
            entry,
            target,
            cond,
            Severity::Medium,
            "t".into(),
            "e".into(),
            "r".into(),
        );
        f.first_seen_ms = 5;
        f.last_seen_ms = 5;
        ExternalRecord {
            engagement_id: "e1".into(),
            started_ms: 1,
            finished_ms: Some(2),
            state: "done".into(),
            steps: vec![],
            hostnames: vec![],
            findings: vec![f],
        }
    }

    fn state_of(r: &ExternalRecord, key: &str) -> String {
        r.findings
            .iter()
            .find(|f| external_key(f) == key)
            .unwrap_or_else(|| panic!("{key} not in {:?}", r.findings))
            .state
            .clone()
    }

    fn crt_body(names: &[String]) -> Vec<u8> {
        serde_json::json!([{
            "name_value": names.join("\n"),
            "not_before": "2026-01-01T00:00:00",
            "not_after": "2027-12-01T00:00:00"
        }])
        .to_string()
        .into_bytes()
    }

    fn good_mail() -> CannedResolver {
        CannedResolver::new()
            .txt("example.com", records(&["v=spf1 -all"]))
            .txt(
                "_dmarc.example.com",
                records(&["v=DMARC1; p=reject; rua=mailto:d@example.com"]),
            )
    }

    #[tokio::test]
    async fn email_only_run() {
        let r = good_mail();
        let f = CannedFetch::new();
        let o = run(
            "email",
            &eng(),
            &settings(false, false),
            &r,
            &f,
            None,
            &CancellationToken::new(),
        )
        .await;
        assert_eq!(
            steps(&o.rec),
            [
                (STEP_EMAIL.into(), StepState::Ok, None),
                (
                    STEP_CT.into(),
                    StepState::Skipped,
                    Some("switched off in the daemon's config (external.crtsh = false)".into())
                ),
                (
                    STEP_EXPOSURE.into(),
                    StepState::Skipped,
                    Some("no public addresses on the engagement".into())
                ),
            ]
        );
        assert!(f.asked().is_empty());
        let checks: Vec<&str> = o.audit.iter().map(|a| a.check_id.as_str()).collect();
        assert_eq!(checks, ["ext.spf", "ext.dmarc", "ext.dkim"]);
        for a in &o.audit {
            assert_eq!(a.target, "example.com");
            assert_eq!(a.engagement_id, "e1");
            assert!(!a.intrusive);
            assert!(a.sent.ends_with("to 192.0.2.53"), "{}", a.sent);
        }
        // MX and SPF queries are counted under ext.spf, the 20 selectors under ext.dkim.
        assert_eq!(o.audit[0].sent, "2 DNS queries to 192.0.2.53");
        assert_eq!(o.audit[2].sent, "20 DNS queries to 192.0.2.53");
        assert_eq!(o.rec.state, "done");
        assert_eq!(o.rec.started_ms, NOW);
        assert_eq!(o.rec.finished_ms, Some(NOW));
        assert_eq!(o.progress, ["email: example.com"]);
        // Only DKIM's caveat is raised for a well-configured domain.
        let conds: Vec<&str> = o
            .rec
            .findings
            .iter()
            .map(|f| f.condition.as_str())
            .collect();
        assert_eq!(conds, ["not_found"]);
    }

    #[tokio::test]
    async fn nothing_is_sent_for_targets_off_the_engagement() {
        let mut e = eng();
        e.public_addresses = vec!["1.1.1.1".parse().unwrap()];
        let r = good_mail();
        let f = CannedFetch::new().reply(&crt_url(), body(b"[]"));
        let o = run(
            "offlist",
            &e,
            &settings(true, true),
            &r,
            &f,
            None,
            &CancellationToken::new(),
        )
        .await;
        assert_eq!(f.asked(), [crt_url(), IDB.to_string()]);
        for n in r.asked() {
            assert!(
                n == "example.com"
                    || n == "_dmarc.example.com"
                    || n.ends_with("._domainkey.example.com"),
                "{n}"
            );
        }
        let ct: Vec<&crate::AuditEntry> =
            o.audit.iter().filter(|a| a.check_id == CHECK_CT).collect();
        assert_eq!(ct.len(), 1);
        assert_eq!(ct[0].sent, "1 HTTPS request to crt.sh");
        let ex: Vec<&crate::AuditEntry> = o
            .audit
            .iter()
            .filter(|a| a.check_id == CHECK_EXPOSURE)
            .collect();
        assert_eq!(ex[0].target, "1.1.1.1");
        assert_eq!(ex[0].sent, "1 HTTPS request to internetdb.shodan.io");
        assert_eq!(
            o.progress,
            ["email: example.com", "ct: example.com", "exposure: 1.1.1.1"]
        );
    }

    #[tokio::test]
    async fn closed_engagement_sends_nothing() {
        let mut e = eng();
        e.state = EngagementState::Closed;
        e.public_addresses = vec!["1.1.1.1".parse().unwrap()];
        let r = good_mail();
        let f = CannedFetch::new();
        let o = run(
            "closed",
            &e,
            &settings(true, true),
            &r,
            &f,
            None,
            &CancellationToken::new(),
        )
        .await;
        assert!(r.asked().is_empty());
        assert!(f.asked().is_empty());
        assert!(o.audit.is_empty());
        for s in [STEP_EMAIL, STEP_CT, STEP_EXPOSURE] {
            let st = step(&o.rec, s);
            assert_eq!(st.state, StepState::Failed, "{s}");
            assert!(
                st.message.as_deref().unwrap().starts_with("not authorised"),
                "{st:?}"
            );
        }
        // Outside the window: the same.
        let mut e = eng();
        e.ends_ms = NOW - 1;
        e.starts_ms = NOW - 10;
        let o = run(
            "window",
            &e,
            &settings(true, true),
            &r,
            &f,
            None,
            &CancellationToken::new(),
        )
        .await;
        assert!(r.asked().is_empty());
        assert!(f.asked().is_empty());
        assert_eq!(step(&o.rec, STEP_EMAIL).state, StepState::Failed);
    }

    #[tokio::test]
    async fn no_resolver_fails_email_only() {
        let r = CannedResolver::new().no_servers();
        let f = CannedFetch::new().reply(&crt_url(), body(b"[]"));
        let o = run(
            "nores",
            &eng(),
            &settings(true, false),
            &r,
            &f,
            None,
            &CancellationToken::new(),
        )
        .await;
        let em = step(&o.rec, STEP_EMAIL);
        assert_eq!(em.state, StepState::Failed);
        assert_eq!(
            em.message.as_deref(),
            Some("no DNS resolver left (loopback addresses are not used)")
        );
        assert_eq!(step(&o.rec, STEP_CT).state, StepState::Ok);
        assert!(r.asked().is_empty());
        assert_eq!(o.rec.state, "done");
    }

    #[tokio::test]
    async fn failed_step_keeps_and_resolves_nothing() {
        let p = prior("example.com", CHECK_SPF, "missing", "example.com");
        let r = CannedResolver::new().txt("example.com", Err(LookupError::Timeout));
        let f = CannedFetch::new();
        let o = run(
            "failed",
            &eng(),
            &settings(false, false),
            &r,
            &f,
            Some(&p),
            &CancellationToken::new(),
        )
        .await;
        let em = step(&o.rec, STEP_EMAIL);
        assert_eq!(em.state, StepState::Failed);
        let m = em.message.as_deref().unwrap();
        assert!(m.contains("timed out"), "{m}");
        assert!(m.starts_with("1 of 3 lookups failed; example.com: "), "{m}");
        assert_eq!(state_of(&o.rec, "example.com|ext.spf|missing"), "open");
    }

    #[tokio::test]
    async fn ok_step_resolves_findings_not_raised_again() {
        let p = prior("example.com", CHECK_SPF, "missing", "example.com");
        let r = CannedResolver::new().txt("example.com", records(&["v=spf1 -all"]));
        let f = CannedFetch::new();
        let o = run(
            "okres",
            &eng(),
            &settings(false, false),
            &r,
            &f,
            Some(&p),
            &CancellationToken::new(),
        )
        .await;
        assert_eq!(state_of(&o.rec, "example.com|ext.spf|missing"), "resolved");
        // DMARC is still missing: raised, open, first seen now.
        let d = o
            .rec
            .findings
            .iter()
            .find(|f| f.check_id == "ext.dmarc")
            .unwrap();
        assert_eq!((d.state.as_str(), d.first_seen_ms), ("open", NOW));
    }

    #[tokio::test]
    async fn cancelled_run_resolves_nothing() {
        let p = prior("example.com", CHECK_SPF, "missing", "example.com");
        let r = good_mail();
        let f = CannedFetch::new();
        let t = CancellationToken::new();
        t.cancel();
        let o = run(
            "cancel",
            &eng(),
            &settings(true, true),
            &r,
            &f,
            Some(&p),
            &t,
        )
        .await;
        assert_eq!(o.rec.state, "cancelled");
        assert_eq!(
            steps(&o.rec),
            [
                (
                    STEP_EMAIL.into(),
                    StepState::Failed,
                    Some("cancelled".into())
                ),
                (
                    STEP_CT.into(),
                    StepState::Skipped,
                    Some("run cancelled".into())
                ),
                (
                    STEP_EXPOSURE.into(),
                    StepState::Skipped,
                    Some("run cancelled".into())
                ),
            ]
        );
        assert_eq!(o.rec.findings, p.findings);
        assert!(o.audit.is_empty());
        assert!(r.asked().is_empty());
    }

    #[tokio::test]
    async fn cut_crtsh_answer_does_not_resolve_hostname_findings() {
        let p = prior("old.example.com", CHECK_CT, "expiry", "example.com");
        let names: Vec<String> = (0..501).map(|i| format!("h{i:03}.example.com")).collect();
        let r = good_mail();
        let f = CannedFetch::new().reply(&crt_url(), body(&crt_body(&names)));
        let o = run(
            "cut",
            &eng(),
            &settings(true, false),
            &r,
            &f,
            Some(&p),
            &CancellationToken::new(),
        )
        .await;
        assert_eq!(step(&o.rec, STEP_CT).state, StepState::Ok);
        assert_eq!(state_of(&o.rec, "old.example.com|ext.ct|expiry"), "open");
        let h = &o.rec.hostnames[0];
        assert_eq!(h.domain, "example.com");
        assert_eq!(h.names.len(), 500);
        assert!(h.truncated);
        // A body cut at the size cap does not resolve either.
        let mut cut = crt_body(&names[..3]);
        cut.truncate(cut.len() - 5);
        let f = CannedFetch::new().reply(
            &crt_url(),
            Ok(crate::external::http::Capped {
                body: cut,
                cut: true,
            }),
        );
        let o = run(
            "cut2",
            &eng(),
            &settings(true, false),
            &r,
            &f,
            Some(&p),
            &CancellationToken::new(),
        )
        .await;
        assert_eq!(state_of(&o.rec, "old.example.com|ext.ct|expiry"), "open");
        // A complete answer that omits it resolves it.
        let f = CannedFetch::new().reply(&crt_url(), body(&crt_body(&names[..3])));
        let o = run(
            "whole",
            &eng(),
            &settings(true, false),
            &r,
            &f,
            Some(&p),
            &CancellationToken::new(),
        )
        .await;
        assert_eq!(
            state_of(&o.rec, "old.example.com|ext.ct|expiry"),
            "resolved"
        );
        assert_eq!(o.rec.hostnames[0].names.len(), 3);
        assert!(!o.rec.hostnames[0].truncated);
    }

    #[tokio::test]
    async fn crtsh_failure_keeps_earlier_hostnames() {
        let mut p = prior("example.com", CHECK_CT, "hostnames", "example.com");
        p.hostnames = vec![
            DomainHostnames {
                domain: "example.com".into(),
                names: vec!["www.example.com".into()],
                truncated: false,
                updated_ms: 3,
            },
            DomainHostnames {
                domain: "gone.example".into(),
                names: vec!["x.gone.example".into()],
                truncated: false,
                updated_ms: 3,
            },
        ];
        let r = good_mail();
        let f = CannedFetch::new().reply(&crt_url(), Err(FetchError::Timeout));
        let o = run(
            "ctfail",
            &eng(),
            &settings(true, false),
            &r,
            &f,
            Some(&p),
            &CancellationToken::new(),
        )
        .await;
        let ct = step(&o.rec, STEP_CT);
        assert_eq!(ct.state, StepState::Failed);
        assert_eq!(
            ct.message.as_deref(),
            Some("1 of 1 lookups failed; example.com: the request timed out")
        );
        // Kept for the domain still on the engagement, dropped for the other.
        assert_eq!(o.rec.hostnames, p.hostnames[..1]);
        assert_eq!(state_of(&o.rec, "example.com|ext.ct|hostnames"), "open");
        // An answer that is not JSON fails the same way.
        let f = CannedFetch::new().reply(&crt_url(), body(b"<html>busy</html>"));
        let o = run(
            "ctjunk",
            &eng(),
            &settings(true, false),
            &r,
            &f,
            Some(&p),
            &CancellationToken::new(),
        )
        .await;
        assert_eq!(step(&o.rec, STEP_CT).state, StepState::Failed);
        assert_eq!(o.rec.hostnames, p.hostnames[..1]);
    }

    #[tokio::test]
    async fn findings_of_targets_taken_off_are_dropped() {
        let mut p = prior("gone.example", CHECK_SPF, "missing", "gone.example");
        let mut off_addr = prior("2.2.2.2", CHECK_EXPOSURE, "listing", "2.2.2.2").findings;
        let kept = prior("example.com", CHECK_SPF, "ptr", "example.com").findings;
        p.findings.append(&mut off_addr);
        p.findings.extend(kept);
        let r = CannedResolver::new().txt("example.com", Err(LookupError::Timeout));
        let f = CannedFetch::new();
        // Cancelled before anything is sent: still dropped.
        let t = CancellationToken::new();
        t.cancel();
        for cancel in [CancellationToken::new(), t] {
            let o = run(
                "offscope",
                &eng(),
                &settings(false, false),
                &r,
                &f,
                Some(&p),
                &cancel,
            )
            .await;
            let keys: Vec<String> = o.rec.findings.iter().map(external_key).collect();
            assert!(
                !keys.iter().any(|k| k.starts_with("gone.example")),
                "{keys:?}"
            );
            assert!(!keys.iter().any(|k| k.starts_with("2.2.2.2")), "{keys:?}");
            assert_eq!(state_of(&o.rec, "example.com|ext.spf|ptr"), "open");
        }
    }

    fn with_address() -> Engagement {
        let mut e = eng();
        e.domains.clear();
        e.public_addresses = vec!["1.1.1.1".parse().unwrap()];
        e
    }

    #[tokio::test]
    async fn exposure_404_raises_nothing_and_resolves() {
        let p = prior("1.1.1.1", CHECK_EXPOSURE, "listing", "1.1.1.1");
        let r = CannedResolver::new();
        let f = CannedFetch::new();
        let o = run(
            "x404",
            &with_address(),
            &settings(true, true),
            &r,
            &f,
            Some(&p),
            &CancellationToken::new(),
        )
        .await;
        assert_eq!(step(&o.rec, STEP_EXPOSURE).state, StepState::Ok);
        assert_eq!(
            step(&o.rec, STEP_EMAIL).message.as_deref(),
            Some("no domains on the engagement")
        );
        assert_eq!(
            step(&o.rec, STEP_CT).message.as_deref(),
            Some("no domains on the engagement")
        );
        assert_eq!(state_of(&o.rec, "1.1.1.1|ext.exposure|listing"), "resolved");
        assert!(r.asked().is_empty());
    }

    #[tokio::test]
    async fn exposure_findings_are_raised() {
        let r = CannedResolver::new();
        let f =
            CannedFetch::new().reply(IDB, body(br#"{"ports":[22],"vulns":["CVE-2023-38408"]}"#));
        let o = run(
            "xok",
            &with_address(),
            &settings(true, true),
            &r,
            &f,
            None,
            &CancellationToken::new(),
        )
        .await;
        let conds: Vec<&str> = o
            .rec
            .findings
            .iter()
            .map(|f| f.condition.as_str())
            .collect();
        assert_eq!(conds, ["vulns", "listing"]);
        // InternetDB off: nothing is fetched.
        let f = CannedFetch::new();
        let o = run(
            "xoff",
            &with_address(),
            &settings(true, false),
            &r,
            &f,
            None,
            &CancellationToken::new(),
        )
        .await;
        assert!(f.asked().is_empty());
        assert_eq!(
            step(&o.rec, STEP_EXPOSURE).message.as_deref(),
            Some("switched off in the daemon's config (external.internetdb = false)")
        );
    }

    #[tokio::test]
    async fn exposure_over_cap_fails() {
        let r = CannedResolver::new();
        let f = CannedFetch::new().reply(
            IDB,
            Ok(crate::external::http::Capped {
                body: b"{".to_vec(),
                cut: true,
            }),
        );
        let o = run(
            "xcap",
            &with_address(),
            &settings(true, true),
            &r,
            &f,
            None,
            &CancellationToken::new(),
        )
        .await;
        let ex = step(&o.rec, STEP_EXPOSURE);
        assert_eq!(ex.state, StepState::Failed);
        assert!(
            ex.message
                .as_deref()
                .unwrap()
                .contains("larger than 64 KiB")
        );
    }

    #[tokio::test]
    async fn audit_failure_stops_the_run() {
        let d = dir("auditfail");
        let audit = AuditLog::new(d.0.join("missing-dir").join("audit.log"));
        let r = good_mail();
        let f = CannedFetch::new();
        let now = || NOW;
        let push = |_: String| {};
        let cancel = CancellationToken::new();
        let mut e = eng();
        e.public_addresses = vec!["1.1.1.1".parse().unwrap()];
        let env = ExternalEnv {
            resolver: &r,
            fetch: &f,
            cve_path: &d.0.join("cve.db"),
            audit: &audit,
            now: &now,
            progress: &push,
            cancel: &cancel,
        };
        let rec = run_external(&e, &settings(true, true), &env, None).await;
        assert_eq!(rec.state, "failed");
        let msg = Some("the audit log could not be written".to_string());
        assert_eq!(
            steps(&rec),
            [
                (STEP_EMAIL.into(), StepState::Failed, msg.clone()),
                (STEP_CT.into(), StepState::Skipped, msg.clone()),
                (STEP_EXPOSURE.into(), StepState::Skipped, msg),
            ]
        );
        assert!(f.asked().is_empty());
        // Only the first check's lookups were sent before the stop.
        assert!(!r.asked().iter().any(|n| n.starts_with("_dmarc")));
    }
}
