//! `cve.match`: passive version -> CVE lookup in the local store. Sends nothing.

use super::{AssessFinding, Check, CheckCtx};
use crate::cvedb::r#match::{self as match_, Confidence, match_cves};
use crate::recog::recognise::{Evidence, Recognised, recognise};
use futures::future::BoxFuture;
use netsec_proto::v1::{DeviceDetail, PortDetail, Severity};

pub struct CveMatch;

impl Check for CveMatch {
    fn id(&self) -> &'static str {
        "cve.match"
    }
    fn severity_hint(&self) -> Severity {
        Severity::Medium
    }
    fn intrusive(&self) -> bool {
        false
    }
    fn sends(&self) -> &'static str {
        "nothing (passive lookup of the detected version in the local CVE store)"
    }
    fn applies(&self, _: &DeviceDetail, port: &PortDetail) -> bool {
        // Any evidence at all: the check must run (and resolve stale findings) even when
        // nothing is recognised any more; `run` then returns nothing.
        port.version.is_some() || port.banner.is_some() || port.http.is_some()
    }
    fn run<'a>(&'a self, ctx: &'a CheckCtx<'a>) -> BoxFuture<'a, Vec<AssessFinding>> {
        // CveStore (SQLite) is not Sync, so the lookup runs here, before the future is built.
        let mut out: Vec<AssessFinding> = Vec::new();
        for r in recognise(ctx.port) {
            // A store error yields no findings; the caller's own CVE-store status reports it.
            let Ok(matches) = match_cves(ctx.store, &r.vendor, &r.product, &r.version) else {
                continue;
            };
            for m in matches {
                // The same CVE reached through two products is reported once, alias path first.
                if out.iter().any(|f| f.cve_id.as_deref() == Some(&m.cve_id)) {
                    continue;
                }
                out.push(finding(self.id(), ctx, &r, m));
            }
        }
        Box::pin(async move { out })
    }
}

fn finding(
    check_id: &str,
    ctx: &CheckCtx<'_>,
    r: &Recognised,
    m: match_::CveMatch,
) -> AssessFinding {
    cve_finding(
        check_id,
        &ctx.dev.summary.ip,
        &ctx.dev.summary.mac,
        ctx.port,
        r,
        m,
    )
}

/// The finding for one CVE matched to a recognised product, without a check context (imported
/// Nmap ports have none).
pub(crate) fn cve_finding(
    check_id: &str,
    ip: &str,
    mac: &str,
    port: &PortDetail,
    r: &Recognised,
    m: match_::CveMatch,
) -> AssessFinding {
    let mut f = AssessFinding {
        check_id: check_id.into(),
        port: Some(port.port),
        severity: m.severity,
        title: String::new(),
        evidence: String::new(),
        remediation: String::new(),
        device_ip: ip.into(),
        device_mac: mac.into(),
        cve_id: None,
        cvss: None,
        kev: false,
        confidence: Confidence::Potential,
        sources: vec![],
        epss: None,
        epss_percentile: None,
        cves: vec![],
    };
    let (display, version) = (&r.display, &r.version);
    f.title = format!("{display} {version} is affected by {}", m.cve_id);
    f.remediation = crate::remediation::cve_steps(display, version, &m, &port.service, port.port);
    match (&r.fingerprint, r.db) {
        (Some(fingerprint), Some(db)) => {
            let from = match r.evidence {
                Evidence::Server => "the Server header",
                Evidence::Title => "the page title",
                Evidence::Banner | Evidence::Alias => "the banner",
            };
            f.evidence = format!(
                "Recognised as {display} {version} by the Recog fingerprint '{fingerprint}' ({}) from {from} '{}'. Version match only, not confirmed.",
                db.name(),
                r.input
            );
            f.sources = vec!["recog".into()];
        }
        _ => {
            f.evidence = format!(
                "Detected version {display} {version} on port {} falls in the affected range of {} in the local CVE store (version match only, not confirmed).",
                port.port, m.cve_id
            );
        }
    }
    f.cve_id = Some(m.cve_id);
    f.cvss = m.cvss;
    f.kev = m.kev;
    f.epss = m.epss;
    f.epss_percentile = m.epss_percentile;
    f.confidence = Confidence::Potential;
    f
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::AuditLog;
    use crate::checks::testutil::*;
    use crate::cvedb::{CpeRange, CveRow, CveStore};

    pub fn seeded() -> CveStore {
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

    #[tokio::test]
    async fn cve_match_check() {
        let store = seeded();
        let mut p = port(80, "http");
        p.version = Some("Apache httpd 2.4.49".into());
        let d = dev(vec![p.clone()]);
        let audit = AuditLog::new(std::env::temp_dir().join("netsec-unused-audit"));
        let conn = FakeConnector {
            forbid: true,
            ..Default::default()
        };
        let ctx = CheckCtx {
            dev: &d,
            port: &p,
            store: &store,
            connector: &conn,
            now_ms: 0,
            audit: &audit,
            engagement_id: "e1",
            cancel: Default::default(),
        };
        let c = CveMatch;
        assert!(!c.intrusive());
        assert!(!c.sends().is_empty());
        assert!(c.applies(&d, &p));
        let f = c.run(&ctx).await;
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].cve_id.as_deref(), Some("CVE-2021-41773"));
        assert_eq!(f[0].confidence, Confidence::Potential);
        assert!(f[0].kev);
        assert_eq!(f[0].cvss, Some(7.5));
        assert_eq!(f[0].port, Some(80));
        assert_eq!(f[0].device_ip, "10.0.0.5");
        assert_eq!(f[0].check_id, "cve.match");
    }

    fn ctx_for<'a>(
        d: &'a netsec_proto::v1::DeviceDetail,
        p: &'a PortDetail,
        store: &'a CveStore,
        conn: &'a FakeConnector,
        audit: &'a AuditLog,
    ) -> CheckCtx<'a> {
        CheckCtx {
            dev: d,
            port: p,
            store,
            connector: conn,
            now_ms: 0,
            audit,
            engagement_id: "e1",
            cancel: Default::default(),
        }
    }

    fn monit_store() -> CveStore {
        let mut s = CveStore::open_in_memory().unwrap();
        s.upsert(
            &[CveRow {
                id: "CVE-2099-0001".into(),
                published_ms: 1,
                modified_ms: 1,
                cvss: Some(5.0),
                severity: Severity::Medium,
                summary: "x".into(),
                kev: false,
                kev_added_ms: None,
                epss: None,
                epss_percentile: None,
            }],
            &[CpeRange {
                cve_id: "CVE-2099-0001".into(),
                vendor: "tildeslash".into(),
                product: "monit".into(),
                version_start: None,
                version_end: Some("5.7".into()),
                start_incl: true,
                end_incl: false,
            }],
        )
        .unwrap();
        s
    }

    #[tokio::test]
    async fn recog_based_finding_has_evidence_text_and_source() {
        let store = monit_store();
        let mut p = port(8080, "http");
        p.http = Some(netsec_proto::v1::PortHttp {
            status: 200,
            server: Some("monit 5.6".into()),
            title: None,
            auth_scheme: None,
            location: None,
            password_form: false,
        });
        let d = dev(vec![p.clone()]);
        let audit = AuditLog::new(std::env::temp_dir().join("netsec-unused-audit"));
        let conn = FakeConnector {
            forbid: true,
            ..Default::default()
        };
        let ctx = ctx_for(&d, &p, &store, &conn, &audit);
        let f = CveMatch.run(&ctx).await;
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].cve_id.as_deref(), Some("CVE-2099-0001"));
        assert_eq!(
            f[0].evidence,
            "Recognised as Tildeslash Monit 5.6 by the Recog fingerprint 'Monit' (http_servers) from the Server header 'monit 5.6'. Version match only, not confirmed."
        );
        assert_eq!(
            f[0].title,
            "Tildeslash Monit 5.6 is affected by CVE-2099-0001"
        );
        assert!(f[0].sources.contains(&"recog".to_string()));
        assert_eq!(f[0].confidence, Confidence::Potential);
    }

    #[tokio::test]
    async fn alias_finding_text_is_unchanged() {
        let store = seeded();
        let mut p = port(80, "http");
        p.version = Some("Apache httpd 2.4.49".into());
        let d = dev(vec![p.clone()]);
        let audit = AuditLog::new(std::env::temp_dir().join("netsec-unused-audit"));
        let conn = FakeConnector {
            forbid: true,
            ..Default::default()
        };
        let f = CveMatch.run(&ctx_for(&d, &p, &store, &conn, &audit)).await;
        assert_eq!(f.len(), 1);
        assert_eq!(
            f[0].title,
            "Apache httpd 2.4.49 is affected by CVE-2021-41773"
        );
        assert_eq!(
            f[0].evidence,
            "Detected version Apache httpd 2.4.49 on port 80 falls in the affected range of CVE-2021-41773 in the local CVE store (version match only, not confirmed)."
        );
        let steps = crate::remediation::steps(&f[0].remediation);
        assert_eq!(steps.len(), 4);
        // The seeded range ends inclusively at 2.4.49, so no fixed version is named.
        assert_eq!(
            steps[1],
            "Upgrade Apache httpd to a release later than 2.4.49; the CVE record lists 2.4.49 as the last affected version."
        );
        assert!(f[0].sources.is_empty());
    }

    #[test]
    fn applies_to_http_port_without_version() {
        let mut p = port(8080, "http");
        p.http = Some(netsec_proto::v1::PortHttp {
            status: 200,
            server: Some("monit 5.6".into()),
            title: None,
            auth_scheme: None,
            location: None,
            password_form: false,
        });
        let d = dev(vec![p.clone()]);
        assert!(p.version.is_none());
        assert!(CveMatch.applies(&d, &p));
        let q = port(8080, "http");
        assert!(!CveMatch.applies(&d, &q));
    }

    #[test]
    fn applies_to_a_version_nothing_recognises() {
        let mut p = port(80, "http");
        p.version = Some("Foo 2.0".into());
        let d = dev(vec![p.clone()]);
        assert!(recognise(&p).is_empty());
        assert!(CveMatch.applies(&d, &p));
        let mut b = port(21, "ftp");
        b.banner = Some("hello".into());
        assert!(CveMatch.applies(&d, &b));
    }
}
