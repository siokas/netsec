//! `cve.match`: passive version -> CVE lookup in the local store. Sends nothing.

use super::{AssessFinding, Check, CheckCtx, split_product_version};
use crate::cvedb::r#match::{Confidence, match_cves};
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
        port.version
            .as_deref()
            .and_then(split_product_version)
            .is_some()
    }
    fn run<'a>(&'a self, ctx: &'a CheckCtx<'a>) -> BoxFuture<'a, Vec<AssessFinding>> {
        // CveStore (SQLite) is not Sync, so the lookup runs here, before the future is built.
        let out = (|| {
            let Some((product, version)) =
                ctx.port.version.as_deref().and_then(split_product_version)
            else {
                return vec![];
            };
            // A store error yields no findings; the caller's own CVE-store status reports it.
            let Ok(matches) = match_cves(ctx.store, &product, &version) else {
                return vec![];
            };
            matches
                .into_iter()
                .map(|m| {
                    let mut f = AssessFinding::new(ctx, self.id(), m.severity);
                    f.title = format!("{product} {version} is affected by {}", m.cve_id);
                    f.evidence = format!(
                        "Detected version {product} {version} on port {} falls in the affected range of {} in the local CVE store (version match only, not confirmed).",
                        ctx.port.port, m.cve_id
                    );
                    f.remediation = format!("Update {product} to a fixed release, or confirm the vendor backported the fix.");
                    f.cve_id = Some(m.cve_id);
                    f.cvss = m.cvss;
                    f.kev = m.kev;
                    f.epss = m.epss;
                    f.epss_percentile = m.epss_percentile;
                    f.confidence = Confidence::Potential;
                    f
                })
                .collect()
        })();
        Box::pin(async move { out })
    }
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
}
