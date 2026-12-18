//! `cred.exposure`: passive detection of default-credential exposure. Reads only the
//! already-collected device/port data. It opens no connection, attempts no login and holds
//! no credential values.

use super::{AssessFinding, Check, CheckCtx};
use crate::audit::AuditEntry;
use crate::cvedb::r#match::Confidence;
use futures::future::BoxFuture;
use netsec_proto::v1::{DeviceDetail, PortDetail, Severity};

pub struct CredExposure;

/// Products known to ship with default credentials (matched case-insensitively against the
/// detected version, HTTP `Server` header and page title). Deliberately small; no credential
/// values are stored or used.
const DEFAULT_SHIPPING: &[&str] = &[
    "mikrotik",
    "hikvision",
    "dahua",
    "tp-link",
    "d-link",
    "grafana",
    "tomcat",
];

fn listed_product(port: &PortDetail) -> Option<&'static str> {
    let mut hay = port.version.clone().unwrap_or_default();
    if let Some(h) = &port.http {
        hay.push(' ');
        hay.push_str(h.server.as_deref().unwrap_or(""));
        hay.push(' ');
        hay.push_str(h.title.as_deref().unwrap_or(""));
    }
    let hay = hay.to_ascii_lowercase();
    DEFAULT_SHIPPING.iter().copied().find(|n| hay.contains(n))
}

fn login_surface(port: &PortDetail) -> bool {
    port.http
        .as_ref()
        .is_some_and(|h| h.auth_scheme.is_some() || h.password_form)
}

fn open_service(port: &PortDetail) -> bool {
    port.redis.as_deref() == Some("open")
}

impl Check for CredExposure {
    fn id(&self) -> &'static str {
        "cred.exposure"
    }
    fn severity_hint(&self) -> Severity {
        Severity::Medium
    }
    fn intrusive(&self) -> bool {
        false
    }
    fn sends(&self) -> &'static str {
        "nothing (passive: inspects already-collected port data only)"
    }
    fn applies(&self, _: &DeviceDetail, port: &PortDetail) -> bool {
        (listed_product(port).is_some() && login_surface(port)) || open_service(port)
    }
    fn run<'a>(&'a self, ctx: &'a CheckCtx<'a>) -> BoxFuture<'a, Vec<AssessFinding>> {
        // Purely synchronous: nothing to await, and no connector is reachable from here.
        let out = (|| {
            if !self.applies(ctx.dev, ctx.port) {
                return vec![];
            }
            let (sent, sev, title, evidence) = if open_service(ctx.port) {
                (
                    "inspected Redis auth state from stored scan data",
                    Severity::High,
                    "Redis accepts commands without authentication: verify default credentials manually".to_string(),
                    "The earlier scan found Redis answering without requiring authentication.".to_string(),
                )
            } else {
                let product = listed_product(ctx.port).unwrap_or("this product");
                (
                    "inspected HTTP auth surface from stored scan data",
                    self.severity_hint(),
                    "Login surface on a product known to ship default credentials: verify default credentials manually".to_string(),
                    format!(
                        "Port {} presents an HTTP login surface and the detected product matches '{product}', which is known to ship with default credentials. No login was attempted.",
                        ctx.port.port
                    ),
                )
            };
            // Passive: nothing is sent. The entry records what was inspected, no credentials.
            let _ = ctx.audit.append(&AuditEntry {
                ts_ms: ctx.now_ms,
                engagement_id: ctx.engagement_id.into(),
                target: ctx.dev.summary.ip.clone(),
                check_id: self.id().into(),
                intrusive: false,
                sent: sent.into(),
            });
            let mut f = AssessFinding::new(ctx, self.id(), sev);
            f.title = title;
            f.evidence = evidence;
            f.remediation = "Please verify default credentials manually and change them if they are still set; restrict the service to trusted networks.".into();
            f.confidence = Confidence::Potential;
            vec![f]
        })();
        Box::pin(async move { out })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{AuditLog, read_all};
    use crate::checks::testutil::*;
    use crate::cvedb::CveStore;
    use netsec_proto::v1::PortHttp;

    fn http(auth: Option<&str>, form: bool) -> PortHttp {
        PortHttp {
            status: 401,
            server: Some("Grafana".into()),
            title: Some("Grafana".into()),
            auth_scheme: auth.map(Into::into),
            location: None,
            password_form: form,
        }
    }

    async fn run_one(p: PortDetail) -> (Vec<AssessFinding>, Vec<crate::audit::AuditEntry>, bool) {
        let store = CveStore::open_in_memory().unwrap();
        let d = dev(vec![p.clone()]);
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "netsec-cred-{}-{}-{n}.log",
            std::process::id(),
            p.port
        ));
        let _ = std::fs::remove_file(&path);
        let audit = AuditLog::new(path.clone());
        // Any connector call panics; the check must never reach it.
        let conn = FakeConnector {
            forbid: true,
            ..Default::default()
        };
        let ctx = CheckCtx {
            dev: &d,
            port: &p,
            store: &store,
            connector: &conn,
            now_ms: 5,
            audit: &audit,
            engagement_id: "e1",
            cancel: Default::default(),
        };
        let c = CredExposure;
        let applies = c.applies(&d, &p);
        let f = c.run(&ctx).await;
        assert!(conn.calls.lock().unwrap().is_empty());
        let a = read_all(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        (f, a, applies)
    }

    #[tokio::test]
    async fn cred_exposure_detects_no_login() {
        let mut p = port(3000, "http");
        p.version = Some("Grafana 9.1.0".into());
        p.http = Some(http(Some("Basic"), false));
        let (f, audit, applies) = run_one(p).await;
        assert!(applies);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].check_id, "cred.exposure");
        assert!(f[0].title.contains("verify default credentials manually"));
        assert!(
            f[0].remediation
                .contains("verify default credentials manually")
        );
        assert!(!CredExposure.intrusive());
        assert!(f[0].cve_id.is_none());
        assert_eq!(audit.len(), 1);
        assert!(!audit[0].intrusive);
        assert!(audit[0].sent.contains("inspected HTTP auth surface"));
        // No credential value in the finding or the audit line.
        let all = format!("{:?}{:?}", f, audit).to_lowercase();
        for tok in ["admin", "root", "12345", "passw0rd", "secret"] {
            assert!(!all.contains(tok), "leaked {tok}");
        }
    }

    #[tokio::test]
    async fn password_form_counts_as_login_surface() {
        let mut p = port(8080, "http");
        p.http = Some(http(None, true));
        p.http.as_mut().unwrap().server = Some("MikroTik httpproxy".into());
        let (f, _, _) = run_one(p).await;
        assert_eq!(f.len(), 1);
    }

    #[tokio::test]
    async fn open_redis_is_flagged() {
        let mut p = port(6379, "redis");
        p.redis = Some("open".into());
        let (f, audit, _) = run_one(p).await;
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::High);
        assert!(audit[0].sent.contains("inspected Redis"));
    }

    #[tokio::test]
    async fn no_login_surface_or_unlisted_product_is_silent() {
        // Listed product, no login surface.
        let mut a = port(3000, "http");
        a.version = Some("Grafana 9.1.0".into());
        a.http = Some(http(None, false));
        assert!(run_one(a).await.0.is_empty());
        // Login surface, product not on the list.
        let mut b = port(3001, "http");
        b.version = Some("nginx 1.25.0".into());
        let mut h = http(Some("Basic"), false);
        h.server = Some("nginx".into());
        h.title = Some("Welcome".into());
        b.http = Some(h);
        let (f, audit, applies) = run_one(b).await;
        assert!(f.is_empty() && audit.is_empty() && !applies);
        // Redis requiring auth.
        let mut r = port(6380, "redis");
        r.redis = Some("required".into());
        assert!(run_one(r).await.0.is_empty());
    }
}
