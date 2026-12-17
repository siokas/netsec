//! `verify.*`: safe re-probes that confirm a CVE suspected by `cve.match`. A plain `GET /` or
//! a banner read: no payload, no login. Each probe is audit-logged before it is sent.

use super::{AssessFinding, Check, CheckCtx, device_ip, split_product_version};
use crate::audit::AuditEntry;
use crate::cvedb::r#match::Confidence;
use crate::cvedb::r#match::{CveMatch, match_cves, normalize};
use futures::future::BoxFuture;
use netsec_proto::v1::{DeviceDetail, PortDetail, Severity};
use std::net::IpAddr;

pub struct VerifyHttpUnauth;
pub struct VerifyBanner;

/// Raw-print and LPD ports: nothing is sent to them, not even a banner read.
const CONNECT_ONLY: [u16; 9] = [9100, 9101, 9102, 9103, 9104, 9105, 9106, 9107, 515];

fn target(ctx: &CheckCtx<'_>) -> Option<(IpAddr, String, Vec<CveMatch>)> {
    let ip = device_ip(ctx.dev)?;
    let (product, version) = ctx
        .port
        .version
        .as_deref()
        .and_then(split_product_version)?;
    let (vendor, prod) = normalize(&product)?;
    let m = match_cves(ctx.store, &vendor, &prod, &version).ok()?;
    (!m.is_empty()).then_some((ip, version, m))
}

fn entry(ctx: &CheckCtx<'_>, check: &dyn Check, sent: &str) -> AuditEntry {
    AuditEntry {
        ts_ms: ctx.now_ms,
        engagement_id: ctx.engagement_id.into(),
        target: ctx.dev.summary.ip.clone(),
        check_id: check.id().into(),
        intrusive: check.intrusive(),
        sent: sent.into(),
    }
}

/// `ver` appears in `hay` not glued to another digit or `.digit`.
fn contains_version(hay: &str, ver: &str) -> bool {
    hay.match_indices(ver).any(|(i, _)| {
        let before = hay[..i].chars().next_back();
        let after = hay[i + ver.len()..].chars();
        let rest: Vec<char> = after.take(2).collect();
        let tail_ok = match rest.as_slice() {
            [] => true,
            [c] => !c.is_ascii_digit() && *c != '.',
            [c, d] => !c.is_ascii_digit() && !(*c == '.' && d.is_ascii_digit()),
            _ => true,
        };
        tail_ok && !before.is_some_and(|c| c.is_ascii_digit() || c == '.')
    })
}

/// One confirmed finding per CVE. `base` carries the device and port; severity comes from the CVE.
fn confirmed(base: &AssessFinding, id: &str, ms: Vec<CveMatch>, how: &str) -> Vec<AssessFinding> {
    ms.into_iter()
        .map(|m| AssessFinding {
            check_id: id.into(),
            severity: m.severity,
            evidence: how.into(),
            cve_id: Some(m.cve_id),
            cvss: m.cvss,
            kev: m.kev,
            epss: m.epss,
            epss_percentile: m.epss_percentile,
            confidence: Confidence::Confirmed,
            sources: vec![id.to_string()],
            ..base.clone()
        })
        .collect()
}

/// (status, `Server` header) of a raw HTTP reply.
fn parse_reply(raw: &[u8]) -> Option<(u16, String)> {
    let text = String::from_utf8_lossy(raw);
    let head = text.split("\r\n\r\n").next()?;
    let mut lines = head.split("\r\n");
    let status = lines
        .next()?
        .strip_prefix("HTTP/")?
        .split(' ')
        .nth(1)?
        .parse()
        .ok()?;
    let server = lines
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("server")
                .then(|| v.trim().to_string())
        })
        .unwrap_or_default();
    Some((status, server))
}

impl Check for VerifyHttpUnauth {
    fn id(&self) -> &'static str {
        "verify.http.unauth"
    }
    fn severity_hint(&self) -> Severity {
        Severity::Medium
    }
    fn intrusive(&self) -> bool {
        true
    }
    fn sends(&self) -> &'static str {
        "one plain HTTP GET / (no body, no credentials)"
    }
    fn applies(&self, _: &DeviceDetail, port: &PortDetail) -> bool {
        port.http.is_some()
            && port
                .version
                .as_deref()
                .and_then(split_product_version)
                .is_some()
    }
    fn run<'a>(&'a self, ctx: &'a CheckCtx<'a>) -> BoxFuture<'a, Vec<AssessFinding>> {
        // The store is not Sync: resolve everything that needs it before the future is built.
        let Some((ip, version, ms)) = target(ctx) else {
            return Box::pin(async { vec![] });
        };
        let (audit, entry) = (
            ctx.audit.clone(),
            entry(ctx, self, "plain HTTP GET / (no body, no credentials)"),
        );
        let (conn, port) = (ctx.connector, ctx.port.port);
        let base = AssessFinding::new(ctx, self.id(), Severity::Info);
        Box::pin(async move {
            // Audit first: if it cannot be recorded, nothing is sent.
            if audit.append(&entry).is_err() {
                return vec![];
            }
            let raw = conn.get(ip, port, "/").await;
            match parse_reply(&raw) {
                Some((status, server))
                    if !matches!(status, 401 | 403 | 407)
                        && contains_version(&server, &version) =>
                {
                    confirmed(
                        &base,
                        self.id(),
                        ms,
                        &format!(
                            "GET / answered {status} without credentials and the Server header reports version {version}."
                        ),
                    )
                }
                _ => vec![],
            }
        })
    }
}

impl Check for VerifyBanner {
    fn id(&self) -> &'static str {
        "verify.banner"
    }
    fn severity_hint(&self) -> Severity {
        Severity::Medium
    }
    fn intrusive(&self) -> bool {
        true
    }
    fn sends(&self) -> &'static str {
        "nothing after connecting; reads the server's greeting banner"
    }
    fn applies(&self, _: &DeviceDetail, port: &PortDetail) -> bool {
        port.http.is_none()
            && !CONNECT_ONLY.contains(&port.port)
            && port
                .version
                .as_deref()
                .and_then(split_product_version)
                .is_some()
    }
    fn run<'a>(&'a self, ctx: &'a CheckCtx<'a>) -> BoxFuture<'a, Vec<AssessFinding>> {
        let Some((ip, version, ms)) = target(ctx) else {
            return Box::pin(async { vec![] });
        };
        let (audit, entry) = (
            ctx.audit.clone(),
            entry(
                ctx,
                self,
                "connected and read the greeting banner; sent nothing",
            ),
        );
        let (conn, port) = (ctx.connector, ctx.port.port);
        let base = AssessFinding::new(ctx, self.id(), Severity::Info);
        Box::pin(async move {
            if audit.append(&entry).is_err() {
                return vec![];
            }
            let raw = conn.banner(ip, port).await;
            if contains_version(&String::from_utf8_lossy(&raw), &version) {
                confirmed(
                    &base,
                    self.id(),
                    ms,
                    &format!("The live banner reports version {version}."),
                )
            } else {
                vec![]
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{AuditLog, read_all};
    use crate::checks::testutil::*;
    use crate::cvedb::r#match::Confidence;

    fn store() -> crate::cvedb::CveStore {
        let mut s = crate::cvedb::CveStore::open_in_memory().unwrap();
        s.upsert(
            &[crate::cvedb::CveRow {
                id: "CVE-2021-41773".into(),
                published_ms: 1,
                modified_ms: 1,
                cvss: Some(7.5),
                severity: Severity::High,
                summary: "x".into(),
                kev: true,
                kev_added_ms: None,
                epss: None,
                epss_percentile: None,
            }],
            &[crate::cvedb::CpeRange {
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

    async fn run(
        c: &dyn Check,
        p: PortDetail,
        conn: &FakeConnector,
        tag: &str,
    ) -> (Vec<AssessFinding>, Vec<crate::audit::AuditEntry>) {
        let store = store();
        let d = dev(vec![p.clone()]);
        let path =
            std::env::temp_dir().join(format!("netsec-ver-{}-{tag}.log", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let audit = AuditLog::new(path.clone());
        let ctx = CheckCtx {
            dev: &d,
            port: &p,
            store: &store,
            connector: conn,
            now_ms: 9,
            audit: &audit,
            engagement_id: "e1",
        };
        let f = c.run(&ctx).await;
        let a = read_all(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        (f, a)
    }

    fn http_port() -> PortDetail {
        let mut p = port(80, "http");
        p.version = Some("Apache httpd 2.4.49".into());
        p.http = Some(netsec_proto::v1::PortHttp {
            status: 200,
            server: Some("Apache/2.4.49 (Unix)".into()),
            title: None,
            auth_scheme: None,
            location: None,
            password_form: false,
        });
        p
    }

    #[tokio::test]
    async fn verify_does_not_emit_finding() {
        let conn = FakeConnector {
            get_reply: b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.49 (Unix)\r\n\r\nhi".to_vec(),
            ..Default::default()
        };
        let c = VerifyHttpUnauth;
        assert!(c.intrusive());
        assert!(c.applies(&dev(vec![]), &http_port()));
        let (f, audit) = run(&c, http_port(), &conn, "a").await;
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].cve_id.as_deref(), Some("CVE-2021-41773"));
        assert_eq!(f[0].confidence, Confidence::Confirmed);
        assert_eq!(f[0].sources, vec!["verify.http.unauth".to_string()]);
        assert!(f[0].title.is_empty());
        assert_eq!(*conn.calls.lock().unwrap(), vec!["get 80 /".to_string()]);
        assert_eq!(audit.len(), 1);
        assert!(audit[0].intrusive);
        assert_eq!(audit[0].check_id, "verify.http.unauth");
    }

    #[tokio::test]
    async fn http_verify_needs_matching_server_and_no_auth_wall() {
        let other = FakeConnector {
            get_reply: b"HTTP/1.1 200 OK\r\nServer: nginx/1.25.0\r\n\r\n".to_vec(),
            ..Default::default()
        };
        assert!(
            run(&VerifyHttpUnauth, http_port(), &other, "b")
                .await
                .0
                .is_empty()
        );
        let walled = FakeConnector {
            get_reply: b"HTTP/1.1 401 Unauthorized\r\nServer: Apache/2.4.49\r\n\r\n".to_vec(),
            ..Default::default()
        };
        assert!(
            run(&VerifyHttpUnauth, http_port(), &walled, "c")
                .await
                .0
                .is_empty()
        );
        let empty = FakeConnector::default();
        assert!(
            run(&VerifyHttpUnauth, http_port(), &empty, "d")
                .await
                .0
                .is_empty()
        );
    }

    #[tokio::test]
    async fn verify_banner_confirms() {
        let mut p = port(8081, "unknown");
        p.version = Some("Apache httpd 2.4.49".into());
        let conn = FakeConnector {
            banner_reply: b"Apache httpd 2.4.49 ready\r\n".to_vec(),
            ..Default::default()
        };
        let c = VerifyBanner;
        assert!(c.intrusive() && c.applies(&dev(vec![]), &p));
        assert!(!c.applies(&dev(vec![]), &http_port()));
        let (f, audit) = run(&c, p.clone(), &conn, "e").await;
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].confidence, Confidence::Confirmed);
        assert_eq!(f[0].sources, vec!["verify.banner".to_string()]);
        assert_eq!(audit.len(), 1);
        let none = FakeConnector {
            banner_reply: b"SSH-2.0-Other\r\n".to_vec(),
            ..Default::default()
        };
        assert!(run(&c, p, &none, "f").await.0.is_empty());
    }
}
