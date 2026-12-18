//! `nuclei.http`: requests the fixed paths of the bundled templates on a web port and reports
//! the templates whose matchers hold. Plain `GET` only: no body, no credentials, no payload.
//! Each request is audit-logged before it is sent. Nothing from a reply is kept.

use std::collections::BTreeMap;
use std::sync::Arc;

use futures::future::BoxFuture;
use netsec_proto::v1::{DeviceDetail, PortDetail, Severity};
use netsec_scan::probe::CONNECT_ONLY_PORTS;

use super::{Compiled, bundled, parse_reply};
use crate::audit::AuditEntry;
use crate::checks::{AssessFinding, Check, CheckCtx, device_ip};
use crate::cvedb::r#match::Confidence;

pub const CHECK_ID: &str = "nuclei.http";
/// Default for `assess.nuclei_max_requests_per_port`.
pub const DEFAULT_MAX_REQUESTS: usize = 200;
const SENDS: &str = "plain HTTP GET requests to fixed paths from the bundled Nuclei templates (no body, no credentials)";
const GENERIC_REMEDIATION: &str =
    "Remove this resource or restrict access to it, then run the assessment again.";

pub struct NucleiHttp {
    /// `None`: the bundled templates, compiled when a run first needs them.
    fixed: Option<Arc<Compiled>>,
    max_requests: usize,
}

impl NucleiHttp {
    pub fn bundled(max_requests: usize) -> Self {
        Self {
            fixed: None,
            max_requests,
        }
    }

    pub fn with(compiled: Arc<Compiled>, max_requests: usize) -> Self {
        Self {
            fixed: Some(compiled),
            max_requests,
        }
    }
}

/// The paths to request, each with the templates that use it: `/` first (one request serves
/// every template that looks at the front page), then the most severe, then the paths most
/// templates share. Returns the plan cut at `max` and the number of paths left out.
fn plan(c: &Compiled, max: usize) -> (Vec<(String, Vec<usize>)>, usize) {
    let mut by_path: BTreeMap<&str, (Severity, Vec<usize>)> = BTreeMap::new();
    for (i, t) in c.templates.iter().enumerate() {
        for p in &t.paths {
            let e = by_path.entry(p).or_insert((t.severity, Vec::new()));
            e.0 = e.0.max(t.severity);
            if !e.1.contains(&i) {
                e.1.push(i);
            }
        }
    }
    let mut v: Vec<_> = by_path.into_iter().collect();
    // Stable: what is equal on all three stays in alphabetical order.
    v.sort_by(|a, b| {
        (b.0 == "/")
            .cmp(&(a.0 == "/"))
            .then(b.1.0.cmp(&a.1.0))
            .then(b.1.1.len().cmp(&a.1.1.len()))
    });
    let left_out = v.len().saturating_sub(max);
    v.truncate(max);
    (
        v.into_iter()
            .map(|(p, (_, ts))| (p.to_string(), ts))
            .collect(),
        left_out,
    )
}

impl Check for NucleiHttp {
    fn id(&self) -> &'static str {
        CHECK_ID
    }
    fn severity_hint(&self) -> Severity {
        Severity::Medium
    }
    fn intrusive(&self) -> bool {
        true
    }
    fn sends(&self) -> &'static str {
        SENDS
    }
    fn applies(&self, _: &DeviceDetail, port: &PortDetail) -> bool {
        port.http.is_some() && !CONNECT_ONLY_PORTS.contains(&port.port)
    }
    fn run<'a>(&'a self, ctx: &'a CheckCtx<'a>) -> BoxFuture<'a, Vec<AssessFinding>> {
        let Some(ip) = device_ip(ctx.dev).filter(|_| self.applies(ctx.dev, ctx.port)) else {
            return Box::pin(async { vec![] });
        };
        let compiled = self.fixed.clone().unwrap_or_else(bundled);
        let (paths, left_out) = plan(&compiled, self.max_requests);
        if left_out > 0 {
            tracing::warn!(
                left_out,
                requested = paths.len(),
                "nuclei.http: more template paths than assess.nuclei_max_requests_per_port; the least severe are not requested"
            );
        }
        let base = AssessFinding::new(ctx, CHECK_ID, Severity::Info);
        let (audit, conn, cancel) = (ctx.audit.clone(), ctx.connector, ctx.cancel.clone());
        let (port, tls) = (ctx.port.port, ctx.port.tls.is_some());
        let entry = AuditEntry {
            ts_ms: ctx.now_ms,
            engagement_id: ctx.engagement_id.into(),
            target: ctx.dev.summary.ip.clone(),
            check_id: CHECK_ID.into(),
            intrusive: true,
            sent: String::new(),
        };
        Box::pin(async move {
            let mut done = vec![false; compiled.templates.len()];
            let mut out = Vec::new();
            for (path, users) in &paths {
                if cancel.is_cancelled() {
                    break;
                }
                // Every template that uses this path has already matched on another one.
                if users.iter().all(|&i| done[i]) {
                    continue;
                }
                let how = if tls { "over TLS" } else { "plain HTTP" };
                let e = AuditEntry {
                    sent: format!("GET {path} on port {port}, {how} (no body, no credentials)"),
                    ..entry.clone()
                };
                // Audit first: if it cannot be recorded, nothing more is sent.
                if audit.append(&e).is_err() {
                    break;
                }
                let raw = if tls {
                    conn.get_tls(ip, port, path).await
                } else {
                    conn.get(ip, port, path).await
                };
                let Some(reply) = parse_reply(&raw) else {
                    continue;
                };
                for &i in users {
                    if done[i] || !compiled.matches(i, &reply) {
                        continue;
                    }
                    done[i] = true;
                    let t = &compiled.templates[i];
                    out.push(AssessFinding {
                        check_id: format!("{CHECK_ID}/{}", t.id),
                        severity: t.severity,
                        title: t.name.clone(),
                        // Never any part of the reply: it may hold secrets.
                        evidence: format!(
                            "Nuclei template {} matched: GET {path} answered {}.",
                            t.id, reply.status
                        ),
                        remediation: if t.remediation.is_empty() {
                            GENERIC_REMEDIATION.into()
                        } else {
                            t.remediation.clone()
                        },
                        confidence: Confidence::Likely,
                        sources: vec!["nuclei".into()],
                        ..base.clone()
                    });
                }
            }
            out
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::AuditLog;
    use crate::checks::testutil::{FakeConnector, dev, port};
    use crate::cvedb::CveStore;
    use crate::nuclei::tests::{tpl, word};
    use tokio_util::sync::CancellationToken;

    fn web(p: u16, tls: bool) -> PortDetail {
        let mut d = serde_json::to_value(port(p, "http")).unwrap();
        d["http"] = serde_json::json!({"status": 200});
        if tls {
            d["tls"] = serde_json::json!({
                "version": "TLSv1_3", "cipher": "c", "subject": "CN=x", "sans": [],
                "issuer": "CN=x", "not_before_ms": 0, "not_after_ms": 1, "self_signed": true,
                "key": "RSA", "sha256": "00"
            });
        }
        serde_json::from_value(d).unwrap_or_else(|e| panic!("fixture: {e}"))
    }

    fn reply(body: &str) -> Vec<u8> {
        format!("HTTP/1.1 200 OK\r\nServer: x\r\n\r\n{body}").into_bytes()
    }

    struct Env {
        path: std::path::PathBuf,
        audit: AuditLog,
        store: CveStore,
    }

    impl Env {
        fn new(tag: &str) -> Self {
            let path = std::env::temp_dir()
                .join(format!("netsec-nuclei-{}-{tag}.log", std::process::id()));
            let _ = std::fs::remove_file(&path);
            Self {
                audit: AuditLog::new(path.clone()),
                path,
                store: CveStore::open_in_memory().unwrap(),
            }
        }
        fn audit_lines(&self) -> Vec<AuditEntry> {
            crate::audit::read_all(&self.path).unwrap_or_default()
        }
    }

    impl Drop for Env {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    async fn go(
        env: &Env,
        check: &NucleiHttp,
        p: &PortDetail,
        conn: &FakeConnector,
        cancel: CancellationToken,
    ) -> Vec<AssessFinding> {
        let d = dev(vec![p.clone()]);
        let ctx = CheckCtx {
            dev: &d,
            port: p,
            store: &env.store,
            connector: conn,
            now_ms: 7,
            audit: &env.audit,
            engagement_id: "e1",
            cancel,
        };
        check.run(&ctx).await
    }

    fn check(ts: Vec<crate::nuclei::Template>, max: usize) -> NucleiHttp {
        NucleiHttp::with(Arc::new(Compiled::new(ts)), max)
    }

    #[tokio::test]
    async fn shared_path_is_requested_once_and_both_templates_match() {
        let env = Env::new("shared");
        let c = check(
            vec![
                tpl("a", Severity::Low, &["/"], vec![word(&["alpha"])]),
                tpl("b", Severity::High, &["/"], vec![word(&["beta"])]),
                tpl("c", Severity::High, &["/"], vec![word(&["gamma"])]),
            ],
            10,
        );
        let conn = FakeConnector {
            get_reply: reply("alpha beta SECRET123"),
            ..Default::default()
        };
        let f = go(&env, &c, &web(80, false), &conn, CancellationToken::new()).await;
        assert_eq!(*conn.calls.lock().unwrap(), ["get 80 /"]);
        let ids: Vec<_> = f.iter().map(|f| f.check_id.as_str()).collect();
        assert_eq!(ids, ["nuclei.http/a", "nuclei.http/b"]);
        let b = &f[1];
        assert_eq!(b.severity, Severity::High);
        assert_eq!(b.title, "b name");
        assert_eq!(b.evidence, "Nuclei template b matched: GET / answered 200.");
        assert_eq!(b.remediation, GENERIC_REMEDIATION);
        assert_eq!(b.confidence, Confidence::Likely);
        assert_eq!(b.sources, ["nuclei"]);
        assert_eq!((b.port, b.cve_id.as_deref()), (Some(80), None));
        // Nothing from the reply is kept, in the finding or in the audit log.
        let all = format!("{f:?}{:?}", env.audit_lines());
        assert!(!all.contains("SECRET123") && !all.contains("alpha beta"));
    }

    #[tokio::test]
    async fn template_remediation_is_used_when_present() {
        let env = Env::new("remediation");
        let mut t = tpl("a", Severity::Low, &["/"], vec![word(&["alpha"])]);
        t.remediation = "Do the thing.".into();
        let conn = FakeConnector {
            get_reply: reply("alpha"),
            ..Default::default()
        };
        let f = go(
            &env,
            &check(vec![t], 10),
            &web(80, false),
            &conn,
            Default::default(),
        )
        .await;
        assert_eq!(f[0].remediation, "Do the thing.");
    }

    #[tokio::test]
    async fn cap_keeps_the_most_severe_paths() {
        let env = Env::new("cap");
        let c = check(
            vec![
                tpl("info", Severity::Info, &["/a"], vec![word(&["x"])]),
                tpl("high", Severity::High, &["/z"], vec![word(&["x"])]),
                tpl("low", Severity::Low, &["/b"], vec![word(&["x"])]),
            ],
            2,
        );
        let conn = FakeConnector::default();
        go(&env, &c, &web(8080, false), &conn, Default::default()).await;
        assert_eq!(*conn.calls.lock().unwrap(), ["get 8080 /z", "get 8080 /b"]);
    }

    #[tokio::test]
    async fn front_page_and_shared_paths_come_first_within_the_cap() {
        let env = Env::new("order");
        let c = check(
            vec![
                tpl("p1", Severity::Info, &["/"], vec![word(&["x"])]),
                tpl("h1", Severity::High, &["/a"], vec![word(&["x"])]),
                tpl("h2", Severity::High, &["/b"], vec![word(&["x"])]),
                tpl("h3", Severity::High, &["/b"], vec![word(&["y"])]),
            ],
            2,
        );
        let conn = FakeConnector::default();
        go(&env, &c, &web(80, false), &conn, Default::default()).await;
        assert_eq!(*conn.calls.lock().unwrap(), ["get 80 /", "get 80 /b"]);
    }

    #[tokio::test]
    async fn second_path_is_skipped_once_the_template_matched() {
        let env = Env::new("first-match");
        let c = check(
            vec![tpl("a", Severity::Low, &["/a", "/b"], vec![word(&["x"])])],
            10,
        );
        let conn = FakeConnector {
            get_reply: reply("x"),
            ..Default::default()
        };
        let f = go(&env, &c, &web(80, false), &conn, Default::default()).await;
        assert_eq!(*conn.calls.lock().unwrap(), ["get 80 /a"]);
        assert_eq!(f.len(), 1);
    }

    #[tokio::test]
    async fn per_path_replies_decide_the_match() {
        let env = Env::new("per-path");
        let c = check(
            vec![
                tpl(
                    "git",
                    Severity::Medium,
                    &["/.git/config"],
                    vec![word(&["[core]"])],
                ),
                tpl(
                    "env",
                    Severity::High,
                    &["/.env"],
                    vec![word(&["DB_PASSWORD"])],
                ),
            ],
            10,
        );
        let conn = FakeConnector {
            get_reply: reply("<html>login</html>"),
            replies: [("/.git/config".to_string(), reply("[core]\nbare = false"))].into(),
            ..Default::default()
        };
        let f = go(&env, &c, &web(80, false), &conn, Default::default()).await;
        assert_eq!(conn.calls.lock().unwrap().len(), 2);
        assert_eq!(f.len(), 1);
        assert_eq!(
            f[0].evidence,
            "Nuclei template git matched: GET /.git/config answered 200."
        );
    }

    #[tokio::test]
    async fn https_port_is_requested_over_tls() {
        let env = Env::new("tls");
        let c = check(
            vec![tpl("a", Severity::Low, &["/"], vec![word(&["x"])])],
            10,
        );
        let conn = FakeConnector {
            get_reply: reply("x"),
            ..Default::default()
        };
        let f = go(&env, &c, &web(8443, true), &conn, Default::default()).await;
        assert_eq!(*conn.calls.lock().unwrap(), ["get_tls 8443 /"]);
        assert_eq!(f.len(), 1);
        assert!(env.audit_lines()[0].sent.contains("over TLS"));
    }

    #[tokio::test]
    async fn every_request_is_audited() {
        let env = Env::new("audit");
        let c = check(
            vec![
                tpl("a", Severity::Low, &["/a"], vec![word(&["x"])]),
                tpl("b", Severity::Low, &["/b"], vec![word(&["x"])]),
            ],
            10,
        );
        let conn = FakeConnector::default();
        go(&env, &c, &web(80, false), &conn, Default::default()).await;
        let lines = env.audit_lines();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].check_id, "nuclei.http");
        assert_eq!(lines[0].engagement_id, "e1");
        assert_eq!(lines[0].target, "10.0.0.5");
        assert!(lines[0].intrusive);
        assert_eq!(
            lines[0].sent,
            "GET /a on port 80, plain HTTP (no body, no credentials)"
        );
        assert!(lines[1].sent.starts_with("GET /b "));
    }

    #[tokio::test]
    async fn nothing_is_sent_when_the_audit_log_cannot_be_written() {
        let mut env = Env::new("noaudit");
        env.audit = AuditLog::new("/nonexistent-netsec-dir/audit.log".into());
        let c = check(
            vec![tpl("a", Severity::Low, &["/"], vec![word(&["x"])])],
            10,
        );
        let conn = FakeConnector {
            forbid: true,
            ..Default::default()
        };
        assert!(
            go(&env, &c, &web(80, false), &conn, Default::default())
                .await
                .is_empty()
        );
    }

    #[tokio::test]
    async fn a_cancelled_run_sends_nothing() {
        let env = Env::new("cancel");
        let c = check(
            vec![tpl("a", Severity::Low, &["/"], vec![word(&["x"])])],
            10,
        );
        let conn = FakeConnector {
            forbid: true,
            ..Default::default()
        };
        let token = CancellationToken::new();
        token.cancel();
        assert!(go(&env, &c, &web(80, false), &conn, token).await.is_empty());
        assert!(env.audit_lines().is_empty());
    }

    #[tokio::test]
    async fn unreadable_replies_match_nothing() {
        let env = Env::new("garbage");
        let c = check(
            vec![tpl("a", Severity::Low, &["/"], vec![word(&["x"])])],
            10,
        );
        for raw in [&b""[..], b"x x x", b"\xff\xfe"] {
            let conn = FakeConnector {
                get_reply: raw.to_vec(),
                ..Default::default()
            };
            assert!(
                go(&env, &c, &web(80, false), &conn, Default::default())
                    .await
                    .is_empty()
            );
        }
    }

    #[test]
    fn applies_only_to_web_ports_that_may_be_written_to() {
        let c = check(vec![], 10);
        let d = dev(vec![]);
        assert!(c.applies(&d, &web(80, false)));
        assert!(!c.applies(&d, &port(22, "ssh")));
        assert!(!c.applies(&d, &web(9100, false)));
        assert!(!c.applies(&d, &web(515, false)));
    }

    #[test]
    fn id_and_sends() {
        let c = NucleiHttp::bundled(DEFAULT_MAX_REQUESTS);
        assert_eq!(c.id(), "nuclei.http");
        assert!(c.intrusive());
        assert!(!c.sends().starts_with("nothing"));
    }

    /// The bundled templates through the real connector, against a local server that exposes
    /// `/.htpasswd` and answers every other path with a login page.
    #[tokio::test]
    async fn bundled_templates_find_an_exposed_htpasswd_and_nothing_else() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = l.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut req = Vec::new();
                    let mut buf = [0u8; 1024];
                    while !req.ends_with(b"\r\n\r\n") {
                        match s.read(&mut buf).await {
                            Ok(n) if n > 0 => req.extend_from_slice(&buf[..n]),
                            _ => return,
                        }
                    }
                    let req = String::from_utf8_lossy(&req).into_owned();
                    assert!(req.starts_with("GET /"), "{req}");
                    let headers = req.split_once("\r\n").map_or("", |x| x.1);
                    assert_eq!(
                        headers,
                        "Host: 127.0.0.1\r\nUser-Agent: netsec\r\nConnection: close\r\n\r\n"
                    );
                    let reply = if req.starts_with("GET /.htpasswd ") {
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nadmin:$apr1$SECRET123$abcdefgh\n"
                    } else {
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><head><title>Login</title></head><body><form><input type=password></form></body></html>"
                    };
                    let _ = s.write_all(reply.as_bytes()).await;
                    let _ = s.shutdown().await;
                });
            }
        });
        let env = Env::new("real");
        let mut d = serde_json::to_value(dev(vec![])).unwrap();
        d["summary"]["ip"] = "127.0.0.1".into();
        let d: DeviceDetail = serde_json::from_value(d).unwrap();
        let port = web(p, false);
        let ctx = CheckCtx {
            dev: &d,
            port: &port,
            store: &env.store,
            connector: &crate::checks::ScanConnector,
            now_ms: 7,
            audit: &env.audit,
            engagement_id: "e1",
            cancel: Default::default(),
        };
        let f = NucleiHttp::bundled(2000).run(&ctx).await;
        let ids: Vec<_> = f.iter().map(|f| f.check_id.as_str()).collect();
        assert_eq!(ids, ["nuclei.http/htpasswd-detection"], "{f:#?}");
        assert_eq!(f[0].severity, Severity::High);
        let lines = env.audit_lines();
        assert!(lines.len() > 1000, "{}", lines.len());
        assert!(lines.iter().all(|e| e.sent.starts_with("GET /")));
        assert!(!format!("{f:?}{lines:?}").contains("SECRET123"));
    }
}
