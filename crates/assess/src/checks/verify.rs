//! `verify.*`: safe re-probes that confirm a CVE suspected by `cve.match`. A plain `GET /` or
//! a banner read: no payload, no login. Each probe is audit-logged before it is sent.

use super::{AssessFinding, Check, CheckCtx, device_ip, split_product_version};
use crate::audit::AuditEntry;
use crate::cvedb::r#match::Confidence;
use crate::cvedb::r#match::{CveMatch, match_cves};
use crate::recog::recognise::{Evidence, Recognised, recognise, recognise_live};
use futures::future::BoxFuture;
use netsec_proto::v1::{DeviceDetail, PortDetail, Severity};
use netsec_scan::probe::identify_banner_for_port;

pub struct VerifyHttpUnauth;
pub struct VerifyBanner;

/// Raw-print and LPD ports: nothing is sent to them, not even a banner read.
const CONNECT_ONLY: [u16; 9] = [9100, 9101, 9102, 9103, 9104, 9105, 9106, 9107, 515];

/// Evidence each check may act on. Titles are never used: a page title is too weak a reason to
/// send anything to a device.
const HTTP_KINDS: [Evidence; 2] = [Evidence::Alias, Evidence::Server];
const BANNER_KINDS: [Evidence; 2] = [Evidence::Alias, Evidence::Banner];

/// The port's recognitions of the given kinds that have at least one CVE match.
fn targets(ctx: &CheckCtx<'_>, kinds: &[Evidence]) -> Vec<(Recognised, Vec<CveMatch>)> {
    recognise(ctx.port)
        .into_iter()
        .filter(|r| kinds.contains(&r.evidence))
        .filter_map(|r| {
            let m = match_cves(ctx.store, &r.vendor, &r.product, &r.version).ok()?;
            (!m.is_empty()).then_some((r, m))
        })
        .collect()
}

/// Is `r` confirmed by the live text? The alias path keeps its old rule (the version appears in
/// the reply). A Recog recognition needs the reply to give the same vendor, product and version.
fn is_confirmed(port: &PortDetail, r: &Recognised, live: &str) -> bool {
    match r.evidence {
        Evidence::Alias => contains_version(live, &r.version),
        Evidence::Server | Evidence::Banner => recognise_live(port, r.evidence, live)
            .iter()
            .any(|l| (&l.vendor, &l.product, &l.version) == (&r.vendor, &r.product, &r.version)),
        Evidence::Title => false,
    }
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
            && !CONNECT_ONLY.contains(&port.port)
            && (port
                .version
                .as_deref()
                .and_then(split_product_version)
                .is_some()
                || recognise(port)
                    .iter()
                    .any(|r| HTTP_KINDS.contains(&r.evidence)))
    }
    fn run<'a>(&'a self, ctx: &'a CheckCtx<'a>) -> BoxFuture<'a, Vec<AssessFinding>> {
        // The store is not Sync: resolve everything that needs it before the future is built.
        let ip = device_ip(ctx.dev);
        let ts = if CONNECT_ONLY.contains(&ctx.port.port) {
            Vec::new()
        } else {
            targets(ctx, &HTTP_KINDS)
        };
        let Some(ip) = ip.filter(|_| !ts.is_empty()) else {
            return Box::pin(async { vec![] });
        };
        let (audit, entry) = (
            ctx.audit.clone(),
            entry(ctx, self, "plain HTTP GET / (no body, no credentials)"),
        );
        let (conn, port) = (ctx.connector, ctx.port);
        let base = AssessFinding::new(ctx, self.id(), Severity::Info);
        Box::pin(async move {
            // Audit first: if it cannot be recorded, nothing is sent.
            if audit.append(&entry).is_err() {
                return vec![];
            }
            // One probe, whatever the number of recognitions.
            let raw = conn.get(ip, port.port, "/").await;
            let Some((status, server)) = parse_reply(&raw) else {
                return vec![];
            };
            if matches!(status, 401 | 403 | 407) {
                return vec![];
            }
            ts.into_iter()
                .filter(|(r, _)| is_confirmed(port, r, &server))
                .flat_map(|(r, ms)| {
                    let version = &r.version;
                    confirmed(
                        &base,
                        self.id(),
                        ms,
                        &format!(
                            "GET / answered {status} without credentials and the Server header reports {} version {version}.",
                            r.display
                        ),
                    )
                })
                .collect()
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
            && (port
                .version
                .as_deref()
                .and_then(split_product_version)
                .is_some()
                || recognise(port)
                    .iter()
                    .any(|r| BANNER_KINDS.contains(&r.evidence)))
    }
    fn run<'a>(&'a self, ctx: &'a CheckCtx<'a>) -> BoxFuture<'a, Vec<AssessFinding>> {
        let ip = device_ip(ctx.dev);
        let ts = if CONNECT_ONLY.contains(&ctx.port.port) {
            Vec::new()
        } else {
            targets(ctx, &BANNER_KINDS)
        };
        let Some(ip) = ip.filter(|_| !ts.is_empty()) else {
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
        let (conn, port) = (ctx.connector, ctx.port);
        let base = AssessFinding::new(ctx, self.id(), Severity::Info);
        Box::pin(async move {
            if audit.append(&entry).is_err() {
                return vec![];
            }
            let raw = conn.banner(ip, port.port).await;
            let text = String::from_utf8_lossy(&raw);
            // Recog sees the text the scanner would have stored for this greeting, and only
            // when the scanner reads the same service as the stored port. The alias path keeps
            // searching the whole reply.
            let (svc, stored) = identify_banner_for_port(port.port, &raw);
            let same_service = format!("{svc:?}").eq_ignore_ascii_case(&port.service);
            let stored = stored.filter(|_| same_service).unwrap_or_default();
            ts.into_iter()
                .filter(|(r, _)| {
                    is_confirmed(
                        port,
                        r,
                        if r.evidence == Evidence::Alias {
                            &text
                        } else {
                            &stored
                        },
                    )
                })
                .flat_map(|(r, ms)| {
                    let version = &r.version;
                    confirmed(
                        &base,
                        self.id(),
                        ms,
                        &format!("The live banner reports {} version {version}.", r.display),
                    )
                })
                .collect()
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
        run_on(&store(), c, p, conn, tag).await
    }

    async fn run_on(
        store: &crate::cvedb::CveStore,
        c: &dyn Check,
        p: PortDetail,
        conn: &FakeConnector,
        tag: &str,
    ) -> (Vec<AssessFinding>, Vec<crate::audit::AuditEntry>) {
        let d = dev(vec![p.clone()]);
        let path =
            std::env::temp_dir().join(format!("netsec-ver-{}-{tag}.log", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let audit = AuditLog::new(path.clone());
        let ctx = CheckCtx {
            dev: &d,
            port: &p,
            store,
            connector: conn,
            now_ms: 9,
            audit: &audit,
            engagement_id: "e1",
            cancel: Default::default(),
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

    /// The Apache CVE plus one for Monit 5.6 (a product only Recog knows), with an EPSS score.
    fn recog_store() -> crate::cvedb::CveStore {
        let mut s = store();
        s.upsert(
            &[crate::cvedb::CveRow {
                id: "CVE-2099-0001".into(),
                published_ms: 1,
                modified_ms: 1,
                cvss: Some(9.8),
                severity: Severity::Critical,
                summary: "x".into(),
                kev: false,
                kev_added_ms: None,
                epss: None,
                epss_percentile: None,
            }],
            &[crate::cvedb::CpeRange {
                cve_id: "CVE-2099-0001".into(),
                vendor: "tildeslash".into(),
                product: "monit".into(),
                version_start: Some("5.6".into()),
                version_end: Some("5.6".into()),
                start_incl: true,
                end_incl: true,
            }],
        )
        .unwrap();
        s.set_epss(&[crate::cvedb::epss::EpssRow {
            cve_id: "CVE-2099-0001".into(),
            score: 0.42,
            percentile: 0.97,
        }])
        .unwrap();
        s
    }

    fn http_with(server: Option<&str>, title: Option<&str>) -> PortDetail {
        let mut p = port(80, "http");
        p.http = Some(netsec_proto::v1::PortHttp {
            status: 200,
            server: server.map(Into::into),
            title: title.map(Into::into),
            auth_scheme: None,
            location: None,
            password_form: false,
        });
        p
    }

    fn reply(server: &str) -> FakeConnector {
        FakeConnector {
            get_reply: format!("HTTP/1.1 200 OK\r\nServer: {server}\r\n\r\nhi").into_bytes(),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn http_unauth_applies_to_recog_server_port() {
        let p = http_with(Some("monit 5.6"), None);
        assert!(p.version.is_none());
        assert!(VerifyHttpUnauth.applies(&dev(vec![]), &p));
        // not the banner check: the port speaks HTTP
        assert!(!VerifyBanner.applies(&dev(vec![]), &p));
    }

    #[tokio::test]
    async fn title_only_recognition_never_applies() {
        let p = http_with(None, Some("monit 5.6"));
        assert!(!VerifyHttpUnauth.applies(&dev(vec![]), &p));
        assert!(!VerifyBanner.applies(&dev(vec![]), &p));
        let conn = FakeConnector::default();
        let (f, audit) = run_on(&recog_store(), &VerifyHttpUnauth, p.clone(), &conn, "t1").await;
        assert!(f.is_empty() && audit.is_empty());
        let (f, audit) = run_on(&recog_store(), &VerifyBanner, p, &conn, "t2").await;
        assert!(f.is_empty() && audit.is_empty());
        assert!(conn.calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn confirms_when_live_server_header_gives_same_recognition() {
        let p = http_with(Some("monit 5.6"), None);
        let conn = reply("monit 5.6");
        let (f, audit) = run_on(&recog_store(), &VerifyHttpUnauth, p, &conn, "r1").await;
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].cve_id.as_deref(), Some("CVE-2099-0001"));
        assert_eq!(f[0].confidence, Confidence::Confirmed);
        assert_eq!(f[0].epss, Some(0.42));
        assert_eq!(f[0].epss_percentile, Some(0.97));
        assert_eq!(*conn.calls.lock().unwrap(), vec!["get 80 /".to_string()]);
        assert_eq!(audit.len(), 1);
    }

    #[tokio::test]
    async fn does_not_confirm_when_live_version_differs() {
        let p = http_with(Some("monit 5.6"), None);
        let conn = reply("monit 5.7");
        let (f, audit) = run_on(&recog_store(), &VerifyHttpUnauth, p, &conn, "r2").await;
        assert!(f.is_empty());
        assert_eq!(audit.len(), 1, "the probe was still sent and audited");
    }

    #[tokio::test]
    async fn does_not_confirm_when_live_product_differs() {
        let p = http_with(Some("monit 5.6"), None);
        // the same version number, another recognised product
        let conn = reply("nginx/5.6");
        let (f, _) = run_on(&recog_store(), &VerifyHttpUnauth, p, &conn, "r3").await;
        assert!(f.is_empty());
    }

    #[tokio::test]
    async fn two_recognitions_one_probe_one_audit_entry() {
        let mut p = http_with(Some("monit 5.6"), None);
        p.version = Some("Apache httpd 2.4.49".into());
        assert_eq!(crate::recog::recognise::recognise(&p).len(), 2);
        let conn = reply("Apache/2.4.49 (Unix)");
        let (f, audit) = run_on(&recog_store(), &VerifyHttpUnauth, p, &conn, "r4").await;
        // only the recognition the live reply confirms yields a finding
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].cve_id.as_deref(), Some("CVE-2021-41773"));
        assert_eq!(conn.calls.lock().unwrap().len(), 1);
        assert_eq!(audit.len(), 1);
    }

    #[tokio::test]
    async fn connect_only_port_is_never_probed() {
        let mut p = port(9100, "ssh");
        p.version = Some("OpenSSH_8.9p1 Ubuntu-3".into());
        let conn = FakeConnector {
            banner_reply: b"SSH-2.0-OpenSSH_8.9p1\r\n".to_vec(),
            ..Default::default()
        };
        assert!(!VerifyBanner.applies(&dev(vec![]), &p));
        let (f, audit) = run_on(&recog_store(), &VerifyBanner, p, &conn, "r5").await;
        assert!(f.is_empty() && audit.is_empty());
        assert!(conn.calls.lock().unwrap().is_empty());
    }

    /// Recog-only banner product: Dropbear is not one of the 16 aliases.
    fn dropbear_store() -> crate::cvedb::CveStore {
        let mut s = store();
        s.upsert(
            &[crate::cvedb::CveRow {
                id: "CVE-2099-0002".into(),
                published_ms: 1,
                modified_ms: 1,
                cvss: Some(8.0),
                severity: Severity::High,
                summary: "x".into(),
                kev: false,
                kev_added_ms: None,
                epss: None,
                epss_percentile: None,
            }],
            &[crate::cvedb::CpeRange {
                cve_id: "CVE-2099-0002".into(),
                vendor: "dropbear_ssh_project".into(),
                product: "dropbear_ssh".into(),
                version_start: Some("2019.78".into()),
                version_end: Some("2019.78".into()),
                start_incl: true,
                end_incl: true,
            }],
        )
        .unwrap();
        s
    }

    fn dropbear_port(service: &str) -> PortDetail {
        let mut p = port(22, service);
        p.version = Some("dropbear_2019.78".into());
        p
    }

    fn greeting(g: &str) -> FakeConnector {
        FakeConnector {
            banner_reply: g.as_bytes().to_vec(),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn banner_confirms_recog_recognition_from_live_greeting() {
        let p = dropbear_port("ssh");
        let r = crate::recog::recognise::recognise(&p);
        assert_eq!(r.len(), 1, "{r:?}");
        assert_eq!(r[0].evidence, Evidence::Banner);
        let conn = greeting("SSH-2.0-dropbear_2019.78\r\n");
        let (f, audit) = run_on(&dropbear_store(), &VerifyBanner, p, &conn, "b1").await;
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].cve_id.as_deref(), Some("CVE-2099-0002"));
        assert_eq!(f[0].confidence, Confidence::Confirmed);
        assert_eq!(audit.len(), 1);
        assert_eq!(conn.calls.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn banner_does_not_confirm_other_live_version() {
        let conn = greeting("SSH-2.0-dropbear_2020.81\r\n");
        let (f, audit) = run_on(
            &dropbear_store(),
            &VerifyBanner,
            dropbear_port("ssh"),
            &conn,
            "b2",
        )
        .await;
        assert!(f.is_empty());
        assert_eq!(audit.len(), 1);
    }

    #[tokio::test]
    async fn banner_does_not_confirm_when_live_service_differs() {
        // The stored port says ssh; the live greeting is an FTP one with the same text.
        let conn = greeting("220 dropbear_2019.78\r\n");
        let (f, _) = run_on(
            &dropbear_store(),
            &VerifyBanner,
            dropbear_port("ssh"),
            &conn,
            "b3",
        )
        .await;
        assert!(f.is_empty());
    }

    #[tokio::test]
    async fn http_verify_never_probes_connect_only_ports() {
        let mut p = http_with(Some("monit 5.6"), None);
        p.port = 9100;
        assert!(!VerifyHttpUnauth.applies(&dev(vec![]), &p));
        let conn = reply("monit 5.6");
        let (f, audit) = run_on(&recog_store(), &VerifyHttpUnauth, p, &conn, "b4").await;
        assert!(f.is_empty() && audit.is_empty());
        assert!(conn.calls.lock().unwrap().is_empty());
    }
}
