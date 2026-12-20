//! Check plugins. A check inspects one port of one device and returns findings. Checks never
//! log in and never send a payload: `cve.match` and `cred.exposure` are passive (no traffic),
//! the `verify.*` checks re-read what the service already offers (a plain `GET /` or its
//! banner) through the [`Connector`] seam.

pub mod cred;
pub mod cve;
pub mod verify;

use crate::audit::AuditLog;
use crate::cvedb::CveStore;
use crate::cvedb::r#match::Confidence;
use futures::future::BoxFuture;
use netsec_proto::v1::{DeviceDetail, PortDetail, Severity};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use tokio_util::sync::CancellationToken;

/// Re-probe seam. Reads only; the real impl reuses scan's deadline- and size-bounded probes.
pub trait Connector: Send + Sync {
    /// Plain `GET path` (no body, no credentials); returns the raw reply, empty on failure.
    fn get<'a>(&'a self, ip: IpAddr, port: u16, path: &'a str) -> BoxFuture<'a, Vec<u8>>;
    /// As [`Connector::get`], over TLS (certificate not validated, as in the Devices scan).
    fn get_tls<'a>(&'a self, ip: IpAddr, port: u16, path: &'a str) -> BoxFuture<'a, Vec<u8>>;
    /// Connect and read the server-first banner; sends nothing.
    fn banner<'a>(&'a self, ip: IpAddr, port: u16) -> BoxFuture<'a, Vec<u8>>;
}

/// The real connector, wrapping `netsec_scan::probe`.
pub struct ScanConnector;

/// The one request the connector sends. `None` for a path that could break out of the
/// request line.
fn get_request(ip: IpAddr, path: &str) -> Option<String> {
    (path.starts_with('/') && !path.bytes().any(|b| b <= b' ' || b == 0x7f)).then(|| {
        format!(
            "GET {path} HTTP/1.1\r\nHost: {ip}\r\nUser-Agent: netsec\r\nConnection: close\r\n\r\n"
        )
    })
}

impl Connector for ScanConnector {
    fn get<'a>(&'a self, ip: IpAddr, port: u16, path: &'a str) -> BoxFuture<'a, Vec<u8>> {
        Box::pin(async move {
            match get_request(ip, path) {
                Some(req) => netsec_scan::probe::reprobe_exchange(ip, port, req.as_bytes()).await,
                None => Vec::new(),
            }
        })
    }

    fn get_tls<'a>(&'a self, ip: IpAddr, port: u16, path: &'a str) -> BoxFuture<'a, Vec<u8>> {
        Box::pin(async move {
            match get_request(ip, path) {
                Some(req) => {
                    netsec_scan::probe::reprobe_exchange_tls(ip, port, req.as_bytes()).await
                }
                None => Vec::new(),
            }
        })
    }

    fn banner<'a>(&'a self, ip: IpAddr, port: u16) -> BoxFuture<'a, Vec<u8>> {
        Box::pin(netsec_scan::probe::reprobe_banner(ip, port))
    }
}

pub struct CheckCtx<'a> {
    pub dev: &'a DeviceDetail,
    pub port: &'a PortDetail,
    pub store: &'a CveStore,
    pub connector: &'a dyn Connector,
    pub now_ms: i64,
    pub audit: &'a AuditLog,
    /// Engagement the audit entries are recorded under.
    pub engagement_id: &'a str,
    /// The run's cancel token, for a check that sends more than one request.
    pub cancel: CancellationToken,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AssessFinding {
    pub check_id: String,
    pub port: Option<u16>,
    pub severity: Severity,
    pub title: String,
    pub evidence: String,
    pub remediation: String,
    pub device_ip: String,
    pub device_mac: String,
    pub cve_id: Option<String>,
    pub cvss: Option<f32>,
    pub kev: bool,
    pub confidence: Confidence,
    pub sources: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epss: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epss_percentile: Option<f32>,
    /// CVE ids another tool reported for this finding (an imported Nessus plugin names
    /// several); empty for netsec's own findings, whose one CVE is `cve_id`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cves: Vec<String>,
}

pub trait Check: Send + Sync {
    fn id(&self) -> &'static str;
    fn severity_hint(&self) -> Severity;
    fn intrusive(&self) -> bool;
    /// What this check sends on the wire, for the audit log and the approval prompt.
    fn sends(&self) -> &'static str;
    fn applies(&self, dev: &DeviceDetail, port: &PortDetail) -> bool;
    fn run<'a>(&'a self, ctx: &'a CheckCtx<'a>) -> BoxFuture<'a, Vec<AssessFinding>>;
}

pub fn builtin_checks() -> Vec<Box<dyn Check>> {
    builtin_checks_with(crate::nuclei::check::DEFAULT_MAX_REQUESTS)
}

/// The built-in checks; `nuclei_max_requests` caps what `nuclei.http` sends to one port.
pub fn builtin_checks_with(nuclei_max_requests: usize) -> Vec<Box<dyn Check>> {
    vec![
        Box::new(cve::CveMatch),
        Box::new(cred::CredExposure),
        Box::new(verify::VerifyHttpUnauth),
        Box::new(verify::VerifyBanner),
        Box::new(crate::nuclei::NucleiHttp::bundled(nuclei_max_requests)),
    ]
}

/// Split a service version string such as `Apache httpd 2.4.49` or `OpenSSH_9.6p1 Ubuntu` into
/// `(product, numeric version)`. `None` when there is no product text before the version
/// (a bare `8.0.36`) or no version.
pub(crate) fn split_product_version(s: &str) -> Option<(String, String)> {
    let b = s.as_bytes();
    let start = (1..b.len())
        .find(|&i| b[i].is_ascii_digit() && matches!(b[i - 1], b' ' | b'_' | b'/' | b'-' | b'v'))?;
    let product = s[..start].trim_end_matches([' ', '_', '/', '-']).trim();
    let version: String = s[start..]
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let version = version.trim_end_matches('.');
    (!product.is_empty() && !version.is_empty()).then(|| (product.to_string(), version.to_string()))
}

impl AssessFinding {
    /// Finding skeleton for the port under check; the caller fills in the rest.
    pub(crate) fn new(ctx: &CheckCtx<'_>, check_id: &str, severity: Severity) -> Self {
        Self {
            check_id: check_id.into(),
            port: Some(ctx.port.port),
            severity,
            title: String::new(),
            evidence: String::new(),
            remediation: String::new(),
            device_ip: ctx.dev.summary.ip.clone(),
            device_mac: ctx.dev.summary.mac.clone(),
            cve_id: None,
            cvss: None,
            kev: false,
            confidence: Confidence::Potential,
            sources: vec![],
            epss: None,
            epss_percentile: None,
            cves: vec![],
        }
    }
}

pub(crate) fn device_ip(dev: &DeviceDetail) -> Option<IpAddr> {
    dev.summary.ip.parse().ok()
}

#[cfg(test)]
pub(crate) mod testutil {
    use super::*;
    use std::sync::Mutex;

    pub fn dev(ports: Vec<PortDetail>) -> DeviceDetail {
        serde_json::from_value(serde_json::json!({
            "summary": {"mac":"aa:bb:cc:dd:ee:ff","ip":"10.0.0.5","open_ports":[],"online":true,
                        "last_seen_ms":0,"first_seen_ms":0},
            "names": {}, "ports": ports, "risks": []
        }))
        .unwrap_or_else(|e| panic!("fixture: {e}"))
    }

    pub fn port(p: u16, service: &str) -> PortDetail {
        PortDetail {
            port: p,
            service: service.into(),
            version: None,
            banner: None,
            http: None,
            tls: None,
            smb: None,
            rdp: None,
            redis: None,
        }
    }

    /// Records calls and replays canned replies; `forbid` makes any call panic.
    #[derive(Default)]
    pub struct FakeConnector {
        pub get_reply: Vec<u8>,
        /// Reply per path; `get_reply` for a path not listed.
        pub replies: std::collections::HashMap<String, Vec<u8>>,
        pub banner_reply: Vec<u8>,
        pub forbid: bool,
        pub calls: Mutex<Vec<String>>,
    }

    impl Connector for FakeConnector {
        fn get<'a>(&'a self, _: IpAddr, port: u16, path: &'a str) -> BoxFuture<'a, Vec<u8>> {
            assert!(!self.forbid, "connector must not be used");
            self.calls
                .lock()
                .unwrap()
                .push(format!("get {port} {path}"));
            let r = self.replies.get(path).unwrap_or(&self.get_reply).clone();
            Box::pin(async move { r })
        }
        fn get_tls<'a>(&'a self, _: IpAddr, port: u16, path: &'a str) -> BoxFuture<'a, Vec<u8>> {
            assert!(!self.forbid, "connector must not be used");
            self.calls
                .lock()
                .unwrap()
                .push(format!("get_tls {port} {path}"));
            let r = self.replies.get(path).unwrap_or(&self.get_reply).clone();
            Box::pin(async move { r })
        }
        fn banner<'a>(&'a self, _: IpAddr, port: u16) -> BoxFuture<'a, Vec<u8>> {
            assert!(!self.forbid, "connector must not be used");
            self.calls.lock().unwrap().push(format!("banner {port}"));
            let r = self.banner_reply.clone();
            Box::pin(async move { r })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split() {
        assert_eq!(
            split_product_version("Apache httpd 2.4.49"),
            Some(("Apache httpd".into(), "2.4.49".into()))
        );
        assert_eq!(
            split_product_version("OpenSSH_9.6p1 Ubuntu-3ubuntu13"),
            Some(("OpenSSH".into(), "9.6".into()))
        );
        assert_eq!(
            split_product_version("vsFTPd 3.0.5"),
            Some(("vsFTPd".into(), "3.0.5".into()))
        );
        assert_eq!(split_product_version("8.0.36"), None);
        assert_eq!(split_product_version("Dovecot ready."), None);
    }

    #[test]
    fn registry_ids() {
        let ids: Vec<_> = builtin_checks().iter().map(|c| c.id()).collect();
        assert_eq!(
            ids,
            [
                "cve.match",
                "cred.exposure",
                "verify.http.unauth",
                "verify.banner",
                "nuclei.http"
            ]
        );
        assert!(builtin_checks().iter().all(|c| !c.sends().is_empty()));
    }
}
