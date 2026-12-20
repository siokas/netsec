//! End to end: Recog recognition, CVE matching, EPSS and the report, through the public API only.

use std::net::IpAddr;

use futures::future::BoxFuture;
use netsec_assess::cvedb::epss::EpssRow;
use netsec_assess::cvedb::r#match::Confidence;
use netsec_assess::cvedb::{CpeRange, CveRow, CveStore};
use netsec_assess::{
    AuditLog, Connector, Engagement, EngagementState, NetworkContext, builtin_checks,
    render_report, run_assessment,
};
use netsec_proto::v1::{DeviceDetail, PortDetail, PortHttp, Severity};
use tokio_util::sync::CancellationToken;

const CVE: &str = "CVE-2099-0001";
const KEY: &str = "10.0.0.0/24@aa:aa:aa:aa:aa:aa";

/// Every check that could send traffic is forbidden: this run must use stored data only.
struct NoTraffic;

impl Connector for NoTraffic {
    fn get<'a>(&'a self, _: IpAddr, _: u16, _: &'a str) -> BoxFuture<'a, Vec<u8>> {
        panic!("no probe expected")
    }
    fn get_tls<'a>(&'a self, _: IpAddr, _: u16, _: &'a str) -> BoxFuture<'a, Vec<u8>> {
        panic!("no probe expected")
    }
    fn banner<'a>(&'a self, _: IpAddr, _: u16) -> BoxFuture<'a, Vec<u8>> {
        panic!("no probe expected")
    }
}

fn port(p: u16, service: &str) -> PortDetail {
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

fn device(ports: Vec<PortDetail>) -> DeviceDetail {
    serde_json::from_value(serde_json::json!({
        "summary": {"mac":"aa:bb:cc:dd:ee:ff","ip":"10.0.0.5","open_ports":[],"online":true,
                    "last_seen_ms":0,"first_seen_ms":0},
        "names": {}, "ports": ports, "risks": []
    }))
    .expect("device fixture")
}

fn engagement() -> Engagement {
    Engagement {
        id: "e1".into(),
        client: "Acme A.E.".into(),
        scope: vec!["10.0.0.0/24".parse().unwrap()],
        authorised_by: "Maria Papadopoulou".into(),
        authorisation_note: None,
        starts_ms: 0,
        ends_ms: i64::MAX,
        intrusive: vec![],
        created_ms: 0,
        state: EngagementState::Active,
        domains: vec![],
        public_addresses: vec![],
    }
}

/// Removes the test's temp directory when dropped, so also when an assertion fails.
struct TempDir(std::path::PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

fn store() -> CveStore {
    let mut s = CveStore::open_in_memory().unwrap();
    s.upsert(
        &[CveRow {
            id: CVE.into(),
            published_ms: 1,
            modified_ms: 1,
            cvss: Some(5.0),
            severity: Severity::Medium,
            summary: "test entry".into(),
            kev: false,
            kev_added_ms: None,
            epss: None,
            epss_percentile: None,
        }],
        &[CpeRange {
            cve_id: CVE.into(),
            vendor: "tildeslash".into(),
            product: "monit".into(),
            version_start: None,
            version_end: Some("5.7".into()),
            start_incl: true,
            end_incl: false,
        }],
    )
    .unwrap();
    s.set_epss(&[EpssRow {
        cve_id: CVE.into(),
        score: 0.5,
        percentile: 0.9,
    }])
    .unwrap();
    s
}

#[tokio::test]
async fn server_header_is_recognised_scored_and_reported() {
    let mut web = port(80, "http");
    web.http = Some(PortHttp {
        status: 200,
        server: Some("monit 5.6".into()),
        title: None,
        auth_scheme: None,
        location: None,
        password_form: false,
    });
    let mut ssh = port(22, "ssh");
    ssh.version = Some("OpenSSH_8.9p1 Ubuntu-3".into());
    ssh.banner = Some("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3".into());

    let dir =
        TempDir(std::env::temp_dir().join(format!("netsec-recog-epss-{}", std::process::id())));
    std::fs::create_dir_all(&dir.0).unwrap();
    let audit = AuditLog::new(dir.0.join("audit.jsonl"));
    let eng = engagement();
    let net = NetworkContext {
        cidr: "10.0.0.0/24".parse().unwrap(),
        gateway_mac: "aa:aa:aa:aa:aa:aa".into(),
        our_ip: "10.0.0.2".parse().unwrap(),
    };

    let a = run_assessment(
        vec![device(vec![web, ssh])],
        &builtin_checks(),
        &eng,
        Some(&net),
        KEY,
        &store(),
        &NoTraffic,
        &audit,
        &|| 1_000,
        &|_| {},
        &CancellationToken::new(),
    )
    .await;

    let on_80: Vec<_> = a
        .findings
        .iter()
        .filter(|s| s.finding.port == Some(80))
        .collect();
    assert_eq!(on_80.len(), 1, "{on_80:#?}");
    let f = &on_80[0].finding;
    assert_eq!(f.cve_id.as_deref(), Some(CVE));
    assert_eq!(f.epss, Some(0.5));
    assert!(f.sources.contains(&"recog".to_string()), "{:?}", f.sources);
    assert!(
        f.sources.contains(&"cve.match".to_string()),
        "{:?}",
        f.sources
    );
    assert_eq!(f.confidence, Confidence::Potential);
    assert!(f.evidence.starts_with("Recognised as "), "{}", f.evidence);

    let html = render_report(&eng, Some(&a), None, None, &[], "0.1.0", 1_000, 2_000);
    assert!(html.contains(CVE));
    assert!(html.contains("<span class=\"badge epss\">EPSS 50.0%</span>"));
}
