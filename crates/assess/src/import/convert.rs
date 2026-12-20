//! Imported records as findings: CVE matching of imported Nmap services through the same
//! matcher the Devices scan uses, and Nessus items or Nmap vulnerability-script results as
//! findings. Everything here is synchronous (`CveStore` is not `Sync`) and sends nothing.

use super::{FileLabel, ImportedFinding, ImportedHost, ImportedPort, MAX_CPES, Proto, Tool};
use crate::checks::AssessFinding;
use crate::checks::cve::cve_finding;
use crate::cvedb::CveStore;
use crate::cvedb::r#match::match_cves;
use crate::recog::recognise::{
    Evidence, Recognised, cpe_vendor_product, digits_and_dots, recognise,
};
use netsec_proto::v1::{PortDetail, PortHttp, Severity};

/// How many CVE ids an evidence text names before it says "and n more".
const EVIDENCE_CVES: usize = 30;

/// `cpe:/a:vendor:product:version[:…]` or `cpe:2.3:a:vendor:product:version:…`; None for an
/// `o` or `h` part, a missing version, or a version without leading digits.
pub fn app_cpe(cpe: &str) -> Option<(String, String, String)> {
    let (vendor, product) = cpe_vendor_product(cpe)?;
    let mut parts = cpe.split(':');
    parts.next()?; // "cpe"
    let form = parts.next()?;
    let part = if form == "2.3" {
        parts.next()?
    } else {
        form.trim_start_matches('/')
    };
    if part != "a" {
        return None;
    }
    parts.next()?; // vendor
    parts.next()?; // product
    let version = digits_and_dots(parts.next()?)?;
    Some((vendor, product, version))
}

fn proto_name(p: Proto) -> &'static str {
    match p {
        Proto::Tcp => "tcp",
        Proto::Udp => "udp",
    }
}

/// The port as a Devices scan would have stored it: service (`http` with tunnel `ssl` is sent
/// by the app as `https`), version = "product version", banner, http.server, http.title.
pub fn port_detail(p: &ImportedPort) -> PortDetail {
    let version = [p.product.as_deref(), p.version.as_deref()]
        .into_iter()
        .flatten()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    let http = (p.http_server.is_some() || p.http_title.is_some()).then(|| PortHttp {
        status: 0,
        server: p.http_server.clone(),
        title: p.http_title.clone(),
        auth_scheme: None,
        location: None,
        password_form: false,
    });
    PortDetail {
        port: p.port,
        service: p.service.clone(),
        version: (!version.is_empty()).then_some(version),
        banner: p.banner.clone(),
        http,
        tls: None,
        smb: None,
        rdp: None,
        redis: None,
    }
}

fn scan_date(file: &FileLabel) -> String {
    file.scan_started_ms
        .map_or_else(|| "scan date unknown".into(), crate::report::datetime)
}

/// ` CVEs: a, b, …` and ` and n more` past 30; empty without ids.
fn cve_tail(cves: &[String]) -> String {
    if cves.is_empty() {
        return String::new();
    }
    let shown = cves.iter().take(EVIDENCE_CVES).cloned().collect::<Vec<_>>();
    let mut s = format!(" CVEs: {}", shown.join(", "));
    if cves.len() > EVIDENCE_CVES {
        s.push_str(&format!(" and {} more", cves.len() - EVIDENCE_CVES));
    }
    s
}

/// CVE findings for one imported Nmap port. CPEs first, then `recognise(&port_detail(p))`;
/// one finding per CVE. check_id "cve.match", confidence Potential, sources ["import.nmap"]
/// (plus "recog" when Recog recognised it).
pub fn match_port(
    store: &CveStore,
    host: &ImportedHost,
    p: &ImportedPort,
    file: &FileLabel,
) -> Vec<AssessFinding> {
    let detail = port_detail(p);
    let ip = host.ip.to_string();
    let date = scan_date(file);
    let proto = proto_name(p.proto);

    let mut recognised: Vec<Recognised> = p
        .cpes
        .iter()
        .take(MAX_CPES)
        .filter_map(|c| {
            let (vendor, product, version) = app_cpe(c)?;
            Some(Recognised {
                display: product.clone(),
                vendor,
                product,
                version,
                evidence: Evidence::Alias,
                fingerprint: None,
                db: None,
                input: c.clone(),
            })
        })
        .collect();
    recognised.extend(recognise(&detail));

    let mut out: Vec<AssessFinding> = Vec::new();
    for r in &recognised {
        // A store error yields no findings for this product; the daemon reports the store's status.
        let Ok(matches) = match_cves(store, &r.vendor, &r.product, &r.version) else {
            continue;
        };
        for m in matches {
            if out.iter().any(|f| f.cve_id.as_deref() == Some(&m.cve_id)) {
                continue;
            }
            let mut f = cve_finding("cve.match", &ip, &host.mac, &detail, r, m);
            f.evidence = format!(
                "Nmap reported {} {} on port {}/{} ({}, scanned {}). Matched by netsec against the local CVE store by version only; not confirmed.",
                r.display, r.version, p.port, proto, file.file_name, date
            );
            f.sources = vec![Tool::Nmap.party().into()];
            if r.fingerprint.is_some() {
                f.sources.push("recog".into());
            }
            out.push(f);
        }
    }
    out
}

/// kev, and the EPSS of the id with the highest score, over `cves`.
fn store_facts(store: &CveStore, cves: &[String]) -> (bool, Option<f32>, Option<f32>) {
    let mut kev = false;
    let mut best: Option<(f32, Option<f32>)> = None;
    for id in cves {
        let Ok(Some(row)) = store.get(id) else {
            continue;
        };
        kev |= row.kev;
        if let Some(e) = row.epss
            && best.is_none_or(|(b, _)| e > b)
        {
            best = Some((e, row.epss_percentile));
        }
    }
    (kev, best.map(|b| b.0), best.and_then(|b| b.1))
}

/// A Nessus item or an Nmap script result as a finding. `store` adds kev and EPSS.
pub fn imported_finding(
    host: &ImportedHost,
    f: &ImportedFinding,
    file: &FileLabel,
    store: Option<&CveStore>,
) -> AssessFinding {
    let tool = file.tool;
    let date = scan_date(file);
    let (kev, epss, epss_percentile) = match store {
        Some(s) => store_facts(s, &f.cves),
        None => (false, None, None),
    };
    let tail = cve_tail(&f.cves);
    let (prefix, evidence, remediation, severity) = match tool {
        Tool::Nessus => {
            let mut e = format!(
                "Reported by Nessus plugin {} ({}, scanned {}); not verified by netsec.",
                f.reference, file.file_name, date
            );
            if let Some(s) = f.synopsis.as_deref().filter(|s| !s.is_empty()) {
                e.push(' ');
                e.push_str(s);
            }
            e.push_str(&tail);
            let fix = f
                .solution
                .clone()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "See the scanner's own report for this plugin.".into());
            ("import.nessus", e, fix, f.severity)
        }
        Tool::Nmap => {
            let e = format!(
                "Reported by the Nmap script {} ({}, scanned {}); not verified by netsec.{tail}",
                f.reference, file.file_name, date
            );
            let fix = "Confirm the finding on the device, then update the affected software or restrict access to the service.".to_string();
            let sev = if kev {
                Severity::High
            } else {
                Severity::Medium
            };
            ("import.nmap", e, fix, sev)
        }
    };
    let mut title = f.title.clone();
    if f.port.is_some() && f.proto == Some(Proto::Udp) {
        title.push_str(" (UDP)");
    }
    AssessFinding {
        check_id: format!("{prefix}/{}", f.reference),
        port: f.port,
        severity,
        title,
        evidence,
        remediation,
        device_ip: host.ip.to_string(),
        device_mac: host.mac.clone(),
        cve_id: None,
        cvss: f.cvss,
        kev,
        confidence: f.confidence,
        sources: vec![tool.party().into()],
        epss,
        epss_percentile,
        cves: f.cves.clone(),
    }
}

/// Recomputes kev, epss, epss_percentile (and, for check ids starting "import.nmap/", severity)
/// from `f.cves`. Returns whether anything changed.
pub fn refresh_from_store(f: &mut AssessFinding, store: &CveStore) -> bool {
    if f.cves.is_empty() {
        return false;
    }
    let (kev, epss, pct) = store_facts(store, &f.cves);
    let mut changed = f.kev != kev || f.epss != epss || f.epss_percentile != pct;
    f.kev = kev;
    f.epss = epss;
    f.epss_percentile = pct;
    if f.check_id.starts_with("import.nmap/") {
        let sev = if kev {
            Severity::High
        } else {
            Severity::Medium
        };
        changed |= f.severity != sev;
        f.severity = sev;
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cvedb::r#match::Confidence;
    use crate::cvedb::{CpeRange, CveRow};
    use std::net::Ipv4Addr;

    fn row(id: &str, kev: bool) -> CveRow {
        CveRow {
            id: id.into(),
            published_ms: 1,
            modified_ms: 1,
            cvss: Some(7.5),
            severity: Severity::High,
            summary: "x".into(),
            kev,
            kev_added_ms: kev.then_some(2),
            epss: None,
            epss_percentile: None,
        }
    }

    fn seeded() -> CveStore {
        let mut s = CveStore::open_in_memory().unwrap();
        s.upsert(
            &[row("CVE-2021-41773", true)],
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

    fn host() -> ImportedHost {
        ImportedHost {
            ip: Ipv4Addr::new(10, 0, 0, 5),
            mac: "aa:bb:cc:dd:ee:ff".into(),
            names: vec![],
            ports: vec![],
            findings: vec![],
        }
    }

    fn file(tool: Tool) -> FileLabel {
        FileLabel {
            tool,
            file_name: "scan.xml".into(),
            file_sha256: "0".repeat(64),
            scanner: None,
            scan_started_ms: Some(1_700_000_000_000),
            scan_ended_ms: None,
        }
    }

    fn port(cpes: &[&str], product: Option<&str>, version: Option<&str>) -> ImportedPort {
        ImportedPort {
            port: 80,
            proto: Proto::Tcp,
            service: "http".into(),
            product: product.map(Into::into),
            version: version.map(Into::into),
            cpes: cpes.iter().map(|c| (*c).into()).collect(),
            banner: None,
            http_server: None,
            http_title: None,
        }
    }

    fn finding(reference: &str, cves: Vec<String>) -> ImportedFinding {
        ImportedFinding {
            port: Some(443),
            proto: Some(Proto::Tcp),
            reference: reference.into(),
            title: "Some plugin".into(),
            severity: Severity::High,
            confidence: Confidence::Likely,
            cvss: Some(9.0),
            cves,
            synopsis: Some("The host is exposed.".into()),
            solution: None,
        }
    }

    fn ids(n: usize) -> Vec<String> {
        (0..n).map(|i| format!("CVE-2099-{i:04}")).collect()
    }

    #[test]
    fn app_cpe_forms() {
        assert_eq!(
            app_cpe("cpe:/a:apache:http_server:2.4.49"),
            Some(("apache".into(), "http_server".into(), "2.4.49".into()))
        );
        assert_eq!(
            app_cpe("cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*")
                .unwrap()
                .2,
            "8.9"
        );
        assert_eq!(app_cpe("cpe:/o:linux:linux_kernel:5.4"), None);
        assert_eq!(app_cpe("cpe:/a:apache:http_server"), None);
        assert_eq!(app_cpe("cpe:/a:apache:http_server:x"), None);
        assert_eq!(app_cpe("garbage"), None);
    }

    #[test]
    fn cpe_port_matches_the_seeded_cve() {
        let store = seeded();
        let p = port(&["cpe:/a:apache:http_server:2.4.49"], None, None);
        let f = match_port(&store, &host(), &p, &file(Tool::Nmap));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].cve_id.as_deref(), Some("CVE-2021-41773"));
        assert_eq!(f[0].check_id, "cve.match");
        assert_eq!(f[0].sources, ["import.nmap"]);
        assert!(f[0].kev);
        assert_eq!(f[0].device_ip, "10.0.0.5");
        assert_eq!(f[0].device_mac, "aa:bb:cc:dd:ee:ff");
        assert!(f[0].evidence.contains("scan.xml"));
        assert!(f[0].evidence.contains("not confirmed"));
        assert!(f[0].evidence.contains("port 80/tcp"));
        assert!(f[0].evidence.contains("2023-11-14"));
    }

    #[test]
    fn port_without_cpe_goes_through_recognition() {
        let store = seeded();
        let p = port(&[], Some("Apache httpd"), Some("2.4.49"));
        let f = match_port(&store, &host(), &p, &file(Tool::Nmap));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].cve_id.as_deref(), Some("CVE-2021-41773"));
        assert_eq!(f[0].sources[0], "import.nmap");
    }

    #[test]
    fn same_cve_by_cpe_and_recognition_is_one_finding() {
        let store = seeded();
        let p = port(
            &["cpe:/a:apache:http_server:2.4.49"],
            Some("Apache httpd"),
            Some("2.4.49"),
        );
        let f = match_port(&store, &host(), &p, &file(Tool::Nmap));
        assert_eq!(f.len(), 1);
    }

    #[test]
    fn port_detail_follows_the_stored_shape() {
        let mut p = port(&[], Some("Apache httpd"), Some("2.4.49"));
        assert_eq!(
            port_detail(&p).version.as_deref(),
            Some("Apache httpd 2.4.49")
        );
        assert!(port_detail(&p).http.is_none());
        p.http_title = Some("Hi".into());
        let h = port_detail(&p).http.unwrap();
        assert_eq!(
            (h.status, h.title.as_deref(), h.server),
            (0, Some("Hi"), None)
        );
        assert_eq!(port_detail(&port(&[], None, None)).version, None);
    }

    #[test]
    fn nessus_item_becomes_one_finding_for_many_cves() {
        let f = imported_finding(
            &host(),
            &finding("19506", ids(40)),
            &file(Tool::Nessus),
            None,
        );
        assert_eq!(f.check_id, "import.nessus/19506");
        assert_eq!(f.cve_id, None);
        assert_eq!(f.cves.len(), 40);
        assert!(f.evidence.contains("and 10 more"));
        assert!(f.evidence.contains("not verified by netsec"));
        assert!(f.evidence.contains("The host is exposed."));
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.sources, ["import.nessus"]);
        assert_eq!(
            f.remediation,
            "See the scanner's own report for this plugin."
        );
        assert_eq!(f.title, "Some plugin");
    }

    #[test]
    fn kev_and_highest_epss_come_from_the_store() {
        let mut store = CveStore::open_in_memory().unwrap();
        store
            .upsert(
                &[row("CVE-2099-0001", false), row("CVE-2099-0002", true)],
                &[],
            )
            .unwrap();
        store
            .set_epss(&[
                crate::cvedb::epss::EpssRow {
                    cve_id: "CVE-2099-0001".into(),
                    score: 0.9,
                    percentile: 0.99,
                },
                crate::cvedb::epss::EpssRow {
                    cve_id: "CVE-2099-0002".into(),
                    score: 0.1,
                    percentile: 0.5,
                },
            ])
            .unwrap();
        let cves = vec!["CVE-2099-0001".to_string(), "CVE-2099-0002".to_string()];
        let f = imported_finding(
            &host(),
            &finding("1", cves),
            &file(Tool::Nessus),
            Some(&store),
        );
        assert!(f.kev);
        assert_eq!(f.epss, Some(0.9));
        assert_eq!(f.epss_percentile, Some(0.99));
    }

    #[test]
    fn works_without_a_store() {
        let f = imported_finding(&host(), &finding("1", ids(2)), &file(Tool::Nessus), None);
        assert!(!f.kev);
        assert_eq!(f.epss, None);
    }

    #[test]
    fn nmap_script_is_high_only_when_known_exploited() {
        let mut store = CveStore::open_in_memory().unwrap();
        store
            .upsert(
                &[row("CVE-2099-0001", true), row("CVE-2099-0002", false)],
                &[],
            )
            .unwrap();
        let mk = |id: &str, s: Option<&CveStore>| {
            imported_finding(
                &host(),
                &finding("http-vuln-x", vec![id.into()]),
                &file(Tool::Nmap),
                s,
            )
        };
        let plain = mk("CVE-2099-0002", Some(&store));
        assert_eq!(plain.check_id, "import.nmap/http-vuln-x");
        assert_eq!(plain.severity, Severity::Medium);
        assert!(
            plain
                .evidence
                .starts_with("Reported by the Nmap script http-vuln-x")
        );
        assert_eq!(mk("CVE-2099-0001", Some(&store)).severity, Severity::High);
        assert_eq!(mk("CVE-2099-0001", None).severity, Severity::Medium);
    }

    #[test]
    fn udp_is_named() {
        let mut i = finding("1", vec![]);
        i.proto = Some(Proto::Udp);
        let f = imported_finding(&host(), &i, &file(Tool::Nessus), None);
        assert!(f.title.contains("(UDP)"));
        i.port = None;
        i.proto = None;
        let f = imported_finding(&host(), &i, &file(Tool::Nessus), None);
        assert!(!f.title.contains("(UDP)"));
        assert_eq!(f.port, None);
        let mut p = port(&["cpe:/a:apache:http_server:2.4.49"], None, None);
        p.proto = Proto::Udp;
        let m = match_port(&seeded(), &host(), &p, &file(Tool::Nmap));
        assert!(m[0].evidence.contains("port 80/udp"));
    }

    #[test]
    fn unknown_scan_date_is_said() {
        let mut fl = file(Tool::Nessus);
        fl.scan_started_ms = None;
        let f = imported_finding(&host(), &finding("1", vec![]), &fl, None);
        assert!(f.evidence.contains("scan date unknown"));
    }

    #[test]
    fn refresh_raises_script_severity_after_kev_update() {
        let mut store = CveStore::open_in_memory().unwrap();
        store.upsert(&[row("CVE-2099-0001", false)], &[]).unwrap();
        let mut f = imported_finding(
            &host(),
            &finding("s", vec!["CVE-2099-0001".into()]),
            &file(Tool::Nmap),
            Some(&store),
        );
        assert_eq!(f.severity, Severity::Medium);
        assert!(!refresh_from_store(&mut f, &store));
        store.set_kev(&[("CVE-2099-0001".into(), 5)]).unwrap();
        assert!(refresh_from_store(&mut f, &store));
        assert!(f.kev);
        assert_eq!(f.severity, Severity::High);
        assert!(!refresh_from_store(&mut f, &store));
    }

    #[test]
    fn refresh_keeps_nessus_severity() {
        let mut store = CveStore::open_in_memory().unwrap();
        store.upsert(&[row("CVE-2099-0001", true)], &[]).unwrap();
        let mut i = finding("1", vec!["CVE-2099-0001".into()]);
        i.severity = Severity::Low;
        let mut f = imported_finding(&host(), &i, &file(Tool::Nessus), None);
        assert!(refresh_from_store(&mut f, &store));
        assert!(f.kev);
        assert_eq!(f.severity, Severity::Low);
    }
}
