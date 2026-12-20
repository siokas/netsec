use std::net::Ipv4Addr;

use netsec_assess::cvedb::r#match::Confidence;
use netsec_assess::external::{
    CHECK_CT, CHECK_DMARC, CHECK_EXPOSURE, CHECK_SPF, DomainHostnames, STEP_CT, STEP_EMAIL,
    STEP_EXPOSURE, StepStatus,
};
use netsec_assess::{
    AssessFinding, Assessment, AuditEntry, Engagement, EngagementState, ExternalFinding,
    ExternalRecord, StepState, StoredFinding, render_report,
};
use netsec_proto::v1::Severity;
use netsec_scan::Ipv4Net;

const SECRET: &str = "nvd-key-SECRET-123";

fn eng(client: &str) -> Engagement {
    Engagement {
        id: "eng-1".into(),
        client: client.into(),
        scope: vec![Ipv4Net::new(Ipv4Addr::new(192, 168, 1, 0), 24).unwrap()],
        authorised_by: "Maria Papadopoulou".into(),
        authorisation_note: Some("Signed letter of 2026-12-01".into()),
        starts_ms: 1_796_083_200_000, // 2026-12-01
        ends_ms: 1_797_811_200_000,   // 2026-12-21
        intrusive: vec![],
        created_ms: 0,
        state: EngagementState::Active,
        domains: vec![],
        public_addresses: vec![],
    }
}

fn f(title: &str, sev: Severity, conf: Confidence, kev: bool, cvss: Option<f32>) -> StoredFinding {
    StoredFinding {
        finding: AssessFinding {
            check_id: "cve-match".into(),
            port: Some(22),
            severity: sev,
            title: title.into(),
            evidence: "banner: OpenSSH_7.4".into(),
            remediation: "Upgrade.".into(),
            device_ip: "192.168.1.10".into(),
            device_mac: "aa:bb:cc:dd:ee:ff".into(),
            cve_id: Some("CVE-2024-1234".into()),
            cvss,
            kev,
            confidence: conf,
            sources: vec!["cve-match".into(), "banner".into()],
            epss: None,
            epss_percentile: None,
            cves: vec![],
        },
        state: "open".into(),
        first_seen_ms: 0,
        last_seen_ms: 0,
        parts: vec![],
    }
}

fn asm(findings: Vec<StoredFinding>) -> Assessment {
    Assessment {
        engagement_id: "eng-1".into(),
        started_ms: 1_796_500_000_000,
        finished_ms: Some(1_796_500_600_000),
        state: "done".into(),
        findings,
        epss_info: None,
        import_only: false,
    }
}

fn audit() -> Vec<AuditEntry> {
    vec![AuditEntry {
        ts_ms: 1_796_500_100_000,
        engagement_id: "eng-1".into(),
        target: "192.168.1.10:22".into(),
        check_id: "ssh-banner".into(),
        intrusive: false,
        sent: "TCP connect, read banner".into(),
    }]
}

fn render(e: &Engagement, a: &Assessment) -> String {
    render_report(
        e,
        Some(a),
        None,
        &audit(),
        "0.1.0",
        1_796_400_000_000,
        1_796_600_000_000,
    )
}

#[test]
fn contains_core_sections() {
    let a = asm(vec![
        f(
            "Old SSH",
            Severity::High,
            Confidence::Confirmed,
            true,
            Some(8.1),
        ),
        f(
            "Maybe thing",
            Severity::Medium,
            Confidence::Potential,
            false,
            None,
        ),
    ]);
    let h = render(&eng("Acme A.E."), &a);
    assert!(h.starts_with("<!DOCTYPE html>"));
    assert!(h.contains("BACKLOG"));
    assert!(h.contains("Acme A.E."));
    assert!(h.contains("Maria Papadopoulou"));
    assert!(h.contains("Signed letter of 2026-12-01"));
    assert!(h.contains("2026-12-01") && h.contains("2026-12-21"));
    assert!(h.contains("192.168.1.0/24"));
    assert!(h.contains("KEV: known exploited"));
    assert!(h.contains("Potential \u{2014} needs confirmation"));
    assert!(h.contains("Confirmed: 1, Likely: 0, Potential: 1"));
    assert!(h.contains("href=\"https://nvd.nist.gov/vuln/detail/CVE-2024-1234\""));
    assert!(h.contains("banner: OpenSSH_7.4"));
    assert!(h.contains("aa:bb:cc:dd:ee:ff"));
    assert!(h.contains("2026-12-"), "inventory scan date in methodology");
    // audit appendix
    assert!(h.contains("192.168.1.10:22") && h.contains("ssh-banner"));
    assert!(h.contains("TCP connect, read banner"));
    // self-contained
    assert!(!h.contains("@import") && !h.contains("src=\"http") && !h.contains("<link"));
    assert!(!h.contains(SECRET));
}

#[test]
fn grouping_and_sort_order() {
    let a = asm(vec![
        f(
            "P-crit",
            Severity::Critical,
            Confidence::Potential,
            false,
            None,
        ),
        f(
            "C-low",
            Severity::Low,
            Confidence::Confirmed,
            false,
            Some(2.0),
        ),
        f(
            "L-high-nokev",
            Severity::High,
            Confidence::Likely,
            false,
            Some(9.0),
        ),
        f(
            "L-high-kev",
            Severity::High,
            Confidence::Likely,
            true,
            Some(7.0),
        ),
        f(
            "L-high-kev-hi",
            Severity::High,
            Confidence::Likely,
            true,
            Some(8.0),
        ),
    ]);
    let h = render(&eng("X"), &a);
    let pos = |s: &str| h.find(&format!("<h3>{s}</h3>")).unwrap();
    assert!(pos("L-high-kev-hi") < pos("L-high-kev"));
    assert!(pos("L-high-kev") < pos("L-high-nokev"));
    assert!(pos("L-high-nokev") < pos("C-low"));
    assert!(
        pos("C-low") < pos("P-crit"),
        "potential comes after all firm findings"
    );
    let sep = h
        .find("Potential \u{2014} needs confirmation</h2>")
        .unwrap();
    assert!(pos("C-low") < sep && sep < pos("P-crit"));
}

#[test]
fn escapes_injected_markup() {
    let mut bad = f(
        "<script>alert(1)</script>",
        Severity::High,
        Confidence::Confirmed,
        false,
        None,
    );
    bad.finding.evidence = "<script>evil()</script>".into();
    bad.finding.device_mac = "<img src=x onerror=1>".into();
    bad.finding.cve_id = Some("CVE-1\"><script>".into());
    let mut e = eng("<script>client</script>");
    e.authorised_by = "<b>x</b>".into();
    let mut au = audit();
    au[0].sent = "<script>sent</script>".into();
    let h = render_report(&e, Some(&asm(vec![bad])), None, &au, "<v>", 0, 0);
    assert!(!h.contains("<script"), "no raw script tag may appear");
    assert!(!h.contains("<img"));
    assert!(h.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(h.contains("&lt;b&gt;x&lt;/b&gt;"));
}

#[test]
fn resolved_findings_are_excluded() {
    let mut r = f("Gone", Severity::High, Confidence::Confirmed, false, None);
    r.state = "resolved".into();
    let h = render(&eng("X"), &asm(vec![r]));
    assert!(!h.contains("<h3>Gone</h3>"));
}

#[test]
fn empty_report_renders() {
    let h = render_report(&eng("X"), Some(&asm(vec![])), None, &[], "0.1.0", 0, 0);
    assert!(h.contains("</html>"));
    assert!(h.contains("No findings in this category."));
    assert!(h.contains("1970-01-01"));
}

fn with_epss(title: &str, epss: Option<f32>) -> StoredFinding {
    let mut x = f(title, Severity::High, Confidence::Likely, false, None);
    x.finding.epss = epss;
    x
}

#[test]
fn epss_badge_is_shown() {
    let a = asm(vec![with_epss("E", Some(0.94358))]);
    let h = render(&eng("X"), &a);
    assert!(h.contains("<span class=\"badge epss\">EPSS 94.4%</span>"));
}

#[test]
fn epss_summary_counts_notable() {
    let a = asm(vec![
        with_epss("A", Some(0.5)),
        with_epss("B", Some(0.10)),
        with_epss("C", Some(0.09)),
    ]);
    let h = render(&eng("X"), &a);
    assert!(h.contains("<strong>2</strong> finding(s) have an EPSS score of 10% or more"));
}

#[test]
fn epss_attribution_with_and_without_date() {
    let mut a = asm(vec![with_epss("A", Some(0.5))]);
    a.epss_info = Some("#model_version:v1,score_date:2026-12-16T00:00:00+0000".into());
    let h = render(&eng("X"), &a);
    assert!(h.contains("EPSS scores: FIRST.org, score date 2026-12-16"));
    a.epss_info = None;
    let h = render(&eng("X"), &a);
    assert!(h.contains("EPSS scores: FIRST.org"));
    assert!(!h.contains("score date"));
}

#[test]
fn no_epss_means_no_epss_text() {
    let a = asm(vec![with_epss("A", None)]);
    let h = render(&eng("X"), &a);
    assert!(!h.contains("EPSS"));
}

fn with_steps(title: &str, sev: Severity, steps: &str) -> StoredFinding {
    let mut x = f(title, sev, Confidence::Potential, false, None);
    x.finding.remediation = steps.into();
    x
}

#[test]
fn several_steps_are_a_numbered_list_and_one_step_is_plain() {
    let a = asm(vec![with_steps(
        "S",
        Severity::High,
        "Check it.\nUpgrade X to 1.2 or later.",
    )]);
    let h = render(&eng("X"), &a);
    assert!(h.contains(
        "<dt>Remediation</dt><dd><ol class=\"steps\"><li>Check it.</li><li>Upgrade X to 1.2 or later.</li></ol></dd>"
    ));
    let a = asm(vec![f(
        "P",
        Severity::High,
        Confidence::Likely,
        false,
        None,
    )]);
    let h = render(&eng("X"), &a);
    assert!(h.contains("<dt>Remediation</dt><dd>Upgrade.</dd>"));
}

#[test]
fn recommended_actions_merge_upgrades_of_one_product_to_the_newest_version() {
    let mut kev = with_steps(
        "B",
        Severity::Medium,
        "Check.\nUpgrade OpenSSH to 9.6 or later.",
    );
    kev.finding.kev = true;
    let a = asm(vec![
        with_steps(
            "A",
            Severity::High,
            "Check.\nUpgrade OpenSSH to 9.3 or later.",
        ),
        kev,
        with_steps(
            "C",
            Severity::Low,
            "Check.\nUpgrade OpenSSH to 8.9 or later.",
        ),
    ]);
    let h = render(&eng("X"), &a);
    let table = h
        .split("<h2>Recommended actions</h2>")
        .nth(1)
        .and_then(|s| s.split("</table>").next())
        .expect("actions section");
    assert_eq!(table.matches("<tr><td>").count(), 1, "{table}");
    assert!(table.contains("<td>192.168.1.10:22</td>"));
    assert!(table.contains("Upgrade OpenSSH to 9.6 or later."));
    assert!(table.contains("<span class=\"badge kev\">Fix first</span>"));
    assert!(table.contains("<td>3 <span class=\"badge b-high\">High</span></td>"));
}

#[test]
fn recommended_actions_keep_different_actions_apart_and_escape_them() {
    let a = asm(vec![
        with_steps("A", Severity::High, "Upgrade <b>X</b> to 2.0 or later."),
        with_steps("B", Severity::High, "Change the default password."),
    ]);
    let h = render(&eng("X"), &a);
    let table = h.split("<h2>Recommended actions</h2>").nth(1).unwrap();
    let table = table.split("</table>").next().unwrap();
    assert_eq!(table.matches("<tr><td>").count(), 2);
    assert!(table.contains("Upgrade &lt;b&gt;X&lt;/b&gt; to 2.0 or later."));
    assert!(!table.contains("<b>X</b>"));
    assert!(!table.contains("Fix first"));
}

#[test]
fn no_findings_means_no_recommended_actions() {
    let h = render_report(&eng("X"), Some(&asm(vec![])), None, &[], "0.1.0", 0, 0);
    assert!(!h.contains("Recommended actions"));
}

// ---- external posture ----

fn eng_ext() -> Engagement {
    Engagement {
        domains: vec!["example.com".into()],
        public_addresses: vec![Ipv4Addr::new(1, 1, 1, 1)],
        ..eng("Acme A.E.")
    }
}

fn ext_finding(
    check: &str,
    target: &str,
    cond: &str,
    sev: Severity,
    state: &str,
) -> ExternalFinding {
    ExternalFinding {
        state: state.into(),
        first_seen_ms: 1_796_500_000_000,
        last_seen_ms: 1_796_500_000_000,
        ..ExternalFinding::raised(
            check,
            "example.com",
            target,
            cond,
            sev,
            format!("{check} {cond} on {target}"),
            format!("evidence for {target}"),
            "Publish the record.\nCheck it again after a day.".into(),
        )
    }
}

fn step(name: &str, state: StepState, message: Option<&str>) -> StepStatus {
    StepStatus {
        step: name.into(),
        state,
        message: message.map(str::to_owned),
        at_ms: 1_796_500_000_000,
    }
}

fn record(findings: Vec<ExternalFinding>, steps: Vec<StepStatus>) -> ExternalRecord {
    ExternalRecord {
        engagement_id: "eng-1".into(),
        started_ms: 1_796_500_000_000,
        finished_ms: Some(1_796_500_060_000),
        state: "done".into(),
        steps,
        hostnames: vec![],
        findings,
    }
}

fn ok_steps() -> Vec<StepStatus> {
    vec![
        step(STEP_EMAIL, StepState::Ok, None),
        step(STEP_CT, StepState::Ok, None),
        step(STEP_EXPOSURE, StepState::Ok, None),
    ]
}

fn render_ext(e: &Engagement, a: Option<&Assessment>, r: Option<&ExternalRecord>) -> String {
    render_report(
        e,
        a,
        r,
        &audit(),
        "0.1.0",
        1_796_400_000_000,
        1_796_600_000_000,
    )
}

#[test]
fn authorisation_lists_domains_and_addresses() {
    let h = render_ext(&eng_ext(), Some(&asm(vec![])), None);
    let start = h.find("<h2>Authorisation</h2>").unwrap();
    let card = &h[start..start + h[start..].find("</section>").unwrap()];
    assert!(card.contains("private ranges 192.168.1.0/24"), "{card}");
    assert!(card.contains("domains example.com"), "{card}");
    assert!(card.contains("public addresses 1.1.1.1"), "{card}");
    // Ranges only: the parts that are empty are left out.
    let h = render_ext(&eng("X"), Some(&asm(vec![])), None);
    let start = h.find("<h2>Authorisation</h2>").unwrap();
    let card = &h[start..start + h[start..].find("</section>").unwrap()];
    assert!(
        card.contains("agreed scope: private ranges 192.168.1.0/24."),
        "{card}"
    );
    assert!(!card.contains("domains") && !card.contains("public addresses"));
}

#[test]
fn external_section_only_with_a_record() {
    let a = asm(vec![]);
    let h = render_ext(&eng_ext(), Some(&a), None);
    assert!(!h.contains("External posture"));
    let r = record(vec![], ok_steps());
    let h = render_ext(&eng_ext(), Some(&a), Some(&r));
    let at = h.find("<h2>External posture</h2>").expect("section");
    assert!(h.find("Potential").unwrap() < at);
    assert!(at < h.find("Appendix: record of authorised activity").unwrap());
    assert!(h.contains("Last run: 2026-"));
}

#[test]
fn external_sources_and_what_was_sent() {
    let r = record(
        vec![],
        vec![
            step(STEP_EMAIL, StepState::Ok, None),
            step(
                STEP_CT,
                StepState::Failed,
                Some("1 of 1 lookups failed; example.com: the request timed out"),
            ),
            step(
                STEP_EXPOSURE,
                StepState::Skipped,
                Some("switched off in the daemon's config (external.internetdb = false)"),
            ),
        ],
    );
    let h = render_ext(&eng_ext(), Some(&asm(vec![])), Some(&r));
    assert!(h.contains("Email records (DNS)"));
    assert!(h.contains("Certificate transparency (crt.sh)"));
    assert!(h.contains("Shodan InternetDB"));
    assert!(h.contains("<td>OK</td>"));
    assert!(h.contains("Failed: 1 of 1 lookups failed"));
    assert!(h.contains("Not run: switched off"));
    assert!(h.contains("No request went to the client's web, mail or other hosts"));
    assert!(h.contains("its DNS resolver may have been the client's own server"));
    assert!(h.contains("answered by the domain's own name servers, which the client may run."));
    // A cancelled run says so.
    let mut c = r.clone();
    c.state = "cancelled".into();
    let h = render_ext(&eng_ext(), Some(&asm(vec![])), Some(&c));
    assert!(h.contains(" (cancelled)"));
}

#[test]
fn external_findings_have_numbered_steps_and_hostnames() {
    let mut r = record(
        vec![ext_finding(
            CHECK_DMARC,
            "example.com",
            "p_none",
            Severity::Medium,
            "open",
        )],
        ok_steps(),
    );
    r.hostnames = vec![DomainHostnames {
        domain: "example.com".into(),
        names: vec!["example.com".into(), "www.example.com".into()],
        truncated: true,
        updated_ms: 1,
    }];
    let h = render_ext(&eng_ext(), Some(&asm(vec![])), Some(&r));
    let at = h.find("<h2>External posture</h2>").unwrap();
    let sec = &h[at..];
    assert!(sec.contains("<ol class=\"steps\">"));
    assert!(sec.contains("card sev-medium"));
    assert!(sec.contains("example.com (2 hostnames)"));
    assert!(sec.contains("example.com, www.example.com"));
    assert!(sec.contains(
        "This list may be incomplete: it was cut at 500 hostnames, or the crt.sh answer was not read in full."
    ));
}

#[test]
fn summary_counts_open_external_findings() {
    let r = record(
        vec![
            ext_finding(CHECK_SPF, "example.com", "all_pass", Severity::High, "open"),
            ext_finding(CHECK_SPF, "example.com", "ptr", Severity::Low, "open"),
            ext_finding(CHECK_CT, "www.example.com", "expiry", Severity::Low, "open"),
            ext_finding(
                CHECK_DMARC,
                "example.com",
                "p_none",
                Severity::Medium,
                "resolved",
            ),
        ],
        ok_steps(),
    );
    let h = render_ext(&eng_ext(), Some(&asm(vec![])), Some(&r));
    assert!(
        h.contains("External posture: 3 open finding(s): 1 high, 2 low."),
        "{h}"
    );
    // The resolved one is not shown.
    assert!(!h.contains("ext.dmarc p_none"));
    let r = record(vec![], ok_steps());
    let h = render_ext(&eng_ext(), Some(&asm(vec![])), Some(&r));
    assert!(h.contains("External posture: no open findings."));
}

#[test]
fn findings_of_targets_off_the_engagement_are_not_shown() {
    let mut gone = ext_finding(CHECK_SPF, "gone.example", "missing", Severity::High, "open");
    gone.entry = "gone.example".into();
    let mut off_addr = ext_finding(CHECK_EXPOSURE, "2.2.2.2", "listing", Severity::Info, "open");
    off_addr.entry = "2.2.2.2".into();
    let mut on_addr = ext_finding(CHECK_EXPOSURE, "1.1.1.1", "vulns", Severity::Medium, "open");
    on_addr.entry = "1.1.1.1".into();
    let mut r = record(
        vec![
            gone,
            off_addr,
            on_addr,
            ext_finding(CHECK_SPF, "example.com", "ptr", Severity::Low, "open"),
        ],
        ok_steps(),
    );
    r.hostnames = vec![DomainHostnames {
        domain: "gone.example".into(),
        names: vec!["www.gone.example".into()],
        truncated: false,
        updated_ms: 1,
    }];
    let h = render_ext(&eng_ext(), Some(&asm(vec![])), Some(&r));
    assert!(!h.contains("gone.example"), "{h}");
    assert!(!h.contains("2.2.2.2"), "{h}");
    assert!(h.contains("ext.exposure vulns on 1.1.1.1"));
    assert!(
        h.contains("External posture: 2 open finding(s): 1 medium, 1 low."),
        "{h}"
    );
}

#[test]
fn hostile_external_text_is_escaped() {
    let mut r = record(
        vec![ext_finding(
            CHECK_CT,
            "<script>y</script>.example.com",
            "expiry",
            Severity::Low,
            "open",
        )],
        vec![step(STEP_EMAIL, StepState::Failed, Some("<b>x</b>"))],
    );
    r.hostnames = vec![DomainHostnames {
        domain: "example.com".into(),
        names: vec!["<script>x</script>.example.com".into()],
        truncated: false,
        updated_ms: 1,
    }];
    let h = render_ext(&eng_ext(), Some(&asm(vec![])), Some(&r));
    assert!(h.contains("&lt;script&gt;"));
    assert!(!h.contains("<script>x") && !h.contains("<script>y") && !h.contains("<b>x"));
}

#[test]
fn report_without_device_assessment() {
    let r = record(vec![], ok_steps());
    let h = render_ext(&eng_ext(), None, Some(&r));
    assert!(h.contains("No device assessment was run for this engagement."));
    assert!(!h.contains("Confirmed and likely findings"));
    assert!(!h.contains("Methodology"));
    assert!(h.contains("<h2>External posture</h2>"));
    assert!(h.contains("Appendix: record of authorised activity"));
}
