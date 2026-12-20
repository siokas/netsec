//! The NIS2 readiness report: one self-contained HTML document in the BACKLOG style.

use std::fmt::Write as _;

use super::Status;
use super::view::{ControlView, Nis2View};
use crate::engagement::Engagement;
use crate::report::{CSS, date, datetime, esc};

/// The fixed statement of what this report is and is not.
const STATEMENT: &str = "This is a readiness assessment against the cybersecurity risk-management measures of Article 21(2) of Directive (EU) 2022/2555 (NIS2). It is not a certification and does not establish compliance. Most NIS2 obligations are organisational and rest with the organisation; its management body approves and oversees the measures and is accountable for them (Article 20). Automatic results come from netsec's technical checks of the scope listed below and cover only what those checks can see.";

const NIS2_CSS: &str = ".s-met{border-top-color:#3ecf8e}.s-partly_met{border-top-color:#f2c94c}.s-not_met{border-top-color:#ff4d6a}.s-not_applicable,.s-not_assessed,.s-not_answered{border-top-color:#8896b3}\
.b-met{background:#3ecf8e;color:#02200f}.b-partly_met{background:#f2c94c;color:#221b02}.b-not_met{background:#ff4d6a;color:#1a0710}";

/// Human label for a status.
fn label(s: Status) -> &'static str {
    match s {
        Status::Met => "Met",
        Status::PartlyMet => "Partly met",
        Status::NotMet => "Not met",
        Status::NotApplicable => "Not applicable",
        Status::NotAssessed => "Not assessed",
        Status::NotAnswered => "Not answered",
    }
}

fn key(s: Status) -> &'static str {
    match s {
        Status::Met => "met",
        Status::PartlyMet => "partly_met",
        Status::NotMet => "not_met",
        Status::NotApplicable => "not_applicable",
        Status::NotAssessed => "not_assessed",
        Status::NotAnswered => "not_answered",
    }
}

fn badge(s: Status) -> String {
    format!("<span class=\"badge b-{}\">{}</span>", key(s), label(s))
}

/// Evidence lines printed per control; the rest is counted.
pub const EVIDENCE_LINES_MAX: usize = 25;

/// The gap register's priority: the answer's, or the one defaulted from the computed status.
fn priority_label(c: &ControlView) -> String {
    use super::answers::Priority::*;
    let Some((p, defaulted)) = c.effective_priority() else {
        return "-".into();
    };
    let name = match p {
        High => "High",
        Medium => "Medium",
        Low => "Low",
    };
    if defaulted {
        format!("{name} (default)")
    } else {
        name.into()
    }
}

/// Render the NIS2 readiness report for one engagement.
pub fn render_nis2_report(
    eng: &Engagement,
    view: &Nis2View,
    tool_version: &str,
    now_ms: i64,
) -> String {
    let mut o = String::with_capacity(32 * 1024);
    let _ = write!(
        o,
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<title>NIS2 readiness assessment - {}</title><style>{}{}</style></head><body><main>",
        esc(&eng.client),
        CSS,
        NIS2_CSS
    );
    // The BACKLOG logo image is not embedded; this slot is for it.
    o.push_str("<!-- logo slot: replace the text wordmark with the BACKLOG logo -->");
    let _ = write!(
        o,
        "<header><div class=\"wordmark\">BACKLOG</div><h1>NIS2 readiness assessment</h1>\
<p><strong>Client:</strong> {}<br><strong>Report date:</strong> {}<br><strong>Catalogue:</strong> {}",
        esc(&eng.client),
        date(now_ms),
        esc(&view.catalogue_version)
    );
    if view.draft {
        o.push_str("<br><strong>Draft catalogue: wording not yet legally reviewed.</strong>");
    }
    o.push_str("</p></header>");

    // What this report is, with the scope the automatic checks covered.
    let mut scope = Vec::new();
    if !eng.scope.is_empty() {
        scope.push(format!(
            "private ranges {}",
            eng.scope
                .iter()
                .map(|n| esc(&n.to_string()))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if !eng.domains.is_empty() {
        scope.push(format!(
            "domains {}",
            eng.domains
                .iter()
                .map(|d| esc(d))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if !eng.public_addresses.is_empty() {
        scope.push(format!(
            "public addresses {}",
            eng.public_addresses
                .iter()
                .map(|a| esc(&a.to_string()))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    let _ = write!(
        o,
        "<section class=\"card\"><h2>What this report is</h2><p>{}</p><p class=\"muted\"><strong>Scope:</strong> {}</p></section>",
        esc(STATEMENT),
        if scope.is_empty() {
            "none recorded".to_string()
        } else {
            scope.join("; ")
        }
    );

    // Summary.
    let counts = view.counts();
    o.push_str("<section><h2>Summary</h2><div class=\"summary\">");
    for s in [
        Status::Met,
        Status::PartlyMet,
        Status::NotMet,
        Status::NotApplicable,
        Status::NotAssessed,
        Status::NotAnswered,
    ] {
        let _ = write!(
            o,
            "<div class=\"card s-{}\"><div class=\"n\">{}</div>{}</div>",
            key(s),
            counts.get(&s).copied().unwrap_or(0),
            label(s)
        );
    }
    o.push_str(
        "</div><table><tr><th>Measure</th><th>Title</th><th>Controls</th><th>Status</th></tr>",
    );
    for m in &view.measures {
        let cs: Vec<&ControlView> = view
            .controls
            .iter()
            .filter(|c| c.control.measure == m.id)
            .collect();
        let met = cs.iter().filter(|c| c.effective == Status::Met).count();
        let open = cs
            .iter()
            .filter(|c| {
                matches!(
                    c.effective,
                    Status::NotMet | Status::PartlyMet | Status::NotAnswered | Status::NotAssessed
                )
            })
            .count();
        let _ = write!(
            o,
            "<tr><td>{}</td><td>{}</td><td>{} of {} met</td><td>{}</td></tr>",
            esc(&m.article),
            esc(&m.title),
            met,
            cs.len(),
            if open == 0 {
                "No open gaps".to_string()
            } else {
                format!("{open} open")
            }
        );
    }
    o.push_str("</table></section>");

    // Gap register.
    o.push_str("<section><h2>Gap register</h2>");
    let gaps = view.gaps();
    if gaps.is_empty() {
        o.push_str("<p class=\"empty\">No open gaps.</p>");
    } else {
        o.push_str("<table><tr><th>Control</th><th>Status</th><th>Priority</th><th>Owner</th><th>Target date</th></tr>");
        for g in gaps {
            let a = g.answer.as_ref();
            let _ = write!(
                o,
                "<tr><td>{} {}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                esc(&g.control.id),
                esc(&g.control.title),
                badge(g.effective),
                priority_label(g),
                esc(a
                    .map(|a| a.owner.as_str())
                    .filter(|o| !o.trim().is_empty())
                    .unwrap_or("-")),
                esc(a.and_then(|a| a.target_date.as_deref()).unwrap_or("-"))
            );
        }
        o.push_str("</table>");
    }
    o.push_str("</section>");

    // Per-measure detail.
    o.push_str("<section><h2>Measures in detail</h2>");
    for m in &view.measures {
        let _ = write!(o, "<h3>{} {}</h3>", esc(&m.article), esc(&m.title));
        for c in view.controls.iter().filter(|c| c.control.measure == m.id) {
            let _ = write!(
                o,
                "<article class=\"card s-{}\"><h3>{} {}</h3><p>{}</p><p>{}</p>",
                key(c.effective),
                esc(&c.control.id),
                esc(&c.control.title),
                badge(c.effective),
                esc(&c.control.question)
            );
            if let Some(auto) = &c.auto {
                let _ = write!(
                    o,
                    "<p class=\"muted\">Automatic result: {}{}</p>",
                    label(auto.status),
                    auto.as_of_ms
                        .map(|ms| format!(" (as of {})", datetime(ms)))
                        .unwrap_or_default()
                );
                if !auto.evidence.is_empty() {
                    o.push_str("<ul>");
                    for e in auto.evidence.iter().take(EVIDENCE_LINES_MAX) {
                        let _ = write!(o, "<li>{}</li>", esc(e));
                    }
                    let more = auto.evidence.len().saturating_sub(EVIDENCE_LINES_MAX);
                    if more > 0 {
                        let _ = write!(
                            o,
                            "<li class=\"muted\">{more} more lines; see the assessment report</li>"
                        );
                    }
                    o.push_str("</ul>");
                }
            }
            if let Some(a) = &c.answer {
                o.push_str("<dl>");
                if let Some(r) = &a.override_reason {
                    let _ = write!(o, "<dt>Override</dt><dd>{}</dd>", esc(r));
                }
                if !a.note.is_empty() {
                    let _ = write!(o, "<dt>Note</dt><dd>{}</dd>", esc(&a.note));
                }
                if !a.owner.is_empty() {
                    let _ = write!(o, "<dt>Owner</dt><dd>{}</dd>", esc(&a.owner));
                }
                if let Some(d) = &a.target_date {
                    let _ = write!(o, "<dt>Target</dt><dd>{}</dd>", esc(d));
                }
                let _ = write!(
                    o,
                    "<dt>Recorded</dt><dd>{}</dd></dl>",
                    datetime(a.updated_ms)
                );
            }
            o.push_str("</article>");
        }
    }
    o.push_str("</section>");

    // Evidence sources: the linked device scans, the netsec assessment, the external run and
    // the imports the automatic results were read from.
    o.push_str("<section><h2>Evidence sources</h2>");
    if view.sources.is_empty() {
        o.push_str("<p class=\"empty\">No netsec run or import was available.</p>");
    } else {
        o.push_str("<ul>");
        for l in &view.sources {
            let _ = write!(o, "<li>{}</li>", esc(l));
        }
        o.push_str("</ul>");
    }
    o.push_str("</section>");

    let _ = write!(
        o,
        "<footer>BACKLOG I.K.E. - <a href=\"https://backlog.gr\">backlog.gr</a> - Confidential, prepared for {}. \
Generated by netsec {}. Page numbers are added when printed.</footer></main></body></html>",
        esc(&eng.client),
        esc(tool_version)
    );
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nis2::answers::{Answer, Priority};
    use crate::nis2::evidence::Snapshot;
    use crate::nis2::view::build_view;
    use std::collections::BTreeMap;

    fn eng(client: &str) -> Engagement {
        serde_json::from_value(serde_json::json!({
            "id": "e1", "client": client, "scope": ["10.0.0.0/24"],
            "authorised_by": "X", "authorisation_note": null,
            "starts_ms": 0, "ends_ms": 1, "intrusive": [], "created_ms": 0,
            "state": "active", "domains": ["example.com"], "public_addresses": []
        }))
        .unwrap()
    }

    fn snap() -> Snapshot<'static> {
        Snapshot {
            now_ms: 1_800_000_000_000,
            networks: vec![],
            assessment: None,
            cve_data: true,
            has_domains: false,
            has_public_addresses: false,
            external: None,
            imports: &[],
        }
    }

    fn ans(status: Status, p: Priority, date: Option<&str>, note: &str, owner: &str) -> Answer {
        Answer {
            status,
            note: note.into(),
            owner: owner.into(),
            priority: p,
            target_date: date.map(str::to_string),
            override_reason: None,
            updated_ms: 1_800_000_000_000,
        }
    }

    fn render(view: &Nis2View, client: &str) -> String {
        render_nis2_report(&eng(client), view, "1.2.3", 1_800_000_000_000)
    }

    #[test]
    fn contains_the_fixed_statement_verbatim() {
        let h = render(&build_view(&snap(), None), "Acme");
        assert!(h.contains(esc(STATEMENT).as_str()));
        assert!(h.contains("<html lang=\"en\">"));
        assert!(h.contains("NIS2 readiness assessment"));
    }

    #[test]
    fn draft_marker_follows_the_flag() {
        let mut v = build_view(&snap(), None);
        v.draft = true;
        assert!(render(&v, "Acme").contains("Draft catalogue: wording not yet legally reviewed."));
        v.draft = false;
        assert!(!render(&v, "Acme").contains("Draft catalogue"));
    }

    #[test]
    fn hostile_text_is_escaped() {
        let mut m = BTreeMap::new();
        m.insert(
            "a.policy".to_string(),
            ans(
                Status::NotMet,
                Priority::High,
                None,
                "<script>n</script>",
                "<script>o</script>",
            ),
        );
        let mut v = build_view(&snap(), Some(&m));
        v.controls[0].auto = Some(crate::nis2::evidence::AutoResult {
            status: Status::NotMet,
            evidence: vec!["<script>e</script> & \"q\"".into()],
            as_of_ms: Some(1_800_000_000_000),
        });
        let h = render(&v, "<script>c</script>");
        assert!(!h.contains("<script>"));
        assert!(h.contains("&lt;script&gt;c"));
        assert!(h.contains("&lt;script&gt;n"));
        assert!(h.contains("&lt;script&gt;o"));
        assert!(h.contains("&lt;script&gt;e"));
    }

    #[test]
    fn gap_register_follows_gaps_order() {
        let mut m = BTreeMap::new();
        m.insert(
            "a.policy".to_string(),
            ans(Status::NotMet, Priority::Low, None, "", ""),
        );
        m.insert(
            "b.process".to_string(),
            ans(Status::NotMet, Priority::High, Some("2027-01-01"), "", ""),
        );
        let v = build_view(&snap(), Some(&m));
        let h = render(&v, "Acme");
        let start = h.find("<h2>Gap register</h2>").unwrap();
        let end = h[start..].find("</section>").unwrap() + start;
        let reg = &h[start..end];
        let mut last = 0;
        for g in v.gaps() {
            let id = format!("<td>{} ", esc(&g.control.id));
            let pos = reg.find(&id).unwrap_or_else(|| panic!("missing {id}"));
            assert!(pos >= last, "{id} out of order");
            last = pos;
        }
    }

    #[test]
    fn avoids_compliance_claims() {
        let h = render(&build_view(&snap(), None), "Acme");
        assert!(!h.contains("is compliant"));
        assert!(!h.contains("certified"));
    }

    #[test]
    fn empty_snapshot_renders_auto_controls_not_assessed() {
        let v = build_view(&snap(), None);
        let h = render(&v, "Acme");
        assert!(h.ends_with("</html>"));
        let autos: Vec<_> = v.controls.iter().filter(|c| c.auto.is_some()).collect();
        assert!(!autos.is_empty());
        for c in autos {
            assert_eq!(c.effective, Status::NotAssessed);
        }
        assert!(h.contains("Not assessed"));
    }

    #[test]
    fn evidence_lines_are_capped_and_the_report_stays_bounded() {
        // R-I3: 5000 evidence lines on every automatic control still fit in one frame.
        const ONE_MIB: usize = 1024 * 1024;
        let mut v = build_view(&snap(), None);
        for c in v.controls.iter_mut().filter(|c| c.auto.is_some()) {
            c.auto.as_mut().unwrap().evidence = (0..5000)
                .map(|i| format!("Assessment 2026-12-18: finding {i} on 10.0.0.{}", i % 250))
                .collect();
        }
        let h = render(&v, "Acme");
        assert!(h.len() < ONE_MIB, "{} bytes", h.len());
        assert!(h.contains("4975 more lines; see the assessment report"));
        assert!(h.contains("finding 24 on"));
        assert!(!h.contains("finding 25 on"));
    }

    #[test]
    fn evidence_sources_list_sources_not_finding_lines() {
        let mut v = build_view(&snap(), None);
        v.controls[0].auto = Some(crate::nis2::evidence::AutoResult {
            status: Status::NotMet,
            evidence: vec!["Assessment 2026-12-18: Telnet (telnet.open) on 10.0.0.5".into()],
            as_of_ms: None,
        });
        v.sources = vec![
            "Devices scan of 10.0.0.0/24 on 2026-12-18: 23 devices in scope".into(),
            "Nessus import of <scan>.nessus on 2026-12-17".into(),
        ];
        let h = render(&v, "Acme");
        let start = h.find("<h2>Evidence sources</h2>").unwrap();
        let sec = &h[start..];
        assert!(sec.contains("Devices scan of 10.0.0.0/24 on 2026-12-18: 23 devices in scope"));
        assert!(sec.contains("Nessus import of &lt;scan&gt;.nessus"));
        assert!(!sec.contains("telnet.open"));
        v.sources.clear();
        assert!(render(&v, "Acme").contains("No netsec run or import was available."));
    }

    #[test]
    fn header_and_register_details() {
        let mut m = BTreeMap::new();
        m.insert(
            "a.policy".to_string(),
            ans(Status::NotMet, Priority::Low, None, "", "  "),
        );
        let v = build_view(&snap(), Some(&m));
        let h = render(&v, "Acme");
        assert!(h.contains("<strong>Catalogue:</strong> 2026.1"));
        assert!(!h.contains("Catalogue 2026.1"));
        let start = h.find("<h2>Gap register</h2>").unwrap();
        let reg = &h[start..];
        let row = &reg[reg.find("<td>a.policy ").unwrap()..];
        let row = &row[..row.find("</tr>").unwrap()];
        // Blank owner shows a dash.
        assert!(row.ends_with("<td>Low</td><td>-</td><td>-</td>"), "{row}");
        // An unanswered automatic control shows its defaulted priority.
        let row = &reg[reg.find("<td>e.kev ").unwrap()..];
        assert!(row.contains("<td>Low (default)</td>"), "{row}");
    }
}
