//! Client-facing BACKLOG assessment report: one self-contained HTML document.
//!
//! Pure function: returns a `String`, performs no I/O, references no external assets.
//! Every dynamic value is HTML-escaped. No credential-like data exists in the inputs and none
//! is rendered.

use std::collections::BTreeMap;
use std::fmt::Write;

use netsec_proto::v1::Severity;

use crate::audit::AuditEntry;
use crate::cvedb::epss::score_date;
use crate::cvedb::r#match::Confidence;
use crate::engagement::Engagement;
use crate::external::{
    ExternalFinding, ExternalRecord, STEP_CT, STEP_EMAIL, STEP_EXPOSURE, StepState,
    entry_on_engagement,
};
use crate::import::{EngagementImports, Tool};
use crate::remediation;
use crate::run::{Assessment, StoredFinding};

/// Escape text for HTML element content and quoted attribute values.
pub fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            _ => o.push(c),
        }
    }
    o
}

fn sev_name(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "Critical",
        Severity::High => "High",
        Severity::Medium => "Medium",
        Severity::Low => "Low",
        Severity::Info => "Info",
    }
}

fn conf_name(c: Confidence) -> &'static str {
    match c {
        Confidence::Confirmed => "Confirmed",
        Confidence::Likely => "Likely",
        Confidence::Potential => "Potential",
    }
}

/// Findings with at least this EPSS score are counted in the summary.
pub const EPSS_NOTABLE: f32 = 0.10;

/// EPSS score as a percentage with one decimal: `0.94358` gives `94.4%`.
pub fn epss_pct(score: f32) -> String {
    format!("{:.1}%", score * 100.0)
}

/// UTC civil date (YYYY-MM-DD) from epoch milliseconds.
pub fn date(ms: i64) -> String {
    let z = ms.div_euclid(86_400_000) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

/// UTC date and time from epoch milliseconds.
pub fn datetime(ms: i64) -> String {
    let s = ms.div_euclid(1000).rem_euclid(86_400);
    format!(
        "{} {:02}:{:02}:{:02} UTC",
        date(ms),
        s / 3600,
        s % 3600 / 60,
        s % 60
    )
}

fn sort_findings(v: &mut [&StoredFinding]) {
    v.sort_by(|a, b| {
        let (a, b) = (&a.finding, &b.finding);
        let cmp_f32 = |x: Option<f32>, y: Option<f32>| {
            y.unwrap_or(0.0)
                .partial_cmp(&x.unwrap_or(0.0))
                .unwrap_or(std::cmp::Ordering::Equal)
        };
        b.severity
            .cmp(&a.severity)
            .then(b.kev.cmp(&a.kev))
            .then_with(|| cmp_f32(a.epss, b.epss))
            .then_with(|| cmp_f32(a.cvss, b.cvss))
    });
}

/// Remediation as a numbered list when it has several steps, as plain text otherwise.
fn steps_html(text: &str) -> String {
    let steps = remediation::steps(text);
    if steps.len() < 2 {
        return esc(text);
    }
    let mut o = String::from("<ol class=\"steps\">");
    for s in steps {
        let _ = write!(o, "<li>{}</li>", esc(s));
    }
    o.push_str("</ol>");
    o
}

/// One row of "Recommended actions": what to do on one port, and how much it settles.
struct Action {
    device: String,
    port: Option<u16>,
    /// `(product, version)` of an upgrade step; several findings merge into the newest version.
    upgrade: Option<(String, String)>,
    text: String,
    findings: usize,
    severity: Severity,
    fix_first: bool,
}

/// Groups the findings' first steps per device and port, in the order given (most urgent first).
/// Upgrades of one product on one port become a single row naming the newest fixed version.
fn actions(sorted: &[&StoredFinding]) -> Vec<Action> {
    let mut out: Vec<Action> = Vec::new();
    for sf in sorted {
        let f = &sf.finding;
        let Some(head) = remediation::headline(&f.remediation) else {
            continue;
        };
        let upgrade = remediation::parse_upgrade(head).map(|(p, v)| (p.to_string(), v.to_string()));
        let first = remediation::fix_first(f.kev, f.epss);
        let same = out.iter_mut().find(|a| {
            a.device == f.device_ip
                && a.port == f.port
                && match (&a.upgrade, &upgrade) {
                    (Some((p, _)), Some((q, _))) => p == q,
                    (None, None) => a.text == head,
                    _ => false,
                }
        });
        match same {
            Some(a) => {
                a.findings += 1;
                a.severity = a.severity.max(f.severity);
                a.fix_first |= first;
                if let (Some((_, have)), Some((_, new))) = (&mut a.upgrade, &upgrade)
                    && crate::cvedb::r#match::newer(new, have)
                {
                    have.clone_from(new);
                }
            }
            None => out.push(Action {
                device: f.device_ip.clone(),
                port: f.port,
                upgrade,
                text: head.to_string(),
                findings: 1,
                severity: f.severity,
                fix_first: first,
            }),
        }
    }
    out
}

fn actions_section(o: &mut String, sorted: &[&StoredFinding]) {
    let rows = actions(sorted);
    if rows.is_empty() {
        return;
    }
    o.push_str(
        "<section><h2>Recommended actions</h2><p class=\"muted\">The first step for each affected service, \
most urgent first. The full steps are listed with each finding. These are general hardening steps: \
netsec does not sign in to devices, so check each one against the device before you apply it.</p>\
<table><thead><tr><th>#</th><th>Device</th><th>Action</th><th>Findings</th></tr></thead><tbody>",
    );
    for (i, a) in rows.iter().enumerate() {
        let place = match a.port {
            Some(p) => format!("{}:{p}", esc(&a.device)),
            None => esc(&a.device),
        };
        let text = match &a.upgrade {
            Some((p, v)) => format!("Upgrade {p} to {v} or later."),
            None => a.text.clone(),
        };
        let sev = sev_name(a.severity);
        let first = if a.fix_first {
            "<span class=\"badge kev\">Fix first</span>"
        } else {
            ""
        };
        let _ = write!(
            o,
            "<tr><td>{}</td><td>{place}</td><td>{first}{}</td><td>{} <span class=\"badge b-{}\">{sev}</span></td></tr>",
            i + 1,
            esc(&text),
            a.findings,
            sev.to_lowercase()
        );
    }
    o.push_str("</tbody></table></section>");
}

fn card(o: &mut String, sf: &StoredFinding) {
    let f = &sf.finding;
    let sev = sev_name(f.severity);
    let _ = write!(
        o,
        "<article class=\"card sev-{}\"><header><span class=\"badge b-{}\">{}</span>",
        sev.to_lowercase(),
        sev.to_lowercase(),
        sev
    );
    if f.kev {
        o.push_str("<span class=\"badge kev\">KEV: known exploited</span>");
    }
    if let Some(e) = f.epss {
        let _ = write!(o, "<span class=\"badge epss\">EPSS {}</span>", epss_pct(e));
    }
    let _ = write!(
        o,
        "<span class=\"badge conf\">{}</span><h3>{}</h3></header><dl>",
        conf_name(f.confidence),
        esc(&f.title)
    );
    let mac = if f.device_mac.is_empty() {
        String::new()
    } else {
        format!(" ({})", esc(&f.device_mac))
    };
    let _ = write!(o, "<dt>Device</dt><dd>{}{}</dd>", esc(&f.device_ip), mac);
    if let Some(p) = f.port {
        let _ = write!(o, "<dt>Port</dt><dd>{p}</dd>");
    }
    if let Some(id) = &f.cve_id {
        let safe = !id.is_empty() && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
        if safe {
            let _ = write!(
                o,
                "<dt>CVE</dt><dd><a href=\"https://nvd.nist.gov/vuln/detail/{0}\">{0}</a></dd>",
                esc(id)
            );
        } else {
            let _ = write!(o, "<dt>CVE</dt><dd>{}</dd>", esc(id));
        }
    }
    if f.cve_id.is_none() && !f.cves.is_empty() {
        // Imported plugin findings list their CVE ids; they come from a file, so every one is escaped.
        let ids: Vec<String> = f
            .cves
            .iter()
            .map(|id| {
                let safe =
                    !id.is_empty() && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
                if safe {
                    format!(
                        "<a href=\"https://nvd.nist.gov/vuln/detail/{0}\">{0}</a>",
                        esc(id)
                    )
                } else {
                    esc(id)
                }
            })
            .collect();
        let _ = write!(o, "<dt>CVE</dt><dd>{}</dd>", ids.join(", "));
    }
    if let Some(c) = f.cvss {
        let _ = write!(o, "<dt>CVSS</dt><dd>{c:.1}</dd>");
    }
    let _ = write!(
        o,
        "<dt>Evidence</dt><dd><pre>{}</pre></dd><dt>Remediation</dt><dd>{}</dd>",
        esc(&f.evidence),
        steps_html(&f.remediation)
    );
    let mut src: Vec<String> = f.sources.iter().map(|s| esc(s)).collect();
    if src.is_empty() {
        src.push(esc(&f.check_id));
    }
    let _ = write!(
        o,
        "<dt>Checks</dt><dd>{}</dd></dl></article>",
        src.join(", ")
    );
}

fn section(o: &mut String, title: &str, intro: &str, items: &[&StoredFinding], cls: &str) {
    let _ = write!(
        o,
        "<section class=\"{cls}\"><h2>{}</h2><p class=\"muted\">{}</p>",
        esc(title),
        esc(intro)
    );
    if items.is_empty() {
        o.push_str("<p class=\"empty\">No findings in this category.</p>");
    }
    for sf in items {
        card(o, sf);
    }
    o.push_str("</section>");
}

/// Severities from most to least severe.
const SEVERITIES: [Severity; 5] = [
    Severity::Critical,
    Severity::High,
    Severity::Medium,
    Severity::Low,
    Severity::Info,
];

/// `External posture: 3 open finding(s): 1 high, 2 low.`
fn external_summary(open: &[&ExternalFinding]) -> String {
    if open.is_empty() {
        return "External posture: no open findings.".into();
    }
    let parts: Vec<String> = SEVERITIES
        .iter()
        .filter_map(|s| {
            let n = open.iter().filter(|f| f.severity == *s).count();
            (n > 0).then(|| format!("{n} {}", sev_name(*s).to_lowercase()))
        })
        .collect();
    format!(
        "External posture: {} open finding(s): {}.",
        open.len(),
        parts.join(", ")
    )
}

fn ext_card(o: &mut String, f: &ExternalFinding) {
    let sev = sev_name(f.severity);
    let low = sev.to_lowercase();
    let _ = write!(
        o,
        "<article class=\"card sev-{low}\"><header><span class=\"badge b-{low}\">{sev}</span><h3>{}</h3></header><dl>\
<dt>Target</dt><dd>{}</dd><dt>Evidence</dt><dd><pre>{}</pre></dd><dt>Remediation</dt><dd>{}</dd>\
<dt>Checks</dt><dd>{}</dd></dl></article>",
        esc(&f.title),
        esc(&f.target),
        esc(&f.evidence),
        steps_html(&f.remediation),
        esc(&f.check_id)
    );
}

/// The "External posture" section: when it ran, each source's state, what was
/// sent where, the open findings and the hostnames per domain.
fn external_section(
    o: &mut String,
    eng: &Engagement,
    r: &ExternalRecord,
    open: &[&ExternalFinding],
) {
    let how = match r.state.as_str() {
        "cancelled" => " (cancelled)",
        "failed" => " (stopped: the audit log could not be written)",
        _ => "",
    };
    let _ = write!(
        o,
        "<section><h2>External posture</h2><p>Last run: {}{how}</p>\
<table><thead><tr><th>Source</th><th>State</th></tr></thead><tbody>",
        datetime(r.started_ms)
    );
    for (step, name) in [
        (STEP_EMAIL, "Email records (DNS)"),
        (STEP_CT, "Certificate transparency (crt.sh)"),
        (STEP_EXPOSURE, "Shodan InternetDB"),
    ] {
        let st = r.steps.iter().find(|s| s.step == step);
        let msg = st.and_then(|s| s.message.as_deref()).unwrap_or("");
        let state = match st.map(|s| s.state) {
            Some(StepState::Ok) => "OK".to_string(),
            Some(StepState::Failed) => format!("Failed: {msg}"),
            Some(StepState::Skipped) if msg.contains("switched off") => {
                "Not run: switched off".to_string()
            }
            Some(StepState::Skipped) => format!("Not run: {msg}"),
            None => "Not run".to_string(),
        };
        let _ = write!(o, "<tr><td>{name}</td><td>{}</td></tr>", esc(&state));
    }
    o.push_str(
        "</tbody></table><p class=\"muted\">What was sent: TXT and MX queries to this Mac's DNS resolvers; \
one HTTPS request per domain to crt.sh; when switched on, one HTTPS request per public address to Shodan InternetDB. \
No request went to the client's web, mail or other hosts, with two caveats: when this Mac was on the client's network, \
its DNS resolver may have been the client's own server, and DNS lookups are answered by the domain's own name servers, \
which the client may run.</p>",
    );
    if open.is_empty() {
        o.push_str("<p class=\"empty\">No open external findings.</p>");
    }
    for f in open {
        ext_card(o, f);
    }
    for h in r
        .hostnames
        .iter()
        .filter(|h| eng.domains.contains(&h.domain))
    {
        let names: Vec<String> = h.names.iter().map(|n| esc(n)).collect();
        let _ = write!(
            o,
            "<h3>{} ({} hostnames)</h3><p>{}</p>",
            esc(&h.domain),
            h.names.len(),
            names.join(", ")
        );
        if h.truncated {
            o.push_str(
                "<p class=\"muted\">This list may be incomplete: it was cut at 500 hostnames, or the crt.sh answer was not read in full.</p>",
            );
        }
    }
    o.push_str("</section>");
}

pub const CSS: &str = "\
:root{--navy:#0b1730;--card:#132243;--line:#233559;--text:#e8edf7;--muted:#a9b6d1;--accent:#4da3ff;--badge:#2a3b63;--pre:#0b1730}\
*{box-sizing:border-box}\
body{margin:0;background:var(--navy);color:var(--text);font-family:Inter,-apple-system,'Segoe UI',Roboto,sans-serif;line-height:1.55}\
main{max-width:980px;margin:0 auto;padding:32px 24px 64px}\
a{color:var(--accent)}\
.wordmark{font-weight:800;letter-spacing:.18em;font-size:1.4rem}\
h1{margin:.4em 0 .2em;font-size:1.9rem}h2{margin-top:2.2em;font-size:1.35rem}h3{margin:.5em 0;font-size:1.05rem}\
.muted{color:var(--muted)}.empty{color:var(--muted);font-style:italic}\
.card{background:var(--card);border:1px solid var(--line);border-top:4px solid var(--accent);border-radius:8px;padding:16px 20px;margin:16px 0;break-inside:avoid}\
.card>:first-child{margin-top:0}\
.steps{margin:0;padding-left:1.3em}.steps li{margin:.25em 0}\
.sev-critical{border-top-color:#ff4d6a}.sev-high{border-top-color:#ff8a3d}.sev-medium{border-top-color:#f2c94c}.sev-low{border-top-color:#4da3ff}.sev-info{border-top-color:#8896b3}\
.potential .card{border-style:dashed}\
.badge{display:inline-block;padding:2px 10px;border-radius:999px;font-size:.78rem;font-weight:700;margin-right:6px;background:var(--badge);color:var(--text)}\
.b-critical{background:#ff4d6a;color:#1a0710}.b-high{background:#ff8a3d;color:#1f0f02}.b-medium{background:#f2c94c;color:#221b02}.b-low{background:#4da3ff;color:#02172e}\
.kev{background:#fff;color:#a0001f}\
.epss{background:#fff;color:#0b1f3a}\
dl{display:grid;grid-template-columns:110px 1fr;gap:6px 14px;margin:0}dt{color:var(--muted)}dd{margin:0}\
pre{margin:0;white-space:pre-wrap;word-break:break-word;font-family:ui-monospace,Menlo,Consolas,monospace;font-size:.85rem;background:var(--pre);padding:8px;border-radius:6px}\
table{width:100%;border-collapse:collapse;font-size:.85rem;margin-top:12px}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top;word-break:break-word}\
.summary{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:12px;margin:16px 0}\
.summary .card{margin:0;text-align:center}.summary .n{font-size:1.8rem;font-weight:800}\
footer{margin-top:48px;border-top:1px solid var(--line);padding-top:12px;color:var(--muted);font-size:.85rem}\
@page{size:A4;margin:18mm 14mm 22mm;@bottom-right{content:'Page ' counter(page) ' of ' counter(pages)}}\
@media print{:root{--navy:#fff;--card:#f4f6fb;--line:#c3cde0;--text:#0b1730;--muted:#46546f;--accent:#1f6fd1;--badge:#dde4f1;--pre:#e9edf5}\
body{-webkit-print-color-adjust:exact;print-color-adjust:exact}.kev,.epss{border:1px solid var(--line)}}";

/// Render the full report. `a` is the device assessment and `ext` the external
/// record, either may be missing. `inventory_scanned_ms` is when the device
/// inventory was last scanned; `now_ms` is the generation time.
#[allow(clippy::too_many_arguments)] // the report's inputs are independent records
pub fn render_report(
    eng: &Engagement,
    a: Option<&Assessment>,
    ext: Option<&ExternalRecord>,
    imports: Option<&EngagementImports>,
    audit: &[AuditEntry],
    tool_version: &str,
    inventory_scanned_ms: i64,
    now_ms: i64,
) -> String {
    let findings: Vec<&StoredFinding> = a
        .map(|a| a.findings.as_slice())
        .unwrap_or(&[])
        .iter()
        .filter(|f| f.state != "resolved")
        .collect();
    let mut ext_open: Vec<&ExternalFinding> = ext
        .map(|r| r.findings.as_slice())
        .unwrap_or(&[])
        .iter()
        .filter(|f| f.state != "resolved" && entry_on_engagement(eng, &f.entry))
        .collect();
    ext_open.sort_by_key(|f| std::cmp::Reverse(f.severity));
    let count_sev = |s: Severity| findings.iter().filter(|f| f.finding.severity == s).count();
    let imported_only = findings.iter().filter(|f| f.only_imported()).count();
    let count_conf = |c: Confidence| {
        findings
            .iter()
            .filter(|f| !f.only_imported() && f.finding.confidence == c)
            .count()
    };
    let kev = findings.iter().filter(|f| f.finding.kev).count();

    let mut firm: Vec<&StoredFinding> = findings
        .iter()
        .copied()
        .filter(|f| !f.only_imported() && f.finding.confidence != Confidence::Potential)
        .collect();
    let mut potential: Vec<&StoredFinding> = findings
        .iter()
        .copied()
        .filter(|f| !f.only_imported() && f.finding.confidence == Confidence::Potential)
        .collect();
    let mut other: Vec<&StoredFinding> = findings
        .iter()
        .copied()
        .filter(|f| f.only_imported())
        .collect();
    sort_findings(&mut firm);
    sort_findings(&mut potential);
    sort_findings(&mut other);

    let mut o = String::with_capacity(16 * 1024);
    let _ = write!(
        o,
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<title>Vulnerability assessment report - {}</title><style>{}</style></head><body><main>",
        esc(&eng.client),
        CSS
    );
    // The BACKLOG logo image is not embedded; this slot is for it.
    o.push_str("<!-- logo slot: replace the text wordmark with the BACKLOG logo -->");
    let _ = write!(
        o,
        "<header><div class=\"wordmark\">BACKLOG</div><h1>Vulnerability assessment report</h1>\
<p><strong>Client:</strong> {}<br><strong>Report date:</strong> {}<br><strong>Engagement:</strong> {}</p></header>",
        esc(&eng.client),
        date(now_ms),
        esc(&eng.id)
    );

    let join = |v: Vec<String>| v.join(", ");
    let mut parts = Vec::new();
    if !eng.scope.is_empty() {
        parts.push(format!(
            "private ranges {}",
            join(eng.scope.iter().map(|n| esc(&n.to_string())).collect())
        ));
    }
    if !eng.domains.is_empty() {
        parts.push(format!(
            "domains {}",
            join(eng.domains.iter().map(|d| esc(d)).collect())
        ));
    }
    if !eng.public_addresses.is_empty() {
        parts.push(format!(
            "public addresses {}",
            join(
                eng.public_addresses
                    .iter()
                    .map(|a| esc(&a.to_string()))
                    .collect()
            )
        ));
    }
    let note = eng
        .authorisation_note
        .as_deref()
        .filter(|n| !n.is_empty())
        .map(|n| format!(" Note: {}", esc(n)))
        .unwrap_or_default();
    let _ = write!(
        o,
        "<section class=\"card\"><h2>Authorisation</h2>\
<p>This assessment was authorised by <strong>{}</strong> for the period {} to {}. \
Testing was limited to the agreed scope: {}.{}</p>",
        esc(&eng.authorised_by),
        date(eng.starts_ms),
        date(eng.ends_ms),
        parts.join("; "),
        note
    );
    // Reopen the authorisation card's closing tag to add the table inside it.
    if let Some(im) = imports.filter(|i| !i.records.is_empty()) {
        imported_results_table(&mut o, im);
    }
    o.push_str("</section>");

    let _ = write!(
        o,
        "<section><h2>Executive summary</h2><div class=\"summary\">"
    );
    for s in SEVERITIES {
        let _ = write!(
            o,
            "<div class=\"card sev-{}\"><div class=\"n\">{}</div>{}</div>",
            sev_name(s).to_lowercase(),
            count_sev(s),
            sev_name(s)
        );
    }
    let _ = write!(
        o,
        "</div><p><strong>{}</strong> finding(s) in total, <strong>{}</strong> listed in the CISA Known Exploited Vulnerabilities catalogue (KEV). \
Confirmed: {}, Likely: {}, Potential: {}.</p>",
        findings.len(),
        kev,
        count_conf(Confidence::Confirmed),
        count_conf(Confidence::Likely),
        count_conf(Confidence::Potential)
    );
    if imported_only > 0 {
        let _ = write!(
            o,
            "<p>{imported_only} open findings were reported by other tools and imported.</p>"
        );
    }
    let with_epss = findings.iter().filter(|f| f.finding.epss.is_some()).count();
    if with_epss > 0 {
        let notable = findings
            .iter()
            .filter(|f| f.finding.epss.is_some_and(|e| e >= EPSS_NOTABLE))
            .count();
        let date = a
            .and_then(|a| a.epss_info.as_deref())
            .and_then(score_date)
            .map(|d| format!(", score date {d}"))
            .unwrap_or_default();
        let _ = write!(
            o,
            "<p><strong>{notable}</strong> {} EPSS (Exploit Prediction Scoring System) estimates the probability that a vulnerability is exploited in the next 30 days. {}</p>",
            esc("finding(s) have an EPSS score of 10% or more."),
            esc(&format!("EPSS scores: FIRST.org{date}"))
        );
    }
    if ext.is_some() {
        let _ = write!(o, "<p>{}</p>", external_summary(&ext_open));
    }
    let Some(a) = a else {
        o.push_str(
            "<p class=\"muted\">No device assessment was run for this engagement.</p></section>",
        );
        if let Some(r) = ext {
            external_section(&mut o, eng, r, &ext_open);
        }
        appendix(&mut o, eng, audit);
        return o;
    };
    if a.import_only {
        o.push_str(
            "<p class=\"muted\">Methodology: netsec ran no device assessment for this engagement. \
The findings come from the imported files listed under Imported results.</p></section>",
        );
    } else {
        let _ = write!(
            o,
            "<p class=\"muted\">Methodology: the device inventory was last scanned on {}. Checks were run \
against that inventory by netsec {} between {} and {}. Only checks permitted by the engagement were sent.</p></section>",
            datetime(inventory_scanned_ms),
            esc(tool_version),
            datetime(a.started_ms),
            a.finished_ms
                .map_or_else(|| "(not finished)".to_string(), datetime)
        );
    }

    let mut by_urgency = findings.clone();
    sort_findings(&mut by_urgency);
    actions_section(&mut o, &by_urgency);

    // Affected devices overview.
    let mut devs: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    for f in &findings {
        *devs
            .entry((&f.finding.device_ip, &f.finding.device_mac))
            .or_default() += 1;
    }
    if !devs.is_empty() {
        o.push_str("<section><h2>Affected devices</h2><table><tr><th>IP</th><th>MAC</th><th>Findings</th></tr>");
        for ((ip, mac), n) in &devs {
            let _ = write!(
                o,
                "<tr><td>{}</td><td>{}</td><td>{n}</td></tr>",
                esc(ip),
                esc(mac)
            );
        }
        o.push_str("</table></section>");
    }

    section(
        &mut o,
        "Confirmed and likely findings",
        "Findings verified directly or strongly indicated by the evidence.",
        &firm,
        "firm",
    );
    section(
        &mut o,
        "Potential \u{2014} needs confirmation",
        "These findings are based on a version match only and have not been verified. Confirm before acting.",
        &potential,
        "potential",
    );
    if !other.is_empty() {
        other_tools_section(&mut o, &other);
    }
    if let Some(r) = ext {
        external_section(&mut o, eng, r, &ext_open);
    }
    appendix(&mut o, eng, audit);
    o
}

/// "Reported by other tools": imported-only findings, one sub-heading per tool.
fn other_tools_section(o: &mut String, items: &[&StoredFinding]) {
    o.push_str(
        "<section class=\"other\"><h2>Reported by other tools</h2><p class=\"muted\">\
These findings were reported by another scanner and imported from its result file. netsec did not verify them.</p>",
    );
    // A finding both tools reported is listed once, under Nessus.
    for tool in [Tool::Nessus, Tool::Nmap] {
        let group: Vec<&StoredFinding> = items
            .iter()
            .copied()
            .filter(|f| {
                if tool == Tool::Nessus {
                    f.has_part(Tool::Nessus.party())
                } else {
                    !f.has_part(Tool::Nessus.party())
                }
            })
            .collect();
        if group.is_empty() {
            continue;
        }
        let _ = write!(o, "<h3>{}</h3>", esc(tool.label()));
        for sf in group {
            card(o, sf);
        }
    }
    o.push_str("</section>");
}

/// The "Imported results" table inside the authorisation card. Every value comes from a file
/// and is escaped.
fn imported_results_table(o: &mut String, im: &EngagementImports) {
    o.push_str(
        "<h3>Imported results</h3><table><thead><tr><th>Tool</th><th>File</th><th>SHA-256</th>\
<th>Scan date</th><th>Imported</th><th>Hosts kept</th><th>Out of scope</th><th>Minimum severity</th></tr></thead><tbody>",
    );
    for r in &im.records {
        let l = &r.label;
        let tool = match l.scanner.as_deref().filter(|s| !s.is_empty()) {
            Some(v) => format!("{} {}", l.tool.label(), v),
            None => l.tool.label().to_string(),
        };
        let hash: String = l.file_sha256.chars().take(16).collect();
        let scan = l.scan_started_ms.map_or_else(|| "unknown".into(), date);
        let _ = write!(
            o,
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            esc(&tool),
            esc(&l.file_name),
            esc(&hash),
            esc(&scan),
            date(r.imported_ms),
            r.counts.hosts_kept,
            r.counts.hosts_out_of_scope,
            sev_name(r.min_severity)
        );
    }
    o.push_str("</tbody></table>");
}

/// The audit appendix and the footer, closing the document.
fn appendix(o: &mut String, eng: &Engagement, audit: &[AuditEntry]) {
    let _ = write!(
        o,
        "<section><h2>Appendix: record of authorised activity</h2>\
<p class=\"muted\">Every probe sent during this engagement ({}).</p>\
<table><tr><th>Time</th><th>Target</th><th>Check</th><th>Intrusive</th><th>Engagement</th><th>Sent</th></tr>",
        esc(&eng.id)
    );
    for e in audit {
        let _ = write!(
            o,
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            datetime(e.ts_ms),
            esc(&e.target),
            esc(&e.check_id),
            if e.intrusive { "yes" } else { "no" },
            esc(&e.engagement_id),
            esc(&e.sent)
        );
    }
    o.push_str("</table></section>");

    let _ = write!(
        o,
        "<footer>BACKLOG I.K.E. - <a href=\"https://backlog.gr\">backlog.gr</a> - Confidential, prepared for {}. \
Page numbers are added when printed.</footer></main></body></html>",
        esc(&eng.client)
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::AssessFinding;

    /// The PDF is printed without the dark page background, so print must use dark text on white.
    #[test]
    fn print_uses_dark_text_on_a_white_page() {
        let print = CSS.split("@media print{").nth(1).expect("print block");
        assert!(print.contains("--navy:#fff"));
        assert!(print.contains("--text:#0b1730"));
        assert!(!print.contains("background:var(--navy);-webkit"));
    }

    #[test]
    fn epss_pct_formats() {
        assert_eq!(epss_pct(0.94358), "94.4%");
        assert_eq!(epss_pct(0.00043), "0.0%");
    }

    fn sf(epss: Option<f32>, cvss: f32, title: &str) -> StoredFinding {
        StoredFinding {
            finding: AssessFinding {
                check_id: "cve.match".into(),
                port: Some(80),
                severity: Severity::High,
                title: title.into(),
                evidence: String::new(),
                remediation: String::new(),
                device_ip: "10.0.0.5".into(),
                device_mac: String::new(),
                cve_id: None,
                cvss: Some(cvss),
                kev: false,
                confidence: Confidence::Potential,
                sources: vec![],
                epss,
                epss_percentile: None,
                cves: vec![],
            },
            state: "open".into(),
            first_seen_ms: 0,
            last_seen_ms: 0,
            parts: vec![],
        }
    }

    #[test]
    fn sort_is_severity_kev_epss_cvss() {
        let all = [
            sf(None, 9.0, "none"),
            sf(Some(0.1), 5.0, "low"),
            sf(Some(0.8), 1.0, "high"),
            sf(Some(0.1), 7.0, "low-cvss7"),
        ];
        let mut v: Vec<&StoredFinding> = all.iter().collect();
        sort_findings(&mut v);
        let order: Vec<&str> = v.iter().map(|f| f.finding.title.as_str()).collect();
        assert_eq!(order, ["high", "low-cvss7", "low", "none"]);
    }
}
