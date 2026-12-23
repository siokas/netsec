//! The AI usage report: one self-contained HTML document in the BACKLOG style.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use netsec_assess::engagement::Engagement;
use netsec_assess::report::{CSS, date, datetime, esc};

use crate::catalogue::{Catalogue, Kind};
use crate::sampler::{Row, Totals};
use crate::store::{SampleRecord, SampleState};

/// The fixed statement of what this report is and is not.
const STATEMENT: &str = "This report is a sample of network traffic on the mirrored ports during the period shown. It is not complete monitoring. No content of any connection was recorded. Counts are a lower bound: encrypted DNS, VPNs and similar tools hide some use.";

/// The Limits section, one line each. The app shows the same lines; its tests compare them with
/// this file.
const LIMITS: &str = include_str!("limits.txt");

/// The report stays below this many bytes, so that it fits in one protocol frame.
const MAX_LEN: usize = 1024 * 1024 - 16 * 1024;
const DEVICE_TABLES_MAX: usize = 200;
const DEVICE_ROWS_MAX: usize = 50;

/// The client's answer for a service, in the order the report lists them.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Approval {
    NotApproved,
    NotSet,
    Approved,
}

impl Approval {
    fn of(approved: &BTreeMap<String, bool>, service_id: &str) -> Self {
        match approved.get(service_id) {
            Some(false) => Approval::NotApproved,
            None => Approval::NotSet,
            Some(true) => Approval::Approved,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Approval::NotApproved => "Not approved",
            Approval::NotSet => "Not set",
            Approval::Approved => "Approved",
        }
    }
}

/// One service's use over all devices.
#[derive(Default)]
struct ServiceUse<'a> {
    devices: BTreeSet<&'a str>,
    connections: u64,
    lookups: u64,
    up: u64,
    down: u64,
}

fn kind_label(k: Kind) -> &'static str {
    match k {
        Kind::Chat => "Chat",
        Kind::Api => "API",
        Kind::Coding => "Coding",
        Kind::Other => "Other",
    }
}

/// A byte count in steps of 1,024, with one decimal above bytes.
fn bytes(n: u64) -> String {
    if n < 1024 {
        return format!("{n} B");
    }
    let mut v = n as f64 / 1024.0;
    let mut unit = "KB";
    for next in ["MB", "GB"] {
        // 1023.95 and up would print as 1024.0.
        if v < 1023.95 {
            break;
        }
        v /= 1024.0;
        unit = next;
    }
    format!("{v:.1} {unit}")
}

/// What to say in place of an empty table. Without any traffic the sample shows nothing, so it
/// must not read as a clean result.
fn nothing_seen(o: &mut String, sample: &SampleRecord, no_use: &str) {
    if sample.totals.connections_seen == 0 {
        // Devices can be seen without a connection, for example through DNS alone: then some
        // traffic did arrive, and the mirror is not the likely cause.
        o.push_str(if sample.totals.devices == 0 {
            "<p class=\"empty\">No traffic from devices in scope was captured, so this sample says nothing about AI use. Check the mirror port.</p>"
        } else {
            "<p class=\"empty\">No connections from devices in scope to public addresses on port 443 were captured, so this sample says nothing about AI use.</p>"
        });
        return;
    }
    let so_far = if sample.state == SampleState::Running {
        " so far"
    } else {
        ""
    };
    let _ = write!(o, "<p class=\"empty\">{no_use}{so_far}.</p>");
}

/// Render the report of one sample. `approved` maps catalogue ids to the client's answer, an
/// absent id is not set. Devices are numbered, not named, unless `show_device_names`.
pub fn render_ai_usage_report(
    eng: &Engagement,
    sample: &SampleRecord,
    approved: &BTreeMap<String, bool>,
    cat: &Catalogue,
    show_device_names: bool,
    tool_version: &str,
    now_ms: i64,
) -> String {
    let mut o = String::with_capacity(32 * 1024);
    let _ = write!(
        o,
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<title>AI usage sample - {}</title><style>{}</style></head><body><main>",
        esc(&eng.client),
        CSS
    );
    // The BACKLOG logo image is not embedded; this slot is for it.
    o.push_str("<!-- logo slot: replace the text wordmark with the BACKLOG logo -->");
    let _ = write!(
        o,
        "<header><div class=\"wordmark\">BACKLOG</div><h1>AI usage sample</h1>\
<p><strong>Client:</strong> {}<br><strong>Report date:</strong> {}</p></header>",
        esc(&eng.client),
        date(now_ms)
    );

    let _ = write!(
        o,
        "<section class=\"card\"><h2>What this report is</h2><p>{}</p>",
        esc(STATEMENT)
    );
    let scope: Vec<String> = eng.scope.iter().map(|n| esc(&n.to_string())).collect();
    let _ = write!(
        o,
        "<p><strong>Authorised by:</strong> {}",
        esc(&eng.authorised_by)
    );
    if let Some(note) = &eng.authorisation_note {
        let _ = write!(o, "<br><strong>Note:</strong> {}", esc(note));
    }
    let _ = write!(
        o,
        "<br><strong>Scope:</strong> {}</p></section>",
        if scope.is_empty() {
            "none recorded".to_string()
        } else {
            scope.join(", ")
        }
    );

    period_section(&mut o, sample, cat);
    totals_section(&mut o, &sample.totals);
    service_section(&mut o, sample, approved, cat);

    let mut tail = String::from("<section><h2>Limits</h2><ul>");
    for limit in LIMITS.lines() {
        let _ = write!(tail, "<li>{}</li>", esc(limit));
    }
    let _ = write!(
        tail,
        "</ul></section><footer>BACKLOG I.K.E. - <a href=\"https://backlog.gr\">backlog.gr</a> - Confidential, prepared for {}. \
Generated by netsec {} on {}. Page numbers are added when printed.</footer></main></body></html>",
        esc(&eng.client),
        esc(tool_version),
        date(now_ms)
    );

    let room = MAX_LEN.saturating_sub(tail.len());
    device_section(&mut o, sample, approved, cat, show_device_names, room);
    o.push_str(&tail);
    o
}

fn period_section(o: &mut String, sample: &SampleRecord, cat: &Catalogue) {
    let state = match sample.state {
        SampleState::Running => "still running",
        SampleState::Done => "completed",
        SampleState::Stopped => "ended early (stopped on request)",
        SampleState::Interrupted => "ended early (interrupted)",
    };
    let (end_label, end_ms) = match sample.ended_ms {
        Some(ms) => ("End", ms),
        None => ("Planned end", sample.planned_end_ms),
    };
    let _ = write!(
        o,
        "<section class=\"card\"><h2>The sample</h2><p><strong>Start:</strong> {}<br>\
<strong>{end_label}:</strong> {}<br><strong>State:</strong> {state}<br>\
<strong>Interface:</strong> {}<br><strong>Catalogue:</strong> {}{}</p>",
        datetime(sample.started_ms),
        datetime(end_ms),
        esc(&sample.interface),
        esc(&sample.catalogue_version),
        if cat.status == "draft" {
            " (draft)"
        } else {
            ""
        }
    );
    if sample.by_address_only {
        o.push_str("<p>Devices are identified by address only on this sample.</p>");
    }
    o.push_str("</section>");
}

fn totals_section(o: &mut String, t: &Totals) {
    o.push_str("<section><h2>Totals</h2><table>");
    for (label, n) in [
        ("Devices seen in scope", t.devices),
        (
            "Connections to public addresses on port 443",
            t.connections_seen,
        ),
        ("Connections to AI services", t.connections_matched),
        (
            "Connections and lookups not counted because a limit was reached",
            t.over_limit,
        ),
        (
            "AI connections over IPv6 that could not be tied to a device",
            t.ipv6_unattributed,
        ),
        (
            "Connections not counted because the address also answers for other names",
            t.shared_address,
        ),
        ("Packets lost by the capture", t.capture_dropped),
    ] {
        let _ = write!(o, "<tr><td>{label}</td><td>{n}</td></tr>");
    }
    o.push_str("</table></section>");
}

fn service_section(
    o: &mut String,
    sample: &SampleRecord,
    approved: &BTreeMap<String, bool>,
    cat: &Catalogue,
) {
    let mut uses: BTreeMap<&str, ServiceUse> = BTreeMap::new();
    for r in &sample.rows {
        let u = uses.entry(&r.service_id).or_default();
        u.devices.insert(&r.device);
        u.connections = u.connections.saturating_add(r.connections);
        u.lookups = u.lookups.saturating_add(r.lookups);
        u.up = u.up.saturating_add(r.bytes_up);
        u.down = u.down.saturating_add(r.bytes_down);
    }
    let mut uses: Vec<(&str, ServiceUse)> = uses.into_iter().collect();
    uses.sort_by_key(|(id, u)| (Approval::of(approved, id), Reverse(u.up)));

    o.push_str("<section><h2>Summary by service</h2>");
    if uses.is_empty() {
        nothing_seen(o, sample, "No use of a known AI service was seen");
        o.push_str("</section>");
        return;
    }
    o.push_str("<table><tr><th>Service</th><th>Vendor</th><th>Kind</th><th>Devices</th><th>Connections</th><th>Lookups</th><th>Uploaded</th><th>Downloaded</th><th>Approval</th></tr>");
    for (id, u) in uses {
        // A saved sample may name a service that a later catalogue no longer has.
        let s = cat.get(id);
        let _ = write!(
            o,
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            esc(s.map_or(id, |s| &s.name)),
            esc(s.map_or("-", |s| &s.vendor)),
            s.map_or("-", |s| kind_label(s.kind)),
            u.devices.len(),
            u.connections,
            u.lookups,
            bytes(u.up),
            bytes(u.down),
            Approval::of(approved, id).label()
        );
    }
    o.push_str("</table></section>");
}

/// One table per device, heaviest uploader first, as many as fit in `room` bytes of `o`.
fn device_section(
    o: &mut String,
    sample: &SampleRecord,
    approved: &BTreeMap<String, bool>,
    cat: &Catalogue,
    show_device_names: bool,
    room: usize,
) {
    // Room for the closing "N more" line.
    const CLOSING: usize = 100;
    let mut devices: BTreeMap<&str, Vec<&Row>> = BTreeMap::new();
    for r in &sample.rows {
        devices.entry(&r.device).or_default().push(r);
    }
    let mut devices: Vec<(&str, Vec<&Row>)> = devices.into_iter().collect();
    devices.sort_by_cached_key(|(_, rows)| {
        Reverse(
            rows.iter()
                .fold(0u64, |sum, r| sum.saturating_add(r.bytes_up)),
        )
    });

    o.push_str("<section><h2>Per device</h2>");
    if devices.is_empty() {
        nothing_seen(o, sample, "No device used a known AI service");
    }
    let total = devices.len();
    let mut shown = 0;
    for (key, mut rows) in devices.into_iter().take(DEVICE_TABLES_MAX) {
        rows.sort_by_key(|r| {
            (
                Approval::of(approved, &r.service_id),
                Reverse(r.bytes_up),
                &r.service_id,
            )
        });
        let ip = rows.iter().max_by_key(|r| r.last_ms).map_or("", |r| &r.ip);
        let name = sample
            .names
            .get(key)
            .map(String::as_str)
            .filter(|n| !n.trim().is_empty())
            .unwrap_or(ip);
        let label = if show_device_names && !name.is_empty() {
            esc(name)
        } else {
            format!("Device {}", shown + 1)
        };
        let mut block = format!(
            "<h3>{label}</h3><table><tr><th>Service</th><th>Connections</th><th>Lookups</th><th>Uploaded</th><th>Downloaded</th></tr>"
        );
        for r in rows.iter().take(DEVICE_ROWS_MAX) {
            let _ = write!(
                block,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                esc(cat.get(&r.service_id).map_or(&r.service_id, |s| &s.name)),
                r.connections,
                r.lookups,
                bytes(r.bytes_up),
                bytes(r.bytes_down)
            );
        }
        block.push_str("</table>");
        if rows.len() > DEVICE_ROWS_MAX {
            let _ = write!(
                block,
                "<p class=\"muted\">{} more; see the app</p>",
                rows.len() - DEVICE_ROWS_MAX
            );
        }
        if o.len() + block.len() + CLOSING > room {
            break;
        }
        o.push_str(&block);
        shown += 1;
    }
    if total > shown {
        let _ = write!(
            o,
            "<p class=\"muted\">{} more; see the app</p>",
            total - shown
        );
    }
    o.push_str("</section>");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalogue::Service;

    const NOW: i64 = 1_800_000_000_000;
    const MAC: &str = "02:00:00:00:00:01";

    fn eng(client: &str, by: &str, note: Option<&str>) -> Engagement {
        serde_json::from_value(serde_json::json!({
            "id": "e1", "client": client, "scope": ["10.0.0.0/24"],
            "authorised_by": by, "authorisation_note": note,
            "starts_ms": 0, "ends_ms": 1, "intrusive": ["traffic_sample"], "created_ms": 0,
            "state": "active"
        }))
        .unwrap()
    }

    fn cat() -> Catalogue {
        let svc = |id: &str, name: &str, kind| Service {
            id: id.into(),
            name: name.into(),
            vendor: "Example".into(),
            kind,
            domains: vec![format!("{id}.example")],
            source: "https://example.ai".into(),
        };
        Catalogue {
            version: "2026.1".into(),
            status: "draft".into(),
            services: vec![
                svc("ex.good", "Good Chat", Kind::Chat),
                svc("ex.bad", "Bad API", Kind::Api),
                svc("ex.new", "New Coder", Kind::Coding),
                svc("ex.big", "Big Coder", Kind::Coding),
            ],
        }
    }

    fn row(device: &str, ip: &str, service: &str, connections: u64, up: u64) -> Row {
        Row {
            device: device.into(),
            mac: device.contains(':').then(|| device.to_string()),
            ip: ip.into(),
            service_id: service.into(),
            connections,
            lookups: 7,
            bytes_up: up,
            bytes_down: 2 * up,
            first_ms: NOW - 2_000,
            last_ms: NOW - 1_000,
        }
    }

    fn sample(rows: Vec<Row>) -> SampleRecord {
        SampleRecord {
            id: "s1".into(),
            interface: "en5".into(),
            started_ms: NOW - 3_600_000,
            ended_ms: Some(NOW),
            planned_end_ms: NOW,
            state: SampleState::Done,
            catalogue_version: "2026.1".into(),
            by_address_only: false,
            totals: Totals {
                devices: 11,
                connections_seen: 22,
                connections_matched: 33,
                over_limit: 44,
                ipv6_unattributed: 55,
                shared_address: 66,
                capture_dropped: 77,
            },
            rows,
            names: BTreeMap::from([(MAC.to_string(), "Maria-Laptop".to_string())]),
        }
    }

    /// Two devices: the one with a MAC and an inventory name uploads less than the other.
    fn two_devices() -> SampleRecord {
        sample(vec![
            row(MAC, "10.0.0.5", "ex.good", 3, 500),
            row("10.0.0.9", "10.0.0.9", "ex.bad", 0, 2_000_000),
        ])
    }

    fn render(s: &SampleRecord, names: bool) -> String {
        render_ai_usage_report(
            &eng("Acme", "Jane Doe", None),
            s,
            &BTreeMap::new(),
            &cat(),
            names,
            "1.2.3",
            NOW,
        )
    }

    #[test]
    fn statement_and_draft_marker_present() {
        let h = render(&two_devices(), false);
        assert!(h.starts_with("<!DOCTYPE html><html lang=\"en\">"));
        assert!(h.ends_with("</html>"));
        assert!(h.contains("AI usage sample"));
        assert!(h.contains("BACKLOG"));
        assert!(h.contains(
            "This report is a sample of network traffic on the mirrored ports during the period shown. It is not complete monitoring. No content of any connection was recorded. Counts are a lower bound: encrypted DNS, VPNs and similar tools hide some use."
        ));
        assert!(h.contains("2026.1 (draft)"));
        assert!(h.contains("Jane Doe"));
        assert!(h.contains("10.0.0.0/24"));
        assert!(h.contains("en5"));
        assert!(h.contains("Generated by netsec 1.2.3 on 2027-01-15"));
        assert!(h.contains("2027-01-15 07:00:00 UTC"));
        for n in ["11", "22", "33", "44", "55", "66", "77"] {
            assert!(h.contains(&format!("<td>{n}</td>")), "total {n}");
        }
        assert!(h.contains("<td>Connections to public addresses on port 443</td><td>22</td>"));
        for limit in LIMITS.lines() {
            assert!(h.contains(&format!("<li>{}</li>", esc(limit))), "{limit}");
        }
        assert_eq!(h.matches("<li>").count(), 9);
        for limit in [
            "A connection that the client's firewall blocked after it was named can still be counted as one connection with a small upload.",
            "If the mirror delivers each packet twice (for example when a whole VLAN is mirrored), byte counts are doubled.",
        ] {
            assert!(LIMITS.lines().any(|l| l == limit), "{limit}");
        }
        // A service that was only looked up is in the summary and in its device's table.
        assert_eq!(h.matches("Bad API").count(), 2);
    }

    #[test]
    fn devices_are_pseudonymised_by_default() {
        let h = render(&two_devices(), false);
        for hidden in [MAC, "10.0.0.5", "10.0.0.9", "Maria-Laptop"] {
            assert!(!h.contains(hidden), "{hidden} leaked");
        }
        // Numbered by upload: the second row's device comes first.
        let one = h.find("<h3>Device 1</h3>").unwrap();
        let two = h.find("<h3>Device 2</h3>").unwrap();
        assert!(h[one..two].contains("Bad API"));
        assert!(h[two..].contains("Good Chat"));
    }

    #[test]
    fn show_device_names_uses_name_then_ip() {
        let h = render(&two_devices(), true);
        assert!(h.contains("<h3>Maria-Laptop</h3>"));
        assert!(h.contains("<h3>10.0.0.9</h3>"));
        assert!(!h.contains("Device 1"));
        assert!(!h.contains(MAC));
        assert!(!h.contains("10.0.0.5"));
    }

    #[test]
    fn not_approved_services_come_first() {
        let s = sample(vec![
            row(MAC, "10.0.0.5", "ex.good", 1, 9_000),
            row(MAC, "10.0.0.5", "ex.new", 1, 10),
            row(MAC, "10.0.0.5", "ex.big", 1, 5_000),
            row(MAC, "10.0.0.5", "ex.bad", 1, 1),
        ]);
        let approved = BTreeMap::from([("ex.good".into(), true), ("ex.bad".into(), false)]);
        let h = render_ai_usage_report(
            &eng("Acme", "Jane Doe", None),
            &s,
            &approved,
            &cat(),
            false,
            "1.2.3",
            NOW,
        );
        let start = h.find("<h2>Summary by service</h2>").unwrap();
        let end = start + h[start..].find("</section>").unwrap();
        let at = |name: &str| h[start..end].find(name).unwrap();
        assert!(at("Bad API") < at("Big Coder"));
        assert!(at("Big Coder") < at("New Coder"));
        assert!(at("New Coder") < at("Good Chat"));
        assert!(h.contains(
            "<tr><td>Bad API</td><td>Example</td><td>API</td><td>1</td><td>1</td><td>7</td><td>1 B</td><td>2 B</td><td>Not approved</td></tr>"
        ));
        assert!(h[start..end].contains("<td>Approved</td>"));
        assert!(h[start..end].contains("<td>Not set</td>"));
    }

    #[test]
    fn everything_is_escaped() {
        let mut s = two_devices();
        s.interface = "<script>i</script>".into();
        s.catalogue_version = "<script>v</script>".into();
        s.names.insert(MAC.into(), "<script>d</script>".into());
        s.rows[1].service_id = "<script>s</script>".into();
        let h = render_ai_usage_report(
            &eng(
                "<script>c</script>",
                "<script>a</script>",
                Some("<script>n</script>"),
            ),
            &s,
            &BTreeMap::new(),
            &cat(),
            true,
            "<script>t</script>",
            NOW,
        );
        assert!(!h.contains("<script>"));
        for t in ["c", "a", "n", "i", "v", "d", "s", "t"] {
            assert!(h.contains(&format!("&lt;script&gt;{t}")), "{t}");
        }
    }

    #[test]
    fn caps_keep_the_report_bounded() {
        const MAX: usize = 1024 * 1024 - 16 * 1024;
        let mut rows = Vec::with_capacity(4_096 * 200);
        for d in 0..4_096 {
            let ip = format!("10.0.{}.{}", d / 256, d % 256);
            for n in 0..200 {
                rows.push(row(&ip, &ip, &format!("svc-{n}"), 1, 1_000));
            }
        }
        let mut s = sample(rows);
        let h = render(&s, false);
        assert!(h.len() < MAX, "{} bytes", h.len());
        assert!(h.contains("150 more; see the app"));
        assert!(h.contains("more; see the app</p></section>"));
        assert!(h.ends_with("</html>"));

        // Long names do not push it over either; the devices left out are counted.
        for d in 0..4_096 {
            let ip = format!("10.0.{}.{}", d / 256, d % 256);
            s.names.insert(ip, "&".repeat(2_000));
        }
        let h = render(&s, true);
        assert!(h.len() < MAX, "{} bytes", h.len());
        let shown = h.matches("<h3>").count();
        assert!(shown > 0 && shown < 200);
        assert!(h.contains(&format!(
            "{} more; see the app</p></section>",
            4_096 - shown
        )));
    }

    #[test]
    fn device_tables_stop_at_200() {
        let rows = (0..203)
            .map(|d| {
                let ip = format!("10.0.0.{d}");
                row(&ip, &ip, "ex.good", 1, 10)
            })
            .collect();
        let h = render(&sample(rows), false);
        assert!(h.contains("<h3>Device 200</h3>"));
        assert!(!h.contains("<h3>Device 201</h3>"));
        assert!(h.contains("3 more; see the app"));
    }

    #[test]
    fn early_end_and_address_only_are_stated() {
        let plain = render(&two_devices(), false);
        assert!(!plain.contains("ended early"));
        assert!(!plain.contains("identified by address only on this sample"));
        for state in [SampleState::Stopped, SampleState::Interrupted] {
            let mut s = two_devices();
            s.state = state;
            s.by_address_only = true;
            let h = render(&s, false);
            assert!(h.contains("ended early"));
            assert!(h.contains("Devices are identified by address only on this sample."));
        }
        let mut s = two_devices();
        s.state = SampleState::Running;
        s.ended_ms = None;
        let h = render(&s, false);
        assert!(h.contains("still running"));
        assert!(h.contains("Planned end:"));
    }

    #[test]
    fn an_empty_sample_is_not_a_clean_result() {
        const NO_TRAFFIC: &str = "No traffic from devices in scope was captured, so this sample says nothing about AI use. Check the mirror port.";
        const NO_USE: &str = "No use of a known AI service was seen";
        const NO_DEVICE: &str = "No device used a known AI service";
        for state in [SampleState::Running, SampleState::Interrupted] {
            let mut s = sample(vec![]);
            s.state = state;
            s.totals = Totals::default();
            let h = render(&s, false);
            assert_eq!(h.matches(NO_TRAFFIC).count(), 2);
            assert!(!h.contains(NO_USE) && !h.contains(NO_DEVICE));
        }
        // Devices were seen, for example through DNS, but no connection on port 443.
        const NO_CONNECTIONS: &str = "No connections from devices in scope to public addresses on port 443 were captured, so this sample says nothing about AI use.";
        let mut s = sample(vec![]);
        s.totals = Totals {
            devices: 2,
            ..Totals::default()
        };
        let h = render(&s, false);
        assert_eq!(h.matches(NO_CONNECTIONS).count(), 2);
        assert!(!h.contains(NO_TRAFFIC) && !h.contains("Check the mirror port"));
        assert!(!h.contains(NO_USE) && !h.contains(NO_DEVICE));
        let mut s = sample(vec![]);
        let h = render(&s, false);
        assert!(!h.contains(NO_TRAFFIC));
        assert!(h.contains(&format!("{NO_USE}.</p>")) && h.contains(&format!("{NO_DEVICE}.</p>")));
        s.state = SampleState::Running;
        let h = render(&s, false);
        assert!(h.contains(&format!("{NO_USE} so far.</p>")));
        assert!(h.contains(&format!("{NO_DEVICE} so far.</p>")));
    }

    #[test]
    fn byte_units() {
        assert_eq!(bytes(0), "0 B");
        assert_eq!(bytes(512), "512 B");
        assert_eq!(bytes(1_023), "1023 B");
        assert_eq!(bytes(1_024), "1.0 KB");
        assert_eq!(bytes(1_536), "1.5 KB");
        assert_eq!(bytes(1_048_575), "1.0 MB");
        assert_eq!(bytes(5 * 1024 * 1024 * 1024 * 1024), "5120.0 GB");
    }
}
