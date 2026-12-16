//! NVD CVE API 2.0 parsing and the incremental update driver.

use super::kev;
use super::{CpeRange, CveRow, CveStore};
use crate::error::AssessError;
use netsec_proto::v1::Severity;
use serde::Deserialize;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

pub const NVD_URL: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0";
pub const META_NVD_TS: &str = "nvd_ts_ms";
pub const META_KEV_TS: &str = "kev_ts_ms";

const DAY_MS: i64 = 86_400_000;
/// NVD rejects `lastMod` windows longer than 120 days.
const MAX_WINDOW_MS: i64 = 119 * DAY_MS;

#[derive(Debug, Clone, PartialEq)]
pub struct NvdPage {
    pub cves: Vec<CveRow>,
    pub cpes: Vec<CpeRange>,
    pub total: u64,
    pub start_index: u64,
}

#[derive(Debug, Clone, Copy)]
pub enum UpdateProgress {
    NvdPage { done: u64, total: u64 },
    Kev,
    Done,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpdateSummary {
    pub added: u64,
    pub updated: u64,
    pub kev: u64,
    pub nvd_ts_ms: i64,
    pub kev_ts_ms: i64,
}

// ---- wire format ----

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Envelope {
    total_results: u64,
    start_index: u64,
    #[serde(default)]
    vulnerabilities: Vec<Vuln>,
}

#[derive(Deserialize)]
struct Vuln {
    cve: Cve,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Cve {
    id: String,
    published: String,
    last_modified: String,
    #[serde(default)]
    descriptions: Vec<Desc>,
    #[serde(default)]
    metrics: Metrics,
    #[serde(default)]
    configurations: Vec<Config>,
}

#[derive(Deserialize)]
struct Desc {
    lang: String,
    value: String,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct Metrics {
    #[serde(default)]
    cvss_metric_v40: Vec<Metric>,
    #[serde(default)]
    cvss_metric_v31: Vec<Metric>,
    #[serde(default)]
    cvss_metric_v30: Vec<Metric>,
    #[serde(default)]
    cvss_metric_v2: Vec<Metric>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Metric {
    #[serde(default, rename = "type")]
    kind: String,
    cvss_data: CvssData,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CvssData {
    base_score: f32,
}

#[derive(Deserialize)]
struct Config {
    #[serde(default)]
    nodes: Vec<Node>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Node {
    #[serde(default)]
    cpe_match: Vec<CpeMatch>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CpeMatch {
    vulnerable: bool,
    criteria: String,
    version_start_including: Option<String>,
    version_start_excluding: Option<String>,
    version_end_including: Option<String>,
    version_end_excluding: Option<String>,
}

// ---- pure helpers ----

/// CVSS base score to severity using the standard bands.
pub fn severity_for(score: Option<f32>) -> Severity {
    match score {
        None => Severity::Info,
        Some(s) if s >= 9.0 => Severity::Critical,
        Some(s) if s >= 7.0 => Severity::High,
        Some(s) if s >= 4.0 => Severity::Medium,
        Some(s) if s > 0.0 => Severity::Low,
        Some(_) => Severity::Info,
    }
}

fn pick_score(m: &Metrics) -> Option<f32> {
    [
        &m.cvss_metric_v40,
        &m.cvss_metric_v31,
        &m.cvss_metric_v30,
        &m.cvss_metric_v2,
    ]
    .into_iter()
    .find(|v| !v.is_empty())
    .and_then(|v| v.iter().find(|m| m.kind == "Primary").or_else(|| v.first()))
    .map(|m| m.cvss_data.base_score)
}

/// Split a CPE 2.3 string on unescaped colons.
fn cpe_fields(s: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                if let Some(n) = chars.next() {
                    out.last_mut().unwrap().push(n);
                }
            }
            ':' => out.push(String::new()),
            c => out.last_mut().unwrap().push(c),
        }
    }
    out
}

fn cpe_range(cve_id: &str, m: &CpeMatch) -> Option<CpeRange> {
    let f = cpe_fields(&m.criteria);
    if f.len() < 6 || f[0] != "cpe" {
        return None;
    }
    let (vendor, product, version) = (f[3].clone(), f[4].clone(), f[5].as_str());
    let (mut start, mut start_incl) = match (&m.version_start_including, &m.version_start_excluding)
    {
        (Some(v), _) => (Some(v.clone()), true),
        (None, Some(v)) => (Some(v.clone()), false),
        _ => (None, true),
    };
    let (mut end, mut end_incl) = match (&m.version_end_including, &m.version_end_excluding) {
        (Some(v), _) => (Some(v.clone()), true),
        (None, Some(v)) => (Some(v.clone()), false),
        _ => (None, true),
    };
    // A concrete version with no range bounds means exactly that version.
    if start.is_none() && end.is_none() && version != "*" && version != "-" {
        start = Some(version.to_string());
        end = start.clone();
        start_incl = true;
        end_incl = true;
    }
    Some(CpeRange {
        cve_id: cve_id.to_string(),
        vendor,
        product,
        version_start: start,
        version_end: end,
        start_incl,
        end_incl,
    })
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

/// Parse `YYYY-MM-DD` or `YYYY-MM-DDTHH:MM:SS[.fff][Z]` (UTC) to epoch ms.
pub fn parse_ts_ms(s: &str) -> Option<i64> {
    let (date, time) = match s.split_once('T') {
        Some((d, t)) => (d, Some(t)),
        None => (s, None),
    };
    let mut dp = date.split('-');
    let y: i64 = dp.next()?.parse().ok()?;
    let mo: i64 = dp.next()?.parse().ok()?;
    let d: i64 = dp.next()?.parse().ok()?;
    if dp.next().is_some() || !(1..=12).contains(&mo) || !(1..=31).contains(&d) {
        return None;
    }
    let mut ms = days_from_civil(y, mo, d) * DAY_MS;
    if let Some(t) = time {
        let t = t.trim_end_matches('Z');
        let (hms, frac) = t.split_once('.').unwrap_or((t, ""));
        let mut tp = hms.split(':');
        let h: i64 = tp.next()?.parse().ok()?;
        let mi: i64 = tp.next()?.parse().ok()?;
        let se: i64 = tp.next().unwrap_or("0").parse().ok()?;
        let mut f = 0i64;
        if !frac.is_empty() {
            let digits: String = frac.chars().take(3).collect();
            f = digits.parse::<i64>().ok()? * 10i64.pow(3 - digits.len() as u32);
        }
        ms += ((h * 60 + mi) * 60 + se) * 1000 + f;
    }
    Some(ms)
}

/// Format epoch ms as the NVD query timestamp `YYYY-MM-DDTHH:MM:SS.mmm` (UTC).
pub fn format_ts(ms: i64) -> String {
    let days = ms.div_euclid(DAY_MS);
    let rem = ms.rem_euclid(DAY_MS);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{:03}",
        rem / 3_600_000,
        rem / 60_000 % 60,
        rem / 1000 % 60,
        rem % 1000
    )
}

/// Split `[since, now]` into consecutive windows NVD will accept.
pub fn windows(since_ms: i64, now_ms: i64) -> Vec<(i64, i64)> {
    let mut out = Vec::new();
    let mut a = since_ms;
    while a < now_ms {
        let b = (a + MAX_WINDOW_MS).min(now_ms);
        out.push((a, b));
        a = b;
    }
    out
}

pub fn parse_page(json: &str) -> Result<NvdPage, AssessError> {
    let env: Envelope =
        serde_json::from_str(json).map_err(|e| AssessError::Parse(e.to_string()))?;
    let mut cves = Vec::with_capacity(env.vulnerabilities.len());
    let mut cpes = Vec::new();
    for v in env.vulnerabilities {
        let c = v.cve;
        let bad = |what: &str, v: &str| AssessError::Parse(format!("{}: bad {what} {v:?}", c.id));
        let published_ms =
            parse_ts_ms(&c.published).ok_or_else(|| bad("published", &c.published))?;
        let modified_ms =
            parse_ts_ms(&c.last_modified).ok_or_else(|| bad("lastModified", &c.last_modified))?;
        let cvss = pick_score(&c.metrics);
        let summary = c
            .descriptions
            .iter()
            .find(|d| d.lang == "en")
            .or_else(|| c.descriptions.first())
            .map(|d| d.value.clone())
            .unwrap_or_default();
        for cfg in &c.configurations {
            for node in &cfg.nodes {
                for m in node.cpe_match.iter().filter(|m| m.vulnerable) {
                    cpes.extend(cpe_range(&c.id, m));
                }
            }
        }
        cves.push(CveRow {
            id: c.id.clone(),
            published_ms,
            modified_ms,
            cvss,
            severity: severity_for(cvss),
            summary,
            kev: false,
            kev_added_ms: None,
        });
    }
    Ok(NvdPage {
        cves,
        cpes,
        total: env.total_results,
        start_index: env.start_index,
    })
}

// ---- network driver (thin; not unit tested) ----

fn http_err(e: reqwest::Error) -> AssessError {
    AssessError::Http(e.without_url().to_string())
}

async fn get_text(
    http: &reqwest::Client,
    url: &str,
    query: &[(&str, String)],
    nvd_key: Option<&str>,
    cancel: &CancellationToken,
) -> Result<String, AssessError> {
    let mut req = http.get(url).query(query);
    if let Some(k) = nvd_key {
        req = req.header("apiKey", k);
    }
    let fut = async {
        let resp = req.send().await.map_err(http_err)?;
        let resp = resp.error_for_status().map_err(http_err)?;
        resp.text().await.map_err(http_err)
    };
    tokio::select! {
        () = cancel.cancelled() => Err(AssessError::Cancelled),
        r = fut => r,
    }
}

async fn pause(d: Duration, cancel: &CancellationToken) -> Result<(), AssessError> {
    tokio::select! {
        () = cancel.cancelled() => Err(AssessError::Cancelled),
        () = tokio::time::sleep(d) => Ok(()),
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

/// Pull NVD changes since `since_ms` (everything when `None`) and the KEV
/// catalogue into `store`. Each NVD page is written in its own transaction;
/// the `meta` timestamps only advance once everything succeeded, so a failed
/// run is simply repeated from the same `since`.
pub async fn update(
    store: &mut CveStore,
    http: &reqwest::Client,
    since_ms: Option<i64>,
    nvd_key: Option<&str>,
    progress: &(dyn Fn(UpdateProgress) + Sync),
    cancel: &CancellationToken,
) -> Result<UpdateSummary, AssessError> {
    const PAGE: u64 = 2000;
    let started = now_ms();
    let delay = Duration::from_millis(if nvd_key.is_some() { 700 } else { 6000 });
    let spans: Vec<Option<(i64, i64)>> = match since_ms {
        Some(s) => windows(s, started).into_iter().map(Some).collect(),
        None => vec![None],
    };
    let (mut added, mut updated, mut done, mut seen_total) = (0u64, 0u64, 0u64, 0u64);
    let mut first = true;
    for span in spans {
        let mut start_index = 0u64;
        loop {
            if cancel.is_cancelled() {
                return Err(AssessError::Cancelled);
            }
            if !first {
                pause(delay, cancel).await?;
            }
            first = false;
            let mut q = vec![
                ("resultsPerPage", PAGE.to_string()),
                ("startIndex", start_index.to_string()),
            ];
            if let Some((a, b)) = span {
                q.push(("lastModStartDate", format_ts(a)));
                q.push(("lastModEndDate", format_ts(b)));
            }
            let body = get_text(http, NVD_URL, &q, nvd_key, cancel).await?;
            let page = parse_page(&body)?;
            if start_index == 0 {
                seen_total += page.total;
            }
            let n = page.cves.len() as u64;
            for c in &page.cves {
                if store.get(&c.id)?.is_some() {
                    updated += 1;
                } else {
                    added += 1;
                }
            }
            store.upsert(&page.cves, &page.cpes)?;
            done += n;
            progress(UpdateProgress::NvdPage {
                done,
                total: seen_total,
            });
            start_index += n;
            if n == 0 || start_index >= page.total {
                break;
            }
        }
    }
    if cancel.is_cancelled() {
        return Err(AssessError::Cancelled);
    }
    pause(Duration::ZERO, cancel).await?;
    progress(UpdateProgress::Kev);
    let kev_body = get_text(http, kev::KEV_URL, &[], None, cancel).await?;
    let entries = kev::parse(&kev_body)?;
    let kev_n = store.set_kev(&entries)? as u64;
    let kev_ts_ms = now_ms();
    store.meta_set(META_NVD_TS, &started.to_string())?;
    store.meta_set(META_KEV_TS, &kev_ts_ms.to_string())?;
    progress(UpdateProgress::Done);
    Ok(UpdateSummary {
        added,
        updated,
        kev: kev_n,
        nvd_ts_ms: started,
        kev_ts_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> &'static str {
        include_str!("../../tests/fixtures/nvd_page.json")
    }

    #[test]
    fn nvd_parses_page() {
        let p = parse_page(fixture()).unwrap();
        assert_eq!(p.total, 3);
        assert_eq!(p.start_index, 0);
        let ids: Vec<_> = p.cves.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(ids, ["CVE-2021-44228", "CVE-2014-0160", "CVE-2026-99999"]);
        let log4j = &p.cves[0];
        assert_eq!(log4j.cvss, Some(10.0));
        assert_eq!(log4j.severity, Severity::Critical);
        assert!(log4j.summary.starts_with("Apache Log4j2"));
        assert_eq!(log4j.published_ms, 1_639_131_309_143);
        // v2-only score falls back to the v2 metric
        assert_eq!(p.cves[1].cvss, Some(5.0));
        assert_eq!(p.cves[1].severity, Severity::Medium);
        // unscored entry
        assert_eq!(p.cves[2].cvss, None);
        assert_eq!(p.cves[2].severity, Severity::Info);

        // non-vulnerable cpeMatch is skipped
        assert_eq!(p.cpes.len(), 2);
        let r = &p.cpes[0];
        assert_eq!((r.vendor.as_str(), r.product.as_str()), ("apache", "log4j"));
        assert_eq!(r.version_start.as_deref(), Some("2.0"));
        assert!(r.start_incl);
        assert_eq!(r.version_end.as_deref(), Some("2.3.1"));
        assert!(!r.end_incl);
        // exact version becomes a point range
        let e = &p.cpes[1];
        assert_eq!(e.product, "openssl");
        assert_eq!(e.version_start.as_deref(), Some("1.0.1f"));
        assert_eq!(e.version_end.as_deref(), Some("1.0.1f"));
        assert!(e.start_incl && e.end_incl);
    }

    #[test]
    fn nvd_bad_json_errs() {
        assert!(matches!(
            parse_page("{ not json"),
            Err(AssessError::Parse(_))
        ));
        assert!(matches!(parse_page("{}"), Err(AssessError::Parse(_))));
    }

    #[test]
    fn severity_bands() {
        assert_eq!(severity_for(None), Severity::Info);
        assert_eq!(severity_for(Some(0.0)), Severity::Info);
        assert_eq!(severity_for(Some(0.1)), Severity::Low);
        assert_eq!(severity_for(Some(3.9)), Severity::Low);
        assert_eq!(severity_for(Some(4.0)), Severity::Medium);
        assert_eq!(severity_for(Some(6.9)), Severity::Medium);
        assert_eq!(severity_for(Some(7.0)), Severity::High);
        assert_eq!(severity_for(Some(8.9)), Severity::High);
        assert_eq!(severity_for(Some(9.0)), Severity::Critical);
    }

    #[test]
    fn timestamps_round_trip() {
        assert_eq!(parse_ts_ms("1970-01-01"), Some(0));
        assert_eq!(
            parse_ts_ms("2021-12-10T10:15:09.143"),
            Some(1_639_131_309_143)
        );
        assert_eq!(
            parse_ts_ms("2024-02-29T00:00:00.000Z"),
            Some(1_709_164_800_000)
        );
        assert_eq!(format_ts(1_639_131_309_143), "2021-12-10T10:15:09.143");
        assert_eq!(parse_ts_ms("garbage"), None);
    }

    #[test]
    fn windows_respect_120_day_limit() {
        assert!(windows(100, 100).is_empty());
        let w = windows(0, 300 * DAY_MS);
        assert_eq!(w.len(), 3);
        assert_eq!(w[0].0, 0);
        assert_eq!(w.last().unwrap().1, 300 * DAY_MS);
        for pair in w.windows(2) {
            assert_eq!(pair[0].1, pair[1].0);
        }
        assert!(w.iter().all(|(a, b)| b - a <= 120 * DAY_MS));
    }

    #[test]
    fn parsed_page_writes_to_store() {
        let p = parse_page(fixture()).unwrap();
        let mut store = CveStore::open_in_memory().unwrap();
        assert_eq!(store.upsert(&p.cves, &p.cpes).unwrap(), 3);
        let kev = kev::parse(include_str!("../../tests/fixtures/kev.json")).unwrap();
        assert_eq!(store.set_kev(&kev).unwrap(), 2);
        assert!(store.get("CVE-2021-44228").unwrap().unwrap().kev);
        store.meta_set(META_NVD_TS, "5").unwrap();
        assert_eq!(store.meta_get(META_NVD_TS).unwrap().as_deref(), Some("5"));
    }
}
