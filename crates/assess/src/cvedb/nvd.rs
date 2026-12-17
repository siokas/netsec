//! NVD CVE API 2.0 parsing and the incremental update driver.

use super::epss;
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
    Epss,
    Done,
}

#[derive(Debug, Clone, PartialEq)]
pub struct UpdateSummary {
    pub added: u64,
    pub updated: u64,
    pub kev: u64,
    pub nvd_ts_ms: i64,
    pub kev_ts_ms: i64,
    /// Scores stored, or `None` when the EPSS step failed (see `epss_error`).
    pub epss: Option<u64>,
    pub epss_ts_ms: Option<i64>,
    /// Why the EPSS step failed. It never fails the update; the old scores stay.
    pub epss_error: Option<String>,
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
    if start.is_none() && end.is_none() && version == "-" {
        // "N/A" version: not a version we can match, and unbounded would hit everything.
        return None;
    }
    // A concrete version with no range bounds means exactly that version.
    if start.is_none() && end.is_none() && version != "*" {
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
    if !(1970..=9999).contains(&y) {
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
        if !(0..24).contains(&h) || !(0..60).contains(&mi) || !(0..60).contains(&se) {
            return None;
        }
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
            epss: None,
            epss_percentile: None,
        });
    }
    Ok(NvdPage {
        cves,
        cpes,
        total: env.total_results,
        start_index: env.start_index,
    })
}

// ---- network driver (thin) ----

fn http_err(e: reqwest::Error) -> AssessError {
    AssessError::Http(e.without_url().to_string())
}

/// Source of feed bodies; the real one is HTTP, tests supply canned strings.
pub(crate) trait Fetch {
    async fn get(&self, url: &str, query: &[(&str, String)]) -> Result<String, AssessError>;
    /// The whole body, failing once more than `max` bytes have arrived.
    async fn get_bytes(&self, url: &str, max: usize) -> Result<Vec<u8>, AssessError>;
}

struct HttpFetch<'a> {
    http: &'a reqwest::Client,
    nvd_key: Option<&'a str>,
    cancel: &'a CancellationToken,
}

impl Fetch for HttpFetch<'_> {
    async fn get(&self, url: &str, query: &[(&str, String)]) -> Result<String, AssessError> {
        let mut req = self.http.get(url).query(query);
        if let Some(k) = self.nvd_key.filter(|_| url == NVD_URL) {
            req = req.header("apiKey", k);
        }
        let fut = async {
            let resp = req.send().await.map_err(http_err)?;
            let resp = resp.error_for_status().map_err(http_err)?;
            resp.text().await.map_err(http_err)
        };
        tokio::select! {
            () = self.cancel.cancelled() => Err(AssessError::Cancelled),
            r = fut => r,
        }
    }

    async fn get_bytes(&self, url: &str, max: usize) -> Result<Vec<u8>, AssessError> {
        // No `apiKey`: that header is for NVD only.
        let req = self.http.get(url);
        let fut = async {
            let mut resp = req
                .send()
                .await
                .map_err(http_err)?
                .error_for_status()
                .map_err(http_err)?;
            let mut body = Vec::new();
            while let Some(chunk) = resp.chunk().await.map_err(http_err)? {
                if body.len() + chunk.len() > max {
                    return Err(AssessError::Http(format!(
                        "download exceeds the {max} byte limit"
                    )));
                }
                body.extend_from_slice(&chunk);
            }
            Ok(body)
        };
        tokio::select! {
            () = self.cancel.cancelled() => Err(AssessError::Cancelled),
            r = fut => r,
        }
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
/// catalogue into `store`.
///
/// Commit model: each NVD page is written in its own transaction, so on a
/// failure the pages fetched so far stay committed (the writes are idempotent
/// upserts, so the DB is consistent, never half-written). The `meta`
/// timestamps are advanced only after the whole run succeeded; after a
/// failure they keep their old values and the next run safely re-fetches
/// from the old timestamp.
pub async fn update(
    store: &mut CveStore,
    http: &reqwest::Client,
    since_ms: Option<i64>,
    nvd_key: Option<&str>,
    progress: &(dyn Fn(UpdateProgress) + Sync),
    cancel: &CancellationToken,
) -> Result<UpdateSummary, AssessError> {
    let delay = Duration::from_millis(if nvd_key.is_some() { 700 } else { 6000 });
    let fetch = HttpFetch {
        http,
        nvd_key,
        cancel,
    };
    update_with(store, &fetch, since_ms, delay, progress, cancel).await
}

/// [`update`] with a default HTTP client (rustls, 60 s per request), and `since_ms` taken from
/// the store's own `nvd_ts_ms` mark (a full pull when it has none). Used by the daemon so it
/// needs no HTTP dependency of its own. The key is only ever sent as the `apiKey` header.
pub async fn update_default(
    store: &mut CveStore,
    nvd_key: Option<&str>,
    progress: &(dyn Fn(UpdateProgress) + Sync),
    cancel: &CancellationToken,
) -> Result<UpdateSummary, AssessError> {
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .user_agent("netsec")
        .build()
        .map_err(http_err)?;
    let since = store
        .meta_get(META_NVD_TS)?
        .and_then(|v| v.parse::<i64>().ok());
    update(store, &http, since, nvd_key, progress, cancel).await
}

pub(crate) async fn update_with<F: Fetch>(
    store: &mut CveStore,
    fetch: &F,
    since_ms: Option<i64>,
    delay: Duration,
    progress: &(dyn Fn(UpdateProgress) + Sync),
    cancel: &CancellationToken,
) -> Result<UpdateSummary, AssessError> {
    const PAGE: u64 = 2000;
    let started = now_ms();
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
            let body = fetch.get(NVD_URL, &q).await?;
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
    progress(UpdateProgress::Kev);
    let kev_body = fetch.get(kev::KEV_URL, &[]).await?;
    let entries = kev::parse(&kev_body)?;
    let kev_n = store.set_kev(&entries)? as u64;
    let kev_ts_ms = now_ms();
    store.meta_set(META_NVD_TS, &started.to_string())?;
    store.meta_set(META_KEV_TS, &kev_ts_ms.to_string())?;
    if cancel.is_cancelled() {
        return Err(AssessError::Cancelled);
    }
    progress(UpdateProgress::Epss);
    let (epss_n, epss_ts_ms, epss_error) = match fetch_epss(store, fetch).await {
        Ok((n, ts)) => (Some(n), Some(ts), None),
        Err(AssessError::Cancelled) => return Err(AssessError::Cancelled),
        Err(e) => (None, None, Some(e.to_string())),
    };
    progress(UpdateProgress::Done);
    Ok(UpdateSummary {
        added,
        updated,
        kev: kev_n,
        nvd_ts_ms: started,
        kev_ts_ms,
        epss: epss_n,
        epss_ts_ms,
        epss_error,
    })
}

/// Download, parse and store the EPSS file. Stores nothing, and keeps the old
/// scores, unless the file parsed and has at least one score. Returns the number of scores
/// and the time stamped as `META_EPSS_TS`. Every store write is inside, so a store error here
/// is an EPSS error, never an update failure.
async fn fetch_epss<F: Fetch>(store: &mut CveStore, fetch: &F) -> Result<(u64, i64), AssessError> {
    let gz = fetch.get_bytes(epss::EPSS_URL, epss::MAX_GZ).await?;
    let file = epss::parse(&gz)?;
    if file.rows.is_empty() {
        return Err(AssessError::Parse("EPSS file has no scores".into()));
    }
    let n = store.set_epss(&file.rows)? as u64;
    store.meta_set(epss::META_EPSS_INFO, &file.info)?;
    let ts = now_ms();
    store.meta_set(epss::META_EPSS_TS, &ts.to_string())?;
    Ok((n, ts))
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

    struct Canned {
        pages: std::sync::Mutex<Vec<String>>,
        bytes: std::sync::Mutex<Option<Result<Vec<u8>, AssessError>>>,
        urls: std::sync::Mutex<Vec<String>>,
    }
    impl Canned {
        fn new(pages: Vec<String>, bytes: Result<Vec<u8>, AssessError>) -> Self {
            Canned {
                pages: std::sync::Mutex::new(pages),
                bytes: std::sync::Mutex::new(Some(bytes)),
                urls: std::sync::Mutex::new(Vec::new()),
            }
        }
        /// NVD fixture page and KEV fixture, then the given EPSS answer.
        fn feeds(bytes: Result<Vec<u8>, AssessError>) -> Self {
            let kev = include_str!("../../tests/fixtures/kev.json").to_string();
            Canned::new(vec![fixture().to_string(), kev], bytes)
        }
    }
    impl Fetch for Canned {
        async fn get(&self, _: &str, _: &[(&str, String)]) -> Result<String, AssessError> {
            Ok(self.pages.lock().unwrap().remove(0))
        }
        async fn get_bytes(&self, url: &str, _: usize) -> Result<Vec<u8>, AssessError> {
            self.urls.lock().unwrap().push(url.to_string());
            self.bytes
                .lock()
                .unwrap()
                .take()
                .unwrap_or_else(|| Err(AssessError::Http("no canned bytes".into())))
        }
    }

    fn gz(text: &str) -> Vec<u8> {
        use std::io::Write;
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        e.write_all(text.as_bytes()).unwrap();
        e.finish().unwrap()
    }

    const EPSS_SAMPLE: &str = "#model_version:v2026.06.15,score_date:2026-12-16T00:00:00+0000\n\
cve,epss,percentile\nCVE-2021-44228,0.94358,0.99957\nCVE-2014-0160,0.00043,0.08123\n";

    async fn run(store: &mut CveStore, fetch: &Canned) -> Result<UpdateSummary, AssessError> {
        update_with(
            store,
            fetch,
            None,
            Duration::ZERO,
            &|_| {},
            &CancellationToken::new(),
        )
        .await
    }

    /// Store holding one old score and an old EPSS mark, then an update whose
    /// EPSS answer is `bytes`. NVD and KEV must succeed and EPSS must not.
    async fn assert_soft_epss_failure(bytes: Result<Vec<u8>, AssessError>) {
        let mut store = CveStore::open_in_memory().unwrap();
        store
            .set_epss(&[epss::EpssRow {
                cve_id: "CVE-2021-44228".into(),
                score: 0.5,
                percentile: 0.9,
            }])
            .unwrap();
        store.meta_set(epss::META_EPSS_TS, "1").unwrap();
        let s = run(&mut store, &Canned::feeds(bytes)).await.unwrap();
        assert_eq!(s.kev, 2);
        assert_eq!(s.epss, None);
        assert_eq!(s.epss_ts_ms, None);
        assert!(s.epss_error.is_some());
        assert!(store.meta_get(META_NVD_TS).unwrap().is_some());
        assert!(store.meta_get(META_KEV_TS).unwrap().is_some());
        assert_eq!(
            store.meta_get(epss::META_EPSS_TS).unwrap().as_deref(),
            Some("1")
        );
        assert_eq!(
            store.get("CVE-2021-44228").unwrap().unwrap().epss,
            Some(0.5)
        );
    }

    #[tokio::test]
    async fn update_loads_epss() {
        let fetch = Canned::feeds(Ok(gz(EPSS_SAMPLE)));
        let mut store = CveStore::open_in_memory().unwrap();
        let seen = std::sync::Mutex::new(Vec::new());
        let s = update_with(
            &mut store,
            &fetch,
            None,
            Duration::ZERO,
            &|p| seen.lock().unwrap().push(format!("{p:?}")),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
        assert_eq!(s.epss, Some(2));
        assert_eq!(s.epss_error, None);
        assert!(s.epss_ts_ms.is_some());
        assert!(
            store
                .meta_get(epss::META_EPSS_INFO)
                .unwrap()
                .unwrap()
                .starts_with("#model_version")
        );
        assert!(store.meta_get(epss::META_EPSS_TS).unwrap().is_some());
        assert!(store.get("CVE-2021-44228").unwrap().unwrap().epss.is_some());
        assert_eq!(*fetch.urls.lock().unwrap(), [epss::EPSS_URL]);
        let seen = seen.into_inner().unwrap();
        let pos = |name: &str| seen.iter().position(|p| p == name).unwrap();
        assert!(pos("Kev") < pos("Epss") && pos("Epss") < pos("Done"));
    }

    #[tokio::test]
    async fn epss_failure_is_soft() {
        assert_soft_epss_failure(Ok(b"<html>error</html>".to_vec())).await;
    }

    #[tokio::test]
    async fn epss_file_without_rows_is_soft_failure() {
        assert_soft_epss_failure(Ok(gz(
            "#model_version:v2026.06.15,score_date:2026-12-16T00:00:00+0000\ncve,epss,percentile\n",
        )))
        .await;
    }

    #[tokio::test]
    async fn epss_fetch_error_is_soft() {
        assert_soft_epss_failure(Err(AssessError::Http("boom".into()))).await;
    }

    #[tokio::test]
    async fn store_error_writing_the_epss_mark_is_soft() {
        let mut store = CveStore::open_in_memory().unwrap();
        store
            .conn
            .execute_batch(
                "CREATE TRIGGER no_epss_ts BEFORE INSERT ON meta WHEN NEW.key='epss_ts_ms'
                 BEGIN SELECT RAISE(ABORT,'boom'); END;",
            )
            .unwrap();
        let s = run(&mut store, &Canned::feeds(Ok(gz(EPSS_SAMPLE))))
            .await
            .unwrap();
        assert_eq!(s.kev, 2);
        assert_eq!(s.epss, None);
        assert_eq!(s.epss_ts_ms, None);
        assert!(s.epss_error.is_some());
        assert!(store.meta_get(META_NVD_TS).unwrap().is_some());
        assert!(store.meta_get(META_KEV_TS).unwrap().is_some());
        assert_eq!(store.meta_get(epss::META_EPSS_TS).unwrap(), None);
    }

    #[tokio::test]
    async fn cancel_during_epss_is_cancelled() {
        let fetch = Canned::feeds(Err(AssessError::Cancelled));
        let mut store = CveStore::open_in_memory().unwrap();
        let r = run(&mut store, &fetch).await;
        assert!(matches!(r, Err(AssessError::Cancelled)));
    }

    #[tokio::test]
    async fn failed_page_commits_earlier_pages_but_not_meta() {
        // total claims more results, so a second page is requested.
        let page1 = fixture().replace("\"totalResults\": 3", "\"totalResults\": 4000");
        let fetch = Canned::new(vec![page1, "{ broken".to_string()], Ok(Vec::new()));
        let mut store = CveStore::open_in_memory().unwrap();
        let r = update_with(
            &mut store,
            &fetch,
            None,
            Duration::ZERO,
            &|_| {},
            &CancellationToken::new(),
        )
        .await;
        assert!(matches!(r, Err(AssessError::Parse(_))));
        assert_eq!(store.meta_get(META_NVD_TS).unwrap(), None);
        assert_eq!(store.meta_get(META_KEV_TS).unwrap(), None);
        assert_eq!(store.meta_get("nvd_last").unwrap(), None);
        // page 1 stayed committed and consistent
        assert!(store.get("CVE-2021-44228").unwrap().is_some());
    }

    #[tokio::test]
    async fn full_success_advances_meta() {
        let fetch = Canned::feeds(Ok(gz(EPSS_SAMPLE)));
        let mut store = CveStore::open_in_memory().unwrap();
        let s = update_with(
            &mut store,
            &fetch,
            None,
            Duration::ZERO,
            &|_| {},
            &CancellationToken::new(),
        )
        .await
        .unwrap();
        assert_eq!((s.added, s.updated, s.kev), (3, 0, 2));
        assert!(store.meta_get(META_NVD_TS).unwrap().is_some());
    }

    #[test]
    fn bad_timestamps_are_rejected() {
        for bad in [
            "0000-01-01",
            "99999-01-01",
            "2021-13-01",
            "2021-12-10T25:00:00",
            "2021-12-10T10:61:00",
            "2021-12-10T10:00:75",
            "2021-12-10T99999999999999999999:00:00",
        ] {
            assert_eq!(parse_ts_ms(bad), None, "{bad}");
        }
        let json = fixture().replace("2021-12-10T10:15:09.143", "2021-12-10T10:99:09.143");
        assert!(matches!(parse_page(&json), Err(AssessError::Parse(_))));
    }

    #[test]
    fn cpe_na_version_is_not_unbounded() {
        let m = CpeMatch {
            vulnerable: true,
            criteria: "cpe:2.3:a:v:p:-:*:*:*:*:*:*:*".into(),
            version_start_including: None,
            version_start_excluding: None,
            version_end_including: None,
            version_end_excluding: None,
        };
        assert_eq!(cpe_range("CVE-X", &m), None);
        let star = CpeMatch {
            criteria: "cpe:2.3:a:v:p:*:*:*:*:*:*:*:*".into(),
            ..m
        };
        assert!(cpe_range("CVE-X", &star).is_some());
    }
}
