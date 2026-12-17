//! FIRST EPSS exploit-probability score file parsing.

use crate::error::AssessError;
use flate2::read::GzDecoder;
use std::io::{BufRead, BufReader, Read};

pub const EPSS_URL: &str = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz";
/// Largest accepted download, compressed.
pub const MAX_GZ: usize = 64 << 20;
/// Largest accepted CSV after decompression.
pub const MAX_CSV: usize = 256 << 20;
/// Most data rows accepted in one file.
pub const MAX_ROWS: usize = 2_000_000;
/// Longest `info` comment line kept, in bytes.
pub const MAX_INFO: usize = 1024;
/// Longest CVE id accepted; a longer one skips its row.
pub const MAX_CVE_ID: usize = 32;
pub const META_EPSS_TS: &str = "epss_ts_ms";
pub const META_EPSS_INFO: &str = "epss_info";

#[derive(Debug, Clone, PartialEq)]
pub struct EpssRow {
    pub cve_id: String,
    pub score: f32,
    pub percentile: f32,
}

#[derive(Debug)]
pub struct EpssFile {
    /// The leading `#` comment line, kept as is and without its newline, or empty.
    pub info: String,
    pub rows: Vec<EpssRow>,
    /// Rows that were unparseable or out of range.
    pub skipped: u64,
}

fn bad(msg: impl Into<String>) -> AssessError {
    AssessError::Parse(msg.into())
}

/// Parse a gzip-compressed EPSS CSV. Columns are found by header name, extra
/// columns are ignored, bad rows are skipped and counted; more than 1% bad
/// rows fails, and so do more than `MAX_ROWS` rows.
pub fn parse(gz: &[u8]) -> Result<EpssFile, AssessError> {
    parse_with(gz, MAX_ROWS)
}

fn parse_with(gz: &[u8], max_rows: usize) -> Result<EpssFile, AssessError> {
    if gz.is_empty() {
        return Err(bad("EPSS body is empty"));
    }
    if gz.len() > MAX_GZ {
        return Err(bad("EPSS download exceeds the size limit"));
    }
    let mut reader = BufReader::new(GzDecoder::new(gz).take(MAX_CSV as u64 + 1));
    let mut info = String::new();
    let mut cols: Option<(usize, usize, usize)> = None;
    let mut rows = Vec::new();
    let mut skipped = 0u64;
    let mut buf = Vec::new();
    let mut first = true;
    loop {
        buf.clear();
        let n = reader
            .read_until(b'\n', &mut buf)
            .map_err(|e| bad(format!("EPSS gzip: {e}")))?;
        if n == 0 {
            break;
        }
        let line = String::from_utf8_lossy(&buf);
        let line = line.trim_end_matches(['\n', '\r']);
        if first {
            first = false;
            if line.starts_with('#') {
                info = truncate(line, MAX_INFO).to_string();
                continue;
            }
        }
        if line.trim().is_empty() {
            continue;
        }
        let Some((ci, ei, pi)) = cols else {
            let names: Vec<&str> = line.split(',').map(str::trim).collect();
            let find = |n: &str| {
                names
                    .iter()
                    .position(|c| c.eq_ignore_ascii_case(n))
                    .ok_or_else(|| bad(format!("EPSS header has no {n} column")))
            };
            cols = Some((find("cve")?, find("epss")?, find("percentile")?));
            continue;
        };
        if rows.len() as u64 + skipped >= max_rows as u64 {
            return Err(bad(format!("EPSS file has more than {max_rows} rows")));
        }
        match parse_row(line, ci, ei, pi) {
            Some(r) => rows.push(r),
            None => skipped += 1,
        }
    }
    if reader.into_inner().limit() == 0 {
        return Err(bad("EPSS file exceeds the decompressed size limit"));
    }
    if cols.is_none() {
        return Err(bad("EPSS file has no header"));
    }
    if skipped * 100 > rows.len() as u64 + skipped {
        return Err(bad(format!("EPSS file has too many bad rows ({skipped})")));
    }
    Ok(EpssFile {
        info,
        rows,
        skipped,
    })
}

fn parse_row(line: &str, ci: usize, ei: usize, pi: usize) -> Option<EpssRow> {
    let f: Vec<&str> = line.split(',').map(str::trim).collect();
    let cve_id = *f.get(ci)?;
    if !cve_id.starts_with("CVE-") || cve_id.len() > MAX_CVE_ID {
        return None;
    }
    let unit = |s: &str| {
        s.parse::<f32>()
            .ok()
            .filter(|v| v.is_finite() && (0.0..=1.0).contains(v))
    };
    Some(EpssRow {
        cve_id: cve_id.to_string(),
        score: unit(f.get(ei)?)?,
        percentile: unit(f.get(pi)?)?,
    })
}

/// `s` cut to at most `max` bytes, on a char boundary.
fn truncate(s: &str, max: usize) -> &str {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// `"2026-12-16"` out of `"#model_version:v2026.06.15,score_date:2026-12-16T00:00:00+0000"`.
pub fn score_date(info: &str) -> Option<&str> {
    let rest = info.split("score_date:").nth(1)?;
    let date = rest.get(..10)?;
    let ok = date.bytes().enumerate().all(|(i, b)| {
        if i == 4 || i == 7 {
            b == b'-'
        } else {
            b.is_ascii_digit()
        }
    });
    ok.then_some(date)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::GzEncoder};
    use std::io::Write;

    fn gz(text: &str) -> Vec<u8> {
        let mut e = GzEncoder::new(Vec::new(), Compression::fast());
        e.write_all(text.as_bytes()).unwrap();
        e.finish().unwrap()
    }

    fn with_good_rows(n: usize, tail: &str) -> String {
        let mut s = String::from("cve,epss,percentile\n");
        for i in 0..n {
            s.push_str(&format!("CVE-2020-{:04},0.1,0.5\n", i + 1));
        }
        s.push_str(tail);
        s
    }

    const SAMPLE: &str = "#model_version:v2026.06.15,score_date:2026-12-16T00:00:00+0000\n\
cve,epss,percentile\nCVE-2021-44228,0.94358,0.99957\nCVE-2020-0001,0.00043,0.08123\n";

    #[test]
    fn parses_rows_and_info() {
        let f = parse(&gz(SAMPLE)).unwrap();
        assert_eq!(f.rows.len(), 2);
        assert_eq!(f.rows[0].cve_id, "CVE-2021-44228");
        assert!((f.rows[0].score - 0.94358).abs() < 1e-6);
        assert!((f.rows[0].percentile - 0.99957).abs() < 1e-6);
        assert_eq!(score_date(&f.info), Some("2026-12-16"));
    }
    #[test]
    fn columns_found_by_name_and_extras_ignored() {
        let f = parse(&gz("percentile,extra,cve,epss\n0.5,x,CVE-2020-0001,0.1\n")).unwrap();
        assert_eq!(
            (
                f.rows[0].cve_id.as_str(),
                f.rows[0].score,
                f.rows[0].percentile
            ),
            ("CVE-2020-0001", 0.1, 0.5)
        );
        assert_eq!(f.info, "");
    }
    #[test]
    fn out_of_range_and_bad_rows_are_skipped() {
        // 200 good rows + 1 score above 1 + 1 non-number: 2 of 202 is under 1%.
        let f = parse(&gz(&with_good_rows(
            200,
            "CVE-2020-9998,1.5,0.5\nCVE-2020-9999,abc,0.5\n",
        )))
        .unwrap();
        assert_eq!((f.rows.len(), f.skipped), (200, 2));
    }
    #[test]
    fn more_than_one_percent_bad_rows_fails() {
        assert!(parse(&gz(&with_good_rows(10, "x,y,z\n"))).is_err());
    }
    #[test]
    fn missing_column_fails() {
        assert!(parse(&gz("cve,epss\nCVE-2020-0001,0.1\n")).is_err());
    }
    #[test]
    fn not_gzip_fails() {
        assert!(parse(b"<html>error</html>").is_err());
    }
    #[test]
    fn empty_body_fails() {
        assert!(parse(b"").is_err());
    }
    #[test]
    fn oversize_compressed_fails() {
        assert!(parse(&vec![0u8; MAX_GZ + 1]).is_err());
    }
    #[test]
    fn more_than_max_rows_fails() {
        assert_eq!(
            parse_with(&gz(&with_good_rows(3, "")), 3)
                .unwrap()
                .rows
                .len(),
            3
        );
        assert!(parse_with(&gz(&with_good_rows(4, "")), 3).is_err());
    }
    #[test]
    fn long_info_is_truncated_on_a_char_boundary() {
        // "é" is two bytes: 1023 ASCII bytes then "é" crosses the limit.
        let info = format!("#{}é{}", "a".repeat(1022), "b".repeat(5000));
        let f = parse(&gz(&format!(
            "{info}\ncve,epss,percentile\nCVE-2020-0001,0.1,0.5\n"
        )))
        .unwrap();
        assert!(f.info.len() <= MAX_INFO);
        assert_eq!(f.info, format!("#{}", "a".repeat(1022)));
        let short = format!("#{}", "c".repeat(MAX_INFO - 1));
        let f = parse(&gz(&format!(
            "{short}\ncve,epss,percentile\nCVE-2020-0001,0.1,0.5\n"
        )))
        .unwrap();
        assert_eq!(f.info, short);
    }
    #[test]
    fn overlong_cve_id_is_skipped_and_counted() {
        let long = format!("CVE-2020-{}", "1".repeat(MAX_CVE_ID));
        let f = parse(&gz(&with_good_rows(200, &format!("{long},0.1,0.5\n")))).unwrap();
        assert_eq!((f.rows.len(), f.skipped), (200, 1));
        assert!(f.rows.iter().all(|r| r.cve_id.len() <= MAX_CVE_ID));
    }
    #[test]
    fn score_date_absent() {
        assert_eq!(score_date("#something else"), None);
    }
}
