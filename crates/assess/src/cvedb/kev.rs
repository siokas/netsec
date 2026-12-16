//! CISA Known Exploited Vulnerabilities catalogue parsing.

use super::nvd::parse_ts_ms;
use crate::error::AssessError;
use serde::Deserialize;

pub const KEV_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

#[derive(Deserialize)]
struct Catalog {
    vulnerabilities: Vec<Entry>,
}

#[derive(Deserialize)]
struct Entry {
    #[serde(rename = "cveID")]
    cve_id: String,
    #[serde(rename = "dateAdded")]
    date_added: String,
}

/// Parse the KEV JSON into `(cve id, date added in ms since the epoch)`.
pub fn parse(json: &str) -> Result<Vec<(String, i64)>, AssessError> {
    let cat: Catalog = serde_json::from_str(json).map_err(|e| AssessError::Parse(e.to_string()))?;
    cat.vulnerabilities
        .into_iter()
        .map(|e| {
            let ms = parse_ts_ms(&e.date_added)
                .ok_or_else(|| AssessError::Parse(format!("bad KEV date {:?}", e.date_added)))?;
            Ok((e.cve_id, ms))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kev_parses() {
        let json = include_str!("../../tests/fixtures/kev.json");
        let v = parse(json).unwrap();
        assert_eq!(
            v,
            vec![
                ("CVE-2021-44228".to_string(), 1_639_094_400_000),
                ("CVE-2014-0160".to_string(), 1_651_622_400_000),
            ]
        );
    }

    #[test]
    fn kev_bad_json_errs() {
        assert!(matches!(parse("nope"), Err(AssessError::Parse(_))));
    }
}
