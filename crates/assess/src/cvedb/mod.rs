//! SQLite-backed CVE store.

pub mod epss;
pub mod kev;
pub mod r#match;
pub mod nvd;

use crate::error::AssessError;
use netsec_proto::v1::Severity;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CveRow {
    pub id: String,
    pub published_ms: i64,
    pub modified_ms: i64,
    pub cvss: Option<f32>,
    pub severity: Severity,
    pub summary: String,
    pub kev: bool,
    pub kev_added_ms: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CpeRange {
    pub cve_id: String,
    pub vendor: String,
    pub product: String,
    pub version_start: Option<String>,
    pub version_end: Option<String>,
    pub start_incl: bool,
    pub end_incl: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counts {
    pub cves: u64,
    pub kev: u64,
}

pub struct CveStore {
    conn: Connection,
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS cve(
  id TEXT PRIMARY KEY, published INTEGER, modified INTEGER, cvss REAL,
  severity TEXT, summary TEXT, kev INTEGER NOT NULL DEFAULT 0, kev_added INTEGER);
CREATE TABLE IF NOT EXISTS cpe(
  cve_id TEXT, vendor TEXT, product TEXT, version_start TEXT, version_end TEXT,
  start_incl INTEGER, end_incl INTEGER);
CREATE INDEX IF NOT EXISTS cpe_vp ON cpe(vendor, product);
CREATE INDEX IF NOT EXISTS cpe_cve ON cpe(cve_id);
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
";

fn sev_to_str(s: Severity) -> &'static str {
    match s {
        Severity::Info => "info",
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

fn sev_from_str(s: &str) -> Severity {
    match s {
        "low" => Severity::Low,
        "medium" => Severity::Medium,
        "high" => Severity::High,
        "critical" => Severity::Critical,
        _ => Severity::Info,
    }
}

fn row_to_cve(r: &rusqlite::Row<'_>) -> rusqlite::Result<CveRow> {
    let sev: String = r.get(4)?;
    let cvss: Option<f64> = r.get(3)?;
    Ok(CveRow {
        id: r.get(0)?,
        published_ms: r.get(1)?,
        modified_ms: r.get(2)?,
        cvss: cvss.map(|c| c as f32),
        severity: sev_from_str(&sev),
        summary: r.get(5)?,
        kev: r.get::<_, i64>(6)? != 0,
        kev_added_ms: r.get(7)?,
    })
}

impl CveStore {
    fn init(conn: Connection) -> Result<Self, AssessError> {
        // journal_mode returns a row, so query it rather than execute it.
        let _: String = conn.query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))?;
        conn.execute_batch(SCHEMA)?;
        Ok(Self { conn })
    }

    pub fn open(path: &Path) -> Result<Self, AssessError> {
        #[cfg(unix)]
        if !path.exists() {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)?;
        }
        Self::init(Connection::open(path)?)
    }

    pub fn open_in_memory() -> Result<Self, AssessError> {
        Self::init(Connection::open_in_memory()?)
    }

    /// Insert or update CVEs and replace their CPE ranges. Returns the number
    /// of CVE rows written. An existing row keeps its KEV flag.
    pub fn upsert(&mut self, cves: &[CveRow], cpes: &[CpeRange]) -> Result<usize, AssessError> {
        let tx = self.conn.transaction()?;
        {
            let mut ins = tx.prepare(
                "INSERT INTO cve(id,published,modified,cvss,severity,summary,kev,kev_added)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8)
                 ON CONFLICT(id) DO UPDATE SET published=excluded.published,
                   modified=excluded.modified, cvss=excluded.cvss,
                   severity=excluded.severity, summary=excluded.summary",
            )?;
            let mut del = tx.prepare("DELETE FROM cpe WHERE cve_id=?1")?;
            for c in cves {
                ins.execute(params![
                    c.id,
                    c.published_ms,
                    c.modified_ms,
                    c.cvss.map(f64::from),
                    sev_to_str(c.severity),
                    c.summary,
                    i64::from(c.kev),
                    c.kev_added_ms
                ])?;
                del.execute(params![c.id])?;
            }
            let mut cp = tx.prepare(
                "INSERT INTO cpe(cve_id,vendor,product,version_start,version_end,start_incl,end_incl)
                 VALUES(?1,?2,?3,?4,?5,?6,?7)",
            )?;
            for p in cpes {
                cp.execute(params![
                    p.cve_id,
                    p.vendor,
                    p.product,
                    p.version_start,
                    p.version_end,
                    i64::from(p.start_incl),
                    i64::from(p.end_incl)
                ])?;
            }
        }
        tx.commit()?;
        Ok(cves.len())
    }

    /// Mark CVEs as known-exploited. Returns how many existing rows changed.
    pub fn set_kev(&mut self, entries: &[(String, i64)]) -> Result<usize, AssessError> {
        let tx = self.conn.transaction()?;
        let mut n = 0;
        {
            let mut st = tx.prepare("UPDATE cve SET kev=1, kev_added=?2 WHERE id=?1")?;
            for (id, ms) in entries {
                n += st.execute(params![id, ms])?;
            }
        }
        tx.commit()?;
        Ok(n)
    }

    pub fn get(&self, id: &str) -> Result<Option<CveRow>, AssessError> {
        Ok(self
            .conn
            .query_row(
                "SELECT id,published,modified,cvss,severity,summary,kev,kev_added FROM cve WHERE id=?1",
                params![id],
                row_to_cve,
            )
            .optional()?)
    }

    pub fn candidates(
        &self,
        vendor: &str,
        product: &str,
    ) -> Result<Vec<(CveRow, CpeRange)>, AssessError> {
        let mut st = self.conn.prepare(
            "SELECT c.id,c.published,c.modified,c.cvss,c.severity,c.summary,c.kev,c.kev_added,
                    p.cve_id,p.vendor,p.product,p.version_start,p.version_end,p.start_incl,p.end_incl
             FROM cpe p JOIN cve c ON c.id=p.cve_id
             WHERE p.vendor=?1 AND p.product=?2",
        )?;
        let rows = st.query_map(params![vendor, product], |r| {
            Ok((
                row_to_cve(r)?,
                CpeRange {
                    cve_id: r.get(8)?,
                    vendor: r.get(9)?,
                    product: r.get(10)?,
                    version_start: r.get(11)?,
                    version_end: r.get(12)?,
                    start_incl: r.get::<_, i64>(13)? != 0,
                    end_incl: r.get::<_, i64>(14)? != 0,
                },
            ))
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    pub fn meta_get(&self, k: &str) -> Result<Option<String>, AssessError> {
        Ok(self
            .conn
            .query_row("SELECT value FROM meta WHERE key=?1", params![k], |r| {
                r.get(0)
            })
            .optional()?)
    }

    pub fn meta_set(&mut self, k: &str, v: &str) -> Result<(), AssessError> {
        self.conn.execute(
            "INSERT INTO meta(key,value) VALUES(?1,?2)
             ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            params![k, v],
        )?;
        Ok(())
    }

    pub fn counts(&self) -> Result<Counts, AssessError> {
        let (c, k): (i64, i64) =
            self.conn
                .query_row("SELECT COUNT(*), COALESCE(SUM(kev),0) FROM cve", [], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })?;
        Ok(Counts {
            cves: c as u64,
            kev: k as u64,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cve(id: &str) -> CveRow {
        CveRow {
            id: id.into(),
            published_ms: 1,
            modified_ms: 2,
            cvss: Some(7.5),
            severity: Severity::High,
            summary: "s".into(),
            kev: false,
            kev_added_ms: None,
        }
    }

    fn cpe(id: &str, v: &str, p: &str) -> CpeRange {
        CpeRange {
            cve_id: id.into(),
            vendor: v.into(),
            product: p.into(),
            version_start: None,
            version_end: Some("2.4.50".into()),
            start_incl: true,
            end_incl: false,
        }
    }

    #[test]
    fn open_creates_schema() {
        let s = CveStore::open_in_memory().unwrap();
        assert_eq!(s.counts().unwrap(), Counts { cves: 0, kev: 0 });
    }

    #[test]
    fn upsert_then_get() {
        let mut s = CveStore::open_in_memory().unwrap();
        let c = cve("CVE-2021-0001");
        s.upsert(
            std::slice::from_ref(&c),
            &[cpe("CVE-2021-0001", "apache", "http_server")],
        )
        .unwrap();
        assert_eq!(s.get("CVE-2021-0001").unwrap(), Some(c));
        let mut c2 = cve("CVE-2021-0001");
        c2.summary = "changed".into();
        s.upsert(
            &[c2.clone()],
            &[cpe("CVE-2021-0001", "apache", "http_server")],
        )
        .unwrap();
        assert_eq!(s.counts().unwrap().cves, 1);
        assert_eq!(s.get("CVE-2021-0001").unwrap(), Some(c2));
        assert_eq!(s.candidates("apache", "http_server").unwrap().len(), 1);
        assert_eq!(s.get("CVE-1999-9999").unwrap(), None);
    }

    #[test]
    fn set_kev_flags_row() {
        let mut s = CveStore::open_in_memory().unwrap();
        s.upsert(&[cve("CVE-2021-0001")], &[]).unwrap();
        let n = s
            .set_kev(&[("CVE-2021-0001".into(), 1_600_000_000_000)])
            .unwrap();
        assert_eq!(n, 1);
        let g = s.get("CVE-2021-0001").unwrap().unwrap();
        assert!(g.kev);
        assert_eq!(g.kev_added_ms, Some(1_600_000_000_000));
        assert_eq!(s.counts().unwrap().kev, 1);
    }

    #[test]
    fn candidates_matches_vendor_product() {
        let mut s = CveStore::open_in_memory().unwrap();
        s.upsert(
            &[
                cve("CVE-2021-0001"),
                cve("CVE-2021-0002"),
                cve("CVE-2021-0003"),
            ],
            &[
                cpe("CVE-2021-0001", "apache", "http_server"),
                cpe("CVE-2021-0002", "apache", "http_server"),
                cpe("CVE-2021-0003", "nginx", "nginx"),
            ],
        )
        .unwrap();
        let mut ids: Vec<String> = s
            .candidates("apache", "http_server")
            .unwrap()
            .into_iter()
            .map(|(c, _)| c.id)
            .collect();
        ids.sort();
        assert_eq!(ids, vec!["CVE-2021-0001", "CVE-2021-0002"]);
    }

    #[test]
    fn meta_roundtrip() {
        let mut s = CveStore::open_in_memory().unwrap();
        assert_eq!(s.meta_get("nvd_last").unwrap(), None);
        s.meta_set("nvd_last", "X").unwrap();
        assert_eq!(s.meta_get("nvd_last").unwrap(), Some("X".into()));
    }

    #[test]
    fn open_file_is_0600() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("netsec-assess-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("cve.db");
        let _ = std::fs::remove_file(&p);
        let mut s = CveStore::open(&p).unwrap();
        s.meta_set("a", "b").unwrap();
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        drop(s);
        let _ = std::fs::remove_dir_all(&d);
    }
}
