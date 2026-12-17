# EPSS Scores and Recog Fingerprints Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** CVE findings carry an EPSS score and are ranked by it, and CVE matching recognises any product Rapid7 Recog can identify from the evidence already in the inventory.

**Architecture:** EPSS is one more feed in the existing update flow (`crates/assess/src/cvedb`), stored in a new table of `cve.db` and carried on each finding through the protocol to the app and the report. Recog is a bundled, pinned set of XML fingerprint files compiled into `netsec-assess`; a single `recognise(port)` function returns the union of Recog matches and today's alias path, and every check that looks up CVEs uses it.

**Tech Stack:** Rust (rusqlite, reqwest, flate2, regex, roxmltree), SwiftUI (NetsecKit, NetsecApp).

**Spec:** `docs/superpowers/specs/2026-12-17-epss-recog-design.md`

## Global Constraints

- No new kind of probe. Recog sends nothing; only the opt-in `verify.*` checks reach more ports (spec 7.8).
- A finding that exists today must not disappear. The alias path is always part of `recognise`.
- No list of a client's CVEs leaves the machine: EPSS is fetched only as the whole file from `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz`.
- An EPSS failure never fails an update and never blocks a run.
- `unsafe` stays forbidden in `crates/assess`. No external program is run. Fingerprints are never downloaded at runtime or at build time.
- Protocol changes are additive, with `#[serde(default, skip_serializing_if = "Option::is_none")]` on new optional fields; `make schema` regenerates `schema/v1.json` and the fixtures.
- EPSS limits: at most 64 MB compressed, 256 MB decompressed, more than 1% unparseable rows fails the EPSS step.
- Report summary threshold: EPSS of 10% or more (`0.10`).
- Recog compatibility budget: at most 5% skipped patterns per bundled file.
- Recog first-use budget: under 2 s and under 50 MB on the development Mac; otherwise compile each pattern lazily.
- **Tasks 1 to 6 (EPSS) need no approval. Task 7 is a hard stop: the Recog download and the two new direct dependencies (`regex`, `roxmltree`) need the user's explicit yes first.**
- Work on a branch `feat/epss-recog`, not on `master`. Commit messages follow the repository style (`feat(assess): …`) and end with `Co-Authored-By: Claude Fable 5.2 <noreply@anthropic.com>`.
- Before every commit: `make lint` and the task's tests pass.

## Review Focus

1. **A database or `assessments.json` written before this change.** Expected: both open and load; findings have no EPSS until the next run. Pinned in Task 2 and Task 4.
2. **The EPSS URL answers with something that is not the gzip file** (an HTML error page, an empty body). Expected: the update succeeds for NVD and KEV, reports an EPSS error text, and the old scores stay. Pinned in Task 3.
3. **An EPSS file whose columns moved or grew, or with scores outside 0 to 1.** Expected: columns are found by header name, extra columns are ignored, out-of-range rows are skipped and counted. Pinned in Task 1.
4. **Recog input that is empty, very long or not ASCII.** Expected: no panic and no match. Pinned in Task 8.
5. **A fingerprint whose `service.cpe23` has an unexpected shape or an unfilled `{service.version}`.** Expected: no recognition from that fingerprint, no panic. Pinned in Task 9.

---

## File Structure

| File | Responsibility |
|---|---|
| `crates/assess/src/cvedb/epss.rs` (new) | EPSS URL, limits, gzip + CSV parser, score-date helper |
| `crates/assess/src/cvedb/mod.rs` | `epss` table, `set_epss`, EPSS on `CveRow`, `Counts.epss` |
| `crates/assess/src/cvedb/nvd.rs` | EPSS step in `update_with`, `Fetch::get_bytes`, summary fields |
| `crates/assess/src/cvedb/match.rs` | `CveMatch` EPSS fields; `match_cves` takes vendor, product, version |
| `crates/assess/src/checks/mod.rs`, `cve.rs`, `verify.rs` | finding fields; checks use `recognise` |
| `crates/assess/src/run.rs` | newest-wins EPSS in `fold`; `Assessment.epss_info` |
| `crates/assess/src/report.rs` | badge, sort, summary sentence, attribution |
| `crates/assess/src/recog/mod.rs` (new) | bundled files, loader, `lookup`, `stats` |
| `crates/assess/src/recog/recognise.rs` (new) | `Recognised`, `Evidence`, `recognise(port)` |
| `crates/assess/recog/{xml/*.xml,LICENSE,COMMIT}` (new) | the pinned Recog copy |
| `scripts/update-recog.sh` (new) | refresh the copy to a given commit, by hand |
| `crates/proto/src/v1/types.rs`, `fixtures.rs` | finding and status fields |
| `crates/daemon/src/convert.rs`, `assess.rs` | conversion, counts, progress note, EPSS error |
| `app/Sources/NetsecKit/Protocol.swift`, `AssessModel.swift` | decoding, label, sort |
| `app/Sources/NetsecApp/Views/AssessView.swift` | badge, detail row, database card |
| `README.md` | Assessment section: EPSS, Recog, notices |

---

### Task 1: EPSS file parser

**Files:**
- Create: `crates/assess/src/cvedb/epss.rs`
- Modify: `crates/assess/src/cvedb/mod.rs` (`pub mod epss;`), `crates/assess/Cargo.toml` (`flate2.workspace = true`)

**Interfaces:**
- Produces:
  ```rust
  pub const EPSS_URL: &str = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz";
  pub const MAX_GZ: usize = 64 << 20;
  pub const MAX_CSV: usize = 256 << 20;
  pub const META_EPSS_TS: &str = "epss_ts_ms";
  pub const META_EPSS_INFO: &str = "epss_info";
  pub struct EpssRow { pub cve_id: String, pub score: f32, pub percentile: f32 }
  pub struct EpssFile { pub info: String, pub rows: Vec<EpssRow>, pub skipped: u64 }
  pub fn parse(gz: &[u8]) -> Result<EpssFile, AssessError>;
  /// `"2026-12-16"` out of `"#model_version:v2026.06.15,score_date:2026-12-16T00:00:00+0000"`.
  pub fn score_date(info: &str) -> Option<&str>;
  ```

- [ ] **Step 1: Write the failing tests** in `epss.rs`. Two test helpers: `gz(text: &str) -> Vec<u8>` compresses with `flate2::write::GzEncoder`; `with_good_rows(n: usize, tail: &str) -> String` returns the header `cve,epss,percentile`, then `n` valid rows (`CVE-2020-0001` upward, score `0.1`, percentile `0.5`), then `tail`.

```rust
const SAMPLE: &str = "#model_version:v2026.06.15,score_date:2026-12-16T00:00:00+0000\n\
cve,epss,percentile\nCVE-2021-44228,0.94358,0.99957\nCVE-2020-0001,0.00043,0.08123\n";

#[test] fn parses_rows_and_info() {
    let f = parse(&gz(SAMPLE)).unwrap();
    assert_eq!(f.rows.len(), 2);
    assert_eq!(f.rows[0].cve_id, "CVE-2021-44228");
    assert!((f.rows[0].score - 0.94358).abs() < 1e-6);
    assert!((f.rows[0].percentile - 0.99957).abs() < 1e-6);
    assert_eq!(score_date(&f.info), Some("2026-12-16"));
}
#[test] fn columns_found_by_name_and_extras_ignored() {
    let f = parse(&gz("percentile,extra,cve,epss\n0.5,x,CVE-2020-0001,0.1\n")).unwrap();
    assert_eq!((f.rows[0].cve_id.as_str(), f.rows[0].score, f.rows[0].percentile), ("CVE-2020-0001", 0.1, 0.5));
    assert_eq!(f.info, "");
}
#[test] fn out_of_range_and_bad_rows_are_skipped() {
    // 200 good rows + 1 score above 1 + 1 non-number: 2 of 202 is under 1%.
    let f = parse(&gz(&with_good_rows(200, "CVE-2020-9998,1.5,0.5\nCVE-2020-9999,abc,0.5\n"))).unwrap();
    assert_eq!((f.rows.len(), f.skipped), (200, 2));
}
#[test] fn more_than_one_percent_bad_rows_fails() { assert!(parse(&gz(&with_good_rows(10, "x,y,z\n"))).is_err()); }
#[test] fn missing_column_fails() { assert!(parse(&gz("cve,epss\nCVE-2020-0001,0.1\n")).is_err()); }
#[test] fn not_gzip_fails() { assert!(parse(b"<html>error</html>").is_err()); }
#[test] fn empty_body_fails() { assert!(parse(b"").is_err()); }
#[test] fn oversize_compressed_fails() { assert!(parse(&vec![0u8; MAX_GZ + 1]).is_err()); }
#[test] fn score_date_absent() { assert_eq!(score_date("#something else"), None); }
```

- [ ] **Step 2: Run** `cargo test -p netsec-assess epss` — expected: does not compile (`parse` not found).
- [ ] **Step 3: Implement `parse` and `score_date`.** Decompress with `flate2::read::GzDecoder` through `Read::take(MAX_CSV as u64 + 1)` and fail when the limit is exceeded. A leading line starting with `#` is `info` (stored without the newline). A row's `cve_id` must start with `CVE-`; score and percentile must be finite and within `0.0..=1.0`. Errors are `AssessError::Parse`.
- [ ] **Step 4: Run** `cargo test -p netsec-assess epss` — expected: all pass.
- [ ] **Step 5: Commit** `feat(assess): EPSS score file parser`.

---

### Task 2: EPSS in the CVE store

**Files:**
- Modify: `crates/assess/src/cvedb/mod.rs`

**Interfaces:**
- Consumes: `epss::EpssRow`.
- Produces:
  - `CveRow` gains `pub epss: Option<f32>` and `pub epss_percentile: Option<f32>`.
  - `Counts` gains `pub epss: u64`.
  - `pub fn set_epss(&mut self, rows: &[EpssRow]) -> Result<usize, AssessError>` replaces the whole table in one transaction and returns the row count.
  - Table: `CREATE TABLE IF NOT EXISTS epss(cve_id TEXT PRIMARY KEY, score REAL NOT NULL, percentile REAL NOT NULL);`

- [ ] **Step 1: Write the failing tests**

```rust
#[test] fn epss_joins_into_get_and_candidates() {
    let mut s = CveStore::open_in_memory().unwrap();
    s.upsert(&[cve("CVE-2021-0001"), cve("CVE-2021-0002")], &[cpe("CVE-2021-0001", "apache", "http_server")]).unwrap();
    assert_eq!(s.set_epss(&[row("CVE-2021-0001", 0.5, 0.9), row("CVE-1999-0001", 0.1, 0.2)]).unwrap(), 2);
    assert_eq!(s.get("CVE-2021-0001").unwrap().unwrap().epss, Some(0.5));
    assert_eq!(s.get("CVE-2021-0001").unwrap().unwrap().epss_percentile, Some(0.9));
    assert_eq!(s.get("CVE-2021-0002").unwrap().unwrap().epss, None);
    assert_eq!(s.candidates("apache", "http_server").unwrap()[0].0.epss, Some(0.5));
    assert_eq!(s.counts().unwrap().epss, 2);
}
#[test] fn set_epss_replaces_previous_scores() {
    // set [A=0.5], then set [B=0.3]: A has none, B has 0.3, counts().epss == 1
}
#[test] fn database_from_before_epss_opens() {
    // Create a file DB with only the old three tables (the SCHEMA text as it is before this task,
    // copied into the test), insert one cve row, close; CveStore::open(path) succeeds,
    // get() returns the row with epss None, counts().epss == 0.
}
```

- [ ] **Step 2: Run** `cargo test -p netsec-assess cvedb` — expected: does not compile.
- [ ] **Step 3: Implement.** Add the table to `SCHEMA`; `get` and `candidates` use `LEFT JOIN epss e ON e.cve_id=c.id` and `row_to_cve` reads the two new columns; `upsert` is unchanged (it never writes EPSS). Fix every `CveRow { … }` literal in the crate's tests and in `crates/daemon/src/assess.rs` tests with `epss: None, epss_percentile: None`.
- [ ] **Step 4: Run** `cargo test -p netsec-assess -p netsecd` (use the daemon crate's real package name from `crates/daemon/Cargo.toml`) — expected: pass.
- [ ] **Step 5: Commit** `feat(assess): EPSS table in the CVE store`.

---

### Task 3: EPSS step in the update flow

**Files:**
- Modify: `crates/assess/src/cvedb/nvd.rs`

**Interfaces:**
- Consumes: `epss::{parse, EPSS_URL, MAX_GZ, META_EPSS_TS, META_EPSS_INFO}`, `CveStore::set_epss`.
- Produces:
  - `UpdateProgress::Epss` (sent after `Kev`, before `Done`).
  - `UpdateSummary` gains `pub epss: Option<u64>`, `pub epss_ts_ms: Option<i64>`, `pub epss_error: Option<String>`; it no longer derives `Copy` or `Eq`.
  - `Fetch` gains `async fn get_bytes(&self, url: &str, max: usize) -> Result<Vec<u8>, AssessError>;`

- [ ] **Step 1: Write the failing tests** next to the existing `Canned` fetch tests. Extend the test fetch so it can answer `get_bytes` with canned bytes or an error.

```rust
#[tokio::test] async fn update_loads_epss() {
    // canned: NVD fixture page, KEV fixture, gz(SAMPLE from Task 1 with a CVE that is in the NVD fixture)
    // summary.epss == Some(2), summary.epss_error == None, summary.epss_ts_ms.is_some()
    // store.meta_get(META_EPSS_INFO) starts with "#model_version"
    // store.get("CVE-2021-44228").epss is Some
    // progress saw Epss between Kev and Done
}
#[tokio::test] async fn epss_failure_is_soft() {
    // store pre-loaded with set_epss([("CVE-2021-44228", 0.5, 0.9)]) and META_EPSS_TS = "1"
    // canned get_bytes returns b"<html>error</html>"
    // update_with returns Ok; summary.kev == 2; summary.epss == None; summary.epss_error.is_some()
    // META_NVD_TS and META_KEV_TS advanced; META_EPSS_TS still "1"; old score still 0.5
}
#[tokio::test] async fn epss_fetch_error_is_soft() { /* get_bytes returns Err(AssessError::Http(..)): same assertions */ }
#[tokio::test] async fn cancel_during_epss_is_cancelled() { /* get_bytes returns Err(Cancelled): update_with returns Err(Cancelled) */ }
```

- [ ] **Step 2: Run** `cargo test -p netsec-assess nvd` — expected: does not compile.
- [ ] **Step 3: Implement.** In `update_with`, after the KEV block and its two `meta_set` calls: send `UpdateProgress::Epss`, call `get_bytes(EPSS_URL, MAX_GZ)`, `parse`, `set_epss`, then set both EPSS meta keys. `AssessError::Cancelled` propagates; any other error becomes `epss_error` (its `Display` text). `HttpFetch::get_bytes` reads the body with `Response::chunk()` in a loop, stops with an error once more than `max` bytes arrived, and honours `cancel` as `get` does. It sends no `apiKey` header.
- [ ] **Step 4: Run** `cargo test -p netsec-assess` — expected: pass. Fix `UpdateSummary { … }` literals elsewhere (`crates/daemon/src/assess.rs`).
- [ ] **Step 5: Commit** `feat(assess): fetch EPSS scores on update, soft failure`.

---

### Task 4: EPSS on findings and in the report

**Files:**
- Modify: `crates/assess/src/cvedb/match.rs`, `crates/assess/src/checks/mod.rs`, `crates/assess/src/checks/cve.rs`, `crates/assess/src/checks/verify.rs`, `crates/assess/src/run.rs`, `crates/assess/src/report.rs`
- Test: the modules' own tests and `crates/assess/tests/report.rs`

**Interfaces:**
- Produces:
  - `CveMatch` and `AssessFinding` gain `pub epss: Option<f32>` and `pub epss_percentile: Option<f32>`, both with `#[serde(default, skip_serializing_if = "Option::is_none")]`.
  - `Assessment` gains `#[serde(default, skip_serializing_if = "Option::is_none")] pub epss_info: Option<String>`.
  - `pub const EPSS_NOTABLE: f32 = 0.10;` in `report.rs`.
  - `pub fn epss_pct(score: f32) -> String` in `report.rs`: `0.94358` gives `"94.4%"`, `0.00043` gives `"0.0%"`.

- [ ] **Step 1: Write the failing tests**

```rust
// match.rs
#[test] fn match_carries_epss() { /* seeded store + set_epss: match_cves(..)[0].epss == Some(0.5) */ }

// run.rs
#[test] fn fold_takes_newest_epss() {
    // base.epss = Some(0.9), inc.epss = Some(0.2)  -> Some(0.2), percentile follows inc
    // base.epss = Some(0.9), inc.epss = None       -> Some(0.9)
}
#[test] fn stored_finding_gets_new_epss_on_rerun() {
    // merge(): a stored finding with epss Some(0.9) and the same finding from a new run with Some(0.2) -> 0.2
}
#[test] fn assessments_file_from_before_epss_loads() {
    // JSON text of one Assessment with one finding, without epss, epss_percentile, epss_info:
    // deserialises; finding.epss == None; assessment.epss_info == None
}
#[test] fn run_stamps_epss_info() {
    // store.meta_set(META_EPSS_INFO, "#model_version:v1,score_date:2026-12-16T00:00:00+0000");
    // after run_assessment_detailed the Assessment has that string in epss_info
}

// report.rs
#[test] fn epss_pct_formats() { assert_eq!(epss_pct(0.94358), "94.4%"); assert_eq!(epss_pct(0.00043), "0.0%"); }
#[test] fn sort_is_severity_kev_epss_cvss() {
    // same severity and kev: epss 0.8 before epss 0.1 before epss None; equal epss falls back to cvss
}

// tests/report.rs
// A finding with epss Some(0.94358): the HTML contains `<span class="badge epss">EPSS 94.4%</span>`.
// Findings with epss 0.5, 0.10 and 0.09: the HTML contains "<strong>2</strong> finding(s) have an EPSS score of 10% or more".
// Assessment.epss_info with a score date: the HTML contains "EPSS scores: FIRST.org, score date 2026-12-16".
// epss_info None: the HTML contains "EPSS scores: FIRST.org" and not "score date".
// No finding has an EPSS: the HTML contains none of "EPSS".
```

- [ ] **Step 2: Run** `cargo test -p netsec-assess` — expected: does not compile.
- [ ] **Step 3: Implement.**
  - `match_cves` copies EPSS from the `CveRow`; `cve.rs` and `confirmed` in `verify.rs` copy it onto the finding; `AssessFinding::new` sets `None`.
  - `fold`: `if inc.epss.is_some() { base.epss = inc.epss; base.epss_percentile = inc.epss_percentile; }`. Check that `merge` reaches `fold` (or the same rule) when a stored finding is found again.
  - `run_assessment_detailed` sets `epss_info` from `store.meta_get(META_EPSS_INFO)`; a store error gives `None`.
  - `report.rs`: `sort_findings` compares severity, KEV, `epss.unwrap_or(0.0)`, then CVSS. The badge follows the KEV badge in `card`. CSS: `.epss{background:#fff;color:#0b1f3a}` next to `.kev`. After the KEV sentence in the summary, only when at least one listed finding has an EPSS: ` <strong>{n}</strong> finding(s) have an EPSS score of 10% or more. EPSS (Exploit Prediction Scoring System) estimates the probability that a vulnerability is exploited in the next 30 days.` followed by the attribution `EPSS scores: FIRST.org` plus `, score date {date}` when `score_date(epss_info)` gives one. All text through `esc`.
  - The stored order in `run.rs::sort_findings` is not touched.
- [ ] **Step 4: Run** `cargo test -p netsec-assess` — expected: pass.
- [ ] **Step 5: Commit** `feat(assess): EPSS on findings, report badge, sort and summary`.

---

### Task 5: EPSS through the protocol and the daemon

**Files:**
- Modify: `crates/proto/src/v1/types.rs`, `crates/proto/src/fixtures.rs`, `crates/daemon/src/convert.rs`, `crates/daemon/src/assess.rs`, `docs/PROTOCOL.md`
- Regenerated: `schema/v1.json`, `schema/fixtures/*`

**Interfaces:**
- Produces:
  - `ProtoFinding` gains `epss: Option<f32>` and `epss_percentile: Option<f32>` (optional, skipped when `None`).
  - `CveDbStatus` gains `#[serde(default)] pub epss: u64`, and optional `epss_last_ms: Option<i64>` and `epss_error: Option<String>`.
  - Progress text while the EPSS step runs: `"EPSS"`.

- [ ] **Step 1: Write the failing tests**

```rust
// proto: a ProtoFinding JSON without epss fields decodes with None; with "epss":0.5,"epss_percentile":0.9 round-trips.
// proto: a CveDbStatus JSON without the three fields decodes with epss 0 and None.
// daemon convert.rs: a StoredFinding with epss Some(0.5) converts to ProtoFinding.epss == Some(0.5).
// daemon assess.rs: after an update whose summary has epss_error Some("x"), cve_status().epss_error == Some("x");
//                   after a later update with epss Some(3) and no error, epss_error == None.
// daemon assess.rs: UpdateProgress::Epss sets the progress text to "EPSS".
```

- [ ] **Step 2: Run** `cargo test -p netsec-proto` and the daemon tests — expected: do not compile.
- [ ] **Step 3: Implement.** `CveInfo` gains `epss: u64` and `epss_ts: Option<i64>` from `Counts.epss` and `META_EPSS_TS`. The actor keeps `last_epss_error: Option<String>`, replaced after every finished update. Put an EPSS value in the findings fixture and the three fields in the status fixture of `fixtures.rs`. Add the new fields to the messages' tables in `docs/PROTOCOL.md`.
- [ ] **Step 4: Run** `make schema`, then `cargo test --workspace` — expected: pass, and `git diff --stat schema/` shows the regenerated schema and fixtures.
- [ ] **Step 5: Commit** `feat(proto,daemon): EPSS on findings and CVE database status`.

---

### Task 6: EPSS in the app, and README

**Files:**
- Modify: `app/Sources/NetsecKit/Protocol.swift`, `app/Sources/NetsecKit/AssessModel.swift`, `app/Sources/NetsecApp/Views/AssessView.swift`, `README.md`
- Test: `app/Tests/NetsecAppTests/` (follow the existing protocol-decoding and `AssessModel` tests there)

**Interfaces:**
- Produces:
  - `AssessFinding.epss: Float?`, `AssessFinding.epssPercentile: Float?` (decoded with `decodeIfPresent`).
  - `AssessFinding.epssLabel: String?` — `"EPSS 94.4%"`, `nil` without a score.
  - `CveDbStatus.epss: UInt64` (0 when absent), `epssLastMs: Int64?`, `epssError: String?`.

- [ ] **Step 1: Write the failing tests**

```swift
// Decoding the regenerated findings fixture gives a finding with epss != nil.
// A finding JSON without epss decodes with epss == nil and epssLabel == nil.
// AssessFinding(epss: 0.94358).epssLabel == "EPSS 94.4%"
// Order: same severity and kev, epss 0.8 sorts before 0.1, and 0.1 before nil; equal epss keeps device address, then title.
// A CveDbStatus JSON without epss fields decodes with epss == 0.
```

- [ ] **Step 2: Run** `make test` — expected: the Swift tests fail to compile.
- [ ] **Step 3: Implement.**
  - `AssessModel.order`: after the KEV line, `if (a.epss ?? 0) != (b.epss ?? 0) { return (a.epss ?? 0) > (b.epss ?? 0) }`.
  - Findings row (`AssessView.swift`, next to the "Known exploited" label): `Text(label).monospacedDigit()` with `.help("Probability of exploitation in the next 30 days (EPSS, FIRST.org)")`.
  - Finding detail: `LabeledContent("EPSS", value: "94.4% (99.9th percentile)")` when present.
  - Database card, after the KEV row: `LabeledContent("EPSS scores", value: db.epss.formatted())`; when `db.epss == 0`, the value is `"Not loaded"`; when `db.epssError` is set, a secondary line `"EPSS update failed: \(error)"`.
  - README, Assessment section: what EPSS is, that Update downloads the whole score file from FIRST.org's publisher and uploads nothing, that a failed EPSS download does not fail the update, the sort order, and the attribution line "EPSS scores: FIRST.org".
- [ ] **Step 4: Run** `make test` and `make lint` — expected: pass. Then `make demo` and look at the Assessment page: the badge, the detail row and the database card show.
- [ ] **Step 5: Commit** `feat(app): EPSS badge, sort and database card; README`.

---

### Task 7: STOP — approval for the Recog part

- [ ] **Step 1: Ask the user, in these words:** "Want me to add `regex` and `roxmltree` as direct dependencies of `netsec-assess`, and download the Recog fingerprint files (8 XML files, from github.com/rapid7/recog at the current head of `main`) into `crates/assess/recog/`?"
- [ ] **Step 2: Wait for an explicit yes.** Without it, the plan ends here with EPSS complete.
- [ ] **Step 3: Before adding `roxmltree`,** confirm on its crates.io page that it forbids `unsafe` and has no build script. If either fails, name the alternative to the user and ask again.

---

### Task 8: Bundled Recog files, loader and matcher

**Files:**
- Create: `scripts/update-recog.sh`, `crates/assess/recog/xml/{ssh_banners,http_servers,html_title,ftp_banners,smtp_banners,pop_banners,imap_banners,mysql_banners}.xml`, `crates/assess/recog/LICENSE`, `crates/assess/recog/COMMIT`, `crates/assess/src/recog/mod.rs`
- Modify: `crates/assess/src/lib.rs` (`pub mod recog;`), `crates/assess/Cargo.toml`, root `Cargo.toml` (workspace dependencies `regex`, `roxmltree`)

**Interfaces:**
- Produces:
  ```rust
  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
  pub enum Db { SshBanners, HttpServers, HtmlTitle, FtpBanners, SmtpBanners, PopBanners, ImapBanners, MysqlBanners }
  impl Db { pub const ALL: [Db; 8]; pub fn name(self) -> &'static str; /* "ssh_banners", … */ }
  pub struct RecogMatch { pub db: Db, pub description: String, pub params: BTreeMap<String, String> }
  /// First fingerprint in file order whose pattern matches. Never panics.
  pub fn lookup(db: Db, input: &str) -> Option<RecogMatch>;
  pub struct LoadStats { pub total: usize, pub skipped: Vec<String> /* the patterns */ }
  pub fn stats(db: Db) -> LoadStats;
  ```

- [ ] **Step 1: Write `scripts/update-recog.sh <commit>`.** It fetches the eight files from `https://raw.githubusercontent.com/rapid7/recog/<commit>/xml/<name>.xml` with `curl -fsSL` into a temporary directory, replaces `crates/assess/recog/xml/` only if all eight arrived, and writes the commit to `COMMIT`. It refuses to run without an argument that is a 40-character hex commit id.
- [ ] **Step 2: Fetch the copy.** Resolve the head of `main` to a commit id (`git ls-remote https://github.com/rapid7/recog refs/heads/main`), run the script with it, and write `LICENSE`: Recog's copyright line ("Copyright 2014, Rapid7, Inc.") followed by the standard BSD-2-clause text. Read `fingerprints.xsd` upstream at that commit and note in the commit message whether `flags`, `_encoding` and `_filename` attributes exist.
- [ ] **Step 3: Write the failing tests** in `recog/mod.rs`:

```rust
#[test] fn every_bundled_file_loads() { for db in Db::ALL { assert!(stats(db).total > 0, "{}", db.name()); } }

#[test] fn skipped_patterns_within_budget() {
    for db in Db::ALL {
        let s = stats(db);
        assert!(s.skipped.len() * 100 <= s.total * 5, "{}: {} of {} skipped:\n{}", db.name(), s.skipped.len(), s.total, s.skipped.join("\n"));
    }
}

/// Recog's own corpus: each <example> matches its own fingerprint, and each attribute on the
/// example equals the extracted param. Fingerprints whose pattern was skipped are left out, as are
/// examples with an `_encoding` or `_filename` attribute.
#[test] fn examples_match_their_fingerprints() { /* walk the embedded XML again in the test */ }

#[test] fn first_match_wins_and_params_are_filled() {
    let m = lookup(Db::SshBanners, "OpenSSH_8.9p1 Ubuntu-3ubuntu0.1").unwrap();
    assert_eq!(m.params["service.product"], "OpenSSH");
    assert_eq!(m.params["service.version"], "8.9p1");
    assert!(m.params["service.cpe23"].ends_with(":8.9p1"), "{}", m.params["service.cpe23"]);
}
#[test] fn hostile_input_does_not_match_or_panic() {
    assert!(lookup(Db::SshBanners, "").is_none());
    let _ = lookup(Db::HttpServers, &"A".repeat(1 << 20));
    let _ = lookup(Db::HtmlTitle, "Ελληνικά \u{0}\u{fffd} 日本語");
}
```

  If the pinned copy's own examples show different values for the OpenSSH line, take the expected values from that file's `<example>` and keep the three assertions' shape.
- [ ] **Step 4: Run** `cargo test -p netsec-assess recog` — expected: does not compile.
- [ ] **Step 5: Implement the loader and `lookup`.**
  - Files come in with `include_str!`; each `Db` is parsed and compiled once, on first use, behind a `OnceLock`.
  - A `param` with `pos="0"` is its `value`; a higher `pos` is that capture group (an unmatched group gives no param). After captures, `{name}` in any value is replaced by that fingerprint's param `name`; a value that still contains an unfilled `{…}` is dropped.
  - `flags`: `REG_ICASE` adds `(?i)`, `REG_DOT_NEWLINE` and `REG_MULTILINE` add `(?s)`; any other flag skips the fingerprint.
  - A pattern `regex::Regex::new` rejects is skipped and its pattern text recorded in `LoadStats.skipped`.
  - A file that fails to parse as XML is logged once with `tracing::error!` and treated as empty (the first test makes that a build failure).
- [ ] **Step 6: Run** `cargo test -p netsec-assess recog -- --nocapture` — expected: pass. **If `skipped_patterns_within_budget` fails, stop and report the figures to the user** (spec section 9: the choice between a rewrite step and dropping the file is made then).
- [ ] **Step 7: Measure first use.** A `#[test] #[ignore]` prints the wall time of the first `lookup` per `Db`; run it with `--release -- --ignored --nocapture`. Above 2 s in total, change the loader to compile each pattern on first evaluation and measure again. Record the figures in the commit message.
- [ ] **Step 8: Commit** `feat(assess): bundled Recog fingerprints (pinned), loader and matcher`.

---

### Task 9: `recognise`, and `cve.match` on top of it

**Files:**
- Create: `crates/assess/src/recog/recognise.rs`
- Modify: `crates/assess/src/recog/mod.rs`, `crates/assess/src/cvedb/match.rs`, `crates/assess/src/checks/cve.rs`

**Interfaces:**
- Consumes: `recog::{lookup, Db}`, `checks::split_product_version`, `cvedb::r#match::normalize`.
- Produces:
  ```rust
  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
  pub enum Evidence { Alias, Banner, Server, Title }
  #[derive(Debug, Clone, PartialEq)]
  pub struct Recognised {
      pub vendor: String,   // CPE vendor, e.g. "openbsd"
      pub product: String,  // CPE product, e.g. "openssh"
      pub version: String,  // digits and dots only, e.g. "8.9"
      pub display: String,  // for titles: "OpenBSD OpenSSH", or the banner's product text on the alias path
      pub evidence: Evidence,
      pub fingerprint: Option<String>, // Recog description; None on the alias path
      pub db: Option<Db>,
      pub input: String,    // the text that was matched
  }
  pub fn recognise(port: &PortDetail) -> Vec<Recognised>;
  /// `("openbsd", "openssh")` from `cpe:/a:openbsd:openssh:8.9p1` or `cpe:2.3:a:openbsd:openssh:8.9p1:*:…`.
  pub(crate) fn cpe_vendor_product(cpe: &str) -> Option<(String, String)>;
  ```
  - `match_cves(store: &CveStore, vendor: &str, product: &str, version: &str) -> Result<Vec<CveMatch>, AssessError>` (it no longer calls `normalize`).

- Evidence routing (spec 7.6). `version` and `service` are the `PortDetail` fields; service strings are `ssh`, `ftp`, `smtp`, `pop3`, `imap`, `mysql`:

  | Condition | Input | `Db` | `Evidence` |
  |---|---|---|---|
  | service `ssh` | `version` | `SshBanners` | `Banner` |
  | `http` present | `http.server` | `HttpServers` | `Server` |
  | `http` present | `http.title` | `HtmlTitle` | `Title` |
  | service `ftp` | `version`, then `(version)` | `FtpBanners` | `Banner` |
  | service `smtp` | `version`, then `(version)` | `SmtpBanners` | `Banner` |
  | service `pop3` / `imap` | `version` | `PopBanners` / `ImapBanners` | `Banner` |
  | service `mysql` | `version` | `MysqlBanners` | `Banner` |

- [ ] **Step 1: Check each row against the bundled file's examples.** For each `Db`, compare what `crates/scan/src/probe/banner.rs` stores in `version` with that file's `<example>` text. Where the stored form cannot match (for example the examples include a hostname the scanner strips), drop the row, and note it for the README in Task 11.
- [ ] **Step 2: Write the failing tests**

```rust
#[test] fn cpe_forms() {
    assert_eq!(cpe_vendor_product("cpe:/a:openbsd:openssh:8.9p1"), Some(("openbsd".into(), "openssh".into())));
    assert_eq!(cpe_vendor_product("cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*"), Some(("nginx".into(), "nginx".into())));
    assert_eq!(cpe_vendor_product("cpe:/a:openbsd"), None);
    assert_eq!(cpe_vendor_product("cpe:/a::openssh:1"), None);
    assert_eq!(cpe_vendor_product("cpe:/a:openbsd:openssh:{service.version}"), Some(("openbsd".into(), "openssh".into())));
    assert_eq!(cpe_vendor_product("garbage"), None);
}

/// Anti-goal: nothing recognised today is lost. One port per ALIASES entry.
#[test] fn every_alias_still_recognised() {
    for (text, vendor, product) in [("Apache httpd 2.4.49", "apache", "http_server"), ("OpenSSH_8.9p1 Ubuntu", "openbsd", "openssh"), /* … all 16 */] {
        let r = recognise(&port_with_version(text));
        assert!(r.iter().any(|x| x.evidence == Evidence::Alias && x.vendor == vendor && x.product == product), "{text}");
    }
}
#[test] fn alias_entry_wins_a_duplicate() {
    // ssh port, version "OpenSSH_8.9p1 Ubuntu-3": exactly one entry for (openbsd, openssh, 8.9), and it is Evidence::Alias
}
#[test] fn server_header_outside_aliases_is_recognised() {
    // http port with a Server header taken from an <example> in http_servers.xml whose product is not one of the 16:
    // one Recognised with Evidence::Server, db Some(Db::HttpServers), fingerprint Some(..), version digits and dots only
}
#[test] fn no_cpe_or_no_version_gives_nothing() { /* a Server header whose fingerprint has no service.cpe23 or no version */ }
#[test] fn version_is_cut_to_digits_and_dots() { /* Recog "8.9p1" -> "8.9" */ }
#[test] fn empty_port_gives_nothing() { assert!(recognise(&port(22, "unknown")).is_empty()); }
```

  In `checks/cve.rs`:

```rust
#[test] fn recog_based_finding_has_evidence_text_and_source() {
    // seeded store with a CVE range for the product of the Server-header example above
    // finding.evidence == format!("Recognised as {display} {version} by the Recog fingerprint '{fingerprint}' ({db}) from the Server header '{input}'. Version match only, not confirmed.")
    // finding.sources contains "recog"; finding.confidence == Confidence::Potential
}
#[test] fn existing_fixture_findings_are_unchanged() { /* the current tests in this file pass without edits to their expected title and evidence */ }
#[test] fn applies_to_http_port_without_version() { /* port.version None, http.server Some: applies() is true */ }
```

- [ ] **Step 3: Run** `cargo test -p netsec-assess` — expected: does not compile.
- [ ] **Step 4: Implement.**
  - `recognise` collects the Recog rows, then the alias path (`split_product_version` on `port.version`, then `normalize`), and removes duplicates by `(vendor, product, version)`, keeping the `Alias` entry when there is one.
  - A Recog match becomes a `Recognised` only with a `service.cpe23` that `cpe_vendor_product` accepts and a `service.version` whose leading digits-and-dots part is not empty. `display` is `service.vendor` and `service.product` joined by a space, without repeating the vendor when the product already starts with it.
  - Evidence wording by kind: `from the banner '…'`, `from the Server header '…'`, `from the page title '…'`.
  - `cve.match` runs `match_cves` per `Recognised`; `applies` is `!recognise(port).is_empty()`. Alias-path findings keep today's title, evidence and remediation text exactly.
- [ ] **Step 5: Run** `cargo test -p netsec-assess` — expected: pass, including every test that existed before this task.
- [ ] **Step 6: Commit** `feat(assess): recognise products with Recog, keep the alias path`.

---

### Task 10: `verify.*` follows the recognitions

**Files:**
- Modify: `crates/assess/src/checks/verify.rs`

**Interfaces:**
- Consumes: `recognise`, `Recognised`, `Evidence`, `recog::lookup`, `match_cves`.
- Produces: no new public names. `target` becomes `fn targets(ctx: &CheckCtx<'_>, kinds: &[Evidence]) -> Vec<(Recognised, Vec<CveMatch>)>` (only recognitions with at least one CVE match).

Rules (spec 7.8):
- `verify.http.unauth` uses `[Evidence::Alias, Evidence::Server]` and still requires `port.http`. `verify.banner` uses `[Evidence::Alias, Evidence::Banner]`.
- `Evidence::Title` is never used by a verify check.
- One probe per port and check, whatever the number of recognitions, and one audit entry, as today.
- A recognition is confirmed only against its own version: for `Alias`, today's rule unchanged; for `Server` and `Banner`, `lookup` on the live text (prepared as in Task 9) must give the same vendor, product and cut version.
- `CONNECT_ONLY` ports are never probed, as today.

- [ ] **Step 1: Write the failing tests** with `FakeConnector` and the audit log, as the existing tests in this file do:

```rust
#[tokio::test] async fn http_unauth_applies_to_recog_server_port() { /* http.server from the Task 9 example, no version: applies() true */ }
#[tokio::test] async fn title_only_recognition_never_applies() { /* only http.title recognised: applies() false for both checks; connector saw no connect */ }
#[tokio::test] async fn confirms_when_live_server_header_gives_same_recognition() { /* Confidence::Confirmed, epss copied */ }
#[tokio::test] async fn does_not_confirm_when_live_version_differs() { /* live header has another version: no finding */ }
#[tokio::test] async fn does_not_confirm_when_live_product_differs() { /* same version number, other product: no finding */ }
#[tokio::test] async fn two_recognitions_one_probe_one_audit_entry() { /* alias + server recognitions on one port: connector saw 1 connect, audit has 1 entry */ }
#[tokio::test] async fn connect_only_port_is_never_probed() { /* port 9100 with a recognised banner: no connect */ }
// Every test that exists in this file today passes without edits.
```

- [ ] **Step 2: Run** `cargo test -p netsec-assess verify` — expected: the new tests fail.
- [ ] **Step 3: Implement** the rules above.
- [ ] **Step 4: Run** `cargo test -p netsec-assess` — expected: pass.
- [ ] **Step 5: Commit** `feat(assess): verify checks follow Recog recognitions (opt-in, audited)`.

---

### Task 11: End-to-end test, README and notices

**Files:**
- Create: `crates/assess/tests/recog_epss.rs`
- Modify: `README.md`

- [ ] **Step 1: Write the failing end-to-end test.** An in-memory store seeded with one CVE whose range covers the product and version of the Task 9 `Server`-header example, `set_epss` for it with `0.5`, an active engagement that covers the device, and a device with that header on port 80 and an SSH banner on port 22. After `run_assessment`:

```rust
// exactly one finding for port 80 with cve_id Some, epss Some(0.5), sources containing "recog" and "cve.match",
// confidence Potential, evidence starting with "Recognised as ";
// render_report(..) contains the CVE id and `<span class="badge epss">EPSS 50.0%</span>`.
```

- [ ] **Step 2: Run** `cargo test -p netsec-assess --test recog_epss` — expected: pass if Tasks 4, 9 and 10 are right; a failure here is a defect in one of them, fixed there.
- [ ] **Step 3: README, Assessment section.**
  - Product recognition: netsec recognises products with a bundled copy of Rapid7 Recog; it runs on stored scan data and sends nothing; the copy is pinned (`crates/assess/recog/COMMIT`) and refreshed only by `scripts/update-recog.sh`.
  - Which evidence is used (the Task 9 table as it ended up) and which is not (Telnet, and any row dropped in Task 9 Step 1).
  - Verify checks: say plainly that an enabled verify check now also reaches ports recognised from a `Server` header or a banner, never from a page title, still inside the engagement gate and the audit log.
  - Notice: "Includes fingerprints from Rapid7 Recog (BSD-2-clause), see `crates/assess/recog/LICENSE`."
  - Repository layout table: the `crates/assess` row mentions Recog and EPSS.
- [ ] **Step 4: Run** `make test` and `make lint` — expected: pass. Run `make demo`, start an assessment and confirm in the app that a Recog-based finding shows its evidence text and an EPSS badge.
- [ ] **Step 5: Commit** `test(assess): Recog and EPSS end to end; docs: README`.
