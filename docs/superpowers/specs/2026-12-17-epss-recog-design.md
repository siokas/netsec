# Assessment: EPSS scores and Recog fingerprints — design

Date: 2026-12-17. Status: draft for approval.

## 1. Intent

The Assessment page (Phase 6) matches services found by a Devices scan
against a local CVE database and produces a client report. Two things limit
how useful that report is today:

1. **Recognition.** A service only gets CVE findings if its product is one of
   16 hard-coded names (`ALIASES` in `crates/assess/src/cvedb/match.rs`).
   Everything else, however old, yields nothing.
2. **Prioritisation.** Findings are ranked by severity, the CISA KEV flag and
   CVSS. A client with 200 "high" findings cannot tell which ones attackers
   actually go after.

This change adds:

- **Recog** (Rapid7's fingerprint database, BSD-2-clause): turns the banners
  and headers netsec already stores into vendor, product and version, for
  thousands of products.
- **EPSS** (FIRST.org's Exploit Prediction Scoring System): the probability,
  0 to 1, that a CVE is exploited in the next 30 days, published daily.

The result BACKLOG wants: a report that misses less and leads with what
matters.

## 2. Goals

1. Each CVE finding carries an EPSS score and percentile when one exists.
2. The app, the report and the sort order use EPSS next to KEV.
3. CVE matching recognises any product Recog can identify from the evidence
   already in the inventory, not only the 16 aliases.
4. A finding's evidence says which fingerprint recognised the product, so a
   reviewer can check it.
5. Everything works offline at a client site once the CVE database has been
   updated.

## 3. Non-goals

- No new kind of probe. Recog itself runs on stored inventory data only and
  sends nothing. The existing opt-in `verify.*` checks do reach more ports
  as a consequence; see 7.8.
- No use of Recog's operating-system and hardware hints (`os.*`, `hw.*`) for
  the Devices OS guess. A natural follow-up, not part of this.
- No change to `cred.exposure` and its own product list.
- No change to the confidence model. A Recog match is still a version match:
  confidence stays `potential`.
- No runtime download of fingerprints.

## 4. Anti-goals

- **A finding that exists today must not disappear.** Recog adds
  recognitions; it never replaces the current path (see 7.4).
- **No list of a client's CVEs leaves the machine.** EPSS is fetched as the
  whole public file, never queried per CVE.
- **An EPSS outage must not block an assessment.** NVD and KEV updates and
  runs work without it.

## 5. Constraints

- The daemon runs as root. It parses only bundled, reviewed fingerprint
  files, with the `regex` crate (linear-time, no backtracking).
- "No external program is run" stays true.
- The workspace forbids `unsafe` in `crates/assess`.
- Protocol changes are additive and follow `docs/PROTOCOL.md`; the JSON
  Schema (`schema/v1.json`) and golden fixtures are regenerated.
- New dependencies need the user's approval before they are added:
  `regex` (already in `Cargo.lock` transitively), an XML parser, and
  `flate2` (already a workspace dependency). Downloading the Recog files
  into the repository needs the same approval.

## 6. Approaches

### 6.1 How Recog's fingerprints are shipped

- **A. Bundle a pinned copy in the repository (chosen by the user,
  2026-12-17).** Works offline, results are reproducible, nothing new from
  the internet is parsed as root. A refresh is a deliberate commit.
- B. Download on Update. Always current, but a second download source, and
  two runs on the same inventory can differ.

### 6.2 Where recognition runs (my call)

- **A. At assessment time, in `crates/assess` (chosen).** The inventory
  already stores the raw banner, the HTTP `Server` header and the page
  title. No protocol change to the inventory, and old inventories benefit
  without a rescan.
- B. At scan time, in `crates/scan`, storing a CPE per port. Needs an
  inventory and protocol change, and a rescan after every fingerprint
  refresh.

### 6.3 How EPSS is fetched (my call)

- **A. The daily bulk file (chosen).** One download of all scores. Reveals
  nothing about the client.
- B. The FIRST API per CVE. Smaller, but sends the list of CVEs found on a
  client's network to a third party. Rejected for that reason.

## 7. Design

### 7.1 EPSS: data

- Source: `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz`
  (the URL FIRST.org's data page gives; it redirects, which `reqwest`
  follows). Verified 2026-12-17.
- Format: gzip. First line is a `#` comment with the model version and
  score date; its exact layout is not documented, so it is parsed leniently
  and stored as text. Then a header `cve,epss,percentile`, then one row per
  CVE.
- Limits (my call): at most 64 MB compressed and 256 MB decompressed; a row
  that does not parse is skipped and counted; more than 1% bad rows fails
  the EPSS step.
- Storage: a new table in `cve.db`,
  `epss(cve_id TEXT PRIMARY KEY, score REAL NOT NULL, percentile REAL NOT NULL)`,
  created with `CREATE TABLE IF NOT EXISTS` so existing databases upgrade in
  place. Each update replaces the whole table in one transaction.
- `meta` keys: `epss_ts_ms` (when fetched) and `epss_info` (the comment
  line).
- `CveRow` gains `epss: Option<f32>` and `epss_percentile: Option<f32>`,
  filled by a `LEFT JOIN` in `get` and `candidates`. `Counts` gains `epss`.

### 7.2 EPSS: update flow

- A new step after KEV in `update_with` (`crates/assess/src/cvedb/nvd.rs`),
  with `UpdateProgress::Epss`.
- **Failure is soft.** If the EPSS step fails, the NVD and KEV results stay
  committed, their timestamps advance, and the update reports success with
  an EPSS error text. The old EPSS table is kept. `UpdateSummary` gains
  `epss: Option<u64>` and `epss_error: Option<String>`.
- The `Fetch` trait used by the tests returns text today; the EPSS body is
  binary, so it gains a bytes variant. Tests use a small gzipped fixture.
- Cancelling works during the download as it does for NVD.

### 7.3 EPSS: findings, app and report

- `AssessFinding` gains `epss: Option<f32>` and
  `epss_percentile: Option<f32>`. The same two optional fields are added to
  the protocol finding (`crates/proto/src/v1/types.rs`), the conversion in
  `crates/daemon/src/convert.rs` and `Protocol.swift`.
- When a later run merges into a stored finding, EPSS takes the **newest**
  value (scores go down as well as up), unlike KEV, which is sticky.
- Sort order, in two places. A missing EPSS sorts as 0.
  - Report (`sort_findings` in `report.rs`): severity, KEV, EPSS, CVSS.
  - App (`AssessModel.swift`): severity, KEV, EPSS, then device address and
    title as today.
  - The stored order in `run.rs` (severity, then key) is **not** changed: the
    daemon's `fit_findings` relies on it when it drops findings to fit a
    frame.
- Display: a badge "EPSS 94.2%" on the finding in the app list and in the
  report card; the percentile in the detail view. One decimal.
- Report summary: one more sentence, "N finding(s) have an EPSS score of
  10% or more", plus one line explaining EPSS in plain words and the
  attribution "EPSS scores: FIRST.org" with the score date. The 10%
  threshold is a constant (my call).
- The score date printed is the one in force when the assessment last ran
  (my call). `Assessment` gains an optional `epss_info` field, stamped from
  the store's `epss_info` at run time and saved in `assessments.json`.
  `render_report` keeps having no access to the CVE store.
- CVE database card in the app: number of EPSS scores and when they were
  last updated; "EPSS not loaded" or the last error when there are none.
  The database status message gains `epss` and `epss_last_ms`, and an
  optional `epss_error`.
- A run is **not** refused when EPSS is missing. Findings simply carry no
  score.

### 7.4 Recog: bundled data

- Location: `crates/assess/recog/xml/` holds the fingerprint files, next to
  `crates/assess/recog/LICENSE` (the full BSD-2-clause text with Rapid7's
  copyright line) and `crates/assess/recog/COMMIT` (the upstream commit the
  copy was taken from).
- Files in this first version (my call, limited to evidence the inventory
  already holds): `ssh_banners.xml`, `http_servers.xml`, `html_title.xml`,
  `ftp_banners.xml`, `smtp_banners.xml`, `pop_banners.xml`,
  `imap_banners.xml`, `mysql_banners.xml`.
- The first copy is taken from the head of upstream `main` on the day it is
  fetched (my call); that commit is recorded in `COMMIT`.
- `scripts/update-recog.sh` refreshes the copy to a commit given as its
  argument and rewrites `COMMIT`. It is run by hand, never by the build or
  the daemon.
- The files are embedded with `include_str!` and parsed on first use.
- The README gains a notice: fingerprints from Rapid7 Recog, BSD-2-clause.

### 7.5 Recog: the matcher

A new module `crates/assess/src/recog/`.

- **Loading.** Per file: the root `<fingerprints>` element (`matches`,
  `protocol`), then each `<fingerprint pattern="…">` with its
  `<description>`, `<example>` elements and `<param pos name value>`
  elements. A `param` with `pos="0"` is a constant; a higher `pos` takes
  that capture group. A value may contain `{name}` placeholders that refer
  to other params of the same fingerprint (for example
  `cpe:/a:openbsd:openssh:{service.version}`); they are substituted after
  the captures are read.
- **Patterns.** Recog patterns are written for Ruby. A pattern the `regex`
  crate rejects is skipped and counted, never a panic. A `flags` attribute,
  if present, is mapped (`REG_ICASE` to `(?i)`, `REG_DOT_NEWLINE` and
  `REG_MULTILINE` to `(?s)`); an unknown flag skips the fingerprint. Whether
  the bundled files use `flags` at all was not verified; the builder checks
  `fingerprints.xsd` upstream.
- **Matching.** Within a file, fingerprints are tried in file order and the
  first match wins, as in Recog itself.
- **Output.** `Recognised { vendor, product, version, fingerprint, database, input }`
  where `vendor` and `product` are the CPE vendor and product taken from the
  fingerprint's `service.cpe23` value, `version` is `service.version`, and
  `fingerprint` is the description. A match without `service.cpe23` or
  without a version gives no `Recognised`: there is nothing to look up in
  the CVE store.
- **Version form.** The CVE matcher compares dotted numbers only. The Recog
  version is cut to its leading digits-and-dots part (`8.9p1` becomes
  `8.9`), the same rule `split_product_version` applies today.

### 7.6 Recog: which evidence goes to which file

| Service | Stored evidence (`PortDetail`) | Recog file |
|---|---|---|
| `ssh` | `version` (the text after `SSH-x.y-`) | `ssh_banners` |
| any with HTTP data | `http.server` | `http_servers` |
| any with HTTP data | `http.title` | `html_title` |
| `ftp` | `version` (the text after `220`) | `ftp_banners` |
| `smtp` | `version` (the text after `220`) | `smtp_banners` |
| `pop3` / `imap` | `version` (the text after `+OK` / `* OK`) | `pop_banners` / `imap_banners` |
| `mysql` | `version` (the server version string) | `mysql_banners` |

The input is `version`, not `banner`: the scanner already stores the
prepared text there (`crates/scan/src/probe/banner.rs`), while the stored
`banner` has every line break replaced by a dot and cannot be cut into lines
again.

Known limits, confirmed against each file's own `<example>` elements when
the files are in (see 9):

- The scanner strips surrounding parentheses from FTP and SMTP greetings
  (`(vsFTPd 3.0.5)` is stored as `vsFTPd 3.0.5`). Where a Recog pattern
  expects them, the matcher tries the text both ways.
- Telnet is left out: the scanner stores no usable text for it, so
  `telnet_banners.xml` is not bundled.
- A `220` greeting on a port other than 25, 465 or 587 that does not say
  "smtp" is labelled `ftp` by the scanner, so it goes to `ftp_banners`.
- A row whose stored form turns out not to fit its file is dropped from
  this version and listed in the README.

### 7.7 How the checks use it

- One function, `recognise(port: &PortDetail) -> Vec<Recognised>`, returns
  the **union** of:
  1. every Recog match from the table above, and
  2. the current path: `split_product_version` on `port.version` plus
     `ALIASES`.
  Duplicates (same vendor, product and version) are removed. Because the
  current path is always included, no existing finding can disappear.
- `cve.match` (`crates/assess/src/checks/cve.rs`) and the CVE lookups in
  `verify.*` use `recognise`. `match_cves` takes the already normalised
  vendor, product and version. `cve.match` now applies to a port that has a
  version, a banner or HTTP data.
- Evidence text for a Recog-based finding names the product, the
  fingerprint and the file, and quotes the input, for example: "Recognised
  as OpenBSD OpenSSH 8.9 by the Recog fingerprint 'OpenSSH' (ssh_banners)
  from the banner 'OpenSSH_8.9p1 Ubuntu-3'." `sources` gains `recog`.
- Each `Recognised` records which evidence it came from (banner text,
  `Server` header or page title), so the checks can tell them apart.
- Two recognitions on one port that lead to the same CVE merge into one
  finding through the existing `finding_key` and `merge`.

### 7.8 Effect on the opt-in `verify.*` checks

**Decided by the user, 2026-12-17: the verify checks also run on ports that
only Recog recognised.**

Today the scanner never sets a version on an HTTP port, so on real scan data
`cve.match` produces nothing for web servers and `verify.http.unauth` never
applies. With Recog, web servers get CVE findings from the `Server` header
for the first time. The verify checks follow, within the controls that
already exist.

- `verify.http.unauth` applies to a port recognised from its `Server`
  header; `verify.banner` to a port recognised from its banner text. Both
  stay intrusive: off unless switched on for the engagement, gated by scope,
  window and network attachment, and written to the audit log.
- Each recognition is confirmed against its own version: the live reply must
  show the same product and version that recognition came from.
- A recognition from a page title is never confirmed by a verify check; its
  findings stay `potential`.
- The README says plainly that enabling a verify check now reaches more
  ports than before.

Rejected alternative: leave `verify.*` on the current path only. No
additional port would ever be contacted, but Recog-based findings could
never be raised above `potential`.

## 8. Errors and edge cases

- A bundled file that fails to parse as XML is a build-time test failure,
  not a runtime condition. At runtime a file that fails to load is logged
  once and treated as empty.
- Inputs are already capped by the scanner (banner 1 KB, title 256 bytes).
- An EPSS row for a CVE the store does not hold is kept; it costs little and
  applies once NVD catches up.
- A stored finding from before this change has no EPSS; it gets one on the
  next run.

## 9. Testing

- **Recog self-test.** Every `<example>` in every bundled file must match
  its own fingerprint, and the example's attributes (for example
  `service.version="4.62"`) must equal the extracted values. This is
  Recog's own test corpus and covers the loader, placeholders and flags.
- **Compatibility budget.** A test counts skipped patterns per bundled file
  and fails above 5% (my call), printing the skipped patterns. The first
  build measures the real figure; if a file is over budget, the options are
  a pattern rewrite step or dropping that file, decided then.
- **No finding lost.** For each of the 16 aliases, `recognise` still returns
  the vendor and product it returns today.
- **End to end.** A fixture device with an SSH banner and a `Server` header
  outside the 16 aliases yields a CVE finding with EPSS, the `recog` source
  and the evidence text.
- **EPSS.** Parser tests on a gzipped fixture (comment line, header, bad
  rows, size limits), store round-trip, soft failure in `update_with`,
  newest-wins in `merge`, sort order, report output.
- Protocol golden fixtures and the JSON Schema are regenerated; the Swift
  decoder tests cover a finding with and without EPSS.

## 10. Order of work

EPSS first: it needs no new dependency and no download. Recog second, and
only after the user has approved the XML parser crate, `regex` as a direct
dependency and the download of the Recog files.

## 11. Left to the builder

- The XML parser crate (small, no `unsafe`, read-only is enough).
- Whether patterns are compiled per file on first use or all at once. Budget
  (my call): first use under 2 s and under 50 MB of memory on the
  development Mac; if it does not fit, compile each pattern lazily.
- The exact wording of the app labels and report sentences, within the
  BACKLOG report style already in `report.rs`.
- Names of new protocol fields and progress stages, following the existing
  KEV ones.

## 12. Open facts

- Recog's licence was read as "BSD-2-clause" from the repository's `LICENSE`
  file, which names the licence without its text. The full text is added to
  the bundled copy.
- FIRST.org asks for attribution when EPSS data is used in a product; no
  named data licence appears on its pages. The report and README carry the
  attribution.
- The share of Recog patterns the `regex` crate cannot compile is unknown
  until the files are in the repository.
