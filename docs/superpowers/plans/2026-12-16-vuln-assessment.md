# Phase 6: Vulnerability Assessment and Reports — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Turn the Phase 3 device inventory into an authorised vulnerability assessment — match detected services against a local CVE database, run gated active checks, and produce a BACKLOG-branded client report.

**Architecture:** A new `netsec-assess` crate holds the engagement gate, the CVE store (SQLite), the check plugins, the run orchestration and the report generator. A daemon `assess` actor owns the engagement/assessment state, queries the existing `devices` actor for device detail, and enforces the gate before any active check. Protocol stays v1 (additive). The app gains an Assessment page. Everything active sits behind one engagement gate in the daemon.

**Tech Stack:** Rust (tokio actor model, hub, protocol v1), `rusqlite` (bundled SQLite), `reqwest` (rustls-tls) + `webpki-roots`, SwiftUI app (`NetsecKit` + `NetsecApp`).

**Spec:** `docs/superpowers/specs/2026-12-16-vuln-assessment-design.md`

## Global Constraints

- Protocol stays **v1, additive only** (new capability `"assess"`, new topic `"assess"`, new messages and types; never change or renumber existing ones).
- The daemon runs as **root**; the engagement gate is enforced in the daemon, never trusted to the app.
- `#![deny(unsafe_code)]` stays in every crate; this phase adds **no** `unsafe`/FFI.
- New dependencies, user-approved (2026-12-16): `rusqlite` (feature `bundled`), `reqwest` (feature `rustls-tls`, no default TLS), `webpki-roots`. No other new crates without asking. CPE/version parsing is hand-rolled (no crate).
- Build with `~/.cargo/bin/cargo` and `--offline`; after the one-time dep download the lockfile is committed and the build is offline again. Swift: `cd app && swift build` / `swift test`.
- Severity uses the existing `proto::v1::types::Severity` (`Info|Low|Medium|High|Critical`) throughout the assess crate.
- Never run the daemon, never `sudo`, never make live network calls in tests. All feed parsing and matching is tested against recorded JSON fixtures; all checks against fakes.
- Commit by path; branch off `master`; end commit messages with `Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>`. Never merge or push unless the user asks.
- Report text is for external readers: BACKLOG house style (professional, plain, no hype); the company name is written **BACKLOG**; product names and URLs are real links.
- The optional `nvd_api_key` is a secret: read from config, never logged, never in status, never in the report.

## Review Focus

1. **Active check outside scope/window/attachment** — a traffic-sending check must be refused unless an active engagement covers the target IP, `now` is in the window, the check is opted in (if intrusive), and the Mac is attached to a network whose CIDR is in scope and whose gateway MAC matches the inventory key. Tested in Task 4.
2. **CVE version-range edges** — `version_in_range` must get inclusive/exclusive start and end right, and unparyseable versions must not match everything. Tested in Task 3.
3. **Root daemon writing a client-chosen path** — the daemon must never take a destination path; the report crosses IPC as content and the app writes it. Tested in Tasks 8/9 (no `path` field on report messages) and asserted in Task 7 (generator returns a String).
4. **Malformed/huge feed JSON on update** — a bad or partial NVD/KEV payload must leave the existing DB untouched and surface an error, not panic or half-write. Tested in Task 2.
5. **No login / credential value leakage** — the `cred.exposure` check must never open a connection or attempt a login, and no credential value may ever appear in the audit log, a finding's evidence, status, or the report. Tested in Task 5.

---

### Task 1: `netsec-assess` crate + CVE store (SQLite)

**Files:**
- Create: `crates/assess/Cargo.toml`, `crates/assess/src/lib.rs`, `crates/assess/src/error.rs`, `crates/assess/src/cvedb/mod.rs`
- Modify: `Cargo.toml` (workspace members), `Cargo.lock` (adds `rusqlite` bundled)
- Test: `crates/assess/src/cvedb/mod.rs` (`#[cfg(test)]`)

**Interfaces:**
- Produces: `CveStore` with `open(path:&Path)->Result<CveStore,AssessError>`, `open_in_memory()->Result<CveStore,AssessError>`, `upsert(&mut self, cves:&[CveRow], cpes:&[CpeRange])->Result<usize,AssessError>`, `set_kev(&mut self, entries:&[(String,i64)])->Result<usize,AssessError>`, `get(&self, id:&str)->Result<Option<CveRow>,AssessError>`, `candidates(&self, vendor:&str, product:&str)->Result<Vec<(CveRow,CpeRange)>,AssessError>`, `meta_get(&self,k:&str)->Result<Option<String>,AssessError>`, `meta_set(&mut self,k:&str,v:&str)->Result<(),AssessError>`, `counts(&self)->Result<Counts,AssessError>`.
- Types: `CveRow { id:String, published_ms:i64, modified_ms:i64, cvss:Option<f32>, severity:proto::Severity, summary:String, kev:bool, kev_added_ms:Option<i64> }`; `CpeRange { cve_id:String, vendor:String, product:String, version_start:Option<String>, version_end:Option<String>, start_incl:bool, end_incl:bool }`; `Counts { cves:u64, kev:u64 }`; `enum AssessError` (`Db`, `Io`, `Parse`, `Http`, `Cancelled`, …) with `thiserror`.

- [ ] **Step 1: Add the crate to the workspace and declare deps.** `crates/assess/Cargo.toml` with `rusqlite = { version = "*", features = ["bundled"] }` (pin the current stable), `thiserror`, `serde`, and `netsec-proto` (path dep); add `"crates/assess"` to the workspace `members`. `lib.rs` has `#![deny(unsafe_code)]`, `pub mod error; pub mod cvedb;`, and workspace lints.
- [ ] **Step 2: Write failing tests** in `cvedb/mod.rs`:
  - `open_creates_schema`: `open_in_memory()` then `counts()` == `Counts{cves:0,kev:0}`.
  - `upsert_then_get`: upsert one `CveRow` (+ one `CpeRange`), `get("CVE-2021-0001")` returns it; upserting the same id again updates in place (count stays 1).
  - `set_kev_flags_row`: after `set_kev(&[("CVE-2021-0001".into(), 1_600_000_000_000)])`, `get` shows `kev==true`, `kev_added_ms==Some(..)`, and `counts().kev==1`.
  - `candidates_matches_vendor_product`: upsert two CVEs for `("apache","http_server")` and one for `("nginx","nginx")`; `candidates("apache","http_server")` returns exactly the two.
  - `meta_roundtrip`: `meta_set("nvd_last","X")` then `meta_get` == `Some("X")`.
- [ ] **Step 3: Run tests, verify they fail** (`~/.cargo/bin/cargo test -p netsec-assess --offline`). Expected: fail to compile (`CveStore` undefined). *(Downloads `rusqlite` once — allowed.)*
- [ ] **Step 4: Implement `CveStore`.** Schema: `cve(id TEXT PRIMARY KEY, published INTEGER, modified INTEGER, cvss REAL, severity TEXT, summary TEXT, kev INTEGER, kev_added INTEGER)`, `cpe(cve_id TEXT, vendor TEXT, product TEXT, version_start TEXT, version_end TEXT, start_incl INTEGER, end_incl INTEGER)` with an index on `(vendor,product)`, `meta(key TEXT PRIMARY KEY, value TEXT)`. `PRAGMA journal_mode=WAL`. `upsert` runs in one transaction with `INSERT … ON CONFLICT(id) DO UPDATE`. `open` creates the file 0600.
- [ ] **Step 5: Run tests, verify pass.**
- [ ] **Step 6: Commit** (`crates/assess/`, `Cargo.toml`, `Cargo.lock`).

---

### Task 2: CVE feeds — fetch and parse (NVD 2.0 + CISA KEV)

**Files:**
- Create: `crates/assess/src/cvedb/nvd.rs`, `crates/assess/src/cvedb/kev.rs`
- Modify: `crates/assess/src/cvedb/mod.rs` (`pub mod nvd; pub mod kev;`), `crates/assess/Cargo.toml` (adds `reqwest`, `webpki-roots`), `Cargo.lock`
- Test: fixtures `crates/assess/tests/fixtures/{nvd_page.json, kev.json}`, tests in `nvd.rs`/`kev.rs`

**Interfaces:**
- Consumes: `CveStore` (Task 1).
- Produces: `nvd::parse_page(json:&str)->Result<NvdPage,AssessError>` where `NvdPage { cves:Vec<CveRow>, cpes:Vec<CpeRange>, total:u64, start_index:u64 }`; `kev::parse(json:&str)->Result<Vec<(String,i64)>,AssessError>`; `async update(store:&mut CveStore, http:&reqwest::Client, since_ms:Option<i64>, nvd_key:Option<&str>, progress:&(dyn Fn(UpdateProgress)+Sync), cancel:&CancellationToken)->Result<UpdateSummary,AssessError>`; `enum UpdateProgress { NvdPage{done:u64,total:u64}, Kev, Done }`; `UpdateSummary { added:u64, updated:u64, kev:u64, nvd_ts_ms:i64, kev_ts_ms:i64 }`.

- [ ] **Step 1: Write failing parse tests** (pure, against fixtures):
  - `nvd_parses_page`: `parse_page(nvd_page.json)` returns the known CVE ids, a CVSS score, a severity, and at least one `CpeRange` with a version range; `total` and `start_index` read from the envelope.
  - `nvd_bad_json_errs`: `parse_page("{ not json")` → `Err(AssessError::Parse(_))`, no panic.
  - `kev_parses`: `kev::parse(kev.json)` returns `[(id, date_ms), …]` for the fixture's entries.
- [ ] **Step 2: Run, verify fail.**
- [ ] **Step 3: Record fixtures** `nvd_page.json` (a trimmed real NVD 2.0 `vulnerabilities` page — 2–3 CVEs, one with a `cpeMatch` version range, hand-trimmed, no network) and `kev.json` (2 entries), then implement `parse_page`/`parse`. Map CVSS base score → `Severity` by the standard bands (None=Info, Low, Medium, High, Critical). Collect `cpeMatch` ranges (`versionStartIncluding/Excluding`, `versionEndIncluding/Excluding`) and the CPE vendor/product fields.
- [ ] **Step 4: Run, verify pass.**
- [ ] **Step 5: Implement `update`** (not unit-tested for network): add `reqwest`/`webpki-roots` to Cargo.toml; page NVD with `resultsPerPage=2000`, `startIndex` loop, `lastModStartDate`=`since_ms` when set, 6 s between pages (less if `nvd_key` set), `cancel` checked each page, `progress` called per page; fetch KEV once; write through `CveStore::upsert`/`set_kev` **per page in a transaction** so a mid-way failure leaves earlier pages committed but the DB consistent; set `meta` timestamps only on full success. On any error after the first page, return `Err` with the DB left as-is (no `meta` advance).
- [ ] **Step 6: Run `cargo test -p netsec-assess` and `clippy`; commit** (`crates/assess/`, `Cargo.toml`, `Cargo.lock`).

---

### Task 3: CPE normalisation and version → CVE matching

**Files:**
- Create: `crates/assess/src/cvedb/match.rs`
- Modify: `crates/assess/src/cvedb/mod.rs` (`pub mod match;` as `pub mod r#match;`)
- Test: in `match.rs`

**Interfaces:**
- Consumes: `CveStore::candidates` (Task 1).
- Produces: `fn normalize(product:&str)->Option<(String,String)>` (banner/product text → `(vendor,product)`); `fn version_in_range(v:&str, start:Option<&str>, start_incl:bool, end:Option<&str>, end_incl:bool)->bool`; `fn match_cves(store:&CveStore, product:&str, version:&str)->Result<Vec<CveMatch>,AssessError>`; `CveMatch { cve_id:String, cvss:Option<f32>, severity:proto::Severity, kev:bool, confidence:Confidence }`; `enum Confidence { Potential, Likely, Confirmed }` (serde `lowercase`).

- [ ] **Step 1: Write failing tests:**
  - `version_edges`: `version_in_range("2.4.49", Some("2.4.0"),true, Some("2.4.49"),false)` == false (end exclusive); `…Some("2.4.49"),true)` == true; open-ended start/end; `version_in_range("garbage", …)` == false.
  - `normalize_aliases`: `"Apache/2.4.49"`→`Some(("apache","http_server"))`; `"nginx"`→`Some(("nginx","nginx"))`; `"totally unknown banner"`→`None`.
  - `match_returns_cve`: with a seeded in-memory store (apache http_server, range `< 2.4.50`), `match_cves(&store,"Apache","2.4.49")` yields the CVE with `confidence==Potential`; `"2.5.0"` yields none.
- [ ] **Step 2: Run, verify fail.**
- [ ] **Step 3: Implement.** `normalize` uses a small static alias table (grow later, §10). `version_in_range` compares dot-separated numeric components left to right; a non-numeric component makes the version unparseable → no match. `match_cves` normalises, pulls `candidates`, keeps those whose range contains the version, maps to `CveMatch` with `confidence=Potential` (active checks raise it later, Task 6).
- [ ] **Step 4: Run, verify pass. Step 5: Commit.**

---

### Task 4: Engagement record and the gate

**Files:**
- Create: `crates/assess/src/engagement.rs`, `crates/assess/src/gate.rs`
- Modify: `crates/assess/src/lib.rs`
- Test: in both files

**Interfaces:**
- Produces:
  - `Engagement { id:String, client:String, scope:Vec<Ipv4Net>, authorised_by:String, authorisation_note:Option<String>, starts_ms:i64, ends_ms:i64, intrusive:Vec<String>, created_ms:i64, state:EngagementState }`; `enum EngagementState { Active, Closed }` (serde lowercase).
  - `Engagements` (owns `Vec<Engagement>`): `load(path:&Path)->Result<Engagements,AssessError>` (missing file ⇒ empty), `save(&self,path:&Path)->Result<(),AssessError>` (temp+rename, 0600), `create(&mut self, …fields…)->&Engagement`, `get(&self,id:&str)->Option<&Engagement>`, `update/close/set_intrusive`, `list(&self)->&[Engagement]`.
  - `NetworkContext { cidr:Ipv4Net, gateway_mac:String, our_ip:Ipv4Addr }` (the currently-attached network; built by the daemon from `netsec_scan` route/attached helpers).
  - `fn gate(eng:&Engagement, target:Ipv4Addr, now_ms:i64, intrusive:bool, sends_traffic:bool, opted_in:bool, attached:Option<&NetworkContext>, inv_key:&str)->GateDecision`; `enum GateDecision { Allow, Deny(DenyReason) }`; `enum DenyReason { NotActive, OutOfScope, OutOfWindow, NotOptedIn, NoAttachment, NetworkMismatch }`.

- [ ] **Step 1: Write failing tests** (`gate.rs`): with an active engagement scoping `192.168.1.0/24`, window around `now`:
  - passive check (`sends_traffic=false`), in-scope IP, no attachment → `Allow` (window and attachment skipped).
  - traffic check in scope, in window, opted in, attached to matching `192.168.1.0/24`+matching key → `Allow`.
  - out-of-scope IP → `Deny(OutOfScope)`; `now` past `ends_ms` for a traffic check → `Deny(OutOfWindow)`; intrusive not opted in → `Deny(NotOptedIn)`; traffic check with `attached=None` → `Deny(NoAttachment)`; attached but gateway MAC differs from `inv_key` → `Deny(NetworkMismatch)`; `state=Closed` → `Deny(NotActive)`.
  - `engagement.rs`: `save` then `load` round-trips; `load` of a missing path is empty; `set_intrusive` replaces the list.
- [ ] **Step 2: Run, verify fail. Step 3: Implement** (`gate` applies the rules in the spec §7.1; `inv_key` is `"<cidr>@<gateway-mac>"`). **Step 4: pass. Step 5: Commit.**

---

### Task 5: Check-plugin model, built-in checks, audit log

**Files:**
- Create: `crates/assess/src/checks/{mod.rs, cve.rs, cred.rs, verify.rs}`, `crates/assess/src/audit.rs`
- Modify: `crates/assess/src/lib.rs`
- Test: in each file

**Interfaces:**
- Consumes: `CveStore`/`match_cves` (T1,T3), the `netsec_scan` connector + probe (`crates/scan/src/connect.rs`, `probe/`), `proto::DeviceDetail`/`PortDetail`.
- Produces:
  - `trait Check: Send+Sync { fn id(&self)->&'static str; fn severity_hint(&self)->Severity; fn intrusive(&self)->bool; fn sends(&self)->&'static str; fn applies(&self, dev:&DeviceDetail, port:&PortDetail)->bool; async fn run(&self, ctx:&CheckCtx<'_>)->Vec<AssessFinding>; }`
  - `CheckCtx<'a> { dev:&'a DeviceDetail, port:&'a PortDetail, store:&'a CveStore, connector:&'a Connector, now_ms:i64, audit:&'a AuditLog }` (`Connector` = the rate-limited, timeout-bounded scan connector).
  - `AssessFinding { check_id:String, port:Option<u16>, severity:Severity, title:String, evidence:String, remediation:String, device_ip:String, device_mac:String, cve_id:Option<String>, cvss:Option<f32>, kev:bool, confidence:Confidence, sources:Vec<String> }`.
  - `fn builtin_checks()->Vec<Box<dyn Check>>`.
  - `AuditLog { path:PathBuf }`: `append(&self, e:&AuditEntry)->Result<(),AssessError>` (append-only, 0600); `AuditEntry { ts_ms:i64, engagement_id:String, target:String, check_id:String, intrusive:bool, sent:String }`; `fn read_all(path:&Path)->Result<Vec<AuditEntry>,AssessError>`.
- Produces check ids: passive `cve.match`; passive `cred.exposure` (detection only, no login — see the controller re-scope 2026-12-17); intrusive-but-safe `verify.http.unauth`, `verify.banner` (re-probe, no payload, no login). No `cred.default.*` login checks ship.

- [ ] **Step 1: Write failing tests:**
  - `cve_match_check`: a `DeviceDetail`/`PortDetail` with product+version matching a seeded store → `cve.match` returns a finding with `cve_id` set, `confidence==Potential`, `kev` from the store; `intrusive()==false`, `sends()` non-empty.
  - `cred_exposure_detects_no_login`: a `cred.exposure` check against fixture `DeviceDetail`/`PortDetail` where a known-default-shipping product presents a login surface (http `auth_scheme`/`password_form`) → one finding reading "verify default credentials manually"; `intrusive()==false`; it opens no connection (no connector call) and the `AuditEntry.sent` contains no credential value; a port with no login surface / not on the list → no finding.
  - `verify_does_not_emit_finding`: a `verify.*` check returns `Vec` whose entries have `cve_id==Some` and are marked for confidence raise (the run links them; the verify check sets `confidence=Confirmed` and `sources=[self.id()]`, empty title — the merge in T6 folds it).
  - `audit_appends`: two `append` calls then `read_all` returns both in order; the file is 0600; a `sent` string never contains a password placeholder token the test passes in.
- [ ] **Step 2: Run, verify fail. Step 3: Implement.** `builtin_checks` registers all. `cve.match` uses `match_cves` on `port.version`. `cred.exposure` is passive: from the existing `DeviceDetail`/`PortDetail` only, flag a port whose product/version is on a small curated known-default-shipping list AND that presents a login surface (or a no-auth service); it opens no connection and attempts no login; write an `AuditEntry` whose `sent` names what was inspected (e.g. "inspected HTTP auth surface") with **no credential values**. `verify.*` re-probe through the connector (safe GET/banner read, no payload, no login) and, on confirmation, emit a finding carrying the `cve_id` with `confidence=Confirmed`.
- [ ] **Step 4: pass. Step 5: `clippy`; Commit.**

---

### Task 6: Assessment run, findings merge, confidence escalation

**Files:**
- Create: `crates/assess/src/run.rs`
- Modify: `crates/assess/src/lib.rs`
- Test: in `run.rs`

**Interfaces:**
- Consumes: `Check`/`AssessFinding` (T5), `gate` (T4), `AuditLog` (T5).
- Produces:
  - `StoredFinding { #[serde(flatten)] finding:AssessFinding, state:String, first_seen_ms:i64, last_seen_ms:i64 }` (`state` ∈ `open|acknowledged|resolved`).
  - `Assessment { engagement_id:String, started_ms:i64, finished_ms:Option<i64>, state:String, findings:Vec<StoredFinding> }` (`state` ∈ `running|done|cancelled`).
  - `Assessments`: `load/save` (assessments.json, 0600, temp+rename), `get(&self, engagement_id:&str)->Option<&Assessment>`, `upsert_run(&mut self, Assessment)`.
  - `fn merge(existing:Option<&Assessment>, fresh:Vec<AssessFinding>, started_ms:i64, now_ms:i64)->Assessment` — the pure merge used by the run and unit-tested.
  - `async fn run_assessment(devices:Vec<DeviceDetail>, checks:&[Box<dyn Check>], eng:&Engagement, attached:Option<&NetworkContext>, inv_key:&str, store:&CveStore, connector:&Connector, audit:&AuditLog, now:&(dyn Fn()->i64+Sync), progress:&(dyn Fn(RunProgress)+Sync), cancel:&CancellationToken)->Assessment`; `enum RunProgress { Device{done:usize,total:usize}, Finding(/*summary*/) }`.

- [ ] **Step 1: Write failing tests (merge, pure):**
  - `cve_finding_keyed_by_cve`: merge a prior `cve.match` finding (potential) with a fresh `verify.*` confirmation for the same `(device,port,cve_id)` → **one** finding, `confidence==Confirmed`, `sources` contains both check ids; not two rows.
  - `config_finding_keyed_by_check`: two different config checks on the same port stay two findings.
  - `resolved_when_gone`: a finding present before but absent now becomes `state=="resolved"`; its first_seen preserved, last_seen bumped only if seen.
  - `acknowledged_sticks`: an acknowledged finding that recurs stays `acknowledged`.
- [ ] **Step 2: Run, verify fail. Step 3: Implement `merge`** (CVE findings keyed `(device,port,cve_id)`; raise confidence + union sources + keep highest severity; config findings keyed `(device,port,check_id)`; state transitions mirror Phase 3 device risks), then `run_assessment` (iterate devices×ports×checks, call `applies`, derive `sends_traffic`/`intrusive`/`opted_in`, call `gate`, skip on `Deny` — recording a skipped-by-gate note only in tracing, never a finding — run allowed checks, collect, `merge`). **Step 4: pass. Step 5: Commit.**

---

### Task 7: Report generator (branded HTML)

**Files:**
- Create: `crates/assess/src/report.rs`, `crates/assess/tests/report.rs`
- Modify: `crates/assess/src/lib.rs`
- Test: `crates/assess/tests/report.rs` (golden)

**Interfaces:**
- Consumes: `Engagement` (T4), `Assessment`/`StoredFinding` (T6), `AuditEntry` (T5).
- Produces: `fn render_report(eng:&Engagement, a:&Assessment, audit:&[AuditEntry], tool_version:&str, inventory_scanned_ms:i64, now_ms:i64)->String` — one self-contained HTML document (CSS inlined, BACKLOG wordmark header, no external assets).

- [ ] **Step 1: Write a failing golden-ish test:** for a small fixture engagement + assessment, `render_report(...)` output contains: the client name, `authorised_by`, the window dates, a severity summary with counts, a "potential — needs confirmation" section for unconfirmed CVE findings, a KEV badge string for a KEV finding, a per-device section with evidence, the methodology line with the inventory scan age, and an appendix line per `AuditEntry`. Assert it contains **no** `path`/filesystem write and no secret token the test seeds into config.
- [ ] **Step 2: Run, verify fail. Step 3: Implement** the HTML/CSS in BACKLOG style (dark navy, cards with a coloured top border, Inter, page-numbered footer via `@page`/print CSS, a documented `<!-- logo slot -->`). Group findings by severity; mark confidence; link product names/URLs. **Step 4: pass. Step 5: `clippy`; Commit.**

---

### Task 8: Protocol additions (v1, additive)

**Files:**
- Modify: `crates/proto/src/v1/types.rs`, `crates/proto/src/v1/mod.rs`, `crates/proto/src/v1/validate.rs`, `crates/proto/src/fixtures.rs`, `schema/v1.json`, `docs/PROTOCOL.md`
- Create fixtures: `schema/fixtures/{client_create_engagement.json, client_start_assessment.json, server_engagements.json, server_assessment_status.json, server_findings.json, server_cve_db_status.json, server_report.json}`
- Test: `crates/proto/tests/validation.rs`

**Interfaces:**
- Produces (proto types, all `#[serde]` + `JsonSchema`):
  - Client → daemon messages: `ListEngagements`, `CreateEngagement{..}`, `UpdateEngagement{..}`, `CloseEngagement{id}`, `SetIntrusive{id,checks:Vec<String>}`, `StartAssessment{engagement_id}`, `CancelAssessment`, `GetFindings{engagement_id}`, `AcknowledgeFinding{engagement_id,key:String}`, `UpdateCveDb`, `CancelCveUpdate`, `GetCveDbStatus`, `GetReport{engagement_id}`.
  - Daemon → client messages: `Engagements{items:Vec<ProtoEngagement>}`, `AssessmentStatus{..}`, `Findings{engagement_id,items:Vec<ProtoFinding>}`, `CveDbStatus{..}`, `Report{html:String}` (no path), plus new `ErrorCode` variants `OutOfScope`, `NotAuthorised`, `NoInventory`, `NeedsUpdate`, `NetworkChanged` (reuse existing `Busy`,`Unavailable`).
  - `ProtoEngagement`, `ProtoFinding` (mirrors `StoredFinding`: check_id, port, severity, title, evidence, remediation, device_ip, device_mac, cve_id?, cvss?, kev, confidence, state, first/last_seen_ms, sources), `CveDbStatus{cves,kev,nvd_last_ms?,kev_last_ms?,updating:bool,progress?}`, `AssessmentStatus{engagement_id,state,device_done,device_total,finding_count}`.
  - Capability `"assess"`; topic string `"assess"`.
- [ ] **Step 1: Write failing tests** in `validation.rs`: each new client fixture round-trips (`parse` then re-serialise equal); `server_report.json` has an `html` field and **no** `path`; the new `ErrorCode`s serialise to their strings; a temporary unused-arm note is fine.
- [ ] **Step 2: Run, verify fail. Step 3: Implement** the types/arms, regenerate `schema/v1.json` (via the existing schema step/`make schema` if present, else by hand) and write the fixtures; add the capability string constant; document everything new in `docs/PROTOCOL.md` under a Phase 6 section (still protocol 1). Note in PROTOCOL.md that a `get_report` reply may be chunked (builder's call in Task 9).
- [ ] **Step 4: Run `cargo test -p netsec-proto`; verify pass. Step 5: Commit.**

---

### Task 9: Daemon `assess` actor — config, wiring, IPC, device snapshot

**Files:**
- Create: `crates/daemon/src/assess.rs`
- Modify: `crates/daemon/src/config.rs`, `crates/daemon/src/main.rs`, `crates/daemon/src/ipc.rs`, `crates/daemon/src/convert.rs`, `crates/daemon/Cargo.toml` (dep `netsec-assess`), `packaging/netsecd.toml.example`
- Test: in `assess.rs`, `config.rs`

**Interfaces:**
- Consumes: everything from `netsec-assess`; `DevicesHandle` (to fetch device detail via `ClientMessage::GetDevice`/`GetDevices`); `HubHandle`; `netsec_scan` route/attached helpers for `NetworkContext`.
- Produces: `AssessConfig` (`enabled`, `engagements_path`, `assessments_path`, `cve_db_path`, `audit_path`, `rate_per_sec`, `max_in_flight`, `connect_timeout_ms`, `nvd_api_key:String`) with defaults and absolute-path validation (mirror `DnsConfig`/`DevicesConfig`); `AssessHandle { call(ClientMessage)->ServerMessage, shutdown() }`; `fn start(cfg:&AssessConfig, allowed:Result<(),String>, devices:DevicesHandle, hub:HubHandle, now/env injection)->(AssessHandle,JoinHandle<()>)` and a `start_with(...)` taking injectable device-source + connector + clock for tests.

- [ ] **Step 1: Write failing tests:**
  - `config.rs`: `[assess]` parses with defaults; `example_config_parses` still passes with the new section; non-absolute paths rejected; `nvd_api_key` never appears in any `Debug`/status output (assert the actor's status snapshot omits it).
  - `assess.rs` (with a fake device source + fake connector + paused clock):
    - `refused_when_not_allowed`: `allowed=Err` ⇒ `StartAssessment` → `Unavailable`; `UpdateCveDb` → `Unavailable`.
    - `start_without_inventory`: scoped network has no devices ⇒ `NoInventory`.
    - `gate_blocks_out_of_scope`: a device outside scope produces no active-check findings and an audit line is **not** written for it.
    - `acknowledge_persists`: `AcknowledgeFinding` flips state and survives reload.
    - `report_is_content`: `GetReport` returns `Report{html}` (non-empty), never a path.
    - `status_push`: a run broadcasts `AssessmentStatus` on topic `"assess"`.
- [ ] **Step 2: Run, verify fail. Step 3: Implement** the actor: owns `Engagements`, `Assessments`, `CveStore`, `AuditLog`; one run / one CVE-update at a time (reject the other with `Busy`); builds `NetworkContext` from the live route/attached helpers and re-checks it (~1/s) during an active run, halting with `NetworkChanged` on mismatch (reuse the devices actor's pattern); fetches device detail from `DevicesHandle`; routes CVE update through `nvd::update` on a spawned task with progress on `"assess"`/`CveDbStatus`; report delivery per §7.7 (chunk on topic or fixed temp file under VAR_DIR — pick one, document it; the daemon takes **no** client path). `main.rs`: build `AssessConfig`, derive `allowed` (`Err` for replay / `--no-assess` / `enabled=false`), wire `start`, add `--no-assess`, shut `assess` down before devices. `ipc.rs`: route the new client messages to `AssessHandle`, add `"assess"` to capabilities, include `assess`/`cve_db` status in the subscribe snapshot. `convert.rs`: `StoredFinding`→`ProtoFinding`, `Engagement`→`ProtoEngagement`.
- [ ] **Step 4: Run full `cargo test --workspace --offline` + `clippy -D warnings`; verify pass. Step 5: Commit.**

---

### Task 10: App — Assessment page

**Files:**
- Create: `app/Sources/NetsecKit/AssessModel.swift`, `app/Sources/NetsecApp/Views/AssessView.swift`, `app/Sources/NetsecApp/Views/EngagementEditor.swift`
- Modify: `app/Sources/NetsecKit/Protocol.swift`, `app/Sources/NetsecKit/NetworkStore.swift`, `app/Sources/NetsecApp/Views/RootView.swift`
- Test: `app/Tests/NetsecAppTests/AssessModelTests.swift`, `app/Tests/NetsecAppTests/ProtocolTests.swift`

**Interfaces:**
- Consumes: the Phase 6 protocol (Task 8) — decode `engagements`, `assessment_status`, `findings`, `cve_db_status`, `report`; encode the client messages.
- Produces: `@Observable AssessModel` (engagements, findings grouped by severity/confidence, CVE-db status, run state, report html); `NetworkStore` methods `createEngagement`, `setIntrusive`, `startAssessment`, `cancelAssessment`, `acknowledgeFinding`, `updateCveDb`, `getReport`; capability gate on `"assess"`.

- [ ] **Step 1: Write failing tests:** Protocol fixtures decode (all new server messages; new fields optional so older daemons still decode); `AssessModel` groups findings (confirmed vs potential), applies `assessment_status` progress, surfaces an `unavailable`/`not_authorised`/`no_inventory` error, and gates the page off when the daemon lacks the `"assess"` capability; a `report` reply is stored, not treated as an error.
- [ ] **Step 2: `cd app && swift test`, verify fail. Step 3: Implement** the model, store routing, and the page (engagements list + `EngagementEditor` sheet with scope CIDRs / authorised-by / window / intrusive-check toggles that name what each sends and warn on account-lockout; a CVE-database card with last-updated + Update/progress/cancel; run controls with the on-network requirement surfaced; a findings table — severity icon+word, device, port, title, CVE id, KEV badge, confidence — with an inspector; **Export report** via a native save panel that writes the returned HTML and renders PDF). Follow the native-Mac rules (status icon+word, `.help`, glass only on controls). Add the `.assess` entry to `RootView`.
- [ ] **Step 4: `swift test && swift build`, verify pass/clean. Step 5: Commit** (`app/`).

---

### Task 11: Docs, install and removal

**Files:**
- Modify: `README.md`, `docs/PROPOSAL.md`, `Makefile`
- Test: `make -n verify-removed`

- [ ] **Step 1:** README gains an **Assessment** section (what it does; the engagement gate; authorised use only; the CVE database and how to update it; that no exploits ship; the on-network requirement for active checks; default-credential checks can lock accounts). Update the Phase list (Phase 6 now built), the crate-layout table (`crates/assess`), and the Limitations. Add removal lines for `cve.db`, `engagements.json`, `assessments.json` and `assess-audit.log`.
- [ ] **Step 2:** `docs/PROPOSAL.md` gains **§13 Phase 6 as built** (consistent with the design and the shipped protocol).
- [ ] **Step 3:** `Makefile`: ensure `uninstall` removes the new files (already covered by `rm -rf CONF_DIR VAR_DIR`, but add the explicit `verify-removed` checks for `cve.db` and `assess-audit.log`); `status` reports whether a CVE database is present and its CVE count line (best-effort, needs sudo). Check with `make -n install uninstall verify-removed status` only.
- [ ] **Step 4: Commit** (`README.md`, `docs/PROPOSAL.md`, `Makefile`).

---

## Notes for the executor

- Tasks 1–7 are the pure `netsec-assess` crate and can each be built and tested in isolation. Task 8 (proto) is independent of the crate. Task 9 wires the crate + proto into the daemon; Task 10 is the app; Task 11 is docs. Order: 1→2→3, then 4, 5, 6, 7 (5 and 7 depend on earlier crate types), then 8, then 9, then 10, then 11.
- Tasks 2 and 9 download crates on first build (`rusqlite`, `reqwest`, `webpki-roots`) — approved. After Task 2, commit `Cargo.lock` so later tasks build offline.
- Model guidance for subagent-driven execution: T1,T3,T4,T8,T11 cheaper/standard; T2 (network + parsing), T5 (checks + safety), T6 (merge logic), T7 (report), T9 (daemon integration), T10 (app) standard-to-capable; task reviewers scaled to diff; final whole-branch review on the most capable model.
