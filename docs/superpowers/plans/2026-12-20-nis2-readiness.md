# NIS2 Readiness Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Per engagement, show the NIS2 Article 21(2) measures as controls, fill technical controls from netsec's stored results, record workshop answers, and export a BACKLOG-branded NIS2 readiness report.

**Architecture:** Pure logic (catalogue, evidence rules, answers, view, report) in a new `nis2` module of `netsec-assess`. The daemon's assess actor owns a new `nis2.json` store, assembles the evidence snapshot from what it already holds plus the devices actor, and answers three new protocol-1 messages. The Swift app gets a `Nis2Model` in NetsecKit and a NIS2 page under Protect.

**Tech Stack:** Rust (serde, serde_json, schemars, tokio), SwiftUI (macOS 26), existing `report::esc` and report CSS.

**Spec:** `docs/superpowers/specs/2026-12-20-nis2-readiness-design.md`

## Global Constraints

- Protocol stays version 1; every change is an addition. Capability string: `nis2`.
- State file `/usr/local/etc/netsec/nis2.json`, root, mode 0600, atomic writes (temp file + rename), like `external.json`.
- A damaged `nis2.json` refuses every NIS2 request with `unavailable` and a message saying so, and is never overwritten.
- Answers are never logged and never written to the audit log.
- No data means `not_assessed`; an automatic control is never `met` from absent data.
- Report and page never say the client "is compliant" or "certified". The report says it is a readiness assessment against Article 21(2), not a certification, that organisational obligations rest with the client, and that the management body is accountable (Article 20).
- Catalogue `status: "draft"` is shown on the page and printed on the report.
- Limits: `note` ≤ 2000 chars, `owner` ≤ 120, `override_reason` ≤ 500, `target_date` `YYYY-MM-DD`.
- Report is one frame, ≤ 1 MiB (`FRAME_BUDGET`), like the Phase 6 report.
- Report language English, `<html lang="en">`; every dynamic value goes through `report::esc`.
- `--no-assess`, replay mode and `[nis2] enabled = false` make NIS2 requests return `unavailable`.

## Review Focus

1. **Answer for a control id the catalogue does not have** (typo or old catalogue): `set_nis2_answer` refuses with `invalid_request`; stored answers for unknown ids survive a load/save round trip and are not shown. Tests in Task 3 and Task 7.
2. **Override without a reason on an automatic control:** refused with `invalid_request` naming `override_reason`. Test in Task 3.
3. **Hostile text in notes, owner, client name, evidence lines** (`<script>`, `&`, quotes): escaped in the report. Test in Task 5.
4. **Engagement with no networks scanned, no assessment, no external run:** every automatic control is `not_assessed`, page and report still render, gap register lists unanswered manual controls. Tests in Task 2 and Task 5.
5. **Clearing an answer (`answer: null`)** on an override: the control returns to its computed status; on a manual control it returns to `not_answered`. Test in Task 4.

---

## File Structure

Create:
- `crates/assess/src/nis2/mod.rs` — module root, `Status`, re-exports.
- `crates/assess/src/nis2/catalogue.json` — the draft control catalogue (data).
- `crates/assess/src/nis2/catalogue.rs` — catalogue types, loading, integrity checks.
- `crates/assess/src/nis2/evidence.rs` — `Snapshot` and the eight rules.
- `crates/assess/src/nis2/answers.rs` — `Answer`, validation, `Nis2Store` file.
- `crates/assess/src/nis2/view.rs` — merges catalogue, auto results and answers into `Nis2View`.
- `crates/assess/src/nis2/report.rs` — `render_nis2_report`.
- `crates/daemon/src/assess/nis2.rs` — actor handlers and snapshot assembly.
- `app/Sources/NetsecKit/Nis2Model.swift`, `app/Tests/NetsecAppTests/Nis2ModelTests.swift`.
- `app/Sources/NetsecApp/Views/Nis2View.swift`, `app/Sources/NetsecApp/Views/Nis2AnswerForm.swift`.

Modify:
- `crates/assess/src/lib.rs`, `crates/assess/src/report.rs` (make `CSS` `pub(crate)`).
- `crates/proto/src/v1/mod.rs`, `crates/proto/src/v1/types.rs`, `crates/proto/src/v1/validate.rs`, `crates/proto/src/fixtures.rs`, `schema/v1.json`, `schema/fixtures/*`.
- `crates/daemon/src/assess.rs`, `crates/daemon/src/config.rs`, `crates/daemon/src/ipc.rs`, `crates/daemon/src/main.rs` (if config/flag wiring lives there), config example.
- `Makefile` (uninstall, verify-removed, status).
- `app/Sources/NetsecKit/Protocol.swift`, `app/Sources/NetsecKit/NetworkStore.swift`, `app/Sources/NetsecApp/Views/RootView.swift`.
- `docs/PROTOCOL.md`, `README.md`, `docs/PROPOSAL.md`.

Note: there is no engagement deletion today, so "deleting an engagement drops its answers" from the spec has nothing to hook into. Answers stay with the engagement id.

---

### Task 1: Catalogue

**Files:**
- Create: `crates/assess/src/nis2/mod.rs`, `crates/assess/src/nis2/catalogue.rs`, `crates/assess/src/nis2/catalogue.json`
- Modify: `crates/assess/src/lib.rs` (`pub mod nis2;`)

**Interfaces:**
- Produces:
  - `nis2::Status` — `#[serde(rename_all = "snake_case")] enum Status { Met, PartlyMet, NotMet, NotApplicable, NotAssessed, NotAnswered }`, `Copy, Eq, Ord, Serialize, Deserialize`.
  - `nis2::catalogue::{Catalogue, Measure, Control, ControlKind}`:
    `Catalogue { version: String, status: String, measures: Vec<Measure>, controls: Vec<Control> }`,
    `Measure { id: String, article: String, title: String }`,
    `Control { id, measure, kind: ControlKind, rule: Option<String>, title, question, guidance: Option<String> }` (all `String` except noted),
    `enum ControlKind { Auto, Manual }` (snake_case).
  - `pub fn catalogue() -> &'static Catalogue` (parsed once with `std::sync::OnceLock` from `include_str!("catalogue.json")`; panics only on a malformed shipped file, which the tests catch).
  - `impl Catalogue { pub fn control(&self, id: &str) -> Option<&Control>; pub fn is_draft(&self) -> bool }`.
  - `pub const RULES: [&str; 8] = ["assets.inventory", "vuln.kev", "vuln.high", "access.default_creds", "comms.insecure", "email.spoofing", "crypto.certs", "exposure.public"];`

- [ ] **Step 1: Write the failing tests** in `catalogue.rs`:

```rust
#[test] fn ships_ten_measures_a_to_j() {
    let ids: Vec<_> = catalogue().measures.iter().map(|m| m.id.as_str()).collect();
    assert_eq!(ids, ["a","b","c","d","e","f","g","h","i","j"]);
    assert!(catalogue().measures.iter().all(|m| m.article == format!("21(2)({})", m.id)));
}
#[test] fn control_ids_unique_and_prefixed() {
    let mut seen = std::collections::HashSet::new();
    for c in &catalogue().controls {
        assert!(seen.insert(&c.id), "duplicate {}", c.id);
        assert!(c.id.starts_with(&format!("{}.", c.measure)));
        assert!(catalogue().measures.iter().any(|m| m.id == c.measure));
        assert!(!c.title.is_empty() && !c.question.is_empty());
    }
}
#[test] fn every_measure_has_three_to_six_controls() { /* count per measure in 3..=6 */ }
#[test] fn auto_controls_name_known_rules_and_every_rule_is_used() {
    for c in &catalogue().controls {
        match c.kind {
            ControlKind::Auto => assert!(RULES.contains(&c.rule.as_deref().unwrap())),
            ControlKind::Manual => assert!(c.rule.is_none()),
        }
    }
    for r in RULES { assert!(catalogue().controls.iter().any(|c| c.rule.as_deref() == Some(r))); }
}
#[test] fn shipped_catalogue_is_draft() { assert!(catalogue().is_draft()); }
```

- [ ] **Step 2: Run** `cargo test -p netsec-assess nis2::catalogue` — Expected: FAIL (module missing).

- [ ] **Step 3: Write `catalogue.json` and `catalogue.rs`.** `version: "2026.1"`, `status: "draft"`. Measure titles follow Article 21(2) (a) risk analysis and information system security policies; (b) incident handling; (c) business continuity, backup management, disaster recovery and crisis management; (d) supply chain security; (e) security in acquisition, development and maintenance, including vulnerability handling and disclosure; (f) policies and procedures to assess the effectiveness of cybersecurity risk-management measures; (g) basic cyber hygiene practices and cybersecurity training; (h) policies and procedures on cryptography and, where appropriate, encryption; (i) human resources security, access control policies and asset management; (j) multi-factor authentication or continuous authentication, secured voice, video and text communications and secured emergency communications. Auto controls: `i.assets` (assets.inventory), `e.kev` (vuln.kev), `e.high` (vuln.high), `i.default_creds` (access.default_creds), `j.insecure_protocols` (comms.insecure), `j.email_spoofing` (email.spoofing), `h.certificates` (crypto.certs), `e.public_exposure` (exposure.public). The rest manual (policies, approval by management, training, backups tested, supplier review, MFA, etc.), ~40 controls total. Questions are plain workshop questions; guidance says what evidence to ask for.

- [ ] **Step 4: Run** `cargo test -p netsec-assess nis2::catalogue` — Expected: PASS.

- [ ] **Step 5: Commit** `feat(assess): NIS2 draft control catalogue`.

---

### Task 2: Evidence rules

**Files:**
- Create: `crates/assess/src/nis2/evidence.rs`

**Interfaces:**
- Consumes: `Status`, `RULES` (Task 1); `StoredFinding`, `ExternalRecord`, `ExternalFinding` (existing); `netsec_proto::v1::{Severity, DeviceRisk}`.
- Produces:
  - `pub struct ScannedNetwork { pub cidr: String, pub scanned_ms: i64, pub devices: u32, pub risks: Vec<DeviceRisk> }`
  - `pub struct Snapshot<'a> { pub now_ms: i64, pub networks: Vec<ScannedNetwork>, pub assessment_ms: Option<i64>, pub findings: &'a [StoredFinding], pub has_domains: bool, pub has_public_addresses: bool, pub external: Option<&'a ExternalRecord> }`
  - `#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)] pub struct AutoResult { pub status: Status, pub evidence: Vec<String>, pub as_of_ms: Option<i64> }`
  - `pub fn evaluate(rule: &str, s: &Snapshot) -> AutoResult` (unknown rule → `NotAssessed` with evidence `"unknown rule"`).
  - Constants: `INVENTORY_FRESH_MS = 90 * DAY_MS`, `ASSESSMENT_FRESH_MS = 30 * DAY_MS`.

Rules (open = `state != "resolved"`; acknowledged counts as open; findings whose `sources` include an import tool id are counted and their evidence line ends with `" (imported, not verified by netsec)"`):

| Rule | not_assessed | met | partly_met | not_met |
|---|---|---|---|---|
| assets.inventory | no network | newest scan within 90 d | newest scan older | — |
| vuln.kev | no assessment | assessment within 30 d, no open KEV | assessment older, no open KEV | any open KEV |
| vuln.high | no assessment | within 30 d, nothing open ≥ Medium | open Medium/Low only, or older run with nothing open | any open High/Critical |
| access.default_creds | no assessment | none open `cred.exposure` | — | any open `cred.exposure` |
| comms.insecure | no network | no open risk in `INSECURE` | — | any open risk in `INSECURE` |
| email.spoofing | no domains, or no finished external run | run, no open ext.spf/dmarc/dkim | open, none ≥ High | open ≥ High |
| crypto.certs | no domains, or no run | run, no open ext.ct | open ext.ct | — |
| exposure.public | no public addresses, or no run | run, no open ext.exposure | open, none ≥ High | open ≥ High |

`INSECURE = ["telnet.open", "smb.v1", "smb.signing_not_required", "rdp.no_nla", "redis.no_auth"]` plus every risk id ending in `.no_auth`. "Finished external run" = `ExternalRecord.state == "done"`. `as_of_ms` is the time of the source the rule used. Dates in evidence lines formatted `YYYY-MM-DD` (UTC).

- [ ] **Step 1: Write failing tests** with a `snap()` builder:

```rust
#[test] fn empty_snapshot_is_not_assessed_for_every_rule() {
    for r in RULES { assert_eq!(evaluate(r, &snap()).status, Status::NotAssessed, "{r}"); }
}
#[test] fn inventory_fresh_met_old_partly() { /* scanned now-89d → Met; now-91d → PartlyMet; evidence contains cidr and "23 devices" */ }
#[test] fn open_kev_is_not_met_and_resolved_kev_is_ignored() {}
#[test] fn high_finding_not_met_medium_partly() {}
#[test] fn default_creds_open_not_met() {}
#[test] fn insecure_protocol_risk_not_met_resolved_ignored() { /* smb.v1 open → NotMet; same risk resolved → Met; "x.no_auth" open → NotMet */ }
#[test] fn email_without_domains_not_assessed_even_with_run() {}
#[test] fn email_high_not_met_medium_partly_none_met() {}
#[test] fn failed_external_run_is_not_assessed() {}
#[test] fn exposure_by_severity() {}
#[test] fn imported_finding_marked_in_evidence() {
    // StoredFinding with sources ["nessus"] and kev → NotMet, an evidence line ends with "(imported, not verified by netsec)"
}
```

- [ ] **Step 2: Run** `cargo test -p netsec-assess nis2::evidence` — Expected: FAIL.
- [ ] **Step 3: Implement** `evaluate` per the table. Find the import tool ids in `crates/assess/src/import` (the party/tool constants used in `sources`) and match on those.
- [ ] **Step 4: Run** — Expected: PASS.
- [ ] **Step 5: Commit** `feat(assess): NIS2 evidence rules`.

---

### Task 3: Answers and store

**Files:**
- Create: `crates/assess/src/nis2/answers.rs`

**Interfaces:**
- Consumes: `Status`, `catalogue()`, `ControlKind`.
- Produces:
  - `#[serde(rename_all="snake_case")] enum Priority { High, Medium, Low }`
  - `struct Answer { status: Status, note: String, owner: String, priority: Priority, target_date: Option<String>, override_reason: Option<String>, updated_ms: i64 }`
  - `pub fn validate(control_id: &str, a: &Answer) -> Result<(), String>` — errors: unknown control (`"unknown control {id}"`); status `NotAssessed`/`NotAnswered` (`"status must be met, partly_met, not_met or not_applicable"`); length limits naming the field; `target_date` not `YYYY-MM-DD` or not a real date; `Auto` control with empty/missing `override_reason` (`"override_reason is required to override an automatic control"`).
  - `#[derive(Default)] struct Nis2Store { engagements: BTreeMap<String, BTreeMap<String, Answer>> }` with `load(path) -> Result<Self, AssessError>` (missing → empty), `save(&self, path) -> Result<(), AssessError>` (atomic, 0600, same helper pattern as `ExternalStore::save`), `answers(&self, eid) -> Option<&BTreeMap<String, Answer>>`, `set(&mut self, eid, control_id, Option<Answer>)`.

- [ ] **Step 1: Failing tests:** valid manual answer ok; unknown control refused; `NotAnswered` status refused; note of 2001 chars refused (2000 ok); owner 121 refused; `"2026-02-30"` and `"20-12-2026"` refused, `"2026-12-31"` ok; auto override without reason refused, with reason ok; store round trip through a tempdir keeps an answer for `"zz.unknown"`; saved file mode is 0600; damaged JSON → `Err`; `set(.., None)` removes.
- [ ] **Step 2: Run** `cargo test -p netsec-assess nis2::answers` — FAIL.
- [ ] **Step 3: Implement.** Date check with the `time` or `chrono` crate already in the workspace if present, otherwise a small days-in-month check (no new dependency).
- [ ] **Step 4: Run** — PASS.
- [ ] **Step 5: Commit** `feat(assess): NIS2 answers and store`.

---

### Task 4: View

**Files:**
- Create: `crates/assess/src/nis2/view.rs`

**Interfaces:**
- Consumes: Tasks 1–3.
- Produces:
  - `struct ControlView { control: Control, auto: Option<AutoResult>, answer: Option<Answer>, effective: Status }`
  - `struct Nis2View { catalogue_version: String, draft: bool, measures: Vec<Measure>, controls: Vec<ControlView> }`
  - `pub fn build_view(snapshot: &Snapshot, answers: Option<&BTreeMap<String, Answer>>) -> Nis2View` — controls in catalogue order; unknown-id answers ignored.
  - `effective`: answer's status if any; else auto result's status for auto controls; else `NotAnswered`.
  - `impl Nis2View { pub fn counts(&self) -> BTreeMap<Status, usize>; pub fn gaps(&self) -> Vec<&ControlView> }` — gaps are `NotMet`, `PartlyMet`, `NotAnswered`, and auto `NotAssessed`; sorted by priority (High, Medium, Low, none), then target date ascending (none last), then catalogue order.

- [ ] **Step 1: Failing tests:** manual unanswered → `NotAnswered`; auto with no answer → auto status; override wins; clearing override returns computed status; gap order (High/2027-01-01, High/2026-12-31, Low, unanswered); `Met` and `NotApplicable` not in gaps; counts sum to control count.
- [ ] **Step 2–4:** run (FAIL), implement, run (PASS) — `cargo test -p netsec-assess nis2::view`.
- [ ] **Step 5: Commit** `feat(assess): NIS2 view and gap register`.

---

### Task 5: Report

**Files:**
- Create: `crates/assess/src/nis2/report.rs`
- Modify: `crates/assess/src/report.rs` (`CSS` → `pub(crate) const CSS`)

**Interfaces:**
- Consumes: `Nis2View`, `Engagement`, `report::esc`, `report::CSS`.
- Produces: `pub fn render_nis2_report(eng: &Engagement, view: &Nis2View, tool_version: &str, now_ms: i64) -> String`; re-exported as `netsec_assess::render_nis2_report`.

Sections, in order, per the spec: title block (`NIS2 readiness assessment`, client, date, `Catalogue {version}`, `Draft catalogue: wording not yet legally reviewed.` when draft); "What this report is" with the fixed statement:

> This is a readiness assessment against the cybersecurity risk-management measures of Article 21(2) of Directive (EU) 2022/2555 (NIS2). It is not a certification and does not establish compliance. Most NIS2 obligations are organisational and rest with the organisation; its management body approves and oversees the measures and is accountable for them (Article 20). Automatic results come from netsec's technical checks of the scope listed below and cover only what those checks can see.

Then summary (counts, measure table), gap register, per-measure detail, evidence sources, footer with tool version (same footer style as the Phase 6 report). Status labels: Met, Partly met, Not met, Not applicable, Not assessed, Not answered.

- [ ] **Step 1: Failing tests:** contains the fixed statement verbatim; draft marker present when `draft` true and absent when false; `<script>` in client, note, owner and evidence appears only as `&lt;script&gt;`; gap register rows appear in `gaps()` order; the words "compliant" and "certified" appear only inside the fixed statement ("does not establish compliance", "not a certification") — assert the html does not contain `"is compliant"` or `"certified"`; empty-snapshot view renders with every auto control "Not assessed".
- [ ] **Step 2–4:** `cargo test -p netsec-assess nis2::report` FAIL → implement → PASS.
- [ ] **Step 5: Commit** `feat(assess): NIS2 readiness report`.

---

### Task 6: Protocol

**Files:**
- Modify: `crates/proto/src/v1/mod.rs`, `types.rs`, `validate.rs`, `fixtures.rs`; regenerate `schema/` with `make schema`; `docs/PROTOCOL.md` ("NIS2" section).

**Interfaces:**
- Produces (all `Serialize, Deserialize, JsonSchema`, snake_case, `id: Option<u64>` first like siblings):
  - `ClientMessage::GetNis2(EngagementRef)`, `ClientMessage::SetNis2Answer(SetNis2Answer)`, `ClientMessage::GetNis2Report(EngagementRef)`; wire tags `get_nis2`, `set_nis2_answer`, `get_nis2_report`.
  - `SetNis2Answer { id, engagement_id: String, control_id: String, answer: Option<Nis2Answer> }`
  - `ServerMessage::Nis2(Nis2Snapshot)` tag `nis2`, `ServerMessage::Nis2Report(Report)` tag `nis2_report` (reuse `Report { id, html }`).
  - `Nis2Snapshot { id, engagement_id, catalogue_version, draft: bool, measures: Vec<Nis2Measure>, controls: Vec<Nis2Control> }`
  - `Nis2Measure { id, article, title }`, `Nis2Control { id, measure, kind: String /* "auto"|"manual" */, title, question, guidance: Option<String>, auto: Option<Nis2Auto>, answer: Option<Nis2Answer>, effective: String }`
  - `Nis2Auto { status: String, evidence: Vec<String>, as_of_ms: Option<i64> }`, `Nis2Answer { status: String, note: String, owner: String, priority: String, target_date: Option<String>, override_reason: Option<String>, updated_ms: i64 }` (statuses and priorities as snake_case strings, matching Task 1/3 serde names).
  - `ClientMessage::id()` arms for the three.
  - `validate.rs`: `engagement_id` and `control_id` non-empty and ≤ 128 chars; text fields within the Task 3 limits (defence in depth).

- [ ] **Step 1: Failing tests:** add fixtures `client_get_nis2`, `client_set_nis2_answer`, `client_set_nis2_answer_clear` (answer `null`), `client_get_nis2_report`, `server_nis2` (one auto control with override, one manual unanswered), `server_nis2_report` to `fixtures.rs`; existing round-trip/schema tests pick them up. Add a validate test: `control_id` of 129 chars refused.
- [ ] **Step 2: Run** `cargo test -p netsec-proto` — FAIL (types missing).
- [ ] **Step 3: Implement** types, then `make schema` to regenerate `schema/v1.json` and `schema/fixtures/`.
- [ ] **Step 4: Run** `cargo test -p netsec-proto` — PASS; `git diff --stat schema/` shows only additions.
- [ ] **Step 5: Write the `docs/PROTOCOL.md` NIS2 section** (messages, fields, errors: `not_found` unknown engagement, `invalid_request` bad answer, `unavailable` off or damaged file or report too large).
- [ ] **Step 6: Commit** `feat(proto): NIS2 messages`.

---

### Task 7: Daemon

**Files:**
- Create: `crates/daemon/src/assess/nis2.rs`
- Modify: `crates/daemon/src/assess.rs`, `crates/daemon/src/config.rs`, `crates/daemon/src/ipc.rs`, the example config, `Makefile`

**Interfaces:**
- Consumes: Tasks 1–6; `Actor` fields `engs`, `assessments`, `external`, `imports`, `seams.devices`, `seams.now`; `FRAME_BUDGET`, `encoded_len`, `error()`.
- Produces:
  - Config `Nis2Config { enabled: bool (default true), path: PathBuf (default CONF_DIR/nis2.json) }` under `[nis2]`, `path` must be absolute (validated like `import.path`).
  - Actor fields `nis2: Nis2Store`, `nis2_damaged: Option<String>`, `nis2_cfg: Nis2Config`; loaded at start; a load error sets `nis2_damaged` to `"nis2.json is damaged ({e}); move it aside to start again"` and logs once.
  - `impl Actor` (in `assess/nis2.rs`): `async fn nis2_snapshot(&self, eng: &Engagement) -> Vec<ScannedNetwork>` (GetNetworks → networks overlapping scope with `last_scan` → GetDevices → GetDevice per device, collecting risks; cap at `max_hosts` devices per network); `async fn get_nis2(&self, id, eid) -> ServerMessage`; `async fn set_nis2_answer(&mut self, id, s: SetNis2Answer) -> ServerMessage` (validate, stamp `updated_ms = now`, save, reply with fresh `Nis2`; save failure → `internal`, store unchanged in memory); `async fn get_nis2_report(&self, id, eid) -> ServerMessage` (too big → `unavailable` with "the NIS2 report is too large to send in one message").
  - Dispatch arms in `assess.rs`; routing in `ipc.rs` next to `GetExternal`; capability `"nis2"` in the welcome list (`ipc.rs:239` area) only when assess and nis2 are enabled.
  - Makefile: `NIS2 := $(CONF_DIR)/nis2.json`, added to the uninstall/verify-removed list (line 178 loop) and a `make status` line `nis2: answers present` / `nis2: no answers yet`.

- [ ] **Step 1: Failing tests** in the existing `assess.rs` test module, using `rig()`:
  - `get_nis2_unknown_engagement_not_found`
  - `get_nis2_without_data_all_auto_not_assessed`
  - `set_answer_then_get_returns_it_and_file_is_0600`
  - `set_answer_unknown_control_invalid_request` and `override_without_reason_invalid_request`
  - `clear_answer_with_null`
  - `damaged_nis2_file_refuses_and_is_not_overwritten` (write `"{"` to the path, start rig, call set → `unavailable`, file bytes unchanged)
  - `nis2_report_contains_client_and_statement`
  - `nis2_disabled_unavailable`
  - `snapshot_reads_risks_from_in_scope_network_only` (fake devices seam with one in-scope and one out-of-scope network, each with `smb.v1` open; `j.insecure_protocols` evidence names only the in-scope cidr)
  - config test: `[nis2]` in the example config; relative path refused.
- [ ] **Step 2: Run** `cargo test -p netsecd nis2` (use the daemon crate's package name from its Cargo.toml) — FAIL.
- [ ] **Step 3: Implement** per Interfaces.
- [ ] **Step 4: Run** `cargo test --workspace` — PASS; `cargo clippy --workspace -- -D warnings` clean.
- [ ] **Step 5: Commit** `feat(daemon): NIS2 readiness store and requests`.

---

### Task 8: Swift model

**Files:**
- Modify: `app/Sources/NetsecKit/Protocol.swift`, `app/Sources/NetsecKit/NetworkStore.swift`
- Create: `app/Sources/NetsecKit/Nis2Model.swift`, `app/Tests/NetsecAppTests/Nis2ModelTests.swift`

**Interfaces:**
- Consumes: Task 6 wire format.
- Produces:
  - Codable `Nis2Snapshot`, `Nis2Measure`, `Nis2Control`, `Nis2Auto`, `Nis2Answer` mirroring Task 6; `ClientMessage.getNis2(id:engagementID:)`, `.setNis2Answer(id:engagementID:controlID:answer:)`, `.getNis2Report(id:engagementID:)`; `ServerMessage.nis2(Nis2Snapshot)`, `.nis2Report(Report)`.
  - `@MainActor @Observable public final class Nis2Model` with `supported: Bool?`, `engagementID: String?`, `snapshot: Nis2Snapshot?`, `actionError: String?`, `send` closure shaped like `ExternalModel.send`; `load(_ engagementID:)`, `save(controlID:answer:)`, `clear(controlID:)`, `apply(_:)`, `reset()`; computed `controls(in measureID:) -> [Nis2Control]`, `counts: [String: Int]`, `gaps: [Nis2Control]` (same order rule as Task 4).
  - `NetworkStore.nis2 = Nis2Model()`, `supported = client.capabilities.contains("nis2")`, reload on reconnect like `external`.
  - `Nis2Text.statusLabel(_ status: String) -> String` (Met, Partly met, Not met, Not applicable, Not assessed, Not answered).

- [ ] **Step 1: Failing tests:** decode `schema/fixtures/server_nis2.json`; encode `set_nis2_answer` matches `client_set_nis2_answer.json`; clear encodes `"answer": null`; `apply(.nis2)` sets snapshot only for the current engagement; gaps order; status labels.
- [ ] **Step 2: Run** `cd app && swift test --filter Nis2ModelTests` — FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `cd app && swift test` — PASS.
- [ ] **Step 5: Commit** `feat(app): NIS2 model`.

---

### Task 9: NIS2 page

**Files:**
- Create: `app/Sources/NetsecApp/Views/Nis2View.swift`, `app/Sources/NetsecApp/Views/Nis2AnswerForm.swift`
- Modify: `app/Sources/NetsecApp/Views/RootView.swift`

**Interfaces:**
- Consumes: `Nis2Model`, `AssessModel` engagement list, `ReportExport`/report sheet, `AssessText.reportFilename`.
- Produces: `SidebarItem.nis2` (title "NIS2", symbol `checkmark.seal`), placed after Assessment in the Protect section, hidden when `store.nis2.supported != true`.

Page: engagement picker (same engagements as Assessment); a banner "Draft catalogue: control wording has not been legally reviewed." when `draft`; a summary bar of status counts; a `List` sectioned by measure (`"(a) Risk analysis…"`), rows with title, status badge, and "Auto" / "Override" tags; an inspector with question, guidance, evidence lines with "as of" date for auto controls, and `Nis2AnswerForm` (status picker limited to the four answer statuses, note, owner, priority, optional target date, override reason shown and required for auto controls, Save and Clear buttons; errors from `actionError` shown inline). Toolbar button **Export NIS2 Report…** sends `getNis2Report` and opens the same report sheet used by the Assessment page, file name from `AssessText.reportFilename(client:date:ext:)` with a `NIS2-` prefix.

- [ ] **Step 1: Build** `make build` — Expected: success.
- [ ] **Step 2: Run the app** against an installed daemon (`make install`), pick an engagement, answer one manual control, override one auto control (Save disabled until a reason is typed), clear it, export the report and check the statement, draft marker and gap register in the preview. Check light and dark mode.
- [ ] **Step 3: Commit** `feat(app): NIS2 page`.

---

### Task 10: Docs

**Files:**
- Modify: `README.md` (status list: Phase 7 NIS2 readiness; a "NIS2 readiness" section: what it does, what it does not claim, the draft catalogue, where answers are stored, removal), `docs/PROPOSAL.md` (section 15 heading → "Phase 7 as built (date)" summary, keeping the planned text's open questions that remain: legal review, CLIENTLOG, catalogue updates; incident aid listed as not built), known limits in README (catalogue draft, English only, rules read only netsec's stored results, no incident aid).

- [ ] **Step 1: Write the docs.**
- [ ] **Step 2: Run** `make test` — PASS.
- [ ] **Step 3: Commit** `docs: NIS2 readiness in README, PROPOSAL`.
