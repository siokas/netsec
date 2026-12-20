# Importing Nmap and Nessus results Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let the user import an Nmap XML file or a `.nessus` file into an engagement, so that in-scope hosts and findings are stored, matched against the CVE database, shown with netsec's own findings and printed in the same report, marked with their source.

**Architecture:** The app parses the file with Foundation's streaming `XMLParser` and sends bounded, tool-neutral records in batches over a four-step import session. The assess actor validates, scope-checks, audits and stores them; a new module `crates/assess/src/import/` holds the stored hosts (`imports.json`), the staging area, the conversion to findings, CVE matching of Nmap services and the merge. Stored findings change from one merged record to one contribution ("part") per reporting party, from which the visible finding is derived.

**Tech Stack:** Rust (`netsec-assess`, `netsec-proto`, `netsecd`), `serde_json`, `rusqlite`; SwiftUI app (`NetsecKit`, `NetsecApp`), Foundation `XMLParser`, CryptoKit (SHA-256), Swift Testing.

**Spec:** `docs/superpowers/specs/2026-12-19-result-import-design.md`

## Global Constraints

- No new third-party package in the daemon or the app: `git diff Cargo.lock | grep '^+name'` and `git diff app/Package.swift` print nothing.
- The daemon never parses the file and never runs an external program. It only receives records.
- Nessus `plugin_output`, `description`, `see_also` and Nmap script output other than the three named single values and the structured vulnerability tables are never read, sent or stored.
- An import sends nothing on the network. No active check (`verify.*`, `nuclei.http`, `cred.exposure`) ever runs on an imported host.
- Nothing about a host outside the engagement's scope is written to `imports.json`, `assessments.json` or the audit log (the audit entry carries only a count).
- Old app with new daemon and new app with old daemon keep working: new messages behind the capability `import`, new fields optional with defaults.
- `assessments.json` written by the current build loads unchanged.
- Caps: 512 MiB file (app), 4096 hosts and 5,000 findings per staged import, 1024 ports and 2000 findings per host, 8 names, 8 CPEs, 100 CVE ids per finding; title 256 bytes, synopsis, solution and banner 1 KiB, header and page title 256.
- Test files are synthetic and hand-written. No real client scan and no copied Tenable plugin text goes into the repository.
- Commits: `feat(assess): …`, `feat(proto): …`, `feat(daemon): …`, `feat(app): …`, `docs: …`, staged by path, message ending with the line `Co-Authored-By: Claude Fable 5.2 <noreply@anthropic.com>`.
- `make lint` and `make test` are green at the end of every task.
- The company name is written BACKLOG. README and PROTOCOL.md state only what the code does.

## Before Task 8: check the two file formats

The spec's element and attribute names are from memory. Before the parsers are written:

- Nmap: if `nmap` is installed, run `nmap -oX - -sV --script banner,http-title,http-server-header 127.0.0.1` and compare element and attribute names with Task 8's table. If it is not installed, ask the user for one real Nmap XML file kept outside the repository. Do not install anything without asking.
- Nessus: ask the user for one real `.nessus` v2 export kept outside the repository, and compare `ReportHost`, `HostProperties/tag[@name]`, `ReportItem` attributes and child element names.
- Where a name differs, the real file wins: fix Task 8's table and the fixtures, and note the difference in the commit message. If no sample can be had, build from the table and say so in the README's "Not verified" list.

## Review Focus

1. **Hostile or broken files in the app's parser**: a DOCTYPE with nested entity definitions, an external entity, a single text node of 100 MB, a file cut off mid-element, a wrong root element, a host with no IPv4 address. Expected: no crash, memory does not grow with the file, a plain error, nothing sent after the error. Pinned in Task 8 (`rejectsOtherRoot`, `truncatedFileThrows`, `entityBombIsNotExpanded`, `oversizedTextIsCut`, `ipv6HostIsCounted`).
2. **Secrets**: a `.nessus` fixture whose `plugin_output` holds `password=hunter2` and an Nmap fixture with a free-form script output holding the same string. Expected: the string appears in no record. Pinned in Task 8 (`pluginOutputIsNeverRead`, `otherScriptOutputIsNeverRead`).
3. **Resolution across parties**: a device run must not resolve what Nmap or Nessus reported; a newer Nessus file resolves only on hosts it contains; raising the minimum severity deletes, never resolves; removing an import deletes its file name from every finding. Pinned in Task 1 (`device_run_does_not_resolve_an_imported_part`), Task 5 (`newer_file_resolves_only_hosts_it_contains`, `higher_minimum_deletes_lower_findings`, `remove_tool_takes_the_file_name_out`).
4. **Scope and authorisation**: an out-of-scope address never reaches a stored file; the scope shrinks between preview and commit; a closed engagement; a public address not on the engagement. Pinned in Task 3 (`out_of_scope_host_is_counted_not_kept`), Task 6 (`scope_is_checked_again_at_commit`, `import_refused_for_closed_engagement`, `nothing_stored_when_audit_fails`).
5. **Session lifecycle and compatibility**: a second `import_begin` while one is open, a batch after finish, an unknown `import_id`, the connection closing mid-import, commit while a device run holds the job slot; an old app's `get_assess_findings` (no `offset`) gets today's reply; a current `assessments.json` loads. Pinned in Task 6 (`second_session_is_busy`, `batch_after_finish_is_refused`, `closed_connection_drops_the_session`, `commit_is_busy_during_a_run`, `findings_without_paging_are_as_before`) and Task 1 (`current_assessments_json_loads`).

## Decisions where the spec is open or conflicts with the code

- **Shape of a stored finding.** `StoredFinding` keeps its flattened `finding` (the derived view, so `report.rs`, `convert.rs` and old readers keep working) and gains `parts: Vec<Part>`, one per party. After load, every finding that is not resolved has at least one part; a resolved finding has none.
- **CVE ids on a finding.** `AssessFinding.cves: Vec<String>` and `ProtoFinding.cves`, both `#[serde(default, skip_serializing_if = "Vec::is_empty")]`.
- **"No device run yet".** `Assessment.import_only: bool` (`#[serde(default, skip_serializing_if = "is_false")]`), set when an import creates the assessment, cleared by `merge`. An import never changes `started_ms` or `finished_ms` of an existing assessment.
- **Text validation.** The protocol rejects over-length text and control characters (invalid request); the app truncates and reduces to printable ASCII before sending; the daemon reduces to printable ASCII again when staging.
- **IPv6 hosts** never become records (`ip` must be IPv4), so the app counts them and reports the count in `import_finish`.
- **Paging.** `get_assess_findings` gets its own request type with optional `offset` and `limit` (1..=200); `EngagementRef` is shared and `deny_unknown_fields`, so it is not extended. The reply gains optional `total`. A page that does not fit in a frame is shortened from its end; the client advances by the number of items it received.
- **Where commit runs.** Inline in the actor, synchronously (no job thread): it refuses with `busy` when a job holds the slot, and nothing else can start while it runs. Recog patterns are released when it ends.
- **Session ownership.** `Req::Call` gains a connection id; `ipc.rs` tells the actor when a connection ends. The 10-minute idle limit is checked when the next import request arrives, not by a timer.
- **Rematch and Nessus.** `imports.json` keeps no findings. Rematch recomputes the `cve.match` parts of stored Nmap hosts and refreshes known-exploited, EPSS and (for Nmap script findings) severity on every import part from its `cves`.
- **Nmap's command line.** The spec reads the scan type from the header's `args`. The plan reads only the version and the times: `args` names targets, and parsing a scan type out of it adds nothing the report needs.
- **`remove_import` on a closed engagement** is allowed (the way out of a wrong import must not depend on the engagement's state); an unknown engagement is `not_found`.
- **Capability.** `import` is always advertised; `get_tools` gains `assess.import` with `enabled` from `[import] enabled` and the assess switch, as `assess.external` does.

## File Structure

| File | Responsibility |
|---|---|
| `crates/assess/src/run.rs` (modify) | `Part`, derive, the party-aware `merge`, `import_only` |
| `crates/assess/src/checks/mod.rs`, `checks/cve.rs` (modify) | `AssessFinding.cves`; context-free `cve_finding` |
| `crates/assess/src/gate.rs` (modify) | `import_in_scope` |
| `crates/assess/src/import/mod.rs` (create) | `Tool`, stored host types, `ImportRecord`, `ImportStore` (`imports.json`), caps |
| `crates/assess/src/import/stage.rs` (create) | `Staging`: batches in, scope filter, counts, preview |
| `crates/assess/src/import/convert.rs` (create) | imported finding → `AssessFinding`; Nmap port → CVE findings |
| `crates/assess/src/import/apply.rs` (create) | `apply_import`, `rematch`, `remove_tool` |
| `crates/assess/src/report.rs` (modify) | "Reported by other tools", "Imported results", methodology line |
| `crates/proto/src/v1/{mod,types,validate}.rs`, `fixtures.rs` (modify) | messages, validation, fixtures, schema |
| `crates/daemon/src/assess/import.rs` (create; `mod import;` in `assess.rs`) | actor handlers and the session |
| `crates/daemon/src/{assess,ipc,config,convert,main}.rs` (modify) | wiring, paging, connection id, config |
| `app/Sources/NetsecKit/ImportParser.swift` (create) | format detection, both readers, limits |
| `app/Sources/NetsecKit/ImportModel.swift` (create) | session driver, list, rematch, remove |
| `app/Sources/NetsecKit/{Protocol,AssessModel,NetworkStore}.swift` (modify) | messages, paging, capability |
| `app/Sources/NetsecApp/Views/ImportedResultsSection.swift`, `ImportSheet.swift` (create) | card and sheet |
| `app/Sources/NetsecApp/Views/AssessView.swift` (modify) | card placement, source label |

---

### Task 1: Findings stored per party

**Files:**
- Modify: `crates/assess/src/run.rs`, `crates/assess/src/checks/mod.rs`, every `AssessFinding { .. }` literal the compiler names
- Test: `crates/assess/src/run.rs` (tests module)

**Interfaces:**
- Produces, in `run.rs`:
  - `pub const PARTY_NETSEC: &str = "netsec";`
  - `pub struct Part { pub party: String, pub finding: AssessFinding }` (serde)
  - `StoredFinding.parts: Vec<Part>` (`#[serde(default, skip_serializing_if = "Vec::is_empty")]`)
  - `impl StoredFinding { pub fn set_part(&mut self, party: &str, f: AssessFinding); pub fn remove_part(&mut self, party: &str) -> Option<AssessFinding>; pub fn has_part(&self, party: &str) -> bool; pub fn only_imported(&self) -> bool; }` — `set_part` and `remove_part` re-derive `finding`; `set_part` reopens a resolved finding; `remove_part` sets `resolved` when no part is left and leaves `finding` as it was; `only_imported` is true when there are parts and none is `netsec`.
  - `pub fn derive(parts: &[Part]) -> AssessFinding` — parts in the order `netsec`, `import.nmap`, `import.nessus`; the first is the base and the rest are folded in with the existing `fold`, except that a part's own `check_id` is added to `sources` only for the `netsec` part.
  - `Assessment.import_only: bool`
  - `AssessFinding.cves: Vec<String>` in `checks/mod.rs`
- `merge` keeps its signature. Fresh findings are first folded together by key (as today), then folded into the previous `netsec` part and set with `set_part(PARTY_NETSEC, …)`. An unseen finding whose base check ran loses its `netsec` part through `remove_part`. `merge` sets `import_only = false`.
- `Assessments::load` normalises: a finding with no parts whose state is not `resolved` gets one `netsec` part equal to its `finding`.

- [ ] **Step 1: Write the failing tests**

```rust
#[test] fn current_assessments_json_loads() {
    // a literal of today's file: one open and one resolved finding, no `parts`, no `cves`
    let a = Assessments::load(&path).unwrap();
    let f = &a.get("e1").unwrap().findings;
    assert_eq!(f[0].parts.len(), 1); assert_eq!(f[0].parts[0].party, PARTY_NETSEC);
    assert_eq!(f[0].parts[0].finding, f[0].finding);
    assert!(f[1].parts.is_empty()); assert_eq!(f[1].state, "resolved");
    assert!(!a.get("e1").unwrap().import_only);
}
#[test] fn device_run_does_not_resolve_an_imported_part() {
    // stored: key K with parts [netsec, import.nmap]; run: cve.match ran on K's ip/port, found nothing
    assert_eq!(s.state, "open"); assert!(!s.has_part(PARTY_NETSEC)); assert!(s.has_part("import.nmap"));
    assert!(!s.finding.sources.contains(&"cve.match".to_string()));
}
#[test] fn last_part_removed_resolves_and_keeps_the_text() { /* title unchanged, state resolved, parts empty */ }
#[test] fn set_part_reopens_a_resolved_finding() {}
#[test] fn derive_takes_highest_severity_and_orders_evidence() {
    // netsec Medium/potential "A", import.nmap High/likely "B" -> High, likely, evidence "A\nB"
}
#[test] fn derive_adds_check_id_to_sources_only_for_netsec() {
    // single import.nessus part, check_id "import.nessus/19506", sources ["import.nessus"]
    assert_eq!(derive(&parts).sources, ["import.nessus"]);
}
#[test] fn merge_clears_import_only() {}
```

- [ ] **Step 2: Run** `cargo test -p netsec-assess run::` — Expected: FAIL (unknown `Part`, `parts`, `derive`).
- [ ] **Step 3: Implement** the items in Interfaces. The existing `resolved_when_gone`, `ran_and_gone_is_resolved` and Nuclei tests must pass unchanged.
- [ ] **Step 4: Run** `cargo test -p netsec-assess` — Expected: PASS.
- [ ] **Step 5: Commit** `feat(assess): store findings per reporting party`

---

### Task 2: Protocol

**Files:**
- Modify: `crates/proto/src/v1/mod.rs`, `types.rs`, `validate.rs`, `crates/proto/src/fixtures.rs`; regenerate `schema/v1.json` and `schema/fixtures/`
- Test: `crates/proto/tests/validation.rs`, `crates/proto/tests/schema_sync.rs` (existing)

**Interfaces:**
- Produces, in `types.rs` (all requests `deny_unknown_fields`, all with `id: Option<u64>`):

```rust
pub enum ImportTool { Nmap, Nessus }            // snake_case
pub enum ImportProto { Tcp, Udp }               // snake_case
pub struct ImportBegin { engagement_id: String, tool: ImportTool, file_name: String,
    file_sha256: String, min_severity: Severity, scanner: Option<String>,
    scan_started_ms: Option<i64>, scan_ended_ms: Option<i64> }
pub struct ImportBatch { import_id: u64, hosts: Vec<ImportHost> }
pub struct ImportFinish { import_id: u64, hosts_ipv6: u32 }
pub struct ImportRef { import_id: u64 }                        // import_commit, import_cancel
pub struct ImportToolRef { engagement_id: String, tool: ImportTool }   // remove_import
pub struct GetAssessFindings { engagement_id: String, offset: Option<u32>, limit: Option<u32> }
pub struct ImportHost { ip: String, mac: Option<String>, names: Vec<String>,
    ports: Vec<ImportPort>, findings: Vec<ImportFinding> }
pub struct ImportPort { port: u16, proto: ImportProto, service: String, product: Option<String>,
    version: Option<String>, cpes: Vec<String>, banner: Option<String>,
    http_server: Option<String>, http_title: Option<String> }
pub struct ImportFinding { port: Option<u16>, proto: Option<ImportProto>,
    #[serde(rename = "ref")] reference: String, title: String, severity: Severity,
    confidence: Confidence, cvss: Option<f32>, cves: Vec<String>,
    synopsis: Option<String>, solution: Option<String> }
pub struct ImportCounts { hosts_kept: u32, hosts_out_of_scope: u32, hosts_ipv6: u32, ports: u32,
    findings_kept: u32, findings_below_min: u32 }
pub struct ImportSession { id, import_id: u64 }
pub struct ImportPreview { id, import_id: u64, counts: ImportCounts,
    by_severity: [u32; 5],            // info..critical, kept findings
    dropped_sample: Vec<String>,      // at most 20 addresses, for the screen only
    warnings: Vec<String> }
pub struct ImportResult { id, engagement_id: String, counts: ImportCounts,
    added: u32, updated: u32, resolved: u32, removed: u32 }
pub struct ImportRecordInfo { tool: ImportTool, scanner: Option<String>, file_name: String,
    file_sha256: String, scan_started_ms: Option<i64>, imported_ms: i64,
    min_severity: Severity, counts: ImportCounts }
pub struct Imports { id, engagement_id: String, records: Vec<ImportRecordInfo>,
    nmap_hosts: u32, nessus_hosts: u32 }
```

- `ClientMessage` gains `ImportBegin`, `ImportBatch`, `ImportFinish`, `ImportCommit(ImportRef)`, `ImportCancel(ImportRef)`, `RematchImports(EngagementRef)`, `RemoveImport(ImportToolRef)`, `GetImports(EngagementRef)`; `GetAssessFindings` now carries `GetAssessFindings`. `ServerMessage` gains `ImportSession`, `ImportPreview`, `ImportResult`, `Imports`. `AssessFindings` gains `total: Option<u32>`; `ProtoFinding` gains `cves: Vec<String>` (both skipped when empty/none).
- Validation limits in `validate.rs`: `MAX_IMPORT_BATCH_HOSTS = 512`; names ≤ 8, each `valid_host`; ports ≤ 1024; findings ≤ 2000; cpes ≤ 8, each ≤ 128 printable; cves ≤ 100, each matching `CVE-` + 4 digits + `-` + 4..=7 digits; `reference` 1..=64 of `a-z 0-9 -`; `title` 1..=256; `synopsis`, `solution`, `banner` ≤ 1024; `http_server`, `http_title` ≤ 256; `service` ≤ 32; `product`, `version` ≤ 128; `file_name` 1..=128 printable; `file_sha256` exactly 64 lower-case hex; `scanner` ≤ 64; `ip` a dotted IPv4 address; `mac` `valid_mac`; `cvss` 0.0..=10.0; `limit` 1..=200. Text fields reject control characters.

- [ ] **Step 1: Write the failing tests** in `validation.rs`: `import_batch_accepts_a_full_host`, `import_host_refuses_ipv6_address`, `import_finding_refuses_bad_cve_id` (`"CVE-21-1"`), `import_finding_refuses_long_title` (257 bytes), `import_begin_refuses_bad_hash`, `import_batch_refuses_513_hosts`, `get_assess_findings_without_paging_parses` (the current fixture bytes), `get_assess_findings_refuses_limit_201`, `proto_finding_without_cves_is_unchanged` (serialise the current fixture value, compare with the fixture file).
- [ ] **Step 2: Run** `cargo test -p netsec-proto` — Expected: FAIL to compile.
- [ ] **Step 3: Implement** the types, the enum variants, `ClientMessage::id()` and `validate()` arms. Add fixtures `client_import_begin`, `client_import_batch`, `client_import_finish`, `client_import_commit`, `client_remove_import`, `client_get_imports`, `server_import_session`, `server_import_preview`, `server_import_result`, `server_imports` in `fixtures.rs`; regenerate with `cargo run -p netsec-proto --bin export-schema`.
- [ ] **Step 4: Run** `cargo test -p netsec-proto` — Expected: PASS, including `schema_sync`. The existing fixtures `client_get_findings.json` and `server_findings.json` are byte-identical (`git diff --stat schema/fixtures` lists only new files).
- [ ] **Step 5: Commit** `feat(proto): import session messages and paged assessment findings`

---

### Task 3: Import store, scope and staging

**Files:**
- Create: `crates/assess/src/import/mod.rs`, `crates/assess/src/import/stage.rs`
- Modify: `crates/assess/src/lib.rs` (`pub mod import;`), `crates/assess/src/gate.rs`
- Test: in each new file

**Interfaces:**
- Produces, in `gate.rs`: `pub fn import_in_scope(eng: &Engagement, ip: Ipv4Addr) -> bool` — true when a private range contains `ip` or `public_addresses` holds it. It does not look at the engagement's state or window.
- Produces, in `import/mod.rs`:

```rust
pub const MAX_STAGED_HOSTS: usize = 4096;
pub const MAX_STAGED_FINDINGS: usize = 5000;
pub const MAX_RECORDS: usize = 20;
pub enum Tool { Nmap, Nessus }
impl Tool { pub fn party(self) -> &'static str /* "import.nmap" | "import.nessus" */;
            pub fn label(self) -> &'static str /* "Nmap" | "Nessus" */ }
pub struct FileLabel { pub tool: Tool, pub file_name: String, pub file_sha256: String,
    pub scanner: Option<String>, pub scan_started_ms: Option<i64>, pub scan_ended_ms: Option<i64> }
pub struct ImportedPort { /* as proto ImportPort, sanitised */ }
pub struct ImportedFinding { /* as proto ImportFinding, sanitised */ }
pub struct ImportedHost { pub ip: Ipv4Addr, pub mac: String, pub names: Vec<String>,
    pub ports: Vec<ImportedPort>,
    #[serde(skip)] pub findings: Vec<ImportedFinding> }   // staged only, never stored
pub struct Counts { /* as proto ImportCounts */ }
pub struct ImportRecord { pub label: FileLabel, pub imported_ms: i64,
    pub min_severity: Severity, pub counts: Counts }
pub struct EngagementImports { pub engagement_id: String, pub records: Vec<ImportRecord>,
    pub nmap_hosts: Vec<ImportedHost>, pub nessus_hosts: Vec<ImportedHost> }
impl EngagementImports {
    pub fn hosts(&self, t: Tool) -> &[ImportedHost];
    /// Replaces the tool's entry for each host in `hosts`, keeps its other hosts,
    /// drops ports for Nessus, pushes `record` and keeps the newest MAX_RECORDS.
    pub fn absorb(&mut self, t: Tool, hosts: &[ImportedHost], record: ImportRecord);
    pub fn remove_tool(&mut self, t: Tool);
}
pub struct ImportStore { /* imports: Vec<EngagementImports> */ }
impl ImportStore { pub fn load(path: &Path) -> Result<Self, AssessError>;
    pub fn save(&self, path: &Path) -> Result<(), AssessError>;   // atomic, 0600, as ExternalStore
    pub fn get(&self, engagement_id: &str) -> Option<&EngagementImports>;
    pub fn entry(&mut self, engagement_id: &str) -> &mut EngagementImports; }
pub fn printable(s: &str, max: usize) -> String   // printable ASCII, others dropped, cut to max bytes
```

- Produces, in `import/stage.rs`:

```rust
pub struct Staging { pub engagement_id: String, pub label: FileLabel, pub min_severity: Severity, /* private */ }
pub enum StageError { TooManyHosts, TooManyFindings }
impl Staging {
    pub fn new(engagement_id: &str, label: FileLabel, min_severity: Severity) -> Self;
    /// Keeps in-scope hosts and findings at or above the minimum; a host seen twice is merged
    /// (ports and findings appended up to the per-host caps).
    pub fn push(&mut self, eng: &Engagement, hosts: Vec<netsec_proto::v1::ImportHost>) -> Result<(), StageError>;
    pub fn finish(&mut self, hosts_ipv6: u32);
    pub fn finished(&self) -> bool;
    pub fn counts(&self) -> Counts;
    pub fn by_severity(&self) -> [u32; 5];
    pub fn dropped_sample(&self) -> &[String];      // at most 20, memory only
    /// Drops hosts no longer in scope and returns what is left with the corrected counts.
    pub fn take(self, eng: &Engagement) -> (Vec<ImportedHost>, Counts);
}
```

- [ ] **Step 1: Write the failing tests**

```rust
#[test] fn import_in_scope_private_range_and_listed_public_address() {
    // scope 10.0.0.0/24, public_addresses [203.0.113.7]
    assert!(import_in_scope(&e, ip("10.0.0.9"))); assert!(import_in_scope(&e, ip("203.0.113.7")));
    assert!(!import_in_scope(&e, ip("10.0.1.9"))); assert!(!import_in_scope(&e, ip("203.0.113.8")));
}
#[test] fn out_of_scope_host_is_counted_not_kept() {
    // push 10.0.0.5 and 192.168.9.9
    assert_eq!(s.counts().hosts_kept, 1); assert_eq!(s.counts().hosts_out_of_scope, 1);
    assert_eq!(s.dropped_sample(), ["192.168.9.9"]);
    let (hosts, _) = s.take(&e); assert!(hosts.iter().all(|h| h.ip != ip("192.168.9.9")));
}
#[test] fn findings_below_the_minimum_are_counted_not_kept() { /* min Medium, one Low one High */ }
#[test] fn host_5001st_finding_fails_the_session() { /* Err(StageError::TooManyFindings) */ }
#[test] fn host_4097_fails_the_session() {}
#[test] fn dropped_sample_stops_at_20() {}
#[test] fn take_drops_hosts_that_left_the_scope() { /* scope narrowed after push */ }
#[test] fn text_is_reduced_to_printable_ascii() { /* title "a\u{1b}[31mb\u{e9}" -> "a[31mb" */ }
#[test] fn absorb_replaces_only_hosts_in_the_file() { /* hosts A,B stored; absorb [B'] -> A, B' */ }
#[test] fn absorb_keeps_no_ports_for_nessus_and_at_most_20_records() {}
#[test] fn stored_file_never_holds_findings() { /* save, read text, no "findings" key */ }
#[test] fn damaged_file_is_an_error() {}
```

- [ ] **Step 2: Run** `cargo test -p netsec-assess import::` — Expected: FAIL to compile.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `cargo test -p netsec-assess` — Expected: PASS.
- [ ] **Step 5: Commit** `feat(assess): import store, scope rule and staging`

---

### Task 4: Imported records to findings

**Files:**
- Create: `crates/assess/src/import/convert.rs`
- Modify: `crates/assess/src/checks/cve.rs`, `crates/assess/src/recog/recognise.rs` (`digits_and_dots` becomes `pub(crate)`), `crates/assess/src/report.rs` (`datetime` becomes `pub(crate)`)
- Test: `crates/assess/src/import/convert.rs`

**Interfaces:**
- Consumes: `ImportedHost`, `ImportedPort`, `ImportedFinding`, `FileLabel`, `Tool` (Task 3); `match_cves`, `recognise`, `CveStore::get`.
- Produces, in `checks/cve.rs`: `pub(crate) fn cve_finding(check_id: &str, ip: &str, mac: &str, port: &PortDetail, r: &Recognised, m: match_::CveMatch) -> AssessFinding` — today's `finding` body without the context; `finding` calls it.
- Produces, in `import/convert.rs`:

```rust
/// `cpe:/a:vendor:product:version[:…]` or `cpe:2.3:a:vendor:product:version:…`; None for an
/// `o` or `h` part, a missing version, or a version without leading digits.
pub fn app_cpe(cpe: &str) -> Option<(String, String, String)>;
/// The port as a Devices scan would have stored it: service (`http` with tunnel `ssl` is sent
/// by the app as `https`), version = "product version", banner, http.server, http.title.
pub fn port_detail(p: &ImportedPort) -> PortDetail;
/// CVE findings for one imported Nmap port. CPEs first, then `recognise(&port_detail(p))`;
/// one finding per CVE. check_id "cve.match", confidence Potential, sources ["import.nmap"]
/// (plus "recog" when Recog recognised it).
pub fn match_port(store: &CveStore, host: &ImportedHost, p: &ImportedPort, file: &FileLabel) -> Vec<AssessFinding>;
/// A Nessus item or an Nmap script result as a finding. `store` adds kev and EPSS.
pub fn imported_finding(host: &ImportedHost, f: &ImportedFinding, file: &FileLabel, store: Option<&CveStore>) -> AssessFinding;
/// Recomputes kev, epss, epss_percentile (and, for check ids starting "import.nmap/", severity)
/// from `f.cves`. Returns whether anything changed.
pub fn refresh_from_store(f: &mut AssessFinding, store: &CveStore) -> bool;
```

- Fixed text:
  - Nmap service evidence: `Nmap reported {display} {version} on port {port}/{proto} ({file_name}, scanned {date}). Matched by netsec against the local CVE store by version only; not confirmed.`
  - Nessus evidence: `Reported by Nessus plugin {ref} ({file_name}, scanned {date}); not verified by netsec. {synopsis}` then, when there are CVE ids, ` CVEs: {up to 30, comma separated}` and ` and {n} more` past 30.
  - Nmap script evidence: `Reported by the Nmap script {ref} ({file_name}, scanned {date}); not verified by netsec.` plus the same CVE tail.
  - `{date}` is `report::datetime(scan_started_ms)`, or `scan date unknown`.
  - A UDP port adds ` (UDP)` after the port number in titles of `imported_finding` and is in the evidence through `{proto}`.
  - Remediation: Nessus `solution`, or `See the scanner's own report for this plugin.` when empty; Nmap script `Confirm the finding on the device, then update the affected software or restrict access to the service.`; Nmap service the existing `cve_steps`.
- `imported_finding`: `check_id` `import.nessus/{ref}` or `import.nmap/{ref}`; `cve_id` None; `cves` the ids; `cvss` from the record; `kev` true when any id is known exploited in `store`; `epss` and `epss_percentile` of the id with the highest EPSS; Nmap script severity Medium, High when `kev`; Nessus severity as sent.

- [ ] **Step 1: Write the failing tests**

```rust
#[test] fn app_cpe_forms() {
    assert_eq!(app_cpe("cpe:/a:apache:http_server:2.4.49"), Some(("apache".into(),"http_server".into(),"2.4.49".into())));
    assert_eq!(app_cpe("cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*").unwrap().2, "8.9");
    assert_eq!(app_cpe("cpe:/o:linux:linux_kernel:5.4"), None);
    assert_eq!(app_cpe("cpe:/a:apache:http_server"), None);
}
#[test] fn cpe_port_matches_the_seeded_cve() {
    // store seeded as in checks/cve.rs tests (CVE-2021-41773, apache http_server 2.4.49, kev)
    let f = match_port(&store, &host, &port_with_cpe, &file);
    assert_eq!(f[0].cve_id.as_deref(), Some("CVE-2021-41773")); assert_eq!(f[0].check_id, "cve.match");
    assert_eq!(f[0].sources, ["import.nmap"]); assert!(f[0].kev);
    assert!(f[0].evidence.contains("scan.xml")); assert!(f[0].evidence.contains("not confirmed"));
}
#[test] fn port_without_cpe_goes_through_recognition() { /* product "Apache httpd", version "2.4.49" */ }
#[test] fn same_cve_by_cpe_and_recognition_is_one_finding() {}
#[test] fn nessus_item_becomes_one_finding_for_many_cves() {
    // 40 CVE ids
    assert_eq!(f.check_id, "import.nessus/19506"); assert_eq!(f.cve_id, None); assert_eq!(f.cves.len(), 40);
    assert!(f.evidence.contains("and 10 more")); assert!(f.evidence.contains("not verified by netsec"));
}
#[test] fn kev_and_highest_epss_come_from_the_store() {}
#[test] fn works_without_a_store() { /* kev false, epss None */ }
#[test] fn nmap_script_is_high_only_when_known_exploited() {}
#[test] fn udp_is_named() { /* title contains "(UDP)" */ }
#[test] fn refresh_raises_script_severity_after_kev_update() {}
```

- [ ] **Step 2: Run** `cargo test -p netsec-assess import::convert` — Expected: FAIL to compile.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `cargo test -p netsec-assess` — Expected: PASS.
- [ ] **Step 5: Commit** `feat(assess): imported records to findings, CVE matching of Nmap services`

---

### Task 5: Apply, rematch, remove

**Files:**
- Create: `crates/assess/src/import/apply.rs`
- Test: same file

**Interfaces:**
- Consumes: Task 1 (`StoredFinding` parts, `finding_key`), Task 3, Task 4.
- Produces:

```rust
pub struct Outcome { pub assessment: Assessment, pub added: u32, pub updated: u32,
    pub resolved: u32, pub removed: u32 }
/// Commit of a staged import. `hosts` are already scope-filtered. For each host in the file,
/// the tool's parts are replaced by what the file (and, for Nmap, matching) yields now.
pub fn apply_import(engagement_id: &str, existing: Option<&Assessment>, tool: Tool,
    hosts: &[ImportedHost], file: &FileLabel, min_severity: Severity,
    store: Option<&CveStore>, now_ms: i64) -> Outcome;
/// Recomputes the "cve.match" parts of the stored Nmap hosts and refreshes every import part
/// from its `cves`. Other parts are untouched.
pub fn rematch(existing: &Assessment, imports: &EngagementImports, store: &CveStore, now_ms: i64) -> Outcome;
/// Takes the tool's part out of every finding; a finding with no part left is deleted.
pub fn remove_tool(existing: &Assessment, tool: Tool) -> Outcome;
```

- Rules for a part of the tool on a covered host that the file does not reproduce: the part is removed. If no part is left and the removed part's severity is below `min_severity`, the finding is deleted (`removed`); otherwise it is resolved (`resolved`).
- A missing MAC is filled from an existing finding of the same address in this engagement.
- With no existing assessment, the new one has `import_only = true`, `started_ms = finished_ms = now_ms`, state `done`. With one, `started_ms`, `finished_ms`, `state` and `import_only` are kept.
- `rematch` uses the newest record of the tool as the file label of recomputed findings.

- [ ] **Step 1: Write the failing tests**

```rust
#[test] fn first_import_creates_an_import_only_assessment() {}
#[test] fn import_keeps_a_device_runs_times() { /* started_ms, finished_ms unchanged, import_only false */ }
#[test] fn nmap_cve_joins_netsecs_finding() {
    // existing netsec finding CVE-2021-41773 on 10.0.0.5:80; Nmap file reports the same service
    assert_eq!(a.findings.len(), 1); assert_eq!(a.findings[0].parts.len(), 2);
    assert!(a.findings[0].finding.sources.contains(&"import.nmap".into()));
    assert_eq!(out.updated, 1); assert_eq!(out.added, 0);
}
#[test] fn newer_file_resolves_only_hosts_it_contains() {
    // file 1: plugin 100 on .5 and .6; file 2: host .5 only, no plugin 100
    assert_eq!(state_of(".5"), "resolved"); assert_eq!(state_of(".6"), "open");
}
#[test] fn reimport_replaces_the_evidence_line() { /* evidence names file2.nessus once, not file1 */ }
#[test] fn higher_minimum_deletes_lower_findings() {
    // file 1 min Low: a Low and a High on .5; same file again, min High
    assert_eq!(a.findings.len(), 1); assert_eq!(out.removed, 1); assert_eq!(out.resolved, 0);
}
#[test] fn nessus_file_never_touches_nmap_parts() {}
#[test] fn rematch_adds_a_cve_published_since() {}
#[test] fn rematch_leaves_script_findings_but_refreshes_them() {}
#[test] fn remove_tool_takes_the_file_name_out() {
    // shared finding: stays open with the netsec part only; evidence no longer names the file
    // nessus-only finding: deleted
}
#[test] fn acknowledged_state_survives_a_reimport() {}
```

- [ ] **Step 2: Run** `cargo test -p netsec-assess import::apply` — Expected: FAIL to compile.
- [ ] **Step 3: Implement** with one private helper, `replace_parts(findings: &mut BTreeMap<String, StoredFinding>, party: &str, covered: &BTreeSet<String>, governs: impl Fn(&AssessFinding) -> bool, fresh: Vec<AssessFinding>, min: Severity, now_ms: i64) -> (u32, u32, u32, u32)`, used by `apply_import` (governs every part of the party) and `rematch` (governs parts with `check_id == "cve.match"`).
- [ ] **Step 4: Run** `cargo test -p netsec-assess` — Expected: PASS.
- [ ] **Step 5: Commit** `feat(assess): apply, rematch and remove imported results`

---

### Task 6: Daemon

**Files:**
- Create: `crates/daemon/src/assess/import.rs`
- Modify: `crates/daemon/src/assess.rs`, `ipc.rs`, `config.rs`, `convert.rs`, `main.rs`, `packaging/netsecd.toml.example`
- Test: `crates/daemon/src/assess/import.rs` (uses the `Rig` of `assess.rs` tests; make what it needs `pub(super)`)

**Interfaces:**
- Consumes: Tasks 1 to 5.
- Produces:
  - `config.rs`: `pub struct ImportConfig { pub enabled: bool, pub path: PathBuf }`, section `[import]`, defaults `true` and `/usr/local/etc/netsec/imports.json`, unknown keys refused, path must be absolute.
  - `assess.rs`: `Req::Call` gains `conn: u64`; `Req::ConnClosed { conn: u64 }`; `AssessHandle::call_from(&self, conn: u64, msg: ClientMessage) -> ServerMessage` (`call` stays and uses `conn = 0`); `AssessHandle::connection_closed(&self, conn: u64)` (non-blocking send); `AssessHandle.import_enabled: bool`.
  - `ipc.rs`: each session takes a connection id from a process-wide counter starting at 1, routes the eight new messages to `assess.call_from`, calls `connection_closed` when the session ends for any reason, advertises `import`, and lists `assess.import` in `get_tools`.
  - `convert.rs`: `assess_finding` copies `cves`; `import_counts`, `import_record` conversions.
  - `get_findings(id, &GetAssessFindings)`: without `offset` and `limit`, exactly today's reply (no `total`). With either: `total` is the full count, items are `offset..offset+limit` (limit default 200), evidence shortened as today when needed, and the page is cut from its end until it fits.
- Actor state: `imports_path`, `imports: ImportStore`, `imports_damaged: Option<String>`, `import_allowed: bool`, `imp: Option<Session>` with `struct Session { id: u64, conn: u64, staging: Staging, touched: Instant }`, `next_import_id: u64`.
- Handler rules (each replies `error` with the existing codes):

| Request | Refused when | Code |
|---|---|---|
| any import request | assessment not allowed, or `import.enabled = false` | `unavailable` |
| any that writes | `imports.json` is damaged | `unavailable`, message names the file |
| `import_begin` | unknown engagement | `not_found` |
| | engagement not active | `not_authorised` |
| | a session is open and not idle for 10 minutes | `busy` |
| `import_batch`, `import_finish`, `import_commit`, `import_cancel` | no session with that id, or it belongs to another connection | `not_found` |
| `import_batch` | after `import_finish` | `invalid_request` |
| | staging cap passed (the session is dropped) | `invalid_request`, message "the file has more than 5,000 findings (or 4096 hosts) in scope: raise the minimum severity or import a narrower file" |
| `import_commit` | before `import_finish` | `invalid_request` |
| `import_commit`, `rematch_imports`, `remove_import` | `busy()` | `busy` |
| `import_commit` | engagement no longer active | `not_authorised` |
| `rematch_imports` | CVE database missing or empty | `unavailable` |
| `rematch_imports` | engagement not active | `not_authorised` |
| `rematch_imports`, `remove_import`, `get_imports` | unknown engagement | `not_found` |

- `import_finish` warnings, in this order and with this text: `The scan was taken outside the engagement's time window.` (scan start or end outside `starts_ms..=ends_ms`), `This file was imported before.` (same hash in the records), `The CVE database is empty: Nmap hosts will be matched after you update it and press Match Again.` (tool Nmap, no CVEs).
- `import_commit` order: `Staging::take` with the current engagement; write the audit entry (`check_id` = the party, `target` = `"{file_name} ({first 16 hex of the hash})"`, `intrusive = false`, `sent` = `"nothing (imported {N} hosts and {M} findings from a file; {K} hosts outside the scope were dropped)"`); on audit failure reply `internal` and store nothing; `apply_import`; `EngagementImports::absorb`; save `imports.json`, then `assessments.json`; publish `assessment_status` (`state: "done"`, `device_done: 0`, `device_total: 0`, `finding_count` = open findings) on `assess`; reply `import_result`.
- `remove_import` writes an audit entry (`check_id` the party, `target` `"removed"`, `sent` `"nothing (removed the imported {label} results)"`), then `remove_tool` on both stores.
- Closing an engagement drops an open session for it.

- [ ] **Step 1: Write the failing tests** (async, on the `Rig`)

```rust
async fn import_round_trip_stores_and_reports() {
    // begin -> batch(10.0.0.5 in scope with one High, 192.168.9.9 out) -> finish -> commit
    // preview: hosts_kept 1, hosts_out_of_scope 1, dropped_sample ["192.168.9.9"]
    // result: added 1; get_assess_findings returns it with sources ["import.nessus"]
    // imports.json text does not contain "192.168.9.9"; assessments.json neither; audit log neither
    // audit has one entry, check_id "import.nessus", sent contains "1 hosts outside the scope"
}
async fn second_session_is_busy() {}
async fn batch_after_finish_is_refused() {}
async fn unknown_import_id_is_not_found() {}
async fn session_of_another_connection_is_not_found() { /* call_from(1, begin); call_from(2, batch) */ }
async fn closed_connection_drops_the_session() { /* connection_closed(1); call_from(2, begin) succeeds */ }
async fn idle_session_gives_way_after_ten_minutes() { /* tokio::time::pause + advance */ }
async fn commit_is_busy_during_a_run() {}
async fn scope_is_checked_again_at_commit() { /* update_engagement narrows scope between finish and commit -> hosts_kept 0 */ }
async fn import_refused_for_closed_engagement() {}
async fn import_refused_when_not_allowed() { /* allowed = Err, and import.enabled = false */ }
async fn nothing_stored_when_audit_fails() { /* audit path is a directory -> internal; no imports.json; no finding */ }
async fn damaged_imports_json_refuses_and_is_not_overwritten() {}
async fn remove_import_deletes_findings_and_hosts() {}
async fn rematch_needs_a_cve_database() {}
async fn findings_without_paging_are_as_before() { /* reply equals today's for the same store, total None */ }
async fn paged_findings_cover_everything() {
    // 450 findings with 1 KiB remediation each; page with limit 200 until offset >= total
    // collected keys == all keys, no duplicates
}
async fn closing_an_engagement_drops_its_session() {}
```

Config tests in `config.rs`: `example_config_has_import_section`, `import_path_must_be_absolute`.

- [ ] **Step 2: Run** `cargo test -p netsecd import` — Expected: FAIL to compile.
- [ ] **Step 3: Implement** in `crates/daemon/src/assess/import.rs` as `impl Actor` methods `import_begin`, `import_batch`, `import_finish`, `import_commit`, `import_cancel`, `rematch_imports`, `remove_import`, `get_imports`, plus the wiring listed above. Release Recog (`netsec_assess::recog::release()`, made `pub`) at the end of commit and rematch. Add `[import]` with comments to `packaging/netsecd.toml.example`.
- [ ] **Step 4: Run** `make lint && make test` — Expected: PASS.
- [ ] **Step 5: Commit** `feat(daemon): import sessions, paged findings, [import] config`

---

### Task 7: Report

**Files:**
- Modify: `crates/assess/src/report.rs`, `crates/daemon/src/assess.rs` (`get_report`)
- Test: `crates/assess/tests/report.rs`

**Interfaces:**
- Consumes: `StoredFinding::only_imported`, `EngagementImports`, `Assessment.import_only`.
- Produces: `render_report` gains a parameter `imports: Option<&EngagementImports>` after `ext`. `get_report` passes `self.imports.get(eid)` and, when the size error is returned, appends to its message: ` If the findings come from an imported file, import it again with a higher minimum severity.`
- Changes in the output:
  - Findings with `only_imported()` leave "Confirmed and likely findings" and "Potential" and go into a new section **"Reported by other tools"**, after those two, with the intro `These findings were reported by another scanner and imported from its result file. netsec did not verify them.`, one sub-heading per tool (`Nessus`, `Nmap`), findings by severity.
  - The executive summary's confidence counts leave them out and add the sentence `{n} open findings were reported by other tools and imported.` when `n > 0`.
  - Methodology, when `a.import_only`: `Methodology: netsec ran no device assessment for this engagement. The findings come from the imported files listed under Imported results.` Otherwise today's line.
  - Authorisation section gains a table **"Imported results"** when there are records: tool and scanner version, file name, the hash's first 16 hex digits, scan date, import date, hosts kept, hosts dropped as out of scope, minimum severity.
  - "Recommended actions" and "Affected devices" keep using all open findings.

- [ ] **Step 1: Write the failing tests**

```rust
#[test] fn imported_only_findings_get_their_own_section() {
    assert!(html.contains("Reported by other tools")); assert!(html.contains("netsec did not verify them"));
    assert!(section(&html, "Confirmed and likely findings").map_or(true, |s| !s.contains("Nessus plugin")));
}
#[test] fn finding_netsec_also_reports_stays_in_its_section() {}
#[test] fn summary_counts_imported_separately() { /* "2 open findings were reported by other tools" */ }
#[test] fn import_only_assessment_has_its_own_methodology_line() {
    assert!(html.contains("netsec ran no device assessment")); assert!(!html.contains("Checks were run against that inventory"));
}
#[test] fn imported_results_table_lists_the_file() { /* file name escaped: "<b>.nessus" appears as &lt;b&gt; */ }
#[test] fn report_without_imports_is_unchanged() { /* equals the golden string of the existing test */ }
```

- [ ] **Step 2: Run** `cargo test -p netsec-assess --test report` — Expected: FAIL to compile.
- [ ] **Step 3: Implement.** Every imported string goes through `esc`.
- [ ] **Step 4: Run** `make lint && make test` — Expected: PASS.
- [ ] **Step 5: Commit** `feat(assess): imported results in the report`

---

### Task 8: App — protocol and the two parsers

Do "Before Task 8" first.

**Files:**
- Create: `app/Sources/NetsecKit/ImportParser.swift`
- Modify: `app/Sources/NetsecKit/Protocol.swift`
- Create: `app/Tests/NetsecAppTests/ImportParserTests.swift`, fixtures under `app/Tests/NetsecAppTests/Fixtures/` (`nmap_small.xml`, `nessus_small.nessus`, `nmap_secret.xml`, `nessus_secret.nessus`, `entity_bomb.xml`, `truncated.nessus`), `app/Package.swift` only to add the test resources
- Test: `ImportParserTests.swift`, `ProtocolTests.swift`

**Interfaces:**
- Produces, in `Protocol.swift`: Swift mirrors of every Task 2 type with snake_case coding keys (`ImportHost`, `ImportPort`, `ImportFinding` with `ref`, `ImportCounts`, `ImportPreview`, `ImportResult`, `ImportRecordInfo`, `Imports`, `ImportTool`, `ImportProto`); `ClientMessage` cases `importBegin`, `importBatch`, `importFinish`, `importCommit`, `importCancel`, `rematchImports`, `removeImport`, `getImports`; `getAssessFindings(id:engagementId:offset:limit:)` with both optional and omitted when nil; `ServerMessage` cases `importSession`, `importPreview`, `importResult`, `imports`; `AssessFinding.cves` (default empty); `AssessFindings.total`.
- Produces, in `ImportParser.swift`:

```swift
public struct ImportFileInfo: Sendable, Equatable {
    public var tool: ImportTool
    public var scanner: String?          // "Nmap 7.95", "Nessus 10.8.3"
    public var scanStartedMs: Int64?
    public var scanEndedMs: Int64?
    public var hostsIPv6: UInt32
}
public enum ImportParseError: Error, Equatable {
    case unreadable, tooLarge, notXML(line: Int), unknownFormat(root: String), cancelled
}
public enum ImportParser {
    public static let maxFileBytes: UInt64 = 512 * 1024 * 1024
    public static let batchHosts = 64
    /// Streams the file. `onBatch` gets at most `batchHosts` hosts at a time and returns false to stop.
    public static func parse(url: URL, onBatch: ([ImportHost]) -> Bool) throws -> ImportFileInfo
    public static func sha256(url: URL) throws -> String      // lower-case hex, streamed
    public static func clean(_ s: String, max: Int) -> String  // printable ASCII, cut to max bytes
}
```

- What is read (after the format check):

| Nmap | Field |
|---|---|
| root `nmaprun` `@version`, `@start` (seconds) | scanner `Nmap {version}`, `scanStartedMs` |
| `runstats/finished@time` | `scanEndedMs` |
| `host` with `status@state="up"` | one host; `address@addrtype="ipv4"` → `ip`, `="mac"` → `mac` (lower-cased), `="ipv6"` only → count |
| `hostnames/hostname@name` | names, first 8 valid |
| `ports/port@protocol,@portid` with `state@state="open"` | port; other states skipped |
| `service@name,@tunnel,@product,@version` and `service/cpe` | `service` (`https` when name is `http` and tunnel is `ssl`), product, version, first 8 cpes |
| `port/script@id="banner"@output` | `banner` |
| `port/script@id="http-server-header"@output` | `http_server` |
| `port/script@id="http-title"@output` | `http_title` |
| `port/script` or `hostscript/script` holding a `table` with `elem@key="state"` | finding: `ref` = script id, `title` = `elem@key="title"`, `cves` = `table@key="ids"` elems starting `CVE:` or the table key when it has the CVE shape; state `VULNERABLE` or `VULNERABLE (Exploitable)` → `likely`, `LIKELY VULNERABLE` → `potential`, others skipped; severity `medium` |

| Nessus | Field |
|---|---|
| root `NessusClientData_v2` | `scanner` stays nil, unless the sample file checked in "Before Task 8" shows where the scanner version is; then read it as `Nessus {version}` |
| `ReportHost/HostProperties/tag@name` | `host-ip` → `ip` (IPv6 → count), `mac-address` first line → `mac`, `host-fqdn`, `netbios-name` → names, `HOST_START_TIMESTAMP`/`HOST_END_TIMESTAMP` (seconds) → earliest start, latest end |
| `ReportItem@pluginID,@pluginName,@port,@protocol,@severity` | finding; severity 0 skipped; `@port="0"` → no port; 1→low, 2→medium, 3→high, 4→critical; confidence `likely` |
| `ReportItem/cve` (repeated), `cvss3_base_score` else `cvss_base_score`, `synopsis`, `solution` | `cves`, `cvss`, `synopsis`, `solution` |
| `ReportItem` with a `compliance` child or `@pluginFamily` containing `Compliance` | skipped |

- Limits: text collected only for the elements above and stopped at the cap as characters arrive; `XMLParser.shouldResolveExternalEntities = false`; a DOCTYPE with an internal subset that declares entities aborts with `notXML`; per-host caps of the protocol applied (extra ports and findings dropped, extra CVE ids dropped).

- [ ] **Step 1: Write the fixtures and the failing tests**

```swift
@Test func nmapSmall() throws {
    // 2 hosts up (one with MAC), 1 down, 1 IPv6-only; ssh with cpe, http with tunnel ssl + title + server header, a closed port
    #expect(info.tool == .nmap); #expect(info.hostsIPv6 == 1); #expect(hosts.count == 2)
    #expect(hosts[0].ports.map(\.port) == [22, 443]); #expect(hosts[0].ports[1].service == "https")
    #expect(hosts[0].ports[0].cpes == ["cpe:/a:openbsd:openssh:8.9"]); #expect(hosts[0].ports[1].httpTitle == "Router")
}
@Test func nmapVulnScript() throws { /* state VULNERABLE, ids CVE:CVE-2017-0143 -> ref "smb-vuln-ms17-010", likely, cves ["CVE-2017-0143"] */ }
@Test func nmapNotVulnerableIsSkipped() throws {}
@Test func nessusSmall() throws {
    // 1 host: items severity 0, 2 and 4; the 4 has 3 cve elements and cvss3 9.8; one compliance item
    #expect(hosts[0].findings.count == 2); #expect(hosts[0].findings[1].severity == .critical)
    #expect(hosts[0].findings[1].cves.count == 3); #expect(hosts[0].findings[1].cvss == 9.8)
    #expect(hosts[0].findings[1].ref == "97833"); #expect(hosts[0].mac == "aa:bb:cc:dd:ee:01")
}
@Test func pluginOutputIsNeverRead() throws { /* JSON of all records does not contain "hunter2" */ }
@Test func otherScriptOutputIsNeverRead() throws {}
@Test func rejectsOtherRoot() { /* <html> -> .unknownFormat(root: "html") */ }
@Test func truncatedFileThrows() { /* .notXML; hosts completed before the cut were delivered, none after */ }
@Test func entityBombIsNotExpanded() { /* throws .notXML quickly; no host */ }
@Test func oversizedTextIsCut() { /* synopsis of 1 MiB generated in the test -> 1024 bytes */ }
@Test func ipv6HostIsCounted() {}
@Test func stopsWhenOnBatchReturnsFalse() { /* throws .cancelled after the first batch */ }
@Test func batchesOf64() { /* 150 hosts generated in the test -> 64, 64, 22 */ }
@Test func sha256OfFixture() {}
// ProtocolTests
@Test func getAssessFindingsWithoutPagingEncodesAsBefore() {}
@Test func importFindingEncodesRef() { /* key "ref" */ }
@Test func assessFindingDecodesWithoutCves() {}
```

- [ ] **Step 2: Run** `cd app && swift test --filter ImportParser` — Expected: FAIL to compile.
- [ ] **Step 3: Implement** one `XMLParserDelegate` class that picks an Nmap or Nessus state machine on the first element, reading through `XMLParser(stream:)`.
- [ ] **Step 4: Run** `cd app && swift test` — Expected: PASS.
- [ ] **Step 5: Commit** `feat(app): import protocol types and streaming Nmap and Nessus readers`

---

### Task 9: App — import model and paged findings

**Files:**
- Create: `app/Sources/NetsecKit/ImportModel.swift`, `app/Tests/NetsecAppTests/ImportModelTests.swift`
- Modify: `app/Sources/NetsecKit/AssessModel.swift`, `app/Sources/NetsecKit/NetworkStore.swift`
- Test: `ImportModelTests.swift`, `AssessModelTests.swift`

**Interfaces:**
- Consumes: Task 8.
- Produces:

```swift
@MainActor @Observable public final class ImportModel {
    public var supported: Bool?                       // capability "import"
    public enum Phase: Equatable { case idle, reading(sent: Int), preview(ImportPreview),
        committing, done(ImportResult), failed(String) }
    public private(set) var phase: Phase = .idle
    public private(set) var imports: Imports?         // for the selected engagement
    public private(set) var info: ImportFileInfo?
    public func load(_ engagementID: String)                              // get_imports
    public func start(url: URL, engagementID: String, minSeverity: Severity)
    public func commit()
    public func cancel()                              // stops parsing, sends import_cancel if a session exists
    public func rematch(_ engagementID: String)
    public func remove(_ engagementID: String, tool: ImportTool)
    public func apply(_ msg: ServerMessage)
    public func reset()
    public static func errorText(_ e: ImportParseError) -> String
}
```

- `start` computes the hash and parses on a background task; each batch is sent as `import_batch` and the next one waits for its `ok` (so the 20 requests per second limit is never reached and an error stops the read); then `import_finish` with `hostsIPv6`. A batch whose JSON is over 512 KiB is split in two before sending.
- `AssessModel.loadFindings` requests pages (`offset`, `limit: 200`) when `store.capabilities` has `import`, appending until `offset >= total`, and replaces `findings` only when the last page arrives; without the capability it sends today's request. `NetworkStore` sets `imports.supported` next to `assess.supported` and routes the four new server messages to `ImportModel.apply`.
- Error texts: `.unreadable` "The file could not be read."; `.tooLarge` "The file is larger than 512 MB."; `.notXML` "The file is not valid XML (line N)."; `.unknownFormat` "This is not an Nmap XML or a .nessus file."; `.cancelled` "".

- [ ] **Step 1: Write the failing tests** with the fake client the existing model tests use: `startSendsBeginBatchesFinishInOrder`, `nextBatchWaitsForOk`, `errorReplyStopsReadingAndFails`, `cancelSendsImportCancel`, `oversizedBatchIsSplit`, `commitMovesToDone`, `unknownFormatFailsWithText`, and in `AssessModelTests`: `findingsArePagedWhenSupported` (three pages, one final list, no flicker to empty), `findingsUnpagedForOldDaemon`.
- [ ] **Step 2: Run** `cd app && swift test --filter ImportModel` — Expected: FAIL to compile.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `cd app && swift test` — Expected: PASS.
- [ ] **Step 5: Commit** `feat(app): import session model and paged findings`

---

### Task 10: App — card and sheet

**Files:**
- Create: `app/Sources/NetsecApp/Views/ImportedResultsSection.swift`, `app/Sources/NetsecApp/Views/ImportSheet.swift`
- Modify: `app/Sources/NetsecApp/Views/AssessView.swift`
- Test: `app/Tests/NetsecAppTests/ImportModelTests.swift` (text helpers)

**Interfaces:**
- Consumes: `ImportModel` (Task 9).
- Produces: `struct ImportedResultsSection: View` (init with the engagement and the store) and `struct ImportSheet: View`; `ImportModel.sourceLabel(_ sources: [String]) -> String?` returning `"Nessus"`, `"Nmap"`, `"Nmap, Nessus"` or nil; `ImportModel.rowText(_ r: ImportRecordInfo) -> String`.
- Behaviour:
  - The card sits under External posture in the engagement's detail, hidden when `supported != true`. Title "Imported results". One row per tool that has records: `{Tool} — {n} hosts — {file name}, imported {date}`; buttons Import…, Match Again (only when there are Nmap hosts), and Remove per tool behind a confirmation ("Remove the imported {Tool} results from this engagement? Findings only {Tool} reported are deleted.").
  - Under the card, one line: `An import reads the file on this Mac and sends nothing on the network. Scanner output that can hold passwords is never imported.`
  - Import… opens `NSOpenPanel` for `.xml` and `.nessus`, then the sheet: a progress line while reading (`Reading… {n} hosts sent`), then the preview: hosts kept, hosts outside the scope (with up to 20 addresses in a disclosure), IPv6 hosts skipped, findings by severity, findings below the minimum, the warnings in yellow, a "Minimum severity" picker (Low, Medium, High, Critical; default Low; changing it cancels and starts again), Import and Cancel. Import is disabled when hosts kept is 0. After commit: `{added} added, {updated} updated, {resolved} resolved, {removed} removed` and Done.
  - Finding rows and the finding detail show the source label as a small capsule next to the severity when `sourceLabel` is not nil; the detail lists `cves` when not empty.
  - Follow the layout and components of `ExternalPostureSection.swift`.

- [ ] **Step 1: Write the failing tests**: `sourceLabelForNessus`, `sourceLabelForBoth`, `sourceLabelNilForNetsecOnly`, `rowTextNamesFileAndDate`.
- [ ] **Step 2: Run** `cd app && swift test --filter ImportModel` — Expected: FAIL.
- [ ] **Step 3: Implement** the helpers and the two views.
- [ ] **Step 4: Run** `make test && make build-native` — Expected: PASS and a built app.
- [ ] **Step 5: Check by hand** with `make demo` is not possible (replay mode refuses imports): run the daemon in the foreground on a test socket with a temporary config (`--socket`, `--no-file-log`, paths under `build/`), create an engagement for `10.0.0.0/24`, import `app/Tests/NetsecAppTests/Fixtures/nessus_small.nessus`, and confirm the preview, the findings with their label, Match Again, Remove and the report section. Write down what was and was not checked in the commit message.
- [ ] **Step 6: Commit** `feat(app): imported results card and import sheet`

---

### Task 11: Docs and packaging

**Files:**
- Modify: `README.md`, `docs/PROTOCOL.md`, `Makefile`

- [ ] **Step 1: README.** Add "### Imported results" under Assessment, after External posture: what is read from each format (the two tables of Task 8 in words), what is never read and why, the scope rule, the session and its caps, the replace rule, the resolution rule and the minimum-severity rule, Match Again, Remove, the audit entry, configuration, and "Not verified" (which format checks were made in "Before Task 8", the Tenable licence question, Nessus Essentials terms). Update: status list, repository layout row for `crates/assess`, the install table (`imports.json`), uninstall step 4, the by-hand check list, Known limitations (the four limits of the spec).
- [ ] **Step 2: PROTOCOL.md.** The capability `import`, the eight requests, the four replies, the paging fields of `get_assess_findings`, `cves` on a finding, the error table of Task 6.
- [ ] **Step 3: Makefile.** `verify-removed` checks `/usr/local/etc/netsec/imports.json` by name (uninstall already removes the directory).
- [ ] **Step 4: Run** `make lint && make test`; `grep -n "imports.json" README.md Makefile packaging/netsecd.toml.example` shows all three — Expected: PASS.
- [ ] **Step 5: Commit** `docs: imported results in README, PROTOCOL.md and Makefile`
