# Nuclei templates (safe subset) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add the opt-in Assessment check `nuclei.http`, which runs a bundled, pinned, safe subset of the Nuclei templates through the existing gate, pacing and audit log.

**Architecture:** An import-only binary converts upstream YAML to `crates/assess/nuclei/templates.json`, a format that can only express `GET` paths and word/regex/status matchers. The daemon compiles that file in, and a new `Check` requests each distinct path once per web port through the `Connector` and reports matches as findings.

**Tech Stack:** Rust (workspace crates `netsec-assess`, `netsec-scan`, `netsecd`), `serde_json`, `regex`, `serde_yaml_ng` (importer only, behind the `nuclei-import` feature), SwiftUI app.

**Spec:** `docs/superpowers/specs/2026-12-18-nuclei-templates-design.md`

## Global Constraints

- No payload, no login, no exploit; requests are `GET <fixed path>` only.
- Nothing from a reply is stored in a finding, a log line or the audit log.
- Every request is audit-logged before it is sent; if the audit write fails, nothing is sent.
- No download at build or run time. The YAML crate is never a dependency of the daemon build (`cargo tree -p netsecd` must not list it).
- `unsafe` stays denied. `make lint` and `make test` pass.
- No protocol or schema change (`schema/v1.json` untouched).
- No commits unless Apostolos asks.

## Review Focus

1. A device that answers every path with `200` and a login page: only templates whose word/regex matchers hit may match (status-only templates are refused at import; test in Task 1 and 4).
2. A reply cut at 64 KB or with a broken chunked body: matches on what was read, never panics (Task 1).
3. Non-UTF-8 reply bytes: matched lossily, no panic (Task 1).
4. The run is cancelled in the middle of 200 requests: stops before the next request (Task 3).
5. An HTTPS-only port: requested over TLS, not as plain text (Task 2 and 3).

---

### Task 1: Bundle format and matcher

**Files:**
- Create: `crates/assess/src/nuclei/mod.rs` (format, loading, release), `crates/assess/src/nuclei/matcher.rs` (reply parsing, matching)
- Modify: `crates/assess/src/lib.rs` (`pub mod nuclei;`)

**Interfaces (produces):**

```rust
// mod.rs
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Template { pub id: String, pub name: String, pub severity: Severity,
    #[serde(default, skip_serializing_if = "String::is_empty")] pub remediation: String,
    pub paths: Vec<String>, #[serde(default)] pub any: bool, pub matchers: Vec<Matcher> }
#[derive(.., Serialize, Deserialize)] #[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub enum Matcher {
    Word { #[serde(default)] part: Part, values: Vec<String>, #[serde(default)] all: bool,
           #[serde(default)] negative: bool, #[serde(default)] nocase: bool },
    Regex { #[serde(default)] part: Part, values: Vec<String>, #[serde(default)] all: bool,
            #[serde(default)] negative: bool },
    Status { values: Vec<u16>, #[serde(default)] negative: bool },
}
#[derive(Default, ..)] #[serde(rename_all = "lowercase")] pub enum Part { #[default] Body, Header, All }
pub fn parse_bundle(json_lines: &str) -> Result<Vec<Template>, String>; // one JSON object per line
pub fn safe_path(p: &str) -> bool;       // "/" or spec 6.2 path rule; used by loader and importer
pub fn build_regex(p: &str) -> Result<regex::Regex, regex::Error>; // size_limit 1 MiB
pub struct Compiled { pub templates: Vec<Template>, /* regexes per template */ }
impl Compiled { pub fn new(templates: Vec<Template>) -> Self;   // drops a template whose path is unsafe or regex fails
                pub fn matches(&self, idx: usize, reply: &Reply) -> bool; }
pub fn bundled() -> Arc<Compiled>;       // lazily built from include_str!("../../nuclei/templates.json")
pub fn release();                         // drops the lazy value, like recog::release
// matcher.rs
pub struct Reply { pub status: u16, pub header: String, pub body: String }
pub fn parse_reply(raw: &[u8]) -> Option<Reply>; // lossy UTF-8; de-chunks when Transfer-Encoding: chunked
```

- [ ] **Step 1: Failing tests** in `matcher.rs` and `mod.rs`:
  - `parse_reply`: plain reply; chunked reply (`4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n` → `Wikipedia`); chunked cut mid-chunk keeps what was read; garbage → `None`; invalid UTF-8 body does not panic.
  - `matches`: word `all` true/false; `nocase`; `negative`; regex; status; `part` header/body/all; template `any` true vs false.
  - `safe_path`: accepts `/`, `/.git/config`, `/a-b_c~d/e.php`; refuses `` (empty), `/a?b=1`, `/a%2e`, `/../x`, `/a//b`, `/a b`, a 201-character path, `a/b`.
  - `parse_bundle` refuses a line with an unknown field (for example `"method":"POST"`).
  - `Compiled::new` drops a template with path `/x?y` and one with regex `(`.
- [ ] **Step 2:** `cargo test -p netsec-assess nuclei` fails to compile.
- [ ] **Step 3:** Implement. Until Task 5, `templates.json` is an empty file committed to the tree so `include_str!` compiles.
- [ ] **Step 4:** `cargo test -p netsec-assess nuclei` passes.

### Task 2: TLS `GET` and cancel in the check context

**Files:**
- Modify: `crates/scan/src/probe/mod.rs` (add `pub async fn reprobe_exchange_tls(ip, port, request: &[u8]) -> Vec<u8>`: connect, `tls::probe(s, None, end)`, write, `read_until(MAX_READ)`; one `PROBE_DEADLINE`)
- Modify: `crates/assess/src/checks/mod.rs` (`Connector::get_tls(&self, ip, port, path) -> BoxFuture<Vec<u8>>`, same path guard as `get`, factored into one helper that builds the request; `CheckCtx.cancel: &'a CancellationToken`; `FakeConnector` records `get_tls {port} {path}` and replies `get_reply`)
- Modify: every `impl Connector` and every `CheckCtx {` construction (`run.rs:344`, `checks/cred.rs`, `checks/cve.rs`, `checks/verify.rs`, `tests/recog_epss.rs`, `crates/daemon/src/assess.rs` `PacedConnector` and its test fake)

- [ ] **Step 1: Failing test** in `crates/scan/src/probe/mod.rs` tests, next to the existing TLS test server helper: `reprobe_exchange_tls` against the local test TLS server returns the bytes the server wrote; against a closed port returns empty.
- [ ] **Step 2:** Run `cargo test -p netsec-scan reprobe_exchange_tls`; fails.
- [ ] **Step 3:** Implement all of the above. `PacedConnector::get_tls` paces exactly like `get`.
- [ ] **Step 4:** `cargo test -p netsec-scan -p netsec-assess -p netsecd` passes.

### Task 3: The `nuclei.http` check

**Files:**
- Create: `crates/assess/src/nuclei/check.rs`
- Modify: `crates/assess/src/checks/mod.rs` (`builtin_checks()` appends `NucleiHttp::bundled(200)`; new `pub fn builtin_checks_with(nuclei_max_requests: usize)`; `registry_ids` test updated)
- Modify: `crates/assess/src/run.rs` (`base_check`: a `check_id` starting with `nuclei.http/` → `"nuclei.http"`; `ReleaseRecog` also calls `nuclei::release()`)

**Interfaces (produces):**

```rust
pub const CHECK_ID: &str = "nuclei.http";
pub struct NucleiHttp { /* source: bundled or fixed Arc<Compiled>; max_requests: usize */ }
impl NucleiHttp { pub fn bundled(max_requests: usize) -> Self;
                  pub fn with(compiled: Arc<Compiled>, max_requests: usize) -> Self; }
```

Behaviour (spec 6.3, 6.4): `intrusive()` true; `sends()` = `"plain HTTP GET requests to fixed paths from the bundled Nuclei templates (no body, no credentials)"`; `applies` = `port.http.is_some()` and port not in `CONNECT_ONLY`. Paths ordered by highest severity of a template that uses them, then alphabetically; cut at `max_requests`, with one `tracing::warn!` giving the number left out. Per path: cancel check, audit entry with `sent: "GET <path>"`, then `get_tls` when `port.tls.is_some()` else `get`. Finding: `check_id` `nuclei.http/<id>`, template severity and name, evidence `Nuclei template <id> matched: GET <path> answered <status>.`, remediation from the template or `Remove this resource or restrict access to it, then run the assessment again.`, confidence `Likely`, sources `["nuclei"]`. One finding per template (first matching path).

- [ ] **Step 1: Failing tests** in `check.rs` with `FakeConnector` and `NucleiHttp::with`:
  - two templates sharing `/` cause one `get 80 /` call; both can match;
  - `max_requests` 1 with paths of severity info and high requests only the high one;
  - a port with `tls` set calls `get_tls`, not `get`;
  - audit log has one line per request and it is written before the call; with an unwritable audit path no call is made (`forbid`);
  - a pre-cancelled token makes no call;
  - evidence equals the exact sentence and contains no byte of the reply body (reply body holds `SECRET123`);
  - port 9100 with HTTP data does not apply.
  In `run.rs` tests: not opted in → skipped; `intrusive: ["nuclei"]` → finding with key `…|check|nuclei.http/<id>`; next run with a non-matching reply → that finding is `resolved`.
- [ ] **Step 2:** Run `cargo test -p netsec-assess nuclei`; fails.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** `cargo test -p netsec-assess` passes.

### Task 4: Importer and update script

**Files:**
- Create: `crates/assess/src/nuclei/import.rs` (`#[cfg(feature = "nuclei-import")]`), `crates/assess/src/bin/nuclei-import.rs`, `scripts/update-nuclei.sh`
- Modify: `crates/assess/Cargo.toml` (feature `nuclei-import = ["dep:serde_yaml_ng"]`; `[[bin]] name = "nuclei-import" required-features = ["nuclei-import"]`)

**Interfaces (produces):**

```rust
pub fn convert(yaml: &str) -> Result<Template, &'static str>; // Err = the SKIPPED reason
// bin: nuclei-import <templates-root> <out-dir>  → writes templates.json and SKIPPED, prints counts
```

Rules: exactly spec 6.2. Folders read: `http/exposures`, `http/misconfiguration`, `http/exposed-panels`. Output sorted by id; duplicate ids keep the first. Script: same shape as `scripts/update-recog.sh`; archive URL `https://codeload.github.com/projectdiscovery/nuclei-templates/tar.gz/<commit>`; unpack with `tar -xzf` into the staging directory; run `cargo run -q -p netsec-assess --features nuclei-import --bin nuclei-import`; copy `LICENSE.md` to `LICENSE`; swap `COMMIT` last.

- [ ] **Step 1: Failing tests** in `import.rs`: one accepted template (the upstream `git-config` shape) converts to the expected `Template`; one fixture per refusal: `POST` method, `raw`, `headers`, `body`, `payloads`, `redirects: true`, path with query, path with `{{Hostname}}`, 9 paths, `dsl` matcher, `part: interactsh_protocol`, bad regex, status-only matchers, tag `rce`, severity `unknown`, two protocol blocks, `flow`. Each asserts its reason string.
- [ ] **Step 2:** Run `cargo test -p netsec-assess --features nuclei-import import`; fails.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Tests pass; `cargo tree -p netsecd | grep -c yaml` prints `0`.

### Task 5: Generate the bundle

**Files:**
- Create: `crates/assess/nuclei/{COMMIT,LICENSE,templates.json,SKIPPED}` (by the script)

- [ ] **Step 1:** Find the head commit: `git ls-remote https://github.com/projectdiscovery/nuclei-templates HEAD`.
- [ ] **Step 2:** `scripts/update-nuclei.sh <commit>`.
- [ ] **Step 3:** Add test `bundle_loads` in `nuclei/mod.rs`: `parse_bundle` of the bundled file is `Ok`, is not empty, `Compiled::new` drops none, every path passes `safe_path`.
- [ ] **Step 4:** `cargo test -p netsec-assess nuclei` passes. Record the accepted and skipped counts for the README.

### Task 6: Daemon setting, app toggle, README

**Files:**
- Modify: `crates/daemon/src/config.rs` (`AssessConfig.nuclei_max_requests_per_port: usize`, default 200, validated `1..=2000`, in `Debug`), `crates/daemon/src/assess.rs` (both `builtin_checks()` calls → `builtin_checks_with(cfg.nuclei_max_requests_per_port)`)
- Modify: `app/Sources/NetsecKit/AssessModel.swift` (third `IntrusiveCheck`: id `nuclei.http`, title `Check web interfaces with Nuclei templates`, sends `Plain HTTP GET requests to fixed paths from the bundled Nuclei templates (no body, no credentials).`, `lockoutRisk: false`), `app/Tests/NetsecAppTests/AssessModelTests.swift`
- Modify: `README.md` (Assessment: "Nuclei templates" paragraph with counts, licence line, the setting, limits)

- [ ] **Step 1: Failing tests:** config test that `nuclei_max_requests_per_port = 0` and `2001` are refused and the default is 200; daemon test that `set intrusive ["nuclei.http"]` and `["nuclei"]` are accepted; Swift test that `IntrusiveCheck.known` ids are `["verify.http.unauth", "verify.banner", "nuclei.http"]`.
- [ ] **Step 2:** Run them; fail.
- [ ] **Step 3:** Implement and write the README text.
- [ ] **Step 4:** `make test` and `make lint` pass.
