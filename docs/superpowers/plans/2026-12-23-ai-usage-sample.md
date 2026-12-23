# AI Usage Sample Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Per engagement, a timed sample on a switch mirror port that counts which in-scope devices used which AI services (connections, lookups, bytes), with client approvals and a BACKLOG-branded HTML report.

**Architecture:** A new pure crate `netsec-aiusage` holds the service catalogue, the packet counter, the store and the report. `netsecd` gets one actor that opens its own promiscuous libpcap capture, feeds the counter, and serves seven new protocol-1 messages. The SwiftUI app gets an AI Usage page under Protect. The sample shares no state with the live pipeline except a read-only device-name lookup.

**Tech Stack:** Rust (workspace crates, `pcap`, `serde`, `ipnet`), `netsec-core` parsers, `netsec-assess` engagements and report CSS, SwiftUI (macOS 26, Swift 6), protocol 1 JSON.

**Spec:** `docs/superpowers/specs/2026-12-23-ai-usage-sample-design.md` (binding; read it before any task).

## Global Constraints

- Other devices' traffic never reaches the live pipeline: no flow table, rules, pf, alerts, threat intel, procmap or inventory writes. The actor may only *read* device names by MAC.
- Nothing about non-AI traffic is stored or logged beyond run totals: no non-AI names, addresses or per-device history. Log lines carry ids and counts only.
- A sample runs only for an engagement that is active, inside its dates, and has `traffic_sample` in its `intrusive` list. Only devices with an IPv4 address inside `Engagement.scope` are counted.
- No payloads, URLs or prompts. TLS inspection is not used.
- Protocol 1, additions only. Run `make schema` after protocol changes; no `-` lines in `schema/v1.json`.
- Catalogue entries come only from domains the vendor publishes; every entry has a `source` URL; an entry that can't be sourced is left out. Version `2026.1`, status `draft`.
- Exact limits: 100,000 open connections; 4,096 devices; 200 services per device; 65,536 DNS cache entries (oldest evicted); 20 samples per engagement; duration 900 s to 86,400 s; progress saved every 60 s; router rule: more than 4 in-scope IPv4 addresses on one MAC.
- Capture filter, verbatim: `udp port 53 or tcp port 53 or tcp port 443 or udp port 443`.
- Company name is written BACKLOG. Report file name: `BACKLOG-AI-Usage-<client>-<date>.html`. The report says it is a sample, not complete monitoring, and that no content was recorded.
- State file `ai-usage.json`: root, 0600, atomic write; a damaged file is refused and never overwritten.
- Commits end with `Co-Authored-By: Claude Fable 5.2 <noreply@anthropic.com>`. No `make install`, no sudo, no push.
- Before reporting a task done: `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo fmt --check`; for app tasks also `cd app && swift build && swift test`.

## Review Focus

1. The mirror carries 802.1Q VLAN-tagged frames: they are counted like untagged ones (Task 2, `vlan_tagged_frame_is_counted`).
2. The interface disappears or the capture errors mid-sample (cable pulled, Mac sleeps): the sample ends as `interrupted` with its counts saved, and a new one can start (Task 6, `capture_error_ends_sample_interrupted`).
3. The engagement is closed, or its permission removed, while a sample runs: the sample stops within one save interval (Task 6, `closing_engagement_stops_sample`).
4. The consultant's own Mac is inside the scope and its traffic is on the interface: it is not counted as a client device (Task 6, `own_mac_is_not_a_device`).
5. A ClientHello split over several TCP segments, or retransmitted: the name is still read and the connection counted once (Task 2, `split_and_retransmitted_client_hello_counts_once`).

---

## File Structure

- `crates/aiusage/` (new crate `netsec-aiusage`; deps: `netsec-core`, `netsec-assess`, `serde`, `serde_json`, `ipnet`, `thiserror`)
  - `src/lib.rs`: module list and re-exports
  - `src/ai-services.json`, `src/catalogue.rs`: catalogue data and matching
  - `src/sampler.rs`: packet counter
  - `src/store.rs`: `ai-usage.json`
  - `src/report.rs`: HTML report
- `crates/assess/src/report.rs`: `CSS` becomes `pub`
- `crates/proto/src/v1/{mod.rs,types.rs,validate.rs}`, `crates/proto/src/fixtures.rs`, `schema/`, `docs/PROTOCOL.md`
- `crates/daemon/src/aiusage.rs` (new actor), plus `main.rs`, `config.rs`, `ipc.rs`, `convert.rs`, `assess.rs` (`known_check`), example config, `Makefile`
- `app/Sources/NetsecKit/{Protocol.swift,AiUsageModel.swift,NetworkStore.swift}`, `app/Tests/.../AiUsageModelTests.swift`
- `app/Sources/NetsecApp/Views/{AiUsageView.swift,AiSampleSheet.swift,RootView.swift,EngagementEditor.swift,ReportExport.swift}`
- `README.md`, `docs/PROPOSAL.md`

---

### Task 1: Crate and AI service catalogue

**Files:**
- Create: `crates/aiusage/Cargo.toml`, `crates/aiusage/src/lib.rs`, `crates/aiusage/src/catalogue.rs`, `crates/aiusage/src/ai-services.json`
- Modify: workspace `Cargo.toml` (member and `netsec-aiusage` workspace dependency)

**Interfaces:**
- Produces:
  - `pub enum Kind { Chat, Api, Coding, Other }` (serde snake_case)
  - `pub struct Service { pub id: String, pub name: String, pub vendor: String, pub kind: Kind, pub domains: Vec<String>, pub source: String }`
  - `pub struct Catalogue { pub version: String, pub status: String, pub services: Vec<Service> }`
  - `pub fn catalogue() -> &'static Catalogue` (parsed once from the embedded JSON)
  - `impl Catalogue { pub fn match_name(&self, name: &str) -> Option<&Service>; pub fn get(&self, id: &str) -> Option<&Service> }`

`match_name` lower-cases, strips one trailing dot, and matches when the name equals a domain or ends with `.` + domain; the longest matching domain wins.

**Catalogue content:** compile entries from vendor-published pages only (help-centre firewall or allow-list articles, API documentation hosts). Aim for the widely used services: OpenAI (chat and API as separate entries), Anthropic (chat and API), Google Gemini, Microsoft Copilot, Mistral, DeepSeek, Perplexity, xAI Grok, GitHub Copilot, Cursor, Hugging Face. Put the page you read in `source`. If a vendor's domains can't be confirmed from its own pages, leave the entry out and list it in your report. Service ids are lower-case dotted, e.g. `openai.chat`, `openai.api`.

- [ ] **Step 1: Write the failing tests** in `catalogue.rs`:

```rust
#[test] fn version_and_status() { let c = catalogue(); assert_eq!(c.version, "2026.1"); assert_eq!(c.status, "draft"); }
#[test] fn ids_unique_and_every_entry_sourced() { /* ids unique; source starts with "https://"; domains non-empty, lower-case, no leading dot or wildcard */ }
#[test] fn no_domain_is_a_suffix_of_another_services_domain() { /* for every pair of different services */ }
#[test] fn match_is_by_suffix_on_label_boundary() {
    let c = Catalogue { version: "t".into(), status: "t".into(), services: vec![svc("a.api", &["api.example.ai"]), svc("a.chat", &["example.ai"])] };
    assert_eq!(c.match_name("api.example.ai").unwrap().id, "a.api");      // longest wins
    assert_eq!(c.match_name("X.Example.AI.").unwrap().id, "a.chat");      // case, trailing dot
    assert!(c.match_name("notexample.ai").is_none());                     // label boundary
    assert!(c.match_name("example.ai.evil.test").is_none());
}
```

The third test applies to the shipped file except where one vendor deliberately has a chat entry on the parent domain and an API entry on a subdomain; allow overlap only inside the same `vendor`.

- [ ] **Step 2: Run** `cargo test -p netsec-aiusage` — Expected: FAIL (crate or functions missing).
- [ ] **Step 3: Implement** the crate, the JSON and `catalogue.rs`.
- [ ] **Step 4: Run** `cargo test -p netsec-aiusage` — Expected: PASS.
- [ ] **Step 5: Commit** `feat(aiusage): AI service catalogue`.

---

### Task 2: Packet counter

**Files:**
- Create: `crates/aiusage/src/sampler.rs`
- Modify: `crates/aiusage/src/lib.rs`

**Interfaces:**
- Consumes: `Catalogue::match_name`; from `netsec-core`: `parse::packet::{parse_packet, ParsedPacket, Net, L4}`, `parse::tls::{extract_handshake, Extract, parse_client_hello}`, `parse::dns::parse_response`, `source::PacketMeta`.
- Produces:
  - `pub struct Limits { pub connections: usize, pub devices: usize, pub services_per_device: usize, pub dns_cache: usize }` with `Default` = 100_000 / 4_096 / 200 / 65_536
  - `pub struct SamplerConfig { pub scope: Vec<Ipv4Net>, pub own_macs: Vec<[u8; 6]>, pub limits: Limits }`
  - `pub struct Sampler` with `pub fn new(cfg: SamplerConfig, cat: &'static Catalogue) -> Self`, `pub fn packet(&mut self, p: &ParsedPacket<'_>)`, `pub fn rows(&self) -> Vec<Row>`, `pub fn totals(&self) -> Totals`, `pub fn by_address_only(&self) -> bool`
  - `pub struct Row { pub device: String, pub mac: Option<String>, pub ip: String, pub service_id: String, pub connections: u64, pub lookups: u64, pub bytes_up: u64, pub bytes_down: u64, pub first_ms: i64, pub last_ms: i64 }` (serde; `device` is the stable key: the MAC as `aa:bb:…`, or the IPv4 address for a router MAC)
  - `pub struct Totals { pub devices: u64, pub connections_seen: u64, pub connections_matched: u64, pub over_limit: u64, pub ipv6_unattributed: u64, pub shared_address: u64, pub capture_dropped: u64 }` (serde, `Default`; `capture_dropped` is set by the caller)
  - `pub fn strip_vlan(frame: &[u8]) -> std::borrow::Cow<'_, [u8]>` (removes one or two 802.1Q/802.1ad tags from an Ethernet frame, else borrows)

**Rules (from the spec, exact):**
- A packet counts only if it is IP with TCP or UDP. The client is the side whose IPv4 address is in scope while the other side is a public (non-private, non-loopback, non-link-local, non-multicast) address. For IPv6, the client is the side whose source MAC is already a known device; otherwise an IPv6 TCP ClientHello whose SNI matches adds 1 to `ipv6_unattributed`.
- A packet whose source MAC is in `own_macs` is ignored when it would be the client.
- DNS (port 53, from the server side): `parse_response`; each A/AAAA answer updates the address cache: per address, the matched service id (if the query or the answer's name matches the catalogue) and a `has_other_names` flag set when any non-matching name maps to that address. A response for a matching name sent to an in-scope device adds one **lookup** to that (device, service).
- Port 443 TCP: buffer up to 16 KiB of the client's first bytes per connection, ordered by sequence number and ignoring retransmits, until `extract_handshake` returns `Done` or `NotTls`. `Done` → `parse_client_hello` → SNI → `match_name`.
- A connection with no SNI result (QUIC, or the hello was missed) is named from the address cache only when the address has a service id and `has_other_names` is false; if it has a service id and `has_other_names` is true, add 1 to `shared_address` once per connection.
- A matched connection adds 1 to `connections` once, and its bytes (the `len` of `Net::Ip`) to `bytes_up` (client to server) or `bytes_down`; bytes seen before the match are credited when it matches. Unmatched connections are dropped from the table after 60 s idle; nothing of them is kept.
- Device identity: MAC seen with an in-scope IPv4. A MAC that has had more than 4 distinct in-scope IPv4 addresses active within 60 s is a router: from then on each of its IPv4 addresses is its own device (`device` = the address, `mac` = None) and `by_address_only()` is true.
- Limits: beyond `connections`, new connections add 1 to `over_limit`; beyond `devices` or `services_per_device`, the row is not created and `over_limit` grows.

- [ ] **Step 1: Write the failing tests** in `sampler.rs`, with a small builder that makes Ethernet/IPv4/IPv6/TCP/UDP frames and runs them through `parse_packet` (use `netsec_core::parse::tls` test helper `client_hello_record` if it is exported for tests; otherwise build the record in the test module):

```rust
#[test] fn sni_match_counts_connection_and_bytes()            // 1 connection, bytes_up > 0, bytes_down > 0, first_ms <= last_ms
#[test] fn dns_only_quic_connection_is_counted()             // DNS A answer for an AI name, then UDP 443 to it
#[test] fn lookup_only_device_appears_with_lookups()         // lookups == 1, connections == 0
#[test] fn out_of_scope_client_is_dropped()                  // rows empty, totals.devices == 0
#[test] fn non_ai_traffic_leaves_only_totals()               // rows empty, connections_seen == 1; Debug of sampler has no "example.org"
#[test] fn shared_address_dns_only_is_not_counted()          // shared_address == 1, rows empty
#[test] fn shared_address_with_sni_is_counted()              // SNI wins over the shared flag
#[test] fn split_and_retransmitted_client_hello_counts_once()// hello in 2 segments, first one sent twice → connections == 1
#[test] fn vlan_tagged_frame_is_counted()                    // strip_vlan then parse → same row as untagged
#[test] fn mac_that_changes_ip_stays_one_device()            // one device key, ip is the latest
#[test] fn router_mac_falls_back_to_per_address_devices()    // 5 in-scope IPs on one MAC → 5 device keys, by_address_only()
#[test] fn ipv6_from_known_mac_is_counted_unknown_goes_to_total()
#[test] fn own_mac_is_ignored()
#[test] fn limits_are_counted_not_silent()                   // Limits { connections: 2, .. } → over_limit == 1
```

- [ ] **Step 2: Run** `cargo test -p netsec-aiusage sampler` — Expected: FAIL.
- [ ] **Step 3: Implement** `sampler.rs`. Derive a `Debug` for `Sampler` that prints counts only.
- [ ] **Step 4: Run** `cargo test -p netsec-aiusage` — Expected: PASS.
- [ ] **Step 5: Commit** `feat(aiusage): per-device AI service counter`.

---

### Task 3: Store

**Files:**
- Create: `crates/aiusage/src/store.rs`
- Modify: `crates/aiusage/src/lib.rs`

**Interfaces:**
- Consumes: `Row`, `Totals`.
- Produces:
  - `pub enum SampleState { Running, Done, Stopped, Interrupted }` (serde snake_case)
  - `pub struct SampleRecord { pub id: String, pub interface: String, pub started_ms: i64, pub ended_ms: Option<i64>, pub planned_end_ms: i64, pub state: SampleState, pub catalogue_version: String, pub by_address_only: bool, pub totals: Totals, pub rows: Vec<Row>, pub names: BTreeMap<String, String> }` (`names`: device key → inventory name, filled at save time)
  - `pub const MAX_SAMPLES: usize = 20;`
  - `pub struct AiUsageStore` with `pub fn load(path: &Path) -> Result<Self, StoreError>` (missing file = empty), `pub fn samples(&self, eng: &str) -> &[SampleRecord]`, `pub fn approved(&self, eng: &str) -> &BTreeMap<String, bool>`, `pub fn upsert_sample(&mut self, eng: &str, rec: SampleRecord) -> Result<(), StoreError>` (refuses a 21st sample with `StoreError::Full`), `pub fn delete_sample(&mut self, eng: &str, id: &str) -> bool`, `pub fn set_approved(&mut self, eng: &str, service_id: &str, approved: Option<bool>)`, `pub fn mark_interrupted(&mut self, now_ms: i64) -> usize` (every `Running` sample → `Interrupted`), `pub fn save(&self, path: &Path) -> Result<(), StoreError>` (atomic, 0600)
  - `pub enum StoreError { Io(..), Parse(String), Full }`

- [ ] **Step 1: Write the failing tests:**

```rust
#[test] fn round_trip_keeps_samples_and_approvals()
#[test] fn missing_file_is_empty()
#[test] fn damaged_file_is_an_error_and_left_untouched()   // bytes on disk unchanged after load fails
#[test] fn twenty_first_sample_is_refused()                // Err(StoreError::Full), len stays 20
#[test] fn upsert_replaces_same_id()
#[test] fn mark_interrupted_ends_running_samples()         // state Interrupted, ended_ms == Some(now)
#[test] fn saved_file_is_mode_0600()
#[test] fn set_approved_none_removes_the_entry()
```

- [ ] **Step 2: Run** `cargo test -p netsec-aiusage store` — Expected: FAIL.
- [ ] **Step 3: Implement**, following `crates/assess/src/nis2/answers.rs` (`Nis2Store`) for the atomic write.
- [ ] **Step 4: Run** `cargo test -p netsec-aiusage` — Expected: PASS.
- [ ] **Step 5: Commit** `feat(aiusage): sample and approval store`.

---

### Task 4: Report

**Files:**
- Create: `crates/aiusage/src/report.rs`
- Modify: `crates/aiusage/src/lib.rs`, `crates/assess/src/report.rs` (`pub(crate) const CSS` → `pub const CSS`), `crates/assess/src/lib.rs` if a re-export is needed

**Interfaces:**
- Consumes: `SampleRecord`, `Catalogue`, `netsec_assess::engagement::Engagement`, `netsec_assess::report::CSS`.
- Produces: `pub fn render_ai_usage_report(eng: &Engagement, sample: &SampleRecord, approved: &BTreeMap<String, bool>, cat: &Catalogue, show_device_names: bool, tool_version: &str, now_ms: i64) -> String`

**Content, in order** (match the NIS2 report's structure in `crates/assess/src/nis2/report.rs`, `lang="en"`, everything escaped):
1. Header: "AI usage sample", client, BACKLOG.
2. Fixed statement, verbatim: "This report is a sample of network traffic on the mirrored ports during the period shown. It is not complete monitoring. No content of any connection was recorded. Counts are a lower bound: encrypted DNS, VPNs and similar tools hide some use."
3. Authorisation line: `authorised_by`, the note if present, the engagement scope.
4. Period (start, end, state; "ended early" for `stopped`/`interrupted`), interface, catalogue version with "(draft)", and "devices are identified by address only on this sample" when `by_address_only`.
5. Totals table: all `Totals` fields with plain labels.
6. Summary by service: name, vendor, kind, devices, connections, lookups, uploaded, downloaded, approval (`Approved` / `Not approved` / `Not set`). Order: Not approved, Not set, Approved; then by uploaded bytes, descending.
7. Per device: one table per device, ordered by total uploaded bytes descending. Device label: `Device N` (N by that order) unless `show_device_names`, then the name from `sample.names`, else the IP.
8. Limits section: the four limits from the spec's "Limits" section, one line each.
9. Footer with tool version and generation date.

Caps: 200 device tables, 50 rows per table, then "N more; see the app". Byte counts are shown as B, KB, MB or GB with one decimal.

- [ ] **Step 1: Write the failing tests:**

```rust
#[test] fn statement_and_draft_marker_present()
#[test] fn devices_are_pseudonymised_by_default()       // no IP, MAC or inventory name anywhere in the HTML; "Device 1" present
#[test] fn show_device_names_uses_name_then_ip()
#[test] fn not_approved_services_come_first()
#[test] fn everything_is_escaped()                       // client, authorised_by, note, interface, device name with <script>
#[test] fn caps_keep_the_report_bounded()                // 4,096 devices × 200 rows → len < 1 MiB − 16 KiB, "more; see the app" present
#[test] fn early_end_and_address_only_are_stated()
```

- [ ] **Step 2: Run** `cargo test -p netsec-aiusage report` — Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `cargo test --workspace` — Expected: PASS (the `CSS` visibility change breaks nothing).
- [ ] **Step 5: Commit** `feat(aiusage): AI usage report`.

---

### Task 5: Protocol messages

**Files:**
- Modify: `crates/proto/src/v1/mod.rs`, `types.rs`, `validate.rs`, `crates/proto/src/fixtures.rs`, `docs/PROTOCOL.md`; regenerate `schema/v1.json` and `schema/fixtures/*` with `make schema`

**Interfaces:**
- Produces (client → server; ids and `engagement_id` use the existing helpers):
  - `GetAiUsage { engagement_id }`
  - `ListCaptureInterfaces`
  - `StartAiSample { engagement_id, interface: String, duration_s: u32 }` (interface 1–32 chars of `[A-Za-z0-9_.-]`; duration 900..=86_400)
  - `StopAiSample`
  - `DeleteAiSample { engagement_id, sample_id }`
  - `SetAiApproved { engagement_id, service_id, approved: Option<bool> }` (`service_id` 1–64 chars of `[a-z0-9._-]`)
  - `GetAiUsageReport { engagement_id, sample_id, show_device_names: bool }` (`#[serde(default)]`)
- Produces (server → client):
  - `AiUsage(AiUsageView)` where `AiUsageView { engagement_id, catalogue_version, catalogue_status, services: Vec<AiService>, approved: BTreeMap<String, bool>, samples: Vec<AiSample>, running: Option<AiRunning>, #[serde(default)] unavailable: Option<String> }`
  - `AiService { id, name, vendor, kind: String }`
  - `AiSample { id, interface, started_ms, ended_ms: Option<i64>, planned_end_ms, state: String, by_address_only: bool, totals: AiTotals, rows: Vec<AiRow> }`
  - `AiRow { device, name: Option<String>, ip, service_id, connections, lookups, bytes_up, bytes_down, first_ms, last_ms }`
  - `AiTotals` mirrors `Totals`; `AiRunning { sample_id, engagement_id, interface, started_ms, planned_end_ms, totals: AiTotals }`
  - `CaptureInterfaces { interfaces: Vec<CaptureInterface> }`, `CaptureInterface { name, description: Option<String>, wired: bool, has_address: bool }`
  - `AiUsageReport(Report)` reusing the existing `Report` type
- `sample_id` validation: 1–64 chars of `[A-Za-z0-9-]`.

- [ ] **Step 1: Write the failing tests** in `validate.rs` and `fixtures.rs`:

```rust
#[test] fn start_ai_sample_duration_bounds()      // 899 and 86_401 refused; 900 and 86_400 pass
#[test] fn start_ai_sample_interface_charset()    // "en7" ok; "en 7", "", 33 chars, "../x" refused
#[test] fn set_ai_approved_service_id_charset()
#[test] fn ai_usage_report_show_names_defaults_false()   // JSON without the field decodes
```
Add one golden fixture per new message (client: 7; server: `server_ai_usage`, `server_capture_interfaces`, `server_ai_usage_report`), with a running sample and one finished sample in `server_ai_usage`.

- [ ] **Step 2: Run** `cargo test -p netsec-proto` — Expected: FAIL.
- [ ] **Step 3: Implement**; complete every `ClientMessage::id()` style match; `make schema`.
- [ ] **Step 4: Run** `cargo test --workspace` and `git diff --stat schema/v1.json` — Expected: PASS; the schema diff has additions only (`git diff schema/v1.json | grep '^-[^-]'` prints nothing).
- [ ] **Step 5:** Add an "AI usage (still protocol 1)" section to `docs/PROTOCOL.md`: messages, validation, refusal reasons, the `ai_usage` capability.
- [ ] **Step 6: Commit** `feat(proto): AI usage sample messages`.

The Swift test "Every server fixture decodes" will fail until Task 7 adds the Swift types. That is expected; say so in the report.

---

### Task 6: Daemon actor

**Files:**
- Create: `crates/daemon/src/aiusage.rs`
- Modify: `crates/daemon/src/main.rs`, `config.rs`, `ipc.rs`, `convert.rs`, `assess.rs`, `crates/daemon/Cargo.toml`, the example `netsecd.toml`, `Makefile`

**Interfaces:**
- Consumes: Tasks 1–5; `netsec_assess::engagement::{Engagement, Engagements}`; the assess actor's existing way to read an engagement and check it is active and in its window (the same check `start_assessment` uses); the inventory's read-only lookup of a device name by MAC.
- Produces:
  - `pub const TRAFFIC_SAMPLE: &str = "traffic_sample";` accepted by `known_check` in `assess.rs` so an engagement may list it in `intrusive`
  - `[ai_usage]` config: `enabled: bool` (default true), `path` (default next to `nis2.json`, file name `ai-usage.json`), `max_duration_s: u32` (default 86_400, valid 900..=86_400)
  - Capability `ai_usage`, advertised when enabled, assess is allowed, and not in replay mode
  - A seam `trait PacketFeed { fn next(&mut self) -> FeedItem }` with `enum FeedItem { Packet { ts_ms: i64, frame: Vec<u8> }, Idle, Dropped(u64), Error(String), End }`; implementations: live (`pcap::Capture` opened with `.promisc(true)`, `.immediate_mode(true)`, snaplen 65_535, the verbatim filter, a 250 ms read timeout) and offline (`pcap::Capture::from_file`, used by tests)

**Behaviour:**
- `StartAiSample` is refused, with these reasons in the error text: feature off or replay (`unavailable`); engagement unknown, closed or outside its window (`not authorised`); `traffic_sample` not in `intrusive`; a sample already running; interface not in the list; duration over `max_duration_s`; store damaged; engagement already has 20 samples. Planned end = min(now + duration, engagement `ends_ms`).
- One OS thread reads the feed and passes frames over a bounded channel (capacity 8,192; a full channel adds to `capture_dropped`) to a counting thread that runs `strip_vlan` → `parse_packet` → `Sampler::packet`. Only Ethernet link type is accepted; any other link type refuses the start with "this interface is not Ethernet".
- `own_macs`: the MAC addresses of this Mac's interfaces at start.
- Every 60 s, and at the end: resolve device names by MAC from the inventory, write the `SampleRecord` (state `Running` until the end) and save. Before each save, re-check the engagement (still active, permission still present); if not, end the sample as `Stopped`.
- End states: planned end → `Done`; `StopAiSample` or engagement check → `Stopped`; feed `Error`, daemon shutdown or a restart that finds a `Running` record → `Interrupted`.
- `GetAiUsage` returns stored samples (newest first), approvals, the catalogue, and `running` with live totals. A damaged store returns `unavailable: Some("the AI usage file is damaged …")` and no samples; starts and saves are refused; the file is not overwritten.
- `GetAiUsageReport` renders with `render_ai_usage_report`; over `FRAME_BUDGET` → `unavailable`.
- `ListCaptureInterfaces`: `pcap::Device::list()`, without loopback, `pktap`, `utun*`, `awdl*`, `llw*`, `bridge*`, `ap*`; wired first.
- Log only: sample id, engagement id, interface, state changes and totals.

- [ ] **Step 1: Write the failing tests** in `aiusage.rs` (fake clock, temp dir, an in-memory `PacketFeed`, a stub engagement source):

```rust
#[tokio::test] async fn start_needs_the_traffic_sample_permission()
#[tokio::test] async fn start_refused_for_closed_or_expired_engagement()
#[tokio::test] async fn second_start_is_refused_while_one_runs()
#[tokio::test] async fn sample_counts_packets_from_the_feed_and_saves_done()     // rows in GetAiUsage and in the file
#[tokio::test] async fn planned_end_is_capped_at_the_engagement_end()
#[tokio::test] async fn stop_saves_partial_counts_as_stopped()
#[tokio::test] async fn capture_error_ends_sample_interrupted()                  // then a new start succeeds
#[tokio::test] async fn closing_engagement_stops_sample()                        // within one save interval of the fake clock
#[tokio::test] async fn running_record_found_at_start_becomes_interrupted()
#[tokio::test] async fn own_mac_is_not_a_device()
#[tokio::test] async fn damaged_store_is_unavailable_and_not_overwritten()
#[tokio::test] async fn approvals_round_trip_and_unknown_service_is_refused()
#[tokio::test] async fn twenty_first_sample_is_refused_before_capture_starts()
#[tokio::test] async fn report_hides_device_names_unless_asked()
#[tokio::test] async fn live_pipeline_is_untouched_by_a_sample()                 // the actor holds no handle to hub, rules, enforce or alerts: assert by construction (its constructor takes only config, engagement reader, name reader, feed factory, clock)
#[test] fn offline_feed_reads_a_pcap_fixture()                                   // a small generated .pcap in the test's temp dir
#[test] fn traffic_sample_is_a_known_check()
```

- [ ] **Step 2: Run** `cargo test -p netsecd aiusage` — Expected: FAIL.
- [ ] **Step 3: Implement** the actor, the feeds, config, capability, dispatch in `ipc.rs`, conversions in `convert.rs` (pin the `SampleState` and `Kind` ↔ string mapping with a test).
- [ ] **Step 4:** Makefile: add `ai-usage.json` wherever `nis2.json` appears in `verify-removed` and `status`. Example config: add the `[ai_usage]` section with comments.
- [ ] **Step 5: Run** the full Rust checks from Global Constraints — Expected: PASS.
- [ ] **Step 6: Commit** `feat(daemon): AI usage sample actor`.

---

### Task 7: App model

**Files:**
- Create: `app/Sources/NetsecKit/AiUsageModel.swift`, `app/Tests/NetsecKitTests/AiUsageModelTests.swift`
- Modify: `app/Sources/NetsecKit/Protocol.swift`, `NetworkStore.swift`

**Interfaces:**
- Consumes: Task 5 wire format and fixtures in `schema/fixtures`.
- Produces: Codable types mirroring Task 5 (`AiUsageView`, `AiSample`, `AiRow`, `AiTotals`, `AiRunning`, `AiService`, `CaptureInterface`), and
  - `@MainActor @Observable final class AiUsageModel` with `view: AiUsageView?`, `interfaces: [CaptureInterface]`, `actionError: String?`, `isBusy: Bool`, `load(engagement:)`, `loadInterfaces()`, `start(engagement:interface:durationS:)`, `stop()`, `delete(engagement:sampleId:)`, `setApproved(engagement:serviceId:approved:)`, `report(engagement:sampleId:showDeviceNames:) async -> Result<Report, String>`, `clearError()`, `reset()`
  - Pure helpers, tested: `static func byDevice(_ sample: AiSample) -> [AiDeviceGroup]` (ordered by uploaded bytes, descending), `static func byService(_ sample: AiSample, services: [AiService], approved: [String: Bool]) -> [AiServiceGroup]` (Not approved, Not set, Approved; then uploaded bytes), `static func bytes(_ n: UInt64) -> String` (B/KB/MB/GB, one decimal, same as the report)
- While `view.running != nil`, the model reloads every 5 s; it stops reloading when the page disappears.

Follow `Nis2Model.swift` for request ids, stale-reply dropping, unmatched-error handling and reconnect reset.

- [ ] **Step 1: Write the failing tests:** every new fixture decodes; `byService` order; `byDevice` order; `bytes` formatting (0 → "0 B", 1536 → "1.5 KB"); a stale reply for another engagement is dropped; an unmatched error ends a pending start with a message; reconnect clears `isBusy`.
- [ ] **Step 2: Run** `cd app && swift test` — Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `cd app && swift build && swift test` — Expected: PASS, including "Every server fixture decodes".
- [ ] **Step 5: Commit** `feat(app): AI usage model`.

---

### Task 8: App page

**Files:**
- Create: `app/Sources/NetsecApp/Views/AiUsageView.swift`, `AiSampleSheet.swift`
- Modify: `RootView.swift` (sidebar item `.aiUsage`, title "AI Usage", symbol `sparkles`, under Protect after NIS2), `EngagementEditor.swift` (a toggle for `traffic_sample` with the text "Watch mirrored network traffic to count AI service use per device. No content is recorded."), `ReportExport.swift` (kind "AI-Usage" → `BACKLOG-AI-Usage-<client>-<date>.html`)

**Interfaces:**
- Consumes: `AiUsageModel` (Task 7); the engagement picker, `ReportSheet(kind:)` and export alert patterns from `Nis2View.swift`.

**Page:**
- Engagement picker, as on the NIS2 page. A draft banner: "The AI service list is a draft (version …)".
- When the capability is missing or `unavailable` is set: the reason, nothing else.
- Running sample: interface, elapsed and remaining time, devices, matched connections, drops; a Stop button with a confirmation.
- Not running: **Start Sample…** opens `AiSampleSheet`: interface picker (wired first; a note when the interface has no address: "normal for a mirror port"), duration picker (15 min, 1 h, 4 h, 8 h, 24 h), the engagement's scope, the permission text. If the engagement lacks the permission, the sheet says so and Start is disabled.
- Samples list (date, interface, state, devices, matched connections). The selected sample shows a segmented control **By device / By service**, a table for each, and totals. Rows show connections, lookups, uploaded, downloaded and approval. "Identified by address only" note when set.
- Inspector for a selected service: vendor, kind, and an approval control (Approved / Not approved / Not set).
- **Export AI Usage Report…** with a "Show device names" checkbox, off by default; errors in an alert, as in NIS2.
- Delete sample, with a confirmation.

- [ ] **Step 1:** Add unit tests for any pure helper you add to the Kit (for example the duration list or remaining-time text). Views have no automated tests in this project.
- [ ] **Step 2: Implement** the views.
- [ ] **Step 3: Run** `cd app && swift build && swift test` — Expected: PASS.
- [ ] **Step 4: Commit** `feat(app): AI Usage page`.
- [ ] **Step 5:** In the report, list a manual checklist for the user: start a sample on a real mirror port, see devices appear, stop, export with and without names, remove the permission mid-sample.

---

### Task 9: Documentation

**Files:**
- Modify: `README.md`, `docs/PROPOSAL.md`

- [ ] **Step 1:** README: a new "AI usage sample" section after "NIS2 readiness" (what it does, how to set up a mirror port in one paragraph, the permission, what is counted and how devices are identified, approvals, the report, storage and configuration, the limits from the spec); the install table row for `ai-usage.json`; removal and verify lists; one line in Known limitations. State every number from the code, not from memory: read `sampler.rs`, `store.rs`, `aiusage.rs` and the catalogue.
- [ ] **Step 2:** PROPOSAL: a new section "Phase 8 as built (2026-12-23): AI usage sample", with a "Not built" list (content inspection, live monitoring of other devices, Windows agents, log import, NIS2 linking, multi-day samples) and open questions (catalogue review and upkeep, client consent wording, pairing with Microsoft 365 tools in the BACKLOG service).
- [ ] **Step 3:** Check every anchor and link resolves; the text never says monitoring is complete and never implies content is recorded.
- [ ] **Step 4: Commit** `docs: AI usage sample`.
