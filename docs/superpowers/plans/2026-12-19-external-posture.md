# External posture checks Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a separate, engagement-gated "external posture" run that checks a customer's domains (SPF, DMARC, DKIM, certificate transparency) and public addresses (Shodan InternetDB, off by default) through third-party lookups only, and shows the results in the app and the report.

**Architecture:** A new module `crates/assess/src/external/` holds a small DNS client, a strict HTTPS client, the three sources, the merge/resolve logic and the stored record `external.json`; it reuses the engagement, the audit log and the report. The assess actor in `crates/daemon` runs it on its existing job slot (shared with device runs and CVE updates), behind the new capability `external` and topic `external`. The app gets an "External posture" card and external scope fields on the engagement.

**Tech Stack:** Rust (`netsec-assess`, `netsec-proto`, `netsec-dns`, `netsecd`), `hickory-proto` 0.26 (already in the workspace), `reqwest` 0.12 (already in `netsec-assess`), `serde_json`, `rusqlite`; SwiftUI app (`NetsecKit`, `NetsecApp`), Swift Testing.

**Spec:** `docs/superpowers/specs/2026-12-19-external-posture-design.md`

## Global Constraints

- No new third-party package: only `hickory-proto.workspace = true` is added to `crates/assess/Cargo.toml`; `git diff Cargo.lock | grep '^+name'` prints nothing.
- The daemon runs as root: every DNS answer and HTTP body is hostile input. Caps as specified (DNS answer 64 KiB, crt.sh body 16 MiB, InternetDB body 64 KiB, 500 hostnames per domain, SPF depth 10 and 30 lookups), no `unwrap`/`expect`/indexing on network data, no unbounded recursion.
- Old app with new daemon and new app with old daemon keep working: new fields optional with defaults, new messages behind the capability `external`, pushes only on the topic `external`.
- `engagements.json` written by the current build loads unchanged (`#[serde(default)]` on the new fields).
- No test contacts the network: canned DNS transports, canned resolvers and canned fetchers only.
- Commits: `feat(assess): …`, `feat(proto): …`, `feat(daemon): …`, `feat(app): …`, `docs: …`, staged by path, message ending with the line `Co-Authored-By: Claude Fable 5.2 <noreply@anthropic.com>`.
- `make lint` and `make test` are green at the end of every task.
- The company name is written BACKLOG.
- README and PROTOCOL.md state only what the code does; unverified service behaviour is called unverified.

## Review Focus

1. **Hostile DNS replies** (wrong id, wrong question, truncated UDP, TCP answer over 64 KiB, garbage bytes) and **hostile SPF chains** (include loops, depth over 10, more than 30 lookups): no panic, no hang, bounded queries. Pinned in Task 2 (`reply_with_wrong_id_*`, `tcp_answer_over_64_kib_is_refused`, `include_loop_is_detected`, `depth_and_budget_cap_recursion`).
2. **HTTPS edges**: redirect to another host or to plain http is refused; a body over the cap fails InternetDB but is parsed up to the last whole entry for crt.sh; error text never carries a URL. Pinned in Task 3 (`redirect_*`, `push_capped_cuts_at_max`, `cut_answer_keeps_whole_entries`).
3. **Resolution rules**: a failed, skipped or cancelled step, or a crt.sh answer cut at a cap, resolves nothing; only `(check, entry)` pairs that finished ok resolve. Pinned in Task 4 (`failed_step_keeps_and_resolves_nothing`, `cancelled_run_resolves_nothing`, `cut_crtsh_answer_does_not_resolve_hostname_findings`).
4. **Authorisation**: nothing is sent for a target off the engagement, outside its window, for a closed engagement, with assessment or `external.enabled` off, or in replay; non-public addresses and reserved suffixes are refused at entry. Pinned in Task 1 (`parse_*_refuses_*`), Task 4 (`external_gate_*`, `closed_engagement_sends_nothing`) and Task 5 (`external_refused_when_not_allowed`).
5. **Compatibility**: a current `engagements.json` loads; `create_engagement` without the new fields serialises byte-identically; `external_posture` is never pushed on `assess`; the app sends `domains`/`public_addresses` only to a daemon with `external`. Pinned in Task 1 (`current_engagements_json_loads`, fixture `client_create_engagement` unchanged), Task 5 (`external_pushes_only_on_external_topic`) and Task 7 (`draftOmitsEmptyExternalLists`).

## Decisions where the spec is open or conflicts with the code

- **Default path of `external.json`.** The spec's prose says "next to `assessments.json`" but its config block says `/usr/local/var/netsec/external.json`; `assessments.json` is in `/usr/local/etc/netsec/`. The default is `/usr/local/etc/netsec/external.json` (next to it, inside `CONF_DIR`, removed by `make uninstall` either way).
- **Single job slot.** The actor's slot is `run` (device run) plus `upd` (CVE update). External runs join it: any of the three refuses the others with `busy`. So a CVE update also blocks an external run (it reads the KEV list from the same database).
- **Resolver addresses.** `crates/dns/src/sysdns` has no one-shot reader today; Task 5 adds `sysdns::read_upstreams()` (a fresh read-only store session plus the existing `select_upstreams`, which already drops netsec's own service and loopback, so with the forwarder on it yields the real upstreams). The daemon calls it on the job thread at run start, unless `external.resolvers` is set.
- **Proto validation of empty `scope`.** `validate.rs` requires 1..=64 networks. It becomes 0..=64 with the rule "at least one of scope, domains, public_addresses" on `create_engagement`; on `update_engagement` the daemon checks the resulting engagement.
- **`deny_unknown_fields` on `create_engagement`/`update_engagement`.** An old daemon rejects the new fields, so the new fields are `skip_serializing_if` empty/none and the app sends them only when the daemon has `external`.
- **Report without a device assessment.** `get_report` needed a device assessment. `render_report` takes `Option<&Assessment>`; the report is refused (`not_found`) only when neither a device assessment nor an external record exists.
- **Audit entry timing.** The query count is known only after a check, so the entry is written after each check per target; if the write fails, the run stops (`state = "failed"`, later steps skipped "the audit log could not be written").
- **Findings carry `entry` and `condition`.** `entry` is the engagement domain or address a finding belongs to (a hostname finding's entry is its domain), used for the resolution rule; `condition` builds the key `<target>|<check_id>|<condition>`.
- **DKIM key size without a base64 crate.** Size is estimated from the decoded length (counted, not decoded): fewer than 140 bytes is "shorter than 1024 bits", 140 to 200 bytes is "1024 bits".
- **MX lookup** is one query attributed to `ext.spf`'s audit count; its failure only makes the MX evidence "unknown".
- **Retry.** The one UDP retry goes to the next resolver when there is one; a reply with the wrong id or question counts as a failed attempt.
- **DMARC with no valid `p=`** is reported under the `p_none` condition ("has no valid p= policy").
- **Selector list (20):** `default selector1 selector2 google k1 k2 k3 s1 s2 mail dkim smtp email key1 key2 mandrill zoho protonmail fm1 sig1`.

---

### Task 1: Engagement scope: domains and public addresses end to end

**Files:**
- Modify: `crates/assess/src/engagement.rs` (fields, validators, `set_external_scope`, `scope_text`)
- Modify: `crates/assess/src/gate.rs`, `crates/assess/tests/report.rs`, `crates/assess/tests/recog_epss.rs` (add `domains: vec![], public_addresses: vec![]` to every `Engagement {` literal)
- Modify: `crates/proto/src/v1/types.rs`, `crates/proto/src/v1/validate.rs`, `crates/proto/src/fixtures.rs`
- Modify: `crates/daemon/src/assess.rs` (`parse_scope`, `create_engagement`, `update_engagement`, `start_assessment`, test literals), `crates/daemon/src/convert.rs` (`engagement`)
- Regenerate: `schema/v1.json`, `schema/fixtures/` (`make schema`)
- Test: `crates/assess/src/engagement.rs` tests, `crates/proto/tests/validation.rs` (new `mod external_scope`), `crates/daemon/src/assess.rs` tests

**Interfaces (produces):**

```rust
// crates/assess/src/engagement.rs
pub struct Engagement { /* existing fields */
    #[serde(default)] pub domains: Vec<String>,
    #[serde(default)] pub public_addresses: Vec<std::net::Ipv4Addr>,
}
pub const MAX_DOMAINS: usize = 16;
pub const MAX_PUBLIC_ADDRESSES: usize = 32;
/// Syntax only: 1..=253 bytes, labels 1..=63 of [a-z0-9-] not starting/ending with '-', >= 2 labels.
pub fn valid_dns_name(name: &str) -> bool;
/// Trims, lower-cases, drops one trailing dot, removes duplicates (first kept); then the spec rules.
pub fn parse_domains(items: &[String]) -> Result<Vec<String>, String>;
pub fn is_public_ipv4(ip: std::net::Ipv4Addr) -> bool;
pub fn parse_public_addresses(items: &[String]) -> Result<Vec<std::net::Ipv4Addr>, String>;
impl Engagement {
    /// "ranges: 192.168.1.0/24; domains: example.com; public addresses: none"
    pub fn scope_text(&self) -> String;
    /// No range, domain or address.
    pub fn is_unscoped(&self) -> bool;
}
impl Engagements { pub fn set_external_scope(&mut self, id: &str, domains: Vec<String>, addresses: Vec<std::net::Ipv4Addr>) -> bool; }

// crates/proto/src/v1/types.rs
pub struct ProtoEngagement { /* existing */ #[serde(default)] pub domains: Vec<String>, #[serde(default)] pub public_addresses: Vec<String> }
pub struct CreateEngagement { /* existing */
    #[serde(default, skip_serializing_if = "Vec::is_empty")] pub domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")] pub public_addresses: Vec<String> }
pub struct UpdateEngagement { /* existing */
    #[serde(default, skip_serializing_if = "Option::is_none")] pub domains: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub public_addresses: Option<Vec<String>> }
// validate.rs limits
pub const MAX_DOMAINS: usize = 16;
pub const MAX_PUBLIC_ADDRESSES: usize = 32;
```

Rules (spec "Engagement"): a domain is refused when it is an IPv4 address, has one label, is not ASCII (IDNs in `xn--` form are accepted), or is or ends in `.local`, `.lan`, `.internal`, `.home.arpa`, `.localhost` (also the bare names). An address is refused when it is in 0/8, 10/8, 100.64/10, 127/8, 169.254/16, 172.16/12, 192.0.0/24, 192.0.2/24, 192.168/16, 198.18/15, 198.51.100/24, 203.0.113/24, 224/4 or 240/4 (includes 255.255.255.255), or is not a single address. Error texts: `"at most 16 domains"`, `"at most 32 public addresses"`, `"{d:?} is not a domain name (letters, digits and hyphens; IDNs in xn-- form)"`, `"{d} is a local name, not a public domain"`, `"{a:?} is not a single IPv4 address"`, `"{a} is not a public address"`.

Proto validation: `scope` 0..=64 (reason `"at most 64 networks"`); `domains` at most 16 entries of 1..=253 bytes from `[A-Za-z0-9.-]` (reason `"at most 16 DNS names"`); `public_addresses` at most 32 entries that parse as `Ipv4Addr` (reason `"at most 32 IPv4 addresses"`); `create_engagement` with all three empty fails with field `scope`, reason `"give at least one range, domain or public address"`.

Daemon: `parse_scope` accepts an empty list. `create_engagement` parses domains and addresses with the assess helpers (`invalid_request` with their text) and refuses an unscoped result with `"the engagement needs at least one private range, domain or public address"`. `update_engagement` applies `domains`/`public_addresses` when given, refuses an unscoped result with the same text, and, when ranges, domains or addresses changed, first appends an audit entry `{ check_id: "engagement.scope", target: eng.scope_text() (new lists), intrusive: false, sent: "nothing" }`; if that append fails, it replies `internal` `"cannot write the audit log"` and changes nothing. `start_assessment` with empty `scope` replies `out_of_scope` `"this engagement has no private ranges; only external checks can run for it"`. `convert::engagement` copies both lists (addresses as dotted strings).

- [ ] **Step 1: Failing tests in `crates/assess/src/engagement.rs`.**

```rust
#[test]
fn current_engagements_json_loads() {
    let json = r#"{"engagements":[{"id":"e1","client":"Acme Ltd","scope":["192.168.1.0/24"],"authorised_by":"J. Doe","authorisation_note":null,"starts_ms":100,"ends_ms":200,"intrusive":[],"created_ms":50,"state":"active"}]}"#;
    let dir = std::env::temp_dir().join(format!("netsec-eng-old-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("engagements.json");
    std::fs::write(&path, json).unwrap();
    let e = Engagements::load(&path).unwrap();
    assert!(e.get("e1").unwrap().domains.is_empty());
    assert!(e.get("e1").unwrap().public_addresses.is_empty());
}
#[test]
fn parse_domains_normalises_and_dedups() {
    let v = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    assert_eq!(parse_domains(&v(&["Example.COM.", "example.com", "mail.example.co.uk", "xn--bcher-kva.de"])).unwrap(),
               ["example.com", "mail.example.co.uk", "xn--bcher-kva.de"]);
}
#[test]
fn parse_domains_refuses_bad_and_local_names() {
    for bad in ["example", "1.2.3.4", "printer.local", "nas.lan", "x.internal", "router.home.arpa",
                "foo.localhost", "localhost", "-a.example.com", "a_b.example.com", "exa mple.com",
                "ex*.com", "bücher.de", ""] { assert!(parse_domains(&[bad.into()]).is_err(), "{bad}"); }
    assert!(parse_domains(&[format!("{}.com", "a".repeat(64))]).is_err());
    assert!(parse_domains(&[format!("{}.com", "a.".repeat(126))]).is_err()); // > 253 bytes
    let many: Vec<String> = (0..17).map(|i| format!("d{i}.example.com")).collect();
    assert_eq!(parse_domains(&many).unwrap_err(), "at most 16 domains");
}
#[test]
fn parse_public_addresses_refuses_non_public() {
    assert_eq!(parse_public_addresses(&["1.1.1.1".into(), "8.8.8.8".into()]).unwrap().len(), 2);
    for bad in ["10.0.0.1", "172.16.0.1", "192.168.1.1", "127.0.0.1", "169.254.1.1", "100.64.0.1",
                "224.0.0.1", "240.0.0.1", "255.255.255.255", "0.0.0.0", "192.0.2.1", "198.51.100.1",
                "203.0.113.1", "198.18.0.1", "192.0.0.1", "1.1.1.0/24", "::1", "x"] {
        assert!(parse_public_addresses(&[bad.into()]).is_err(), "{bad}");
    }
    let many: Vec<String> = (1..=33).map(|i| format!("1.1.1.{i}")).collect();
    assert_eq!(parse_public_addresses(&many).unwrap_err(), "at most 32 public addresses");
}
#[test]
fn external_scope_round_trips_and_scope_text() {
    let mut s = sample();
    assert!(s.set_external_scope("e1", vec!["example.com".into()], vec!["1.1.1.1".parse().unwrap()]));
    let e = s.get("e1").unwrap();
    assert_eq!(e.scope_text(), "ranges: 192.168.1.0/24; domains: example.com; public addresses: 1.1.1.1");
    // save/load keeps them
}
```

- [ ] **Step 2:** Run `cargo test -p netsec-assess engagement`. Expected: compile errors (no `domains`, `parse_domains`, ...).
- [ ] **Step 3:** Implement the `Interfaces` above in `engagement.rs`; add the two fields to every `Engagement {` literal listed under Files.
- [ ] **Step 4:** Run `cargo test -p netsec-assess`. Expected: pass.
- [ ] **Step 5: Failing proto tests** in `crates/proto/tests/validation.rs`, new `mod external_scope`:
  - `create_with_only_domains_validates`: `{"type":"create_engagement","client":"c","scope":[],"domains":["example.com"],"authorised_by":"a","starts_ms":1,"ends_ms":2}` validates.
  - `create_with_nothing_is_refused`: same with no `domains` fails with `ValidationError { field: "scope", reason: "give at least one range, domain or public address" }`.
  - `limits_and_syntax`: 17 domains, `"exa mple.com"`, 33 addresses, `"1.1.1.0/24"` in `public_addresses` all fail.
  - `update_may_clear_lists`: `{"type":"update_engagement","engagement_id":"abc","domains":[],"public_addresses":[]}` validates.
  - `create_without_new_fields_serialises_unchanged`: a `CreateEngagement` with empty lists serialises without the keys `domains` and `public_addresses`.
  - `engagement_without_lists_decodes`: a `ProtoEngagement` JSON without the two keys decodes with empty lists.
- [ ] **Step 6:** Run `cargo test -p netsec-proto`. Expected: compile errors.
- [ ] **Step 7:** Implement the proto fields and validation. In `fixtures.rs`: `engagement()` gets `domains: vec!["example.com".into()], public_addresses: vec!["203.0.113.10".into()]`; `client_create_engagement` keeps its body (empty lists, so its file is unchanged); add fixture `client_create_engagement_external` (id 70, scope `[]`, `domains: ["example.com"]`, `public_addresses: ["203.0.113.10"]`, other fields as `client_create_engagement`, `intrusive: []`) and `client_update_engagement_external` (id 71, `engagement_id: ENGAGEMENT_ID`, only `domains: Some(["example.com"])`, `public_addresses: Some(["203.0.113.10"])`). Run `make schema`.
- [ ] **Step 8:** Run `cargo test -p netsec-proto`. Expected: pass; `git diff --stat schema/fixtures/client_create_engagement.json` is empty.
- [ ] **Step 9: Failing daemon tests** in `crates/daemon/src/assess.rs` tests (add `domains`/`public_addresses` to the existing `p::CreateEngagement`/`p::UpdateEngagement` literals first):
  - `create_external_only_engagement`: scope `[]`, `domains: ["Example.com"]`, `public_addresses: ["1.1.1.1"]` → `Engagements` reply whose item has `scope == []`, `domains == ["example.com"]`, `public_addresses == ["1.1.1.1"]`.
  - `create_refuses_unscoped_and_non_public`: all empty → `InvalidRequest`; `public_addresses: ["192.168.1.1"]` → `InvalidRequest` whose message contains `"is not a public address"`; `domains: ["nas.lan"]` → `InvalidRequest`.
  - `scope_change_writes_one_audit_entry`: create with `192.168.1.0/24`, update with `domains: Some(["example.com"])` → `audit::read_all(audit.log)` has exactly one entry, `check_id == "engagement.scope"`, `target == "ranges: 192.168.1.0/24; domains: example.com; public addresses: none"`, `sent == "nothing"`, `intrusive == false`; an update changing only `client` adds none.
  - `update_cannot_leave_engagement_unscoped`: on an engagement with only a domain, `domains: Some(vec![])` → `InvalidRequest`.
  - `device_run_without_ranges_is_refused`: external-only engagement → `start_assessment` replies `OutOfScope`.
- [ ] **Step 10:** Run `cargo test -p netsecd assess::`. Expected: the five new tests fail.
- [ ] **Step 11:** Implement the daemon rules above.
- [ ] **Step 12:** Run `make lint && make test`. Expected: green (Swift decodes the regenerated `server_engagements.json`; its extra keys are ignored).
- [ ] **Step 13: Commit.**

```bash
git add -- crates/assess crates/proto crates/daemon/src/assess.rs crates/daemon/src/convert.rs schema
git commit -m "feat(assess): domains and public addresses on the engagement" -m "Co-Authored-By: Claude Fable 5.2 <noreply@anthropic.com>"
```

---

### Task 2: DNS client and the email checks (SPF, DMARC, DKIM)

**Files:**
- Modify: `crates/assess/Cargo.toml` (`hickory-proto.workspace = true`), `crates/assess/src/lib.rs` (`pub mod external;`)
- Create: `crates/assess/src/external/mod.rs` (constants, `ExternalFinding`, `CheckOutcome`; the rest arrives in Task 4), `crates/assess/src/external/dns.rs`, `crates/assess/src/external/email.rs`, `crates/assess/src/external/testkit.rs` (`#[cfg(test)]`)
- Test: in-file tests of `dns.rs` and `email.rs`

**Interfaces (consumes):** `engagement::valid_dns_name` (Task 1); `hickory_proto::op::{Message, MessageType, OpCode, Query}`, `hickory_proto::rr::{Name, RData, RecordType}`.

**Interfaces (produces):**

```rust
// external/mod.rs
pub const CHECK_SPF: &str = "ext.spf";       pub const CHECK_DMARC: &str = "ext.dmarc";
pub const CHECK_DKIM: &str = "ext.dkim";     pub const CHECK_CT: &str = "ext.ct";
pub const CHECK_EXPOSURE: &str = "ext.exposure";
pub const DKIM_SELECTORS: [&str; 20] = ["default","selector1","selector2","google","k1","k2","k3","s1","s2",
    "mail","dkim","smtp","email","key1","key2","mandrill","zoho","protonmail","fm1","sig1"];
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExternalFinding {
    pub check_id: String, pub target: String, pub entry: String, pub condition: String,
    pub severity: netsec_proto::v1::Severity, pub title: String, pub evidence: String, pub remediation: String,
    pub state: String, pub first_seen_ms: i64, pub last_seen_ms: i64,
}
impl ExternalFinding {
    /// state "open", times 0 (set by the merge).
    pub fn raised(check_id: &str, entry: &str, target: &str, condition: &str, severity: Severity,
                  title: String, evidence: String, remediation: String) -> Self;
}
/// What one check did for one target. `error: None` means every lookup it needed answered.
#[derive(Debug, Default)]
pub struct CheckOutcome { pub findings: Vec<ExternalFinding>, pub error: Option<String> }

// external/dns.rs
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup { Records(Vec<String>), NxDomain, NoData }
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LookupError {
    #[error("no DNS resolver left (loopback addresses are not used)")] NoResolver,
    #[error("the DNS query timed out")] Timeout,
    #[error("the DNS server answered SERVFAIL")] ServFail,
    #[error("the DNS server refused the query")] Refused,
    #[error("the DNS answer was malformed")] Malformed,
}
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DnsUsage { pub queries: u32, pub servers: Vec<std::net::IpAddr> }
impl DnsUsage { /// "14 DNS queries to 192.0.2.53", "1 DNS query to 192.0.2.53, 192.0.2.54"
    pub fn sent_text(&self) -> String; }
pub trait Resolver: Send + Sync {
    fn txt<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Lookup, LookupError>>;
    fn mx<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Lookup, LookupError>>;
    /// Queries sent and servers used since the last call.
    fn take_usage(&self) -> DnsUsage;
    fn has_servers(&self) -> bool;
}
pub trait DnsTransport: Send + Sync {
    fn udp<'a>(&'a self, server: SocketAddr, query: &'a [u8], timeout: Duration) -> BoxFuture<'a, std::io::Result<Vec<u8>>>;
    fn tcp<'a>(&'a self, server: SocketAddr, query: &'a [u8], timeout: Duration) -> BoxFuture<'a, std::io::Result<Vec<u8>>>;
}
pub struct NetTransport;                  // tokio UdpSocket / TcpStream with 2-byte length prefix
pub const MAX_ANSWER: usize = 64 * 1024;
pub const UDP_TIMEOUT: Duration = Duration::from_secs(3);
pub struct DnsClient<T: DnsTransport> { /* servers, transport, usage: Mutex<DnsUsage> */ }
impl<T: DnsTransport> DnsClient<T> {
    /// Drops loopback and unspecified addresses (also IPv4-mapped).
    pub fn new(servers: Vec<SocketAddr>, transport: T) -> Self;
    pub fn servers(&self) -> &[SocketAddr];
}
impl<T: DnsTransport> Resolver for DnsClient<T> { /* ... */ }

// external/email.rs
pub struct SpfPolicy { pub all: Option<char>, pub includes: Vec<String>, pub redirect: Option<String>,
                       pub dns_terms: u32, pub ptr: bool }      // all: Some('+'|'-'|'~'|'?')
pub fn spf_records(txts: &[String]) -> Vec<&str>;               // starts with "v=spf1" then space or end, case-insensitive
pub fn parse_spf(record: &str) -> SpfPolicy;                   // at most 4096 bytes and 128 terms read
pub struct SpfLookups { pub terms: u32, pub stopped: Option<&'static str> } // "an include loop" | "depth over 10" | "more than 30 lookups"
pub async fn count_spf_lookups(r: &dyn Resolver, domain: &str, policy: &SpfPolicy) -> Result<SpfLookups, LookupError>;
pub fn spf_findings(domain: &str, records: &[String], lookups: Option<&SpfLookups>, has_mx: Option<bool>) -> Vec<ExternalFinding>;
pub struct Dmarc { pub p: Option<String>, pub sp: Option<String>, pub pct: Option<u8>, pub rua: bool }
pub fn parse_dmarc(record: &str) -> Dmarc;
pub fn dmarc_findings(domain: &str, records: &[String], has_mx: Option<bool>) -> Vec<ExternalFinding>;
#[derive(Debug, PartialEq, Eq)]
pub enum DkimKey { Rsa { bytes: usize }, Ed25519, Revoked, Invalid }
pub fn dkim_key(record: &str) -> DkimKey;
pub fn dkim_findings(domain: &str, keys: &[(String, DkimKey)], tried: usize) -> Vec<ExternalFinding>;
pub async fn check_mx(r: &dyn Resolver, domain: &str) -> Result<bool, LookupError>;
pub async fn check_spf(r: &dyn Resolver, domain: &str, has_mx: Option<bool>) -> CheckOutcome;
pub async fn check_dmarc(r: &dyn Resolver, domain: &str, has_mx: Option<bool>) -> CheckOutcome;
pub async fn check_dkim(r: &dyn Resolver, domain: &str, extra: &[String], cancel: &CancellationToken) -> CheckOutcome;

// external/testkit.rs (#[cfg(test)], pub(crate))
pub struct CannedResolver { /* txt/mx: HashMap<String, Result<Lookup, LookupError>>, asked: Mutex<Vec<String>>, servers: Vec<IpAddr> */ }
impl CannedResolver { pub fn new() -> Self; pub fn txt(self, name: &str, r: Result<Lookup, LookupError>) -> Self;
    pub fn mx(self, name: &str, r: Result<Lookup, LookupError>) -> Self; pub fn no_servers(self) -> Self;
    pub fn asked(&self) -> Vec<String>; }   // unknown name answers NxDomain; each call counts one query to 192.0.2.53
```

DNS client behaviour (spec "DNS client"): one question per query, built with `hickory_proto::op::Message` (follow `crates/scan/src/names.rs` for the 0.26 API: `m.metadata.recursion_desired = true`), class IN, random id (as `names.rs::random_id`). Attempt 1 goes to `servers[0]`; the one retry goes to `servers[1 % len]`. A reply is accepted only if `Message::from_vec` parses it, it is a response, its id equals the query's and it has exactly one question equal to ours (name compared case-insensitively, same type); otherwise the attempt counts as `Malformed`. TC bit → one TCP query to the same server. Any reply longer than `MAX_ANSWER` is `Malformed`. Rcode NoError with answers of the asked type → `Records`, NoError without → `NoData`, NXDomain → `NxDomain`, ServFail → `ServFail`, other → `Refused`. Only answers of the asked type are read (CNAMEs skipped); at most 64 records; a TXT record's strings are concatenated, cut at 4096 bytes, then `String::from_utf8_lossy`; an MX record yields its exchange name. Every attempt sent counts as one query; its server is added to `servers` once.

Findings (severity per spec; `entry` and `target` = domain unless stated). Every remediation has one step per line.

| check | condition | severity | title |
|---|---|---|---|
| ext.spf | `missing` | Medium | `No SPF record for {d}` |
| ext.spf | `multiple` | Medium | `{d} has {n} SPF records` |
| ext.spf | `all_pass` | High | `SPF for {d} allows any sender ({term})` |
| ext.spf | `all_weak` | Medium | `SPF for {d} does not reject other senders` |
| ext.spf | `lookups` | Low | `SPF for {d} needs more than 10 DNS lookups` |
| ext.spf | `ptr` | Low | `SPF for {d} uses the ptr mechanism` |
| ext.dmarc | `missing` | Medium | `No DMARC record for {d}` |
| ext.dmarc | `multiple` | Medium | `{d} has {n} DMARC records` |
| ext.dmarc | `p_none` | Medium | `DMARC for {d} only monitors (p=none)` / `DMARC for {d} has no valid p= policy` |
| ext.dmarc | `pct` | Low | `DMARC for {d} applies its policy to {pct}% of mail` |
| ext.dmarc | `sp_none` | Low | `DMARC for {d} does not protect subdomains (sp=none)` |
| ext.dmarc | `no_rua` | Low | `DMARC for {d} asks for no aggregate reports` |
| ext.dkim | `not_found` | Info | `No DKIM key for {d} found among {n} common selectors` |
| ext.dkim | `key_short:{sel}` | Medium | `DKIM key {sel} for {d} is shorter than 1024 bits` |
| ext.dkim | `key_1024:{sel}` | Low | `DKIM key {sel} for {d} is 1024 bits` |

SPF and DMARC evidence ends with `MX records: present.` / `MX records: none.` / `MX records: unknown (lookup failed).`. `all_pass` is a top-level `+all` or bare `all`; `all_weak` is `?all`, or no `all` and no `redirect=`. `lookups` evidence: `{n} DNS-querying terms counted (include, a, mx, ptr, exists, redirect), following include and redirect` plus `; counting stopped: {stopped}` when set. `count_spf_lookups` counts the top record's `dns_terms`, then follows `include:` and `redirect=` targets that pass `valid_dns_name` (macros are counted, not followed), depth first, depth at most 10, at most 30 TXT lookups in total, a visited set for loops; a lookup error of an included name is returned as the error. The `not_found` evidence says `Tried: {list}. A key under another selector cannot be ruled out.`. `dkim_key`: tags split on `;`, `k=ed25519` → `Ed25519`; `p=` empty → `Revoked`; base64 alphabet check after removing whitespace, else `Invalid`; `bytes = len*3/4 - padding`. `Rsa{bytes < 140}` → `key_short`, `140..=200` → `key_1024`. A record with `p=` (any `DkimKey` but `Invalid`) counts as found. `check_dkim` tries `DKIM_SELECTORS` then `extra` (duplicates dropped), checks `cancel` before each lookup and stops with `error: Some("cancelled")`. Remediation texts are the builder's, written as actions for the customer's DNS administrator (for example `Publish one TXT record at {d} that starts with v=spf1 and lists every service that sends mail for the domain.` / `End it with -all (or ~all while you test).` / `If the domain sends no mail, publish v=spf1 -all.`).

- [ ] **Step 1: Failing tests in `dns.rs`** (a `FakeTransport` holding closures `udp: Fn(SocketAddr, &[u8]) -> io::Result<Vec<u8>>` and `tcp: …`; replies built from the received query with hickory):
  - `nxdomain_and_empty_answer_are_results` → `Ok(Lookup::NxDomain)`, `Ok(Lookup::NoData)`.
  - `txt_strings_are_joined_and_capped`: strings `"v=spf1 "` and `"-all"` → `Records(["v=spf1 -all"])`; one 5000-byte record → 4096 chars.
  - `servfail_is_a_failure` → `Err(LookupError::ServFail)`.
  - `reply_with_wrong_id_is_a_failed_attempt_and_retried`: first reply id+1, second correct → `Ok`; `take_usage().queries == 2`.
  - `reply_for_another_question_is_malformed`: both replies for `other.com` → `Err(Malformed)`.
  - `garbage_bytes_do_not_panic`: reply `vec![0xff; 7]` → `Err(Malformed)`.
  - `truncated_udp_reply_is_retried_over_tcp`: UDP reply with TC set, TCP reply with a record → `Ok(Records(..))`, queries 2.
  - `tcp_answer_over_64_kib_is_refused`: TCP returns 70_000 bytes → `Err(Malformed)`.
  - `timeout_retries_once_on_the_next_server`: servers `192.0.2.53`, `192.0.2.54`; first times out (`io::ErrorKind::TimedOut`) → `Ok`; usage servers both, queries 2. Both time out → `Err(Timeout)` after exactly 2 attempts.
  - `loopback_servers_are_dropped`: `new([127.0.0.1:53, [::1]:53, [::ffff:127.0.0.1]:53, 192.0.2.53:53])` → `servers() == [192.0.2.53:53]`; only loopback → `has_servers() == false`, `txt` → `Err(NoResolver)` and the transport is never called.
  - `sent_text`: `DnsUsage { queries: 14, servers: [192.0.2.53] }.sent_text() == "14 DNS queries to 192.0.2.53"`; queries 1 → `"1 DNS query to 192.0.2.53"`.
- [ ] **Step 2:** Run `cargo test -p netsec-assess external::dns`. Expected: compile errors.
- [ ] **Step 3:** Implement `mod.rs` (Task 2 part), `dns.rs`, `testkit.rs`.
- [ ] **Step 4:** Run `cargo test -p netsec-assess external::dns`. Expected: pass.
- [ ] **Step 5: Failing tests in `email.rs`** (with `CannedResolver`; `conds(&findings)` returns `Vec<(condition, Severity)>`):
  - `spf_missing_and_multiple_are_medium`: `[]` → `[("missing", Medium)]`; two `v=spf1 -all` → `[("multiple", Medium)]`.
  - `plus_all_and_bare_all_are_high`: `"v=spf1 +all"` and `"v=spf1 all"` each → contains `("all_pass", High)`.
  - `question_all_and_no_all_are_medium`: `"v=spf1 ?all"`, `"v=spf1 include:_spf.example.net"` → `("all_weak", Medium)`; `"v=spf1 redirect=_spf.example.net"` → no `all_weak`.
  - `tilde_and_minus_all_raise_nothing`: `"v=spf1 mx -all"`, `"v=spf1 ~all"` with lookups 1 → `[]`.
  - `ptr_is_low`: `"v=spf1 ptr -all"` → `[("ptr", Low)]`.
  - `only_spf1_records_count`: `spf_records(["v=spf10 -all", "V=SPF1 -all", "other"]) == ["V=SPF1 -all"]`.
  - `more_than_ten_lookups_is_low`: `example.com` = `v=spf1 include:a.example.net include:b.example.net -all`, `a.example.net` = six `a:hN.example.net` terms, `b.example.net` = four `mx:mN.example.net` terms → `count_spf_lookups` → `terms == 12`, finding `("lookups", Low)` whose evidence contains `"12 DNS-querying terms"`.
  - `include_loop_is_detected`: `a` includes `b`, `b` includes `a` → returns, `stopped == Some("an include loop")`, `asked()` has each name once.
  - `depth_and_budget_cap_recursion`: a chain of 15 nested includes → at most 11 TXT lookups, `stopped == Some("depth over 10")`; a record with 40 includes → at most 30 lookups, `stopped == Some("more than 30 lookups")`.
  - `dmarc_conditions`: `"v=DMARC1; p=none; rua=mailto:d@example.com"` → `[("p_none", Medium)]`; `"v=DMARC1; p=reject; pct=50; rua=mailto:d@example.com"` → `[("pct", Low)]`; `"v=DMARC1; p=quarantine; sp=none; rua=mailto:d@example.com"` → `[("sp_none", Low)]`; `"v=DMARC1; p=reject"` → `[("no_rua", Low)]`; `"v=DMARC1; p=reject; rua=mailto:d@example.com"` → `[]`; none → `[("missing", Medium)]`; two → `[("multiple", Medium)]`.
  - `dmarc_asks_the_dmarc_name`: `check_dmarc` asks `"_dmarc.example.com"` only.
  - `dkim_key_sizes`: `format!("v=DKIM1; k=rsa; p={}", "A".repeat(216))` → `Rsa{bytes:162}` → `key_1024` Low; `format!("p={}AA==", "A".repeat(124))` → `Rsa{bytes:94}` → `key_short` Medium; `"A".repeat(392)` → no finding; `"k=ed25519; p=AAAA"` → `Ed25519`, no finding; `"v=DKIM1; p="` → `Revoked`, no finding and no `not_found`; `"p=!!"` → `Invalid`.
  - `dkim_not_found_is_info_with_the_caveat`: no records, `extra = ["s1", "custom"]` → one `("not_found", Info)`, title `"No DKIM key for example.com found among 21 common selectors"`, evidence contains `"A key under another selector cannot be ruled out."`; `asked()` holds `"custom._domainkey.example.com"`.
  - `dkim_stops_when_cancelled`: a cancelled token → no lookup, `error == Some("cancelled")`.
  - `lookup_error_is_reported_not_raised`: TXT for `example.com` → `Err(Timeout)` → `check_spf` has no findings and `error == Some("the DNS query timed out")`.
- [ ] **Step 6:** Run `cargo test -p netsec-assess external::email`. Expected: compile errors.
- [ ] **Step 7:** Implement `email.rs`.
- [ ] **Step 8:** Run `make lint && cargo test -p netsec-assess`; check `git diff Cargo.lock | grep '^+name'` prints nothing. Expected: green, no output.
- [ ] **Step 9: Commit.**

```bash
git add -- crates/assess/Cargo.toml Cargo.lock crates/assess/src/lib.rs crates/assess/src/external
git commit -m "feat(assess): DNS client and SPF, DMARC and DKIM checks" -m "Co-Authored-By: Claude Fable 5.2 <noreply@anthropic.com>"
```

---

### Task 3: Strict HTTPS client, crt.sh and InternetDB parsing

**Files:**
- Create: `crates/assess/src/external/http.rs`, `crates/assess/src/external/ct.rs`, `crates/assess/src/external/exposure.rs`
- Modify: `crates/assess/src/external/mod.rs` (`pub mod`), `crates/assess/src/external/testkit.rs` (`CannedFetch`), `crates/assess/src/cvedb/mod.rs` (`kev_listed`)
- Test: in-file tests

**Interfaces (consumes):** `ExternalFinding::raised`, `CHECK_CT`, `CHECK_EXPOSURE`, `valid_dns_name` (Task 1), `cvedb::nvd::parse_ts_ms`.

**Interfaces (produces):**

```rust
// external/http.rs (mirrors crates/intel/src/update.rs)
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FetchError {
    #[error("the server answered HTTP {0}")] Status(u16),
    #[error("could not connect")] Connect,
    #[error("the request timed out")] Timeout,
    #[error("the address is not https")] NotHttps,
    #[error("network error")] Network,
}
pub struct Capped { pub body: Vec<u8>, pub cut: bool }
pub trait Fetch: Send + Sync {
    /// Reads at most `max` bytes; stops there with `cut = true` (not an error).
    fn get<'a>(&'a self, url: &'a str, max: usize) -> BoxFuture<'a, Result<Capped, FetchError>>;
}
pub const MAX_REDIRECTS: usize = 5;
pub const TIMEOUT: Duration = Duration::from_secs(30);
pub fn follow_redirect(next: &reqwest::Url, previous: &[reqwest::Url]) -> bool;
pub fn push_capped(body: &mut Vec<u8>, chunk: &[u8], max: usize) -> bool; // true when it cut
pub struct HttpFetch { /* reqwest::Client: https_only, referer(false), custom redirect, user agent "netsec", TIMEOUT */ }
impl HttpFetch { pub fn new() -> Result<Self, FetchError>; }
impl Fetch for HttpFetch { /* ... */ }
/// Replaces `{domain}` or `{address}`; the value is a validated name or a dotted quad.
pub fn url_for(template: &str, placeholder: &str, value: &str) -> String;
/// Host of a URL template for the audit text ("crt.sh"), "the configured service" if unparsable.
pub fn service_host(template: &str) -> String;
pub struct Pacer { /* gap, last: Option<tokio::time::Instant> */ }
impl Pacer { pub fn new(gap: Duration) -> Self; pub async fn wait(&mut self); }

// external/ct.rs
pub const MAX_HOSTNAMES: usize = 500;
pub const CRTSH_MAX_BODY: usize = 16 * 1024 * 1024;
pub struct CrtEntry { pub names: Vec<String>, pub not_before_ms: i64, pub not_after_ms: i64 }
pub struct CrtAnswer { pub entries: Vec<CrtEntry>, pub complete: bool }
/// A JSON array read entry by entry; a cut body yields the whole entries before the cut, complete = false.
pub fn parse_crtsh(body: &[u8], cut: bool) -> Result<CrtAnswer, String>;
/// Name -> (not_before, not_after) of its newest certificate (largest not_before).
pub struct Hostnames { pub names: BTreeMap<String, (i64, i64)>, pub truncated: bool }
pub fn hostnames_for(domain: &str, answer: &CrtAnswer) -> Hostnames;
pub fn ct_findings(domain: &str, h: &Hostnames, now_ms: i64) -> Vec<ExternalFinding>;

// external/exposure.rs
pub const INTERNETDB_MAX_BODY: usize = 64 * 1024;
pub struct InternetDb { pub ports: Vec<u16>, pub cpes: Vec<String>, pub hostnames: Vec<String>, pub tags: Vec<String>, pub vulns: Vec<String> }
pub fn parse_internetdb(body: &[u8]) -> Result<InternetDb, String>;
pub fn exposure_findings(address: Ipv4Addr, db: &InternetDb, kev: &BTreeSet<String>) -> Vec<ExternalFinding>;

// cvedb/mod.rs
/// Ids among `ids` flagged KEV in the store at `path`, opened read-only (never created).
/// Missing, empty or unreadable store: empty set.
pub fn kev_listed(path: &Path, ids: &[String]) -> BTreeSet<String>;

// testkit.rs
pub struct CannedFetch { /* replies: HashMap<String, Result<Capped, FetchError>>, asked: Mutex<Vec<String>> */ }
impl CannedFetch { pub fn new() -> Self; pub fn reply(self, url: &str, r: Result<Capped, FetchError>) -> Self;
                   pub fn asked(&self) -> Vec<String>; }        // unknown URL -> Err(Status(404))
```

crt.sh: from each entry `name_value` (split on `\n`), `not_before`, `not_after` (`parse_ts_ms`; an entry whose dates do not parse is skipped). Names are trimmed and lower-cased, one trailing dot dropped, kept when `valid_dns_name` holds for the part after an optional leading `*.` and the name is the domain or ends with `.{domain}`; `*.` stays as written. At most `MAX_HOSTNAMES` names kept (sorted order; `truncated = true` when more were seen or the answer was not complete). Findings:

| condition | target | severity | title | rule |
|---|---|---|---|---|
| `hostnames` | domain | Info | `{n} hostnames of {d} appear in public certificate logs` | n >= 1; evidence lists up to 50 names, then `and {k} more` |
| `expiry` | hostname | Low | `Certificate for {h} expired on {date}` / `Certificate for {h} expires on {date}` | newest not_after in `[now - 30 days, now + 14 days]`; at most 20 per domain, soonest first |

Expiry evidence: `Newest certificate in the public logs: valid {from} to {to}. A renewal may not be logged yet.` Remediation for `hostnames`: `Confirm that each hostname is known and still needed.` / `Remove DNS records and services that are no longer used.` / `Make sure each one still in use is patched and monitored.`

InternetDB: fields `ports`, `cpes`, `hostnames`, `tags`, `vulns` (each `#[serde(default)]`, other fields ignored). Lists capped (ports 200, strings 100 per list, each string at most 255 chars, else dropped); `vulns` keeps only `CVE-\d{4}-\d{4,}`. Findings, target and entry = the address:

| condition | severity | title |
|---|---|---|
| `listing` | Info | `Shodan lists {n} open ports on {a}` (raised when ports, hostnames or tags are not empty; evidence lists ports, hostnames, tags) |
| `vulns` | High if any listed CVE is in `kev`, else Medium | `Shodan associates {n} CVEs with {a}` |

`vulns` evidence: `Shodan associates these CVEs with the software it saw; not verified by netsec: {up to 30 ids, sorted}` plus ` and {k} more` and, when High, ` Listed as known exploited (CISA KEV): {ids}.` Remediation: `Confirm which software and version the address actually runs.` / `For each CVE that applies, install the vendor's fix or take the service off the internet.` / `If the service need not be public, close the port at the firewall.`

- [ ] **Step 1: Failing tests in `http.rs`:** copy the four tests of `crates/intel/src/update.rs` (`redirect_to_another_host_is_refused`, `redirect_to_the_same_host_over_https_is_followed`, `redirect_to_plain_http_is_refused`, `http_fetch_refuses_plain_http` → `Err(FetchError::NotHttps)`) and add:
  - `sixth_redirect_is_refused`: `previous` of 5 same-host URLs → `false`.
  - `push_capped_cuts_at_max`: body of 10 bytes, chunk of 10, max 15 → returns `true`, `body.len() == 15`.
  - `errors_carry_no_url`: every `FetchError` `to_string()` contains neither `"http"` nor `"crt.sh"`.
  - `url_for_and_service_host`: `url_for(DEFAULT_CRTSH_URL, "{domain}", "example.com") == "https://crt.sh/?Identity=example.com&deduplicate=Y&output=json"`; `service_host(DEFAULT_INTERNETDB_URL) == "internetdb.shodan.io"`.
  - `pacer_spaces_requests`: `Pacer::new(50 ms)`, two `wait()` calls take at least 50 ms; `Pacer::new(Duration::ZERO)` does not sleep.
  (`DEFAULT_CRTSH_URL = "https://crt.sh/?Identity={domain}&deduplicate=Y&output=json"` and `DEFAULT_INTERNETDB_URL = "https://internetdb.shodan.io/{address}"` live in `external/mod.rs`.)
- [ ] **Step 2: Failing tests in `ct.rs`:**
  - `keeps_the_domain_and_its_subdomains`: `name_value` `"example.com\nwww.example.com\n*.example.com\nother.org\nevil-example.com\nWWW.Example.com."` → names `["*.example.com", "example.com", "www.example.com"]`.
  - `cut_answer_keeps_whole_entries`: a three-entry array cut inside the third → 2 entries, `complete == false`; `"[]"` → 0 entries, complete; `b"<html>"` → `Err`, no panic.
  - `more_than_500_names_are_cut`: 501 names → 500 kept, `truncated == true`.
  - `hostile_names_are_dropped`: `"a b.example.com"`, `"x\u{0}.example.com"`, a 300-char name → dropped.
  - `expiry_window`: now = `parse_ts_ms("2026-12-19").unwrap()`; newest not_after `2026-12-25` → Low `expiry`, title contains `"expires on 2026-12-25"`; `2026-11-25` → `"expired on 2026-11-25"`; `2026-11-10` → none; `2027-02-01` → none; an older cert ending `2026-12-25` with a newer one ending `2027-06-01` → none; 25 expiring hosts → 20 findings.
  - `hostnames_info`: 3 names → one Info `hostnames` with title `"3 hostnames of example.com appear in public certificate logs"`; 0 names → no finding.
- [ ] **Step 3: Failing tests in `exposure.rs` and `cvedb/mod.rs`:**
  - `listing_and_vulns`: body `{"cpes":["cpe:/a:openbsd:openssh:8.2"],"hostnames":["mail.example.com"],"ip":"1.1.1.1","ports":[22,443],"tags":["vpn"],"vulns":["CVE-2023-38408","CVE-2020-15778"]}` → `[("listing", Info), ("vulns", Medium)]`; with `kev = {"CVE-2023-38408"}` → `vulns` High; vulns evidence starts `"Shodan associates these CVEs with the software it saw; not verified by netsec: CVE-2020-15778, CVE-2023-38408"`.
  - `more_than_30_cves_are_counted`: 31 ids → evidence lists 30 and ends with `" and 1 more"` (before any KEV sentence).
  - `hostile_fields`: `"vulns":["<script>","CVE-2020-1"]` → no `vulns` finding; `"ports":["x"]` → `Err`.
  - `kev_listed_reads_without_creating`: missing path → empty and the file still does not exist; a store seeded with `CveStore::open` + `upsert` + `set_kev([("CVE-2023-38408", 0)])` → `{"CVE-2023-38408"}`; a file holding `b"garbage"` → empty.
- [ ] **Step 4:** Run `cargo test -p netsec-assess external:: cvedb::`. Expected: compile errors.
- [ ] **Step 5:** Implement `http.rs`, `ct.rs`, `exposure.rs`, `kev_listed` (`rusqlite::Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)` after an `exists()` check, `SELECT kev FROM cve WHERE id = ?1` per id), `CannedFetch`.
- [ ] **Step 6:** Run `make lint && cargo test -p netsec-assess`. Expected: green.
- [ ] **Step 7: Commit.**

```bash
git add -- crates/assess/src/external crates/assess/src/cvedb/mod.rs
git commit -m "feat(assess): strict HTTPS client, crt.sh and InternetDB parsing" -m "Co-Authored-By: Claude Fable 5.2 <noreply@anthropic.com>"
```

---

### Task 4: The external run: gate, steps, audit, stored record and resolution

**Files:**
- Modify: `crates/assess/src/gate.rs` (`ExternalTarget`, `external_gate`), `crates/assess/src/external/mod.rs` (record types, store, merge, settings), `crates/assess/src/lib.rs` (re-exports)
- Create: `crates/assess/src/external/run.rs`
- Test: `gate.rs` tests, `external/mod.rs` tests, `external/run.rs` tests

**Interfaces (consumes):** Tasks 1 to 3 (`Engagement`, `Resolver`, `DnsUsage::sent_text`, `check_mx/spf/dmarc/dkim`, `Fetch`, `Capped`, `Pacer`, `url_for`, `service_host`, `parse_crtsh`, `hostnames_for`, `ct_findings`, `parse_internetdb`, `exposure_findings`, `kev_listed`, `AuditLog`).

**Interfaces (produces):**

```rust
// gate.rs
#[derive(Debug, Clone, Copy)]
pub enum ExternalTarget<'a> { Domain(&'a str), Address(Ipv4Addr) }
/// NotActive, then OutOfWindow (started_ms outside [starts_ms, ends_ms]), then OutOfScope.
pub fn external_gate(eng: &Engagement, target: ExternalTarget<'_>, started_ms: i64) -> GateDecision;

// external/mod.rs
pub const STEP_EMAIL: &str = "email"; pub const STEP_CT: &str = "ct"; pub const STEP_EXPOSURE: &str = "exposure";
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)] #[serde(rename_all = "lowercase")]
pub enum StepState { Ok, Failed, Skipped }
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StepStatus { pub step: String, pub state: StepState,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub message: Option<String>, pub at_ms: i64 }
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DomainHostnames { pub domain: String, pub names: Vec<String>, #[serde(default)] pub truncated: bool, pub updated_ms: i64 }
/// `state`: "done" | "cancelled" | "failed".
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExternalRecord { pub engagement_id: String, pub started_ms: i64, pub finished_ms: Option<i64>, pub state: String,
    pub steps: Vec<StepStatus>, pub hostnames: Vec<DomainHostnames>, pub findings: Vec<ExternalFinding> }
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExternalStore { records: Vec<ExternalRecord> }
impl ExternalStore {
    pub fn load(path: &Path) -> Result<Self, AssessError>;   // missing = empty; damaged = Err(Parse)
    pub fn save(&self, path: &Path) -> Result<(), AssessError>; // temp + rename, 0600
    pub fn get(&self, engagement_id: &str) -> Option<&ExternalRecord>;
    pub fn upsert(&mut self, r: ExternalRecord);
}
pub fn external_key(f: &ExternalFinding) -> String;           // "<target>|<check_id>|<condition>"
/// Prior findings seed the map, fresh ones replace severity/title/evidence/remediation and reopen;
/// a prior one not raised again becomes "resolved" only if (check_id, entry) is in `ok`.
/// Sorted by severity (highest first), then target, then check_id.
pub fn merge_external(existing: &[ExternalFinding], fresh: Vec<ExternalFinding>,
                      ok: &BTreeSet<(String, String)>, now_ms: i64) -> Vec<ExternalFinding>;
#[derive(Debug, Clone)]
pub struct ExternalSettings { pub crtsh: bool, pub crtsh_url: String, pub internetdb: bool,
    pub internetdb_url: String, pub dkim_selectors: Vec<String>, pub pace: Duration }
impl Default for ExternalSettings { /* crtsh true, DEFAULT_CRTSH_URL, internetdb false, DEFAULT_INTERNETDB_URL, [], 1 s */ }

// external/run.rs
pub struct ExternalEnv<'a> {
    pub resolver: &'a dyn Resolver, pub fetch: &'a dyn Fetch, pub cve_path: &'a Path, pub audit: &'a AuditLog,
    pub now: &'a (dyn Fn() -> i64 + Sync), pub progress: &'a (dyn Fn(String) + Sync), pub cancel: &'a CancellationToken,
}
pub async fn run_external(eng: &Engagement, settings: &ExternalSettings, env: &ExternalEnv<'_>,
                          existing: Option<&ExternalRecord>) -> ExternalRecord;

// lib.rs
pub use external::{ExternalFinding, ExternalRecord, ExternalSettings, ExternalStore, StepState};
pub use gate::{ExternalTarget, external_gate};
```

Run (spec "The run"): `started = now()`. Steps in order `email`, `ct`, `exposure`, each producing one `StepStatus` (`at_ms` = when it ended). Before each step and before each target: if `cancel` is set, the current step is `Failed` with message `"cancelled"`, later steps `Skipped` with `"run cancelled"`, record `state = "cancelled"`. Each target passes `external_gate(eng, target, started)` or is not looked up (a denied target makes its step `Failed`, message `"not authorised: {reason}"`).

- `email`: skipped `"no domains on the engagement"` when none; failed with `LookupError::NoResolver`'s text when `!resolver.has_servers()` (no query). Per domain (progress `"email: {d}"`): `take_usage()` (discard), `check_mx`, `check_spf` → audit `ext.spf` with `take_usage().sent_text()`; `check_dmarc` → audit `ext.dmarc`; `check_dkim(settings.dkim_selectors)` → audit `ext.dkim`. An outcome with `error: None` adds `(check_id, domain)` to `ok`.
- `ct`: skipped `"no domains on the engagement"`, else `"switched off in the daemon's config (external.crtsh = false)"`. Per domain (progress `"ct: {d}"`): pacer wait, `fetch.get(url_for(crtsh_url, "{domain}", d), CRTSH_MAX_BODY)` → audit `ext.ct` `"1 HTTPS request to {service_host}"`; parse; findings from `ct_findings(d, &hostnames, started)`; the domain's `DomainHostnames` replaced; `(ext.ct, d)` added to `ok` only when the answer is complete and not truncated. A fetch or parse error keeps the earlier `DomainHostnames`.
- `exposure`: skipped `"no public addresses on the engagement"`, else `"switched off in the daemon's config (external.internetdb = false)"`. Per address (progress `"exposure: {a}"`): pacer wait, `fetch.get(url_for(internetdb_url, "{address}", a), INTERNETDB_MAX_BODY)` → audit `ext.exposure` `"1 HTTPS request to {service_host}"`; `Status(404)` → no findings, ok; `cut` → error `"the answer is larger than 64 KiB"`; otherwise `exposure_findings(a, &db, &kev_listed(cve_path, &db.vulns))`, ok.
- A step with any target error is `Failed`, message `"{failed} of {total} lookups failed; {target}: {error}"` (first failure); its successful targets still count in `ok`. A cancelled or skipped step adds nothing to `ok`. Every audit entry: `ts_ms: now()`, `engagement_id`, `target` (domain or address), `intrusive: false`. An audit append error ends the run: current step `Failed` `"the audit log could not be written"`, later steps `Skipped` with the same text, `state = "failed"`.
- The record: `findings = merge_external(existing findings, fresh, &ok, now())`, hostnames of domains no longer on the engagement dropped, `finished_ms = Some(now())`, `state = "done"` unless set above.

- [ ] **Step 1: Failing gate tests** in `gate.rs`: `external_gate_allows_listed_targets` (domain `example.com` and address `1.1.1.1` on the engagement → `Allow`; window bounds inclusive); `external_gate_denies_off_list_targets` (`other.com`, `8.8.8.8` → `OutOfScope`; a subdomain `www.example.com` → `OutOfScope`); `external_gate_precedence` (closed → `NotActive` even off list and out of window; active, started after `ends_ms` → `OutOfWindow`).
- [ ] **Step 2: Failing store and merge tests** in `external/mod.rs`: `store_round_trip_is_private` (save/load equal, mode `0o600`); `missing_store_is_empty`; `damaged_store_is_an_error` (file `"{"` → `Err`); `key_format` (`external_key` of an SPF missing finding on `example.com` == `"example.com|ext.spf|missing"`); `merge_keeps_first_seen_and_reopens` (prior resolved, raised again → `open`, `first_seen_ms` kept, `last_seen_ms` = now); `merge_resolves_only_ok_entries` (prior on `example.com` and `example.org`, `ok = {("ext.spf","example.com")}` → only the first resolved).
- [ ] **Step 3: Failing run tests** in `external/run.rs` (engagement with `domains: ["example.com"]`, active, window around `NOW`; audit in a temp dir; `CannedResolver`, `CannedFetch`; `settings.pace = Duration::ZERO`):
  - `email_only_run`: `crtsh: false`, no addresses → steps `[(email, Ok), (ct, Skipped "switched off in the daemon's config (external.crtsh = false)"), (exposure, Skipped "no public addresses on the engagement")]`; `fetch.asked()` empty; audit entries are exactly `ext.spf`, `ext.dmarc`, `ext.dkim` with target `example.com`, `intrusive == false`, `sent` ending `"to 192.0.2.53"`.
  - `nothing_is_sent_for_targets_off_the_engagement`: `crtsh: true`, `internetdb: true`, address `1.1.1.1` → `fetch.asked() == [crt.sh URL for example.com, "https://internetdb.shodan.io/1.1.1.1"]`; every name in `resolver.asked()` is `example.com`, `_dmarc.example.com` or ends with `._domainkey.example.com`.
  - `closed_engagement_sends_nothing`: closed → no DNS name asked, no URL fetched, `email` step `Failed` with message starting `"not authorised"`.
  - `no_resolver_fails_email_only`: `CannedResolver::new().no_servers()`, `crtsh: true` → email `Failed` `"no DNS resolver left (loopback addresses are not used)"`, ct `Ok`.
  - `failed_step_keeps_and_resolves_nothing`: existing record with open `example.com|ext.spf|missing`; TXT `example.com` → `Err(Timeout)` → email `Failed`, message contains `"timed out"`; finding still `open`.
  - `ok_step_resolves_findings_not_raised_again`: same prior finding; TXT `example.com` → `Records(["v=spf1 -all"])` → `resolved`.
  - `cancelled_run_resolves_nothing`: pre-cancelled token, prior open finding → `state == "cancelled"`, steps `[(email, Failed "cancelled"), (ct, Skipped "run cancelled"), (exposure, Skipped "run cancelled")]`, finding unchanged, no audit entry.
  - `cut_crtsh_answer_does_not_resolve_hostname_findings`: prior open `old.example.com|ext.ct|expiry` (entry `example.com`); crt.sh body with 501 names not including `old.example.com` → finding still `open`; record hostnames for `example.com` have 500 names and `truncated == true`. With a complete answer that omits it → `resolved`.
  - `crtsh_failure_keeps_earlier_hostnames`: prior hostnames `["www.example.com"]`; fetch `Err(Timeout)` → ct `Failed` and hostnames unchanged.
  - `exposure_404_raises_nothing_and_resolves`: prior open `1.1.1.1|ext.exposure|listing`; fetch → `Err(Status(404))` → exposure `Ok`, finding `resolved`.
  - `exposure_over_cap_fails`: `Capped { cut: true, .. }` → exposure `Failed` with `"larger than 64 KiB"`.
  - `audit_failure_stops_the_run`: audit path in a missing directory → `state == "failed"`, email `Failed` `"the audit log could not be written"`, ct and exposure `Skipped` with the same text.
- [ ] **Step 4:** Run `cargo test -p netsec-assess gate:: external::`. Expected: compile errors.
- [ ] **Step 5:** Implement `external_gate`, the record types, `ExternalStore` (same shape as `Assessments`), `merge_external`, `ExternalSettings`, `run_external`.
- [ ] **Step 6:** Run `make lint && cargo test -p netsec-assess`. Expected: green.
- [ ] **Step 7: Commit.**

```bash
git add -- crates/assess/src/gate.rs crates/assess/src/lib.rs crates/assess/src/external
git commit -m "feat(assess): external run with gate, audit, stored record and resolution" -m "Co-Authored-By: Claude Fable 5.2 <noreply@anthropic.com>"
```

---

### Task 5: Protocol messages, `[external]` config and daemon wiring

**Files:**
- Modify: `crates/proto/src/v1/mod.rs` (`Topic::External`, client/server variants, `id()`), `crates/proto/src/v1/types.rs`, `crates/proto/src/v1/validate.rs`, `crates/proto/src/fixtures.rs`; regenerate `schema/`
- Modify: `crates/dns/src/sysdns/mod.rs` (`read_upstreams`)
- Modify: `crates/daemon/src/config.rs` (`ExternalConfig`, `Config.external`, validation), `crates/daemon/src/assess.rs` (actor), `crates/daemon/src/convert.rs` (`external_posture`), `crates/daemon/src/ipc.rs` (routing, capability, topic snapshot, tool), `crates/daemon/src/main.rs` (`assess::start` call)
- Test: `crates/proto/tests/validation.rs` (`mod external_messages`), `crates/daemon/src/config.rs` tests, `crates/daemon/src/assess.rs` tests, `crates/daemon/tests/replay_e2e.rs`

**Interfaces (consumes):** `ExternalStore`, `ExternalRecord`, `ExternalSettings`, `run_external`, `ExternalEnv`, `Resolver`, `DnsClient`, `NetTransport`, `Fetch`, `HttpFetch` (Tasks 2 to 4).

**Interfaces (produces):**

```rust
// proto types.rs
#[serde(deny_unknown_fields)] pub struct StartExternal { #[serde(default, skip_serializing_if = "Option::is_none")] pub id: Option<u64>, pub engagement_id: String }
#[serde(rename_all = "snake_case")] pub enum ExternalStepState { Ok, Failed, Skipped }
pub struct ExternalStep { pub step: String, pub state: ExternalStepState, #[opt] pub message: Option<String>, pub at_ms: i64 }
pub struct ExternalHostnames { pub domain: String, pub names: Vec<String>, #[serde(default)] pub truncated: bool }
pub struct ProtoExternalFinding { pub key: String, pub check_id: String, pub target: String, pub severity: Severity,
    pub title: String, pub evidence: String, pub remediation: String, pub state: String,
    pub first_seen_ms: i64, pub last_seen_ms: i64 }
/// Reply to start_external / get_external, pushed on topic `external` while a run is in progress.
pub struct ExternalPosture { #[opt] pub id: Option<u64>, pub engagement_id: String, pub running: bool,
    #[opt] pub progress: Option<String>, #[opt] pub started_ms: Option<i64>, #[opt] pub finished_ms: Option<i64>,
    #[opt] pub state: Option<String>, #[serde(default)] pub steps: Vec<ExternalStep>,
    #[serde(default)] pub hostnames: Vec<ExternalHostnames>, #[serde(default)] pub findings: Vec<ProtoExternalFinding>,
    pub crtsh: bool, pub internetdb: bool }
// mod.rs
ClientMessage::StartExternal(StartExternal)   // "start_external"
ClientMessage::CancelExternal(Simple)         // "cancel_external"
ClientMessage::GetExternal(EngagementRef)     // "get_external"
ServerMessage::ExternalPosture(ExternalPosture) // "external_posture"
Topic::External                               // "external"

// sysdns/mod.rs
/// The network's own servers, read once through a fresh read-only store session
/// (same selection as the forwarder: netsec's service and loopback dropped).
pub fn read_upstreams() -> std::io::Result<Vec<SocketAddr>>;

// daemon config.rs
#[derive(Debug, Clone, Deserialize)] #[serde(deny_unknown_fields, default)]
pub struct ExternalConfig { pub enabled: bool, pub path: PathBuf, pub crtsh: bool, pub crtsh_url: String,
    pub internetdb: bool, pub internetdb_url: String, pub dkim_selectors: Vec<String>, pub resolvers: Vec<String> }
impl ExternalConfig { pub fn settings(&self) -> netsec_assess::ExternalSettings; pub fn resolver_ips(&self) -> Vec<IpAddr>; }

// daemon assess.rs
pub struct Seams { /* existing */ pub fetch: Arc<dyn Fetch>,
    pub system_resolvers: Arc<dyn Fn() -> std::io::Result<Vec<SocketAddr>> + Send + Sync>,
    pub make_resolver: Arc<dyn Fn(Vec<SocketAddr>) -> Arc<dyn Resolver> + Send + Sync> }
pub fn start(cfg: &AssessConfig, ext: &ExternalConfig, allowed: Result<(), String>, devices: DevicesHandle, hub: HubHandle, env: Arc<dyn Env>) -> (AssessHandle, JoinHandle<()>);
pub fn start_with(cfg: &AssessConfig, ext: &ExternalConfig, allowed: Result<(), String>, hub: HubHandle, seams: Seams) -> (AssessHandle, JoinHandle<()>);
pub struct AssessHandle { /* existing */ pub external_enabled: bool }
impl AssessHandle { pub async fn external_snapshot(&self, id: Option<u64>) -> Vec<ServerMessage>; }
/// Configured resolvers (port 53) when any, else the system's; loopback and unspecified dropped.
fn external_resolvers(configured: &[IpAddr], system: &dyn Fn() -> std::io::Result<Vec<SocketAddr>>) -> Vec<SocketAddr>;
enum JobKind { Run, Update, External }   // CrashGuard and JobMsg::Crashed carry it instead of `run: bool`
// JobMsg gains External(String) (progress) and ExternalDone(Result<ExternalRecord, String>)
// convert.rs
pub fn external_posture(id: Option<u64>, engagement_id: &str, rec: Option<&ExternalRecord>,
                        progress: Option<&str>, crtsh: bool, internetdb: bool) -> p::ExternalPosture; // running = progress.is_some()
```

Config defaults and validation (spec "Config", path per the Decisions section): `enabled = true`, `path = "/usr/local/etc/netsec/external.json"`, `crtsh = true`, `crtsh_url = DEFAULT_CRTSH_URL`, `internetdb = false`, `internetdb_url = DEFAULT_INTERNETDB_URL`, `dkim_selectors = []`, `resolvers = []`. `validate()` adds: `external.path must be absolute`; `external.crtsh_url must be an https:// address containing {domain}` (starts with `https://`, at most 512 chars, no whitespace, exactly one `{domain}`); the same for `internetdb_url` with `{address}`; `external.dkim_selectors holds at most 32 selectors of [a-z0-9._-]` (each 1..=63); `external.resolvers holds at most 8 IP addresses`; `external.resolvers: {r:?} is not an IP address`; `external.resolvers: {r} is a loopback address`.

Actor: fields `ext_cfg: ExternalConfig`, `ext_settings: ExternalSettings`, `external_path: PathBuf`, `external: ExternalStore`, `ext_damaged: Option<String>`, `ext: Option<ExtJob { engagement_id, cancel, progress: String }>`. `start_with` loads the store; on `Err` sets `ext_damaged = Some("external.json is damaged ({e}); external runs are off until it is moved aside")` and never saves. `busy()` = `run || upd || ext`; `start_assessment` and `update_cve` use it (their message text unchanged). `publish_on(topic, msg)`; existing `publish` calls it with `Topic::Assess`.

- `start_external`: `refused()` → `unavailable`; `!ext_cfg.enabled` → `unavailable` `"external checks are off (external.enabled = false)"`; `ext_damaged` → `unavailable` with it; `busy()` → `busy` `"an assessment, an external run or a CVE update is already running"`; unknown → `not_found`; closed → `not_authorised` `"the engagement is closed"`; outside the window → `not_authorised` (same text as `start_assessment`); no domains and no addresses → `not_authorised` `"this engagement lists no domains or public addresses"`. Then `spawn_local_job("assess-external", …)`: on that thread `external_resolvers(&ext_cfg.resolver_ips(), &*system_resolvers)`, `make_resolver(..)`, `run_external(..)` with progress sent as `JobMsg::External`, ending with `JobMsg::ExternalDone`. Sets `ext`, publishes the running posture on `Topic::External`, replies it.
- `cancel_external`: cancels a running external run; replies `ok`.
- `get_external`: unknown → `not_found`; `ext_damaged` → `unavailable` with it; else the posture (`progress` = the job's when it runs for this engagement).
- `JobMsg::External(p)`: store `p`, publish the posture on `Topic::External`. `ExternalDone(Ok(r))`: `ext = None`, `external.upsert(r)`, save (log on error), publish final posture (`running: false`). `Err(m)` / crash: `ext = None`, publish the stored posture and `error(None, Internal, m)` on `Topic::External`.
- `close_engagement` and `update_engagement` treat a running external run of that engagement as they treat a device run (cancel on close; `busy` on update).
- `shutdown` also cancels and waits for `ext`.
- `external_snapshot`: the running posture, if any. `fit_external` (in `assess.rs`, like `fit_findings`): evidence cut to `EVIDENCE_SHORT`, then each hostname list cut to 50 with `truncated = true`, until it fits `FRAME_BUDGET`.

ipc: route `StartExternal | CancelExternal | GetExternal` to `assess.call`; `Topic::External` snapshot from `assess.external_snapshot(id)`; capability `"external"` always listed; `ToolInfo { id: "assess.external", name: "External posture (DNS, crt.sh, InternetDB)", enabled: assess.external_enabled }` where `external_enabled = allowed.is_ok() && ext.enabled && ext_damaged.is_none()`. `main.rs`: `assess::start(&assess_cfg, &cfg.external, …)`. Real seams: `fetch` = `HttpFetch::new()` (on `Err`, log and set `external_enabled` false via a `Fetch` that always answers `FetchError::Network`), `system_resolvers = Arc::new(netsec_dns::sysdns::read_upstreams)`, `make_resolver = Arc::new(|s| Arc::new(DnsClient::new(s, NetTransport)))`.

- [ ] **Step 1: Failing proto tests** (`mod external_messages`): `requests_round_trip_and_validate` for `{"type":"start_external","id":72,"engagement_id":"abc"}`, `{"type":"cancel_external","id":73}`, `{"type":"get_external","id":74,"engagement_id":"abc"}`; `bad_input_is_rejected` (`start_external` with `"engagement_id":"../x"` or an extra field); `topic_external_parses` (`{"type":"subscribe","topics":["external"]}`); `posture_without_optional_fields_decodes` (`{"type":"external_posture","engagement_id":"e","running":false,"crtsh":true,"internetdb":false}`). Fixtures: `client_start_external` (72), `client_cancel_external` (73), `client_get_external` (74), `server_external_posture` (id 72, running false, steps email ok / ct failed `"1 of 1 lookups failed; example.com: the request timed out"` / exposure skipped `"switched off in the daemon's config (external.internetdb = false)"`, one hostnames entry `example.com` with `["example.com","www.example.com"]`, one finding `example.com|ext.dmarc|p_none` Medium, `crtsh: true`, `internetdb: false`). Run `cargo test -p netsec-proto`; expected compile errors. Implement; `make schema`; run again; expected pass.
- [ ] **Step 2: Failing config tests** in `config.rs`: `external_defaults` (all defaults above; `Config::default().validate()` ok); `external_rejects_bad_values` (each of: `path = "external.json"`, `crtsh_url = "http://crt.sh/?q={domain}"`, `crtsh_url = "https://crt.sh/"`, `internetdb_url = "https://x/{domain}"`, `dkim_selectors = ["Bad Sel"]`, `resolvers = ["x"]`, `resolvers = ["127.0.0.1"]`, an unknown key `[external]\nshodan = true` fails); `external_settings_from_config` (`internetdb = true`, `dkim_selectors = ["custom"]` → `settings().internetdb && settings().dkim_selectors == ["custom"] && settings().pace == 1 s`).
- [ ] **Step 3: Failing actor tests** in `assess.rs` (extend `rig_with` with an `ExternalConfig { path: d.join("external.json"), ..Default::default() }`, a `FakeFetch` and a `FakeResolver` that answers every TXT/MX with `NxDomain`, optionally waits on a `Semaphore`, and records names; `system_resolvers` returns `[192.0.2.53:53]`):
  - `external_resolvers_choice`: configured `[1.1.1.1]` → `[1.1.1.1:53]` and `system` not called; configured empty → system's list minus `127.0.0.1:53`; system `Err` → empty.
  - `external_run_needs_no_network_inventory_or_cve_db`: `FakeEnv` with no attachment, empty inventory, an external-only engagement (`domains: ["example.com"]`) → `start_external` replies `ExternalPosture { running: true, .. }`; a later push has `running: false`, steps email `Ok`; `ExternalStore::load(external.json)` has the record.
  - `external_refused_when_not_allowed`: `allowed = Err("replay mode")` → `Unavailable`; `enabled = false` → `Unavailable`; closed → `NotAuthorised`; window in the future → `NotAuthorised`; ranges only → `NotAuthorised`; unknown id → `NotFound`. In each case the resolver saw no name.
  - `one_job_at_a_time`: a held external run → `start_assessment` `Busy`, `update_cve_db` `Busy`, a second `start_external` `Busy`; a held device run → `start_external` `Busy`.
  - `external_pushes_only_on_external_topic`: every `Event` whose payload decodes to `ExternalPosture` has `topic == Topic::External`; none on `Topic::Assess`.
  - `damaged_external_json_is_reported_and_kept`: write `"{"` to `external.json` before start → `get_external` and `start_external` reply `Unavailable` with a message containing `"damaged"`; file still `"{"` after `shutdown`.
  - `cancel_and_close_stop_the_run`: a held run, `cancel_external` → final posture `state == Some("cancelled")`; same with `close_engagement`.
  - `get_external_without_a_run`: posture with `running: false`, empty steps, `crtsh: true`, `internetdb: false`.
- [ ] **Step 4: Failing e2e assertion** in `crates/daemon/tests/replay_e2e.rs` `devices_refused_in_replay`: welcome capabilities contain `"external"`; `{"type":"start_external","id":91,"engagement_id":"e1"}` answers an `Error` with code `Unavailable` and id 91.
- [ ] **Step 5:** Run `cargo test -p netsecd`. Expected: compile errors, then the new tests fail.
- [ ] **Step 6:** Implement `read_upstreams` (no unit test: a thin wrapper over the tested `select_upstreams`, reading configd only), config, actor, convert, ipc, main.
- [ ] **Step 7:** Run `make lint && make test`. Expected: green.
- [ ] **Step 8: Commit.**

```bash
git add -- crates/proto crates/dns/src/sysdns/mod.rs crates/daemon schema
git commit -m "feat(daemon): external posture runs behind the external capability" -m "Co-Authored-By: Claude Fable 5.2 <noreply@anthropic.com>"
```

---

### Task 6: Report: authorisation lists, summary sentence and the External posture section

**Files:**
- Modify: `crates/assess/src/report.rs`, `crates/daemon/src/assess.rs` (`get_report`), `crates/assess/tests/recog_epss.rs` (call site)
- Test: `crates/assess/tests/report.rs`, `crates/daemon/src/assess.rs` tests

**Interfaces (consumes):** `ExternalRecord`, `StepState`, `STEP_*`, `Engagement::{domains, public_addresses}`.

**Interfaces (produces):**

```rust
pub fn render_report(eng: &Engagement, a: Option<&Assessment>, ext: Option<&ExternalRecord>, audit: &[AuditEntry],
                     tool_version: &str, inventory_scanned_ms: i64, now_ms: i64) -> String;
```

Content (spec "Report"):
- Authorisation card: `Testing was limited to the agreed scope: private ranges {r}; domains {d}; public addresses {a}.` listing only non-empty parts (ranges only → the current sentence text with `private ranges ` prefix).
- `a == None`: the device methodology line, Recommended actions, Affected devices and the two device finding sections are replaced by `<p class="muted">No device assessment was run for this engagement.</p>`; summary cards count 0.
- Executive summary, when `ext` is `Some`: `<p>External posture: {n} open finding(s): {k} high, {k} medium, ….</p>` listing non-zero severities from critical to info; `n == 0` → `External posture: no open findings.`
- After the Potential section (or the "No device assessment" line) and before the appendix, when `ext` is `Some`: `<section><h2>External posture</h2>`; `Last run: {datetime(started)}` plus ` (cancelled)` / ` (stopped: the audit log could not be written)`; a table Source/State with rows `Email records (DNS)`, `Certificate transparency (crt.sh)`, `Shodan InternetDB`: `OK`, `Failed: {message}`, `Not run: switched off` when the message contains `switched off`, else `Not run: {message}`; the "What was sent" note `What was sent: TXT and MX queries to this Mac's DNS resolvers; one HTTPS request per domain to crt.sh; when switched on, one HTTPS request per public address to Shodan InternetDB. Nothing was sent to the client's systems. When this Mac was on the client's network, its DNS resolver may have been the client's own server.`; open findings sorted by severity as cards (`card sev-{s}`, badge, title, `Target`, evidence in `<pre>`, `steps_html(remediation)`); per domain `<h3>{domain} ({n} hostnames)</h3><p>{names, comma separated}</p>` plus `<p class="muted">List cut at 500 hostnames.</p>` when truncated. All text through `esc`.
- Daemon `get_report`: `not_found` `"no assessment or external run has been run for this engagement"` only when both are missing; passes `self.assessments.get(eid)` and `self.external.get(eid)`; `inventory_scanned_ms` falls back to the external record's `started_ms` without a device assessment.

- [ ] **Step 1: Failing tests** in `crates/assess/tests/report.rs` (helpers `eng_ext()` with `domains: ["example.com"]`, `public_addresses: [1.1.1.1]`, and `record(findings, steps)`; update existing calls to `render_report(&e, Some(&a), None, …)`):
  - `authorisation_lists_domains_and_addresses`: the text between `<h2>Authorisation</h2>` and the next `</section>` contains `"domains example.com"` and `"public addresses 1.1.1.1"`.
  - `external_section_only_with_a_record`: `None` → no `"External posture"`; `Some` → `<h2>External posture</h2>` appears after `"Potential"` and before `"Appendix: record of authorised activity"`.
  - `external_sources_and_what_was_sent`: steps email Ok, ct Failed `"1 of 1 lookups failed; example.com: the request timed out"`, exposure Skipped `"switched off in the daemon's config (external.internetdb = false)"` → contains `"OK"`, `"Failed: 1 of 1 lookups failed"`, `"Not run: switched off"`, `"Nothing was sent to the client's systems."`.
  - `external_findings_have_numbered_steps_and_hostnames`: one Medium finding with a two-line remediation → `<ol class="steps">`; hostnames `["example.com","www.example.com"]`, truncated → `"example.com (2 hostnames)"` and `"List cut at 500 hostnames."`.
  - `summary_counts_open_external_findings`: 1 High, 2 Low open, 1 resolved → contains `"External posture: 3 open finding(s): 1 high, 2 low."`.
  - `hostile_external_text_is_escaped`: hostname `"<script>x</script>.example.com"` → `"&lt;script&gt;"` present, `"<script>x"` absent.
  - `report_without_device_assessment`: `a = None` → contains `"No device assessment was run for this engagement."`, no `"Confirmed and likely findings"`.
  Daemon test `report_for_external_only_engagement`: after an external run, `get_report` → `Report` whose html contains `"External posture"`.
- [ ] **Step 2:** Run `cargo test -p netsec-assess --test report`. Expected: compile errors.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run `make lint && make test`. Expected: green.
- [ ] **Step 5: Commit.**

```bash
git add -- crates/assess/src/report.rs crates/assess/tests crates/daemon/src/assess.rs
git commit -m "feat(assess): external posture in the report" -m "Co-Authored-By: Claude Fable 5.2 <noreply@anthropic.com>"
```

---

### Task 7: App: external scope fields, External posture card, model and tests

**Files:**
- Modify: `app/Sources/NetsecKit/Protocol.swift` (`Topic.external`, `Engagement.domains/publicAddresses`, `EngagementDraft.domains/publicAddresses`, client cases, `ServerMessage.externalPosture`, new types)
- Create: `app/Sources/NetsecKit/ExternalModel.swift`, `app/Sources/NetsecApp/Views/ExternalPostureSection.swift`, `app/Sources/NetsecApp/Views/ExternalScopeEditor.swift`
- Modify: `app/Sources/NetsecKit/NetworkStore.swift` (model, capability, subscribe, routing, send), `app/Sources/NetsecApp/Views/EngagementEditor.swift`, `app/Sources/NetsecApp/Views/AssessView.swift`
- Test: `app/Tests/NetsecAppTests/ExternalModelTests.swift`, `app/Tests/NetsecAppTests/ProtocolTests.swift`

**Interfaces (consumes):** wire names and fixtures of Tasks 1 and 5.

**Interfaces (produces):**

```swift
public enum Topic { …, external }
public struct Engagement { …; public var domains: [String]; public var publicAddresses: [String] } // decodeIfPresent ?? [], init params default []
public struct EngagementDraft { …; public var domains: [String]; public var publicAddresses: [String] } // keys only when non-empty
// ClientMessage
case startExternal(id: UInt64, engagementId: String)
case cancelExternal(id: UInt64)
case getExternal(id: UInt64, engagementId: String)
/// update_engagement with only `domains` and `public_addresses`.
case updateExternalScope(id: UInt64, engagementId: String, domains: [String], publicAddresses: [String])
// ServerMessage
case externalPosture(ExternalPosture)   // "external_posture"; replyID = id
public enum ExternalStepState: String, Codable, Sendable, Hashable { case ok, failed, skipped, unknown } // unknown fallback
public struct ExternalStep: Codable, Sendable, Hashable { step: String; state: ExternalStepState; message: String?; atMs: Int64 }
public struct ExternalHostnames: Codable, Sendable, Hashable { domain: String; names: [String]; truncated: Bool }
public struct ExternalFinding: Codable, Sendable, Hashable, Identifiable { key, checkId, target: String; severity: Severity;
    title, evidence, remediation, state: String; firstSeenMs, lastSeenMs: Int64; var id: String { key } }
public struct ExternalPosture: Codable, Sendable, Hashable { id: UInt64?; engagementId: String; running: Bool; progress: String?;
    startedMs, finishedMs: Int64?; state: String?; steps: [ExternalStep]; hostnames: [ExternalHostnames];
    findings: [ExternalFinding]; crtsh: Bool; internetdb: Bool }   // lists default [], crtsh true, internetdb false

// ExternalModel.swift
public struct SourceRow: Sendable, Hashable { public var name: String; public var state: String; public var detail: String? }
public enum ExternalText {
    public static let unsupported = "This version of netsecd has no external checks."
    public static let sentLine = "A run sends DNS queries (TXT and MX) to this Mac's DNS resolvers, each domain name to crt.sh and, when switched on, each public address to Shodan InternetDB. Nothing is sent to the client's systems; when this Mac is on the client's network, its DNS resolver may be the client's own server."
    public static let internetdbOff = "Switched off in the daemon's config: Shodan InternetDB is free for non-commercial use only, and client work needs a Shodan enterprise licence."
    public static func sourceRows(_ p: ExternalPosture?) -> [SourceRow]
    public static func parseDomains(_ text: String) -> [String]     // split , ; whitespace; lower-cased; one trailing dot dropped; no duplicates
    public static func parseAddresses(_ text: String) -> [String]   // split like parseScope; no duplicates
}
@MainActor @Observable public final class ExternalModel {
    public var supported: Bool?
    public private(set) var posture: ExternalPosture?
    public private(set) var engagementID: String?
    public private(set) var runError: String?
    public private(set) var actionError: String?
    public private(set) var isStarting: Bool
    @ObservationIgnored public var send: (@MainActor (_ make: (UInt64) -> ClientMessage, _ reply: @escaping @MainActor (ServerMessage) -> Void) -> Void)?
    public var isRunning: Bool                                       // posture?.running == true
    public var openFindings: [ExternalFinding]                       // state != "resolved", severity desc, then target
    public func reset()
    public func load(_ engagementID: String)                         // get_external; clears posture of another engagement
    public func runBlockedReason(_ e: Engagement?) -> String?
    public func start(_ e: Engagement)
    public func cancel()
    public func updateScope(_ engagementID: String, domains: [String], publicAddresses: [String],
                            completion: @escaping @MainActor (Result<Void, RequestError>) -> Void)
    public func apply(_ msg: ServerMessage)                          // externalPosture for engagementID only
}
```

`runBlockedReason`: `supported == false` → `ExternalText.unsupported`; nil engagement → `"Choose an engagement."`; closed → `"This engagement is closed."`; no domains and no addresses → `"Add domains or public addresses to this engagement first."`; running → `"An external run is already running."`. `sourceRows`: three rows named `Email records (DNS)`, `Certificate transparency (crt.sh)`, `Shodan InternetDB`; state `OK`, `Failed`, `Not run`, or `Not run yet` without a step; `detail` = the step's message, except InternetDB with `posture.internetdb == false`, whose state is `Switched off` and detail `internetdbOff` (also before any run); crt.sh with `crtsh == false` → `Switched off`, detail `"Switched off in the daemon's config."`.

NetworkStore: `public let external = ExternalModel()`; `external.supported = client.capabilities.contains("external")`; topic `.external` appended only when supported; `case .externalPosture: external.apply(msg)`; `send` closure as for `assess`; `AssessView` calls `store.external.load(id)` when the selection changes.

Views: `EngagementEditor` shows "Domains" and "Public addresses" fields (monospaced, prompts `example.com` and `203.0.113.10`, help texts naming the rules) only when `store.external.supported == true`; `canSave` needs client, authorised by, window, and at least one of ranges, domains, addresses (ranges required when unsupported); the footer adds `Domains and public addresses are looked up at third parties only; see External posture.`. `ExternalScopeEditor` (sheet, width 540, fields prefilled from the engagement, "Save" sends `updateScope`, errors shown inline like `EngagementEditor`). `AssessView.engagementSection` lists domains and addresses and, for an active engagement with `external.supported == true`, a button `Edit External Scope…`. `ExternalPostureSection(engagement:)` is a `Section("External posture")` placed after the device findings: Run / Cancel buttons (disabled with `runBlockedReason` as help), progress text while running, one row per `SourceRow` (detail as secondary text), open findings with `ExternalFindingRow` (same layout as `FindingRow`: severity badge, title, target in place of device, `FindingInspector`-style popover with evidence and numbered steps; no Acknowledge), a `DisclosureGroup("Hostnames (\(n))")` per domain, and `ExternalText.sentLine` as footer. Hidden entirely when `store.external.supported != true`.

- [ ] **Step 1: Failing tests.** `ProtocolTests` (`externalMessages`): `server_external_posture.json` decodes with `steps.count == 3`, `steps[1].state == .failed`, `findings[0].key == "example.com|ext.dmarc|p_none"`, `!internetdb`; `server_engagements.json` item has `domains == ["example.com"]` and `publicAddresses == ["203.0.113.10"]`; client pairs `(.startExternal(id: 72, engagementId: eid), "client_start_external.json")`, `(.cancelExternal(id: 73), "client_cancel_external.json")`, `(.getExternal(id: 74, engagementId: eid), "client_get_external.json")`, `(.updateExternalScope(id: 71, engagementId: eid, domains: ["example.com"], publicAddresses: ["203.0.113.10"]), "client_update_engagement_external.json")`, and `.createEngagement(id: 70, draft:)` with scope `[]`, domains and addresses → `client_create_engagement_external.json`; an old engagement without the keys decodes with empty lists. `ExternalModelTests`:
  - `draftOmitsEmptyExternalLists`: the existing draft of `assessmentMessages` still equals `client_create_engagement.json` (no `domains` key).
  - `runIsBlockedWithAClearReason`: each reason above, in order.
  - `startSendsTheEngagementAndAppliesThePosture`: harness answers `start_external` with a running posture → `isRunning`; a push with `running: false` for the same engagement → not running; a push for another engagement is ignored.
  - `refusalsAreSurfaced`: `start_external` answered `busy` "…already running" → `runError` holds the text, `isStarting == false`.
  - `sourceRowsExplainInternetdbOff`: `sourceRows(nil)` third row state `"Switched off"`, detail `ExternalText.internetdbOff`, which contains `"non-commercial"` and `"enterprise licence"`; with steps → `OK` / `Failed` with the message.
  - `openFindingsSortAndHideResolved`.
  - `parsesDomainsAndAddresses`: `parseDomains("Example.COM., mail.example.com\nexample.com") == ["example.com", "mail.example.com"]`; `parseAddresses("1.1.1.1, 8.8.8.8 1.1.1.1") == ["1.1.1.1", "8.8.8.8"]`.
  - `updateScopeSendsOnlyTheTwoLists`: the sent message encodes to keys exactly `["domains","engagement_id","id","public_addresses","type"]`.
- [ ] **Step 2:** Run `cd app && swift test`. Expected: compile errors.
- [ ] **Step 3:** Implement Protocol, model, store wiring, views.
- [ ] **Step 4:** Run `make lint && make test` and `make build` (the app compiles). Expected: green.
- [ ] **Step 5: Commit.**

```bash
git add -- app/Sources app/Tests
git commit -m "feat(app): external scope on engagements and the External posture card" -m "Co-Authored-By: Claude Fable 5.2 <noreply@anthropic.com>"
```

---

### Task 8: README, PROTOCOL.md, config example and Makefile

**Files:**
- Modify: `README.md`, `docs/PROTOCOL.md`, `packaging/netsecd.toml.example`, `Makefile`
- Test: `crates/daemon/src/config.rs` (the example parses), `make lint`, `make test`

Content:
- `packaging/netsecd.toml.example`: an `[external]` section after `[assess]` with the spec's keys and the default path from the Decisions section, comments: what runs (`Checks the engagement's domains (SPF, DMARC, DKIM, crt.sh) and public addresses (Shodan InternetDB) through third-party lookups only; nothing is sent to the client's systems.`), `crtsh_url`/`internetdb_url` must be https, the spec's two-line Shodan licence comment above `internetdb = false`, `# Empty: use this Mac's system resolvers.` above `resolvers = []`.
- `README.md`, new `### External posture` under `## Assessment`: what is checked (the three questions and the finding table in short form, DKIM's "cannot be ruled out" caveat, Shodan's CVEs "not verified by netsec"); what is sent where (DNS queries to this Mac's resolvers or `external.resolvers`, one HTTPS request per domain to crt.sh, one per address to InternetDB when switched on, at most one request per second per service; the customer's own resolver exception); the gate (assessment allowed, `external.enabled`, active engagement inside its window at start, only listed targets, one job at a time, no network attachment, inventory or CVE database needed; KEV list read when present); results in `external.json`, resolution rules in one paragraph; the Shodan licence note with the quoted terms sentence from the spec; "Not verified" (InternetDB's answer for an address without data, its rate limits and IPv6; crt.sh's terms, rate limits and reliability, it is known to time out; the crt.sh URL form is undocumented, hence configurable). Config reference: the `[external]` keys. Known limitations: no DNSSEC/CAA/MTA-STS/TLS-RPT/BIMI, DKIM selectors cannot be listed, the domain is taken as the organisational domain, IPv4 addresses only, no scheduled runs, external findings cannot be acknowledged. Install/uninstall file lists: `/usr/local/etc/netsec/external.json`.
- `docs/PROTOCOL.md`, under "Assessment": `domains` and `public_addresses` on `create_engagement`, `update_engagement` and the engagement item (sent only to a daemon with capability `external`); the empty-scope rule; `start_external`, `cancel_external`, `get_external`, `external_posture` with every field; topic `external`; errors `not_authorised`, `busy`, `unavailable`, `not_found` and when each is sent; the shared job slot.
- `Makefile`: `EXTERNAL := $(CONF_DIR)/external.json`; `$(EXTERNAL)` in the `verify-removed` list; a `status` line `external: posture results present ($(EXTERNAL))` / `external: no external run yet ($(EXTERNAL))` / root-only variant, as the `intel` line.

- [ ] **Step 1: Failing test** in `config.rs`: `example_config_has_external_section` reads `include_str!("../../../packaging/netsecd.toml.example")` (as `example_config_parses` does), asserts `text.contains("[external]")` and `text.contains("enterprise licence")`, parses it and asserts `cfg.external.path == PathBuf::from("/usr/local/etc/netsec/external.json")` and `!cfg.external.internetdb`.
- [ ] **Step 2:** Run `cargo test -p netsecd config`. Expected: fails on `text.contains("[external]")`.
- [ ] **Step 3:** Write the four files. Read each README sentence against the code: every claim names behaviour a test in Tasks 1 to 7 covers, or is marked unverified.
- [ ] **Step 4:** Run `make lint && make test`. Expected: green.
- [ ] **Step 5: Commit.**

```bash
git add -- README.md docs/PROTOCOL.md packaging/netsecd.toml.example Makefile crates/daemon/src/config.rs
git commit -m "docs: external posture in README, PROTOCOL.md, config example and Makefile" -m "Co-Authored-By: Claude Fable 5.2 <noreply@anthropic.com>"
```

---

## Spec coverage

| Spec section | Task |
|---|---|
| Engagement (lists, rules, empty ranges, audit `engagement.scope`, protocol fields) | 1 |
| Gate | 4 (`external_gate`), 5 (allowed, `external.enabled`, window, job slot) |
| The run (steps, skips, audit per check per target, window once) | 4 |
| DNS client | 2 (client), 5 (resolver sourcing) |
| HTTPS client | 3 |
| Checks and findings: SPF, DMARC, DKIM, no MX | 2 |
| Certificate transparency, Exposure | 3 |
| Stored results, resolution, damaged file | 4, 5 |
| Protocol | 1, 5 |
| Config | 5, 8 |
| Report | 6 |
| App | 7 |
| Docs | 8 |
