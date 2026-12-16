# DNS local resolver (Phase 4) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A forwarding DNS resolver inside `netsecd` that the Mac uses through a temporary configd override, with domain blocking from the user's own rules, an in-memory query log and a DNS page in the app.

**Architecture:** A new OS-free crate `netsec-dns` holds the forwarder (UDP and TCP on loopback, concurrent, reply matching, limits) and a decision trait. A `sysdns` module in the same crate, with the only `unsafe`, owns the configd session: it adds the `supplemental` override key, polls the network's own DNS servers and removes the key on stop. A daemon actor (`daemon/src/dns.rs`) wires both to the hub, which already owns rules, alerts and the DNS log. The app replaces the DNS placeholder with a live page.

**Tech Stack:** Rust 2024 (tokio, hickory-proto, core-foundation and core-foundation-sys, all already workspace dependencies: no new crates), SystemConfiguration.framework through FFI, SwiftUI on macOS 26.

**Spec:** `docs/superpowers/specs/2026-12-16-dns-resolver-design.md`. Section 11 (spike results) overrides sections 7.2, 7.4 and 7.6 where they differ.

## Global Constraints

- Protocol version stays 1; every change is an addition. Existing fields keep their types (`DnsEvent.server` stays a required `Endpoint`).
- `unsafe` only in `crates/dns/src/sysdns/ffi.rs`; the crate's `Cargo.toml` allows it with a comment naming that file (as `crates/scan/Cargo.toml` does for `route.rs`).
- No new crate downloads. Workspace dependencies only.
- The daemon never runs an external program. No `networksetup`, no `scutil`.
- The override is the spike's layout, exactly: key `State:/Network/Service/netsec/DNS`, added with `SCDynamicStoreAddTemporaryValue`, value `{ServerAddresses: ["127.0.0.1"], SupplementalMatchDomains: [""], SupplementalMatchOrders: [0], SearchOrder: 1}`.
- Saved configuration (`Setup:` keys, preferences) is never written. Only that one `State:` key.
- The resolver binds `127.0.0.1:53` only in the daemon (spec 11 "Loopback address": `[::1]` is not advertised, so it is not bound). Tests bind `127.0.0.1:0`.
- Upstreams come from the network's own `State:/Network/Service/<id>/DNS` keys on the primary interface, IPv4 and IPv6 (link-local with scope), never our key, never `State:/Network/Global/DNS`, never `/etc/resolv.conf`. Loopback and unspecified addresses are dropped. No built-in fallback server: no upstream → SERVFAIL.
- Defaults: `upstream_timeout_ms = 1000`, `max_in_flight = 512`, `log_len = 10000`, `allowed = true`. The resolver is **off** until the user turns it on; the on/off choice is saved in `/usr/local/etc/netsec/resolver.json`.
- Blocked answer: NXDOMAIN with no upstream query. DNS-level blocking applies only to enabled block rules whose only condition is a host (no app, JA4, net, direction, proto or port).
- Enforcement off (`--no-enforce`, backend `none`, or replay): forward normally, log `blocked_by = <rule>` with `enforced = false`, count the hit, raise the rule alert marked not enforced.
- Alert keys: rule hits from DNS reuse `rule:<id>:dns:<name>`; the gap alert is `dns:gap`.
- Shutdown removes the override **first**, before stopping anything else, and does not wait for queries in progress.
- Marker file `/usr/local/var/netsec/resolver.marker` (survives reboot), heartbeat at most once a minute, removed on clean shutdown and by `make uninstall`.
- `--no-dns` and `[dns] allowed = false` both mean: never bind, never touch configd, `set_resolver {enabled: true}` → error `unavailable`. Replay mode implies `--no-dns`.
- Query log is memory only.

## Review Focus

1. **The resolver task dies while the daemon lives** (panic, socket error): the override would point at nothing. Expected: the actor removes the override within 1 s and status says why. Test `override_removed_when_resolver_stops` (Task 5).
2. **The network has no DNS servers or the Mac changes networks** (Wi‑Fi to Ethernet, a network that offers none): expected SERVFAIL at once, not a timeout per query, and status "no DNS servers on this network"; new servers used within one poll. Tests `no_upstream_is_servfail_fast` (Task 1) and `upstreams_follow_primary_interface` (Task 2).
3. **A local query flood beyond `max_in_flight`:** expected SERVFAIL for the excess, bounded memory, normal service after. Test `over_limit_is_servfail` (Task 1).
4. **A rule changed or deleted while the resolver runs:** expected the next query uses the new rules; no restart. Test `policy_follows_rule_changes` (Task 4).
5. **Port 53 already taken** (another local DNS server): expected no override added, resolver reported off with the reason, the Mac's DNS untouched. Test `bind_failure_adds_no_override` (Task 5).

---

### Task 1: `netsec-dns` forwarder

**Files:**
- Create: `crates/dns/Cargo.toml` (package `netsec-dns`; deps `tokio`, `hickory-proto`, `thiserror`, `tracing`; workspace lints)
- Create: `crates/dns/src/lib.rs`, `crates/dns/src/forward.rs`, `crates/dns/src/policy.rs`
- Modify: root `Cargo.toml` `[workspace.dependencies]`: `netsec-dns = { path = "crates/dns" }`
- Test: `crates/dns/tests/forward.rs` (fake upstreams on `127.0.0.1:0`)

**Interfaces:**
- Produces:
  - `pub enum Decision { Allow, Block { rule_id: u64 }, WouldBlock { rule_id: u64 } }`
  - `pub trait Policy: Send + Sync { fn decide(&self, qname: &str) -> Decision; }` (`qname` lower-case, no trailing dot)
  - `pub struct ForwardConfig { pub listen: SocketAddr, pub upstream_timeout: Duration, pub max_in_flight: usize }`
  - `pub struct QueryRecord { pub ts_ms: i64, pub qname: String, pub qtype: String, pub rcode: String, pub answers: Vec<String>, pub upstream: Option<SocketAddr>, pub decision: Decision, pub duration_ms: u32 }` (`answers`: addresses and CNAME targets, as `convert::dns` produces them today)
  - `pub struct Forwarder { pub local_addr: SocketAddr, .. }` with `pub async fn bind(cfg: ForwardConfig) -> std::io::Result<Forwarder>` (binds UDP and TCP on the same port; with port 0 the TCP port equals the UDP one) and `pub async fn run(self, upstreams: watch::Receiver<Vec<SocketAddr>>, policy: watch::Receiver<Arc<dyn Policy>>, records: mpsc::Sender<QueryRecord>) -> std::io::Error` (returns only on a fatal socket error).
- Behaviour pinned by the tests below: each query is handled in its own task under a `Semaphore(max_in_flight)`; one fresh UDP socket per upstream attempt; a reply counts only if its ID **and** question match (spec 11); other packets are dropped; TC bit → retry the same upstream over TCP; per-upstream timeout, then the next upstream; none left → SERVFAIL; the matched answer is relayed byte for byte; a record is sent for every query (`try_send`; a full channel drops the record, never the answer).

- [ ] **Step 1: Write the failing tests** in `crates/dns/tests/forward.rs`. A helper `fake_upstream(behaviour)` binds `127.0.0.1:0` UDP (and TCP when needed) and answers with hickory-built messages. Each test binds a `Forwarder` on `127.0.0.1:0`, runs it, and queries it with a hickory-built message over a plain `UdpSocket` (or TCP for the TCP test).
  - `forwards_and_preserves_answer`: upstream answers `example.com A 93.184.216.34`; client receives a reply whose bytes equal what the upstream sent; one `QueryRecord` with `qname == "example.com"`, `qtype == "A"`, `rcode == "NoError"`, `answers == ["93.184.216.34"]`, `upstream == Some(upstream_addr)`, `decision == Allow`.
  - `ignores_mismatched_and_duplicate_replies`: upstream first sends a reply with ID+1, then one for another question with the right ID, then the right reply twice; client gets exactly one reply, the right one.
  - `fails_over_to_next_upstream`: first upstream never answers, second answers; `upstream_timeout = 200 ms`; reply arrives in under 1 s with `upstream == Some(second)`.
  - `truncated_retries_over_tcp`: upstream UDP reply has TC set; its TCP side returns the full answer; client gets the full answer.
  - `tcp_clients_are_served`: query over TCP to the forwarder; answer over TCP.
  - `no_upstream_is_servfail_fast` (Review Focus 2): upstream list empty; SERVFAIL within 50 ms; record has `upstream == None`, `rcode == "ServFail"`.
  - `blocked_is_nxdomain_without_upstream`: policy blocks `ads.example`; client gets NXDOMAIN with the query's ID and question; the fake upstream received nothing; record `decision == Block { rule_id: 7 }`, `upstream == None`.
  - `would_block_still_forwards`: policy returns `WouldBlock { rule_id: 7 }`; client gets the upstream answer; record keeps the decision.
  - `over_limit_is_servfail` (Review Focus 3): `max_in_flight = 2`, upstream that never answers, timeout 1 s; send 10 queries at once: at least 8 SERVFAIL replies within 100 ms; after the 2 stuck ones time out, a new query to a working upstream (swap via the `watch`) is answered.
  - `upstreams_update_live`: send a new list on the `watch`; the next query goes to the new upstream.
  - `garbage_is_dropped`: 3 random bytes and a message with QDCOUNT 0 get no reply and no record; the next valid query is answered.

- [ ] **Step 2: Run and see them fail**

Run: `cargo test -p netsec-dns`
Expected: compile errors (types not defined).

- [ ] **Step 3: Implement** `policy.rs` (`Decision`, `Policy`) and `forward.rs` (`ForwardConfig`, `QueryRecord`, `Forwarder::bind`, `Forwarder::run`) per Interfaces. Parse and build messages with `hickory_proto::op::Message`; never re-encode an upstream answer. Response size limit 65 535 for TCP, 4096 for UDP buffers.

- [ ] **Step 4: Run tests**

Run: `cargo test -p netsec-dns && cargo clippy -p netsec-dns --all-targets -- -D warnings`
Expected: all 11 pass, no warnings.

- [ ] **Step 5: Commit**

```bash
git add -- Cargo.toml Cargo.lock crates/dns
git commit -m "feat(dns): loopback forwarding resolver with rule decisions" -- Cargo.toml Cargo.lock crates/dns
```

### Task 2: `sysdns`: configd override and network upstreams

**Files:**
- Create: `crates/dns/src/sysdns/mod.rs` (pure logic + the `SysDns` thread), `crates/dns/src/sysdns/ffi.rs` (all `unsafe`: `SCDynamicStoreCreate`, `SCDynamicStoreCopyValue`, `SCDynamicStoreCopyKeyList`, `SCDynamicStoreAddTemporaryValue`, `SCDynamicStoreRemoveValue`, `SCError`, `SCErrorString`, `if_nametoindex`; safe wrappers only are `pub(super)`)
- Modify: `crates/dns/Cargo.toml` (deps `core-foundation`, `core-foundation-sys`, `libc`; `[lints.rust] unsafe_code = "allow"` with the comment "only sysdns/ffi.rs: SystemConfiguration dynamic store")
- Test: unit tests in `sysdns/mod.rs`; `crates/dns/tests/sysdns_root.rs` (`#[ignore]`, root only)

**Interfaces:**
- Produces:
  - `pub const OVERRIDE_KEY: &str = "State:/Network/Service/netsec/DNS";`
  - `pub struct StoreView { pub primary_v4_iface: Option<String>, pub primary_v6_iface: Option<String>, pub services: Vec<ServiceDns> }` and `pub struct ServiceDns { pub service_id: String, pub iface: Option<String>, pub is_v6: bool, pub servers: Vec<String> }` — a plain copy of what was read, so the selection is testable without configd.
  - `pub fn select_upstreams(view: &StoreView, scope: impl Fn(&str) -> Option<u32>) -> Vec<SocketAddr>`: services on the primary interface(s) only, excluding `service_id == "netsec"`; IPv4 primary service's servers first, then IPv6 (ruling for the order spec 11 leaves open); port 53; `fe80::1%en0` → `SocketAddrV6` with `scope("en0")`; loopback, unspecified and unparsable entries dropped; duplicates removed, order kept.
  - `pub struct SysDns` with `pub fn start(poll: Duration, upstreams: watch::Sender<Vec<SocketAddr>>) -> std::io::Result<SysDns>` (own thread named `sysdns`; holds the store session; publishes `select_upstreams` every `poll` = 2 s and only when it changed), `pub fn set_override(&self, on: bool) -> Result<(), String>` (returns `SCError` text on failure; idempotent), `pub fn stop(self)` (removes the key, then ends the thread; also on `Drop`).
- Consumed by Task 5.

- [ ] **Step 1: Write the failing unit tests** in `sysdns/mod.rs`:
  - `upstreams_follow_primary_interface` (Review Focus 2): view with services on `en0` (v4 `192.168.1.1`, v6 `fe80::1%en0`) and `en7` (v4 `10.0.0.1`), primary `en0` → `[192.168.1.1:53, [fe80::1%11]:53]` with a `scope` that maps `en0` → 11; same view with primary `en7` → `[10.0.0.1:53]`.
  - `own_and_loopback_are_never_upstreams`: a `netsec` service with `127.0.0.1`, an `en0` service listing `127.0.0.1`, `::1`, `0.0.0.0` and `192.168.1.1` → `[192.168.1.1:53]`.
  - `no_primary_means_no_upstreams`: `primary_v4_iface == None && primary_v6_iface == None` → empty.
  - `unknown_scope_drops_link_local`: `scope` returns `None` → the `fe80::` entry is dropped, others kept.
  - `override_value_matches_spike`: `override_dict()` (private helper, `#[cfg(test)]`-visible) has exactly the four keys and values in Global Constraints.

- [ ] **Step 2: Run and see them fail**

Run: `cargo test -p netsec-dns sysdns`
Expected: compile errors.

- [ ] **Step 3: Implement** `select_upstreams`, the `StoreView` read (key list `State:/Network/Service/[^/]+/DNS`, interface from the same service's `State:/…/IPv4` or `IPv6` `InterfaceName`, primary interfaces from `State:/Network/Global/IPv4` and `IPv6` `PrimaryInterface`), `override_dict`, and `SysDns`. The thread owns the `SCDynamicStore`; `set_override` and `stop` talk to it over a `std::sync::mpsc` channel with a reply.

- [ ] **Step 4: Write the root test** `crates/dns/tests/sysdns_root.rs`, `#[ignore]`: starts `SysDns`, `set_override(true)`, asserts the key now exists via a fresh store read and that `State:/Network/Global/DNS` `ServerAddresses == ["127.0.0.1"]`; `stop()`; asserts the key is gone and Global DNS no longer lists `127.0.0.1`. (Run by the user: `sudo cargo test -p netsec-dns --test sysdns_root -- --ignored`; the implementer does not run it.)

- [ ] **Step 5: Run unit tests**

Run: `cargo test -p netsec-dns && cargo clippy -p netsec-dns --all-targets -- -D warnings`
Expected: all pass (root test ignored), no warnings.

- [ ] **Step 6: Commit**

```bash
git add -- crates/dns
git commit -m "feat(dns): configd override and network upstream selection" -- crates/dns
```

### Task 3: Protocol additions

**Files:**
- Modify: `crates/proto/src/v1/types.rs` (`DnsEvent` fields), `crates/proto/src/v1/mod.rs` (messages), `crates/proto/src/v1/validate.rs`, `crates/proto/src/fixtures.rs`
- Regenerate: `schema/v1.json`, `schema/fixtures/*` with `make schema`
- Modify: `docs/PROTOCOL.md`
- Test: `crates/proto/tests/validation.rs`, existing fixture round-trip tests

**Interfaces:**
- Produces:
  - `DnsEvent` gains, all `#[serde(default, skip_serializing_if = "Option::is_none")]`: `source: Option<DnsSource>` (`enum DnsSource { Capture, Resolver }`, snake_case), `seq: Option<u64>` (resolver events only; a later event with the same `seq` replaces the earlier one, used when the app is attributed), `upstream: Option<Endpoint>`, `blocked_by: Option<u64>`, `enforced: Option<bool>`, `duration_ms: Option<u32>`.
  - `ClientMessage::SetResolver(SetResolver { id: Option<u64>, enabled: bool })`, `ClientMessage::GetResolver(Simple)`.
  - `ServerMessage::ResolverStatus(ResolverStatus { id: Option<u64>, allowed: bool, enabled: bool, active: bool, upstream: Vec<Endpoint>, message: Option<String>, since_ms: Option<i64> })` — `enabled`: the user's choice; `active`: override in place and resolver answering; `since_ms`: when `active` last changed.
  - Capability string `"resolver"`.
- `DnsEvent.server` for resolver events is `{ip: "127.0.0.1", port: 53}` (spec 7.5).

- [ ] **Step 1: Write failing tests**: in `crates/proto/tests/validation.rs`, `set_resolver_rejects_unknown_fields` (`{"type":"set_resolver","enabled":true,"x":1}` fails to parse) and `resolver_status_round_trips`; add fixtures `client_set_resolver.json`, `client_get_resolver.json`, `server_resolver_status.json`, and a second event in `server_dns_events.json` with every new field set.
- [ ] **Step 2: Run** `cargo test -p netsec-proto` — expected: failures for the missing types.
- [ ] **Step 3: Implement** the types and messages; `SetResolver` and `GetResolver` need no extra validation beyond `deny_unknown_fields`.
- [ ] **Step 4: Regenerate and test**: `make schema && cargo test -p netsec-proto` — expected: pass; `git diff --stat schema/` shows only additions.
- [ ] **Step 5: Document** in `docs/PROTOCOL.md`: the two client messages, `resolver_status` (pushed on the `status` topic on every change and in the `status` snapshot), the new `DnsEvent` fields and the `seq` replace rule, capability `resolver`, error `unavailable` cases (`--no-dns`, `allowed = false`, replay).
- [ ] **Step 6: Commit**

```bash
git add -- crates/proto schema docs/PROTOCOL.md
git commit -m "feat(proto): resolver status, set/get_resolver, DNS event fields" -- crates/proto schema docs/PROTOCOL.md
```

### Task 4: Hub integration (rules, log, alerts, attribution)

**Files:**
- Modify: `crates/daemon/src/rules.rs`, `crates/daemon/src/hub.rs`, `crates/daemon/src/convert.rs`, `crates/daemon/Cargo.toml` (dep `netsec-dns`)
- Test: unit tests in `rules.rs` and `hub.rs`

**Interfaces:**
- Consumes: `netsec_dns::{Decision, Policy, QueryRecord}` (Task 1); new `DnsEvent` fields (Task 3).
- Produces:
  - `RuleSet::dns_host_rules(&self) -> Vec<(u64, String)>`: enabled block rules whose only condition is a host (same filter as `dns_block_rules` plus `proto.is_none() && port.is_none()`).
  - `pub struct RulePolicy { rules: Vec<(u64, String)>, enforcing: bool }` implementing `Policy` with `netsec_core::rules::host_matches`; first matching rule by ascending `rule_id` wins; `Block` when `enforcing`, else `WouldBlock`.
  - `Hub::new` gains `dns_policy: watch::Sender<Arc<dyn Policy>>` and `dns_log_len: usize` (replaces `DNS_LOG_LEN`). The hub sends a new `RulePolicy` after every rule save/delete/toggle and whenever enforcement state changes.
  - `HubReq::ResolverRecords(Vec<QueryRecord>)` and `HubReq::ResolverActive { active: bool, upstreams: Vec<SocketAddr> }`.
  - On `ResolverRecords`: give each a `seq` (hub counter), convert to `DnsEvent` (`source: Resolver`, `server: 127.0.0.1:53`, `upstream`, `blocked_by`, `enforced`, `duration_ms`); for `Block`/`WouldBlock` count the hit (`note_hit`) and raise the alert keyed `rule:<id>:dns:<qname>` titled `Blocked <qname>` with `data.source = "resolver"` and `data.enforced`; for `Allow` with answers, run the existing `dns_preblock` path (pf learning stays); append to the log; publish `DnsEvents`.
  - Passive dedupe while active: drop a captured event when its server is loopback, or when its server is one of the current upstreams **and** a resolver event with the same `query` and `qtype` was logged in the last 2 s. Other captured events are kept with `source: Capture` (set in `convert::dns`).
  - Attribution: keep resolver answers' addresses for 2 s (`ip → seq`); when a new flow (first upsert of a flow id) has a remote IP in that map, set the event's `app` from the flow and publish it again (same `seq`).

- [ ] **Step 1: Write failing tests**
  - `rules.rs`: `dns_host_rules_only_host_only_rules`: rules with host only (kept), host + port (dropped), host + app (dropped), disabled (dropped), alert-action (dropped).
  - `hub.rs` (using the hub's existing test helpers):
    - `policy_follows_rule_changes` (Review Focus 4): add a host block rule → the policy `watch` decides `Block` for a subdomain; disable it → `Allow`; delete → `Allow`.
    - `policy_is_would_block_when_not_enforcing`: enforcement not active → `WouldBlock`.
    - `resolver_block_counts_hit_and_alerts`: a `Block { rule_id }` record → rule hit count +1, one alert with key `rule:<id>:dns:ads.example`, `DnsEvent.blocked_by == Some(id)`, `enforced == Some(true)`; a second identical record updates the same alert.
    - `resolver_answers_still_learn_pf_targets`: an `Allow` record whose answer matches a host rule with a port → pf target learned as today.
    - `passive_duplicates_dropped_when_active`: active with upstream `192.168.1.1`; resolver event `example.com A`; then captured events (server `127.0.0.1:53`) and (server `192.168.1.1:53`, same name/type, 1 s later) → both dropped; a captured event to `8.8.8.8:53` is kept with `source == Some(Capture)`.
    - `flow_after_answer_sets_app`: resolver answer `93.184.216.34` for `example.com`; a new flow to it 1 s later from Safari → a second `DnsEvents` push with the same `seq` and `app.name == "Safari"`; a flow 3 s later → no update.
    - `log_len_is_configurable`: `dns_log_len = 3`, 5 records → `get_dns` returns the newest 3.
- [ ] **Step 2: Run** `cargo test -p netsecd` — expected: compile errors / failures.
- [ ] **Step 3: Implement** per Interfaces.
- [ ] **Step 4: Run** `cargo test -p netsecd && cargo clippy -p netsecd --all-targets -- -D warnings` — expected: pass.
- [ ] **Step 5: Commit**

```bash
git add -- crates/daemon Cargo.lock
git commit -m "feat(daemon): resolver records in the hub: rule decisions, log, alerts, attribution" -- crates/daemon Cargo.lock
```

### Task 5: DNS actor, startup and shutdown, scanner servers

**Files:**
- Create: `crates/daemon/src/dns.rs`
- Modify: `crates/daemon/src/config.rs` (`[dns]`), `crates/daemon/src/main.rs` (flag, wiring, shutdown order), `crates/daemon/src/ipc.rs` (routing, capability, `status` snapshot also sends `resolver_status`), `packaging/netsecd.toml.example`, `crates/scan/src/job.rs` and `crates/scan/src/lib.rs` (DNS server source), `crates/daemon/src/config.rs` `job_config`
- Test: unit tests in `dns.rs` and `config.rs`; `crates/scan` job test

**Interfaces:**
- Consumes: `Forwarder` (Task 1), `SysDns`, `select_upstreams` (Task 2), `SetResolver`/`GetResolver`/`ResolverStatus` (Task 3), `HubReq::ResolverRecords`/`ResolverActive` and the policy `watch` (Task 4).
- Produces:
  - `DnsConfig { allowed: bool, upstream_timeout_ms: u64, max_in_flight: usize, log_len: usize, state_path: PathBuf, marker_path: PathBuf }` with the defaults in Global Constraints and paths `/usr/local/etc/netsec/resolver.json`, `/usr/local/var/netsec/resolver.marker`; validated (`max_in_flight` 1..=4096, `upstream_timeout_ms` 100..=10000, `log_len` 100..=100000).
  - Flag `--no-dns`.
  - `pub trait SystemDns: Send { fn set_override(&mut self, on: bool) -> Result<(), String>; fn stop(self: Box<Self>); }` implemented by `SysDns`; a fake in tests. `pub fn start(cfg: &DnsConfig, allowed: Result<(), String>, sys: Box<dyn FnOnce(watch::Sender<Vec<SocketAddr>>) -> std::io::Result<Box<dyn SystemDns>>>, hub: HubHandle, policy: watch::Receiver<Arc<dyn Policy>>, listen: SocketAddr) -> (DnsHandle, JoinHandle<()>)`.
  - `DnsHandle { pub async fn call(&self, msg: ClientMessage) -> ServerMessage; pub async fn shutdown(&self); pub fn servers(&self) -> netsec_scan::DnsServers }`.
  - Actor order when turning on: bind `Forwarder` → on error, status `active: false`, `message: "port 53 is in use: <err>"`, no override; else start `SysDns`, wait for the first upstream list, `set_override(true)`, write the marker, status `active: true`. Turning off and shutdown: `set_override(false)` first, then stop the forwarder and `SysDns`, remove the marker. If the forwarder's `run` returns, remove the override at once and report the error (Review Focus 1). Heartbeat: rewrite the marker with `now_ms` at most once a minute. At start, a marker present means an unclean stop: raise alert `dns:gap`, severity `warning`, title `DNS protection was off`, detail naming the marker time and now. The saved choice (`state_path`, JSON `{"enabled": bool}`, mode 0600, atomic write) is applied at start when `allowed`.
  - Empty upstream list while active: status `message: "no DNS servers on this network"` (resolver keeps answering SERVFAIL).
  - Every status change: send `HubReq::ResolverActive { active, upstreams }` to the hub (Task 4 dedupe needs it) and broadcast `ServerMessage::ResolverStatus` on `Topic::Status` through `HubHandle.events`. Forward `QueryRecord`s from the forwarder's channel to the hub in batches (`HubReq::ResolverRecords`, at most every 100 ms or 256 records).
  - `netsec_scan::DnsServers = Arc<dyn Fn() -> Vec<IpAddr> + Send + Sync>`; `JobConfig` gains `pub dns_servers: DnsServers` (default `names::dns_servers`); `job.rs` line with `rdns_server(&dns_servers(), att.net)` uses `(cfg.dns_servers)()`. `DevicesConfig::job_config(&self, dns: DnsServers)`. The DNS actor's `servers()` returns the current upstream IPs while active, else `/etc/resolv.conf` servers.
  - `main.rs`: `allowed` is `Err` for replay (`"replay mode"`), `--no-dns`, or `allowed = false`; shutdown calls `dns.shutdown()` (timeout 2 s) **before** `server.abort()`.

- [ ] **Step 1: Write failing tests** in `dns.rs` with a fake `SystemDns` recording calls and a test hub handle:
  - `turn_on_binds_then_overrides`: `set_resolver {enabled: true}` → fake saw `set_override(true)` after the forwarder was bound; `resolver_status.active == true`; marker exists; state file says `{"enabled":true}`.
  - `bind_failure_adds_no_override` (Review Focus 5): occupy a loopback port, configure `listen` to it → fake saw no `set_override`; status `active: false`, message starts with `port 53 is in use`.
  - `override_removed_when_resolver_stops` (Review Focus 1): make the forwarder's `run` return an error (test hook) → fake saw `set_override(false)` within 1 s; status `active: false` with the error.
  - `turn_off_and_shutdown_remove_override_first`: the fake's call log shows `set_override(false)` before `stop`; marker gone.
  - `unavailable_when_not_allowed`: `allowed = Err("started with --no-dns")` → `set_resolver {enabled: true}` returns error `unavailable` with that text; fake never constructed.
  - `stale_marker_raises_gap_alert`: marker with a time 5 min ago at start → one `dns:gap` alert; no marker → none.
  - `saved_choice_applied_at_start`: state file `{"enabled":true}` → active after start.
  - `no_upstream_reported`: fake publishes an empty list → status message `no DNS servers on this network`.
  - In `config.rs`: `dns_defaults_and_limits` (defaults as in Global Constraints; `max_in_flight = 0` rejected).
  - In `crates/scan` job tests: `rdns_uses_injected_servers`: `dns_servers` returning `[192.168.1.1]` makes the job use it for a `/24` containing it.
- [ ] **Step 2: Run** `cargo test -p netsecd -p netsec-scan` — expected: failures.
- [ ] **Step 3: Implement** per Interfaces; route `SetResolver`/`GetResolver` in `ipc.rs` to `DnsHandle::call`; add `"resolver"` to capabilities; add `[dns]` with comments to `packaging/netsecd.toml.example`.
- [ ] **Step 4: Run** `cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings` — expected: pass.
- [ ] **Step 5: Commit**

```bash
git add -- crates packaging Cargo.lock
git commit -m "feat(daemon): DNS actor with fail-open override, gap alert and scanner servers" -- crates packaging Cargo.lock
```

### Task 6: App: DNS page

**Files:**
- Modify: `app/Sources/NetsecKit/Protocol.swift` (new `DnsEvent` fields, `ResolverStatus`, `setResolver`/`getResolver`, `resolverStatus` case and decoding)
- Create: `app/Sources/NetsecKit/DnsModel.swift`
- Modify: `app/Sources/NetsecKit/NetworkStore.swift` (subscribe `.dns`; route `dnsEvents` and `resolverStatus` to a `DnsModel`)
- Create: `app/Sources/NetsecApp/Views/DNSView.swift`
- Modify: `app/Sources/NetsecApp/Views/RootView.swift` (replace the `ComingSoonView` for `.dns`)
- Test: `app/Tests/ProtocolTests.swift`, create `app/Tests/DnsModelTests.swift`

**Interfaces:**
- Consumes: Task 3 messages and fixtures.
- Produces: `@Observable public final class DnsModel` with `events: [DnsEvent]` (newest first, capped at 10 000), `status: ResolverStatus?`, `apply(_ events: [DnsEvent])` (replaces an existing event with the same `seq`), `func filtered(text: String, blockedOnly: Bool) -> [DnsEvent]`, `topDomains(limit: Int) -> [(name: String, count: Int, blocked: Int)]`, `setEnabled(_ on: Bool)` (sends `set_resolver`).
- UI per spec 7.9: toolbar resolver toggle with state word and icon, search field, "Blocked Only" filter; summary line `Using <upstreams> · <n> queries · <m> blocked`; `Table` columns Time, Name, Type, Result, App, Status (Status shows icon + word: "Allowed", "Blocked", "Would Block"); context menu "Block This Domain…" (opens the existing `RuleEditor` prefilled with the host) and "Copy Name"; inspector with top domains. When `enabled == false`: `ContentUnavailableView` with the explanation text from spec 7.9 and a **Turn On** button; when `allowed == false`: the same view with the reason and no button. Captured (`source == capture`) events are listed too, marked "Seen on network".

- [ ] **Step 1: Write failing tests**: `ProtocolTests`: decode `server_resolver_status.json` and the extended `server_dns_events.json`; encode `setResolver` matches `client_set_resolver.json`. `DnsModelTests`: `replacesBySeq`, `capsAt10000`, `filtersBlockedOnly`, `topDomainsCountsBlocked`.
- [ ] **Step 2: Run** `cd app && swift test` — expected: failures.
- [ ] **Step 3: Implement** per Interfaces, following the mac-design rules the other pages use (glass only on controls, `.help` on toolbar items, severity and status always with icon and word).
- [ ] **Step 4: Run** `cd app && swift test && swift build` — expected: pass, no warnings.
- [ ] **Step 5: Commit**

```bash
git add -- app
git commit -m "feat(app): DNS page with resolver toggle, query log and blocking" -- app
```

### Task 7: Docs, install and removal

**Files:**
- Modify: `README.md`, `docs/PROPOSAL.md`, `Makefile`

- [ ] **Step 1: README**: status line (Phase 4 built); a "DNS" section: what turning it on changes (only a temporary entry in the live network state, nothing in saved settings), fail-open behaviour (a crash or stop returns DNS to the network's servers at once), what is logged and that it stays in memory, blocking (host-only rules → NXDOMAIN; alert-only mode), limits (apps with their own DNS or DoH, iCloud Private Relay, VPN split DNS untested, `[::1]` not used); install table rows for `resolver.json` and `/usr/local/var/netsec/`; removal checklist: replace the `networksetup` line with `scutil --dns | grep -c 127.0.0.1` → `0` and `ls /usr/local/var/netsec` → no such file; security notes: loopback only.
- [ ] **Step 2: PROPOSAL**: section 12 "Phase 4 as built (date)", in the style of sections 10 and 11.
- [ ] **Step 3: Makefile**: `VAR_DIR := /usr/local/var/netsec`; `install` creates it (`755 root:wheel`); `uninstall` removes it; `verify-removed` checks it and that `scutil --dns` lists no `127.0.0.1` resolver; `status` prints whether `resolver.json` says enabled.
- [ ] **Step 4: Check** `make -n install uninstall verify-removed` prints the new lines; `grep -n networksetup README.md` finds nothing.
- [ ] **Step 5: Commit**

```bash
git add -- README.md docs/PROPOSAL.md Makefile
git commit -m "docs: Phase 4 DNS resolver; install and removal" -- README.md docs/PROPOSAL.md Makefile
```
