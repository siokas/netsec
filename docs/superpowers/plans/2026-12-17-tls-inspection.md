# Phase 5 TLS Inspection Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A watch-only, opt-in-per-app HTTPS inspection proxy for this Mac's own traffic, with a local CA the user trusts themself, exchanges shown in the app.

**Architecture:** A new `netsec-tlsi` crate holds the CA, leaf minting, the CONNECT proxy (tunnel vs intercept), an HTTP/1.1 exchange parser and a bounded in-memory store. A daemon `tlsi` actor runs it, sets a temporary system-proxy entry through SystemConfiguration while ≥1 app is selected, and feeds the real app identity and ClientHello of proxied connections into the hub so Live Flows, JA4, rules and alerts are unchanged. The SwiftUI app gets a TLS Inspection page.

**Tech Stack:** Rust (tokio, rustls/tokio-rustls with ring, rcgen, rustls-platform-verifier, flate2, brotli), SystemConfiguration FFI (existing), libproc (existing procmap), SwiftUI (NetsecKit/NetsecApp).

**Spec:** `docs/superpowers/specs/2026-12-17-tls-inspection-design.md`

## Global Constraints

- Protocol v1 is additive-only: new variants/structs appended, no existing wire shape changes.
- `#![deny(unsafe_code)]` in `crates/tlsi`. FFI only where the project already isolates it: `crates/procmap` and `crates/dns/src/sysdns/ffi.rs`.
- New dependencies allowed (user-approved 2026-12-17), and no others: `rcgen`, `rustls-platform-verifier`, `flate2`, `brotli`. All TLS uses the **ring** provider; no aws-lc. Download them in Task 2/3 and commit `Cargo.lock`; every other build is `~/.cargo/bin/cargo --offline`.
- The proxy listens on `127.0.0.1` and `::1` only. Never another interface.
- Watch-only: relayed bytes are never modified, dropped or injected (except the TLS termination itself on intercepted connections).
- Decrypted content is never written to disk or logs by the daemon. Exchange store defaults: 5,000 exchanges / 64 MiB, oldest dropped first; body preview cap 16 KiB per direction (after decompression; decompressed output capped at the same 16 KiB).
- Credential headers masked by default: `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`. The value is sent to the app only in reply to `RevealHeader`.
- CA: ECDSA P-256, subject `netsec local inspection CA (<hostname>)`, validity 2 years, `basicConstraints CA:true, pathlen:0`. Leaves: SAN = host, validity ≤ 7 days, in-memory LRU cache. Key file root:wheel 0600 under `CONF_DIR` (`/usr/local/etc/netsec`).
- Upstream TLS is verified against the system trust store; chains ending at netsec's own CA are rejected; never an unverified fallback.
- Fail-open: the proxy setting is a temporary dynamic-store value, removed before the listener closes, gone when the process dies.
- Agents never run the daemon, never use sudo, never touch the user's keychain or trust settings. Root-requiring checks are handed to the user.
- Commit by path on branch `tls-inspection` (off master). Commit trailer: `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- UI copy in BACKLOG house style: clear, no hype; write BACKLOG in caps.

## Review Focus

1. **Daemon dies while inspection is active** → the system proxy entry disappears and apps connect directly. Pinned by Task 1 (manual spike) and Task 6 `override_removed_on_drop`.
2. **Upstream certificate invalid, or chaining to netsec's own CA** → the client's connection fails; no unverified fallback. Task 4 `upstream_invalid_fails_client`, `upstream_chain_to_own_ca_rejected`.
3. **Connection that must not be decrypted** (app not selected, other uid, bypassed host, pinned host, no `http/1.1` in ALPN) → bytes relayed byte-for-byte with the server's own certificate. Task 4 `tunnel_is_byte_identical` plus one test per decision rule.
4. **Malformed, huge, or decompression-bomb bodies** → bounded memory, the relay continues, exchange marked unparsed/truncated. Task 3 `bomb_is_capped`, `malformed_marks_unparsed`; Task 4 `parse_failure_does_not_break_relay`.
5. **Credential exposure** → masked header values never leave the daemon unless `RevealHeader` names them; no decrypted content in logs. Task 3 `credential_headers_masked`; Task 8 `reveal_returns_single_value`, `no_exchange_content_in_logs`.

---

### Task 1: Spike — temporary system-proxy entry (manual, user-run)

**Files:**
- Create: `crates/dns/examples/proxy_override_spike.rs`
- Create: `docs/superpowers/notes/2026-12-17-proxy-spike.md` (results)

**Interfaces:**
- Produces: a go/no-go for Approach A. Later tasks assume **go**.

- [ ] **Step 1:** Write the example using the existing `sysdns` FFI session: add temporary value `State:/Network/Service/netsec/Proxies` = `{HTTPEnable:1, HTTPProxy:"127.0.0.1", HTTPPort:<port>, HTTPSEnable:1, HTTPSProxy:"127.0.0.1", HTTPSPort:<port>, ExceptionsList:[], ExcludeSimpleHostnames:0}`, also add the service to `State:/Network/Global/Proxies` order only if required by the experiment; print `scutil --proxy` output; run a trivial CONNECT-logging TCP listener on the port; wait for Ctrl-C.
- [ ] **Step 2:** Build it (`cargo build --offline -p netsec-dns --example proxy_override_spike`). Hand the user the exact commands to run with sudo and the checks: (a) `scutil --proxy` shows HTTPS 127.0.0.1:<port>; (b) `curl -v https://example.com` and Safari show a CONNECT in the listener; (c) after `kill -9` of the spike, `scutil --proxy` no longer shows it within 2 s.
- [ ] **Step 3:** Record the user's results in the notes file. **If any check fails: stop and report to the controller** — the fallback (write the primary service's `Setup:` proxies with guaranteed restoration) changes the fail-open guarantee and needs the user's decision.
- [ ] **Step 4:** Commit the example and notes.

### Task 2: CA and leaf certificates (`crates/tlsi`)

**Files:**
- Create: `crates/tlsi/{Cargo.toml, src/lib.rs, src/error.rs, src/ca.rs}`
- Modify: workspace `Cargo.toml` (add `rcgen`, member auto via `crates/*`), `Cargo.lock`

**Interfaces:**
- Produces:
  - `pub struct LocalCa` with `pub fn create(hostname: &str, now: SystemTime) -> Result<LocalCa, TlsiError>`, `pub fn load(dir: &Path) -> Result<Option<LocalCa>, TlsiError>`, `pub fn save(&self, dir: &Path) -> Result<(), TlsiError>` (files `tlsi-ca.key` mode 0600, `tlsi-ca.pem` mode 0644; temp+rename), `pub fn remove(dir: &Path) -> Result<(), TlsiError>`, `pub fn cert_der(&self) -> &[u8]`, `pub fn cert_pem(&self) -> String`, `pub fn fingerprint_sha256(&self) -> String`.
  - `pub struct LeafCache` with `pub fn new(ca: Arc<LocalCa>, capacity: usize) -> Self`, `pub fn get(&self, host: &str, now: SystemTime) -> Result<Arc<rustls::sign::CertifiedKey>, TlsiError>` (mints on miss/expiry; LRU).
  - `pub enum TlsiError` (thiserror): `Io`, `Cert(String)`, `Tls(String)`, `Parse(String)`, `Busy`.

- [ ] **Step 1: Tests (fail first):** `ca_fields` — subject CN, CA:true, pathlen 0, ~2-year validity (parse with `x509-parser`); `leaf_chains_to_ca` — leaf SAN == host, validity ≤ 7 days, verifies against the CA with a rustls `WebPkiServerVerifier` built from only that CA; `leaf_cached_and_reminted_on_expiry`; `save_load_roundtrip_and_modes` (key 0600); `remove_deletes_files`; `ip_host_gets_ip_san` (CONNECT to an IP literal).
- [ ] **Step 2:** Run, see failures. **Step 3:** Implement with `rcgen` (ring backend). **Step 4:** Tests + clippy pass. **Step 5:** Commit.

### Task 3: Exchange parser, decompression, store (`crates/tlsi`)

**Files:**
- Create: `crates/tlsi/src/{http1.rs, body.rs, store.rs}`
- Modify: workspace `Cargo.toml` (`flate2`, `brotli`), `Cargo.lock`

**Interfaces:**
- Produces:
  - `pub struct Exchange { id: u64, app_key: String, app_name: String, pid: i32, host: String, port: u16, method: String, target: String, status: Option<u16>, req_headers: Vec<(String,String)>, resp_headers: Vec<(String,String)>, req_size: u64, resp_size: u64, started_ms: i64, duration_ms: Option<u32>, req_preview: Preview, resp_preview: Preview, state: ExchangeState }` (all fields `pub`).
  - `pub enum Preview { None, Text(String), Binary { content_type: Option<String> }, Compressed { encoding: String } }` plus `pub truncated: bool` carried in `Exchange` as `req_truncated`/`resp_truncated`.
  - `pub enum ExchangeState { Complete, Partial, Unparsed }`.
  - `pub struct Http1Observer` — fed copies of each direction: `pub fn client_bytes(&mut self, b: &[u8], now_ms: i64)`, `pub fn server_bytes(&mut self, b: &[u8], now_ms: i64)`, `pub fn take_completed(&mut self) -> Vec<Exchange>`; handles Content-Length, chunked, keep-alive, pipelining, `Expect: 100-continue`, HEAD/204/304 no-body; on parse error switches to `Unparsed` and stops parsing that connection.
  - `pub fn preview(body: &[u8], headers: &[(String,String)], cap: usize) -> (Preview, bool)` — decompress gzip/deflate/br with output capped at `cap`.
  - `pub struct ExchangeStore` — `pub fn new(max_count: usize, max_bytes: usize) -> Self`, `pub fn push(&mut self, e: Exchange)`, `pub fn list(&self, filter: &ExchangeFilter) -> Vec<Exchange>` (credential headers masked: value replaced by `"<masked>"`), `pub fn reveal(&self, id: u64, name: &str) -> Option<String>`, `pub fn clear(&mut self)`, `pub fn bytes(&self) -> usize`.
  - `pub struct ExchangeFilter { app_key: Option<String>, host: Option<String>, since_id: Option<u64>, limit: usize }`.

- [ ] **Step 1: Tests:** `content_length_exchange`, `chunked_exchange`, `keepalive_two_exchanges`, `pipelined_requests`, `head_and_304_no_body`, `malformed_marks_unparsed`, `gzip_preview_text`, `brotli_preview_text`, `bomb_is_capped` (a 10 MB-zeros gzip yields ≤ 16 KiB preview, `truncated == true`, bounded allocation), `unknown_encoding_is_compressed`, `binary_preview`, `store_evicts_by_count_and_bytes`, `credential_headers_masked` (list never returns the four header values; `reveal` returns exactly one), `clear_empties`.
- [ ] **Step 2–5:** Fail, implement, pass (+clippy), commit.

### Task 4: The proxy (`crates/tlsi`)

**Files:**
- Create: `crates/tlsi/src/{proxy.rs, decide.rs, upstream.rs}`; `crates/tlsi/tests/proxy.rs` (+ fixture test CA material generated at test time)
- Modify: workspace `Cargo.toml` (`rustls-platform-verifier`), `Cargo.lock`

**Interfaces:**
- Consumes: Task 2 `LocalCa`, `LeafCache`; Task 3 `Http1Observer`, `Exchange`.
- Produces:
  - `pub struct ClientInfo { pub pid: i32, pub uid: u32, pub app_key: String, pub app_name: String }`
  - `pub trait ClientResolver: Send + Sync { fn resolve(&self, peer: SocketAddr, local: SocketAddr) -> Option<ClientInfo>; }`
  - `pub struct Policy { pub allowed_uid: u32, pub selected: HashSet<String>, pub bypass: Vec<String> /* suffix match, "*.apple.com" style */ }`
  - `pub enum Decision { Tunnel(TunnelReason), Intercept }`; `pub enum TunnelReason { UnknownClient, OtherUser, NotSelected, Bypassed, Pinned, NoHttp1Alpn, PlainHttp }`
  - `pub fn decide(client: Option<&ClientInfo>, host: &str, alpn: &[Vec<u8>], policy: &Policy, pinned: &PinSet) -> Decision` — order: unknown client → other uid → not selected → bypassed → pinned → no http/1.1 → intercept.
  - `pub struct PinSet` (`(app_key, host)` set; `mark`, `contains`, `list`).
  - `pub fn upstream_verifier(own_ca_der: &[u8]) -> Arc<dyn ServerCertVerifier>` — wraps `rustls_platform_verifier` and rejects any chain containing `own_ca_der`.
  - `pub struct ProxyEvent` enum: `Connection { client: Option<ClientInfo>, host, port, decision, client_local: SocketAddr, upstream_local: Option<SocketAddr>, upstream_remote: Option<SocketAddr>, client_hello: Option<Vec<u8>> /* raw handshake message */ }`, `Exchange(Exchange)`, `Pinned { app_key, host }`, `UpstreamCertInvalid { app_key, host, reason: String }`, `Closed { client_local: SocketAddr }`.
  - `pub struct Proxy` — `pub async fn bind(addrs: &[SocketAddr]) -> Result<Proxy, TlsiError>` (rejects non-loopback addrs), `pub fn local_port(&self) -> u16`, `pub async fn run(self, deps: ProxyDeps, events: mpsc::Sender<ProxyEvent>, policy: watch::Receiver<Arc<Policy>>, cancel: CancellationToken)`.
  - `pub struct ProxyDeps { pub leaves: Arc<LeafCache>, pub resolver: Arc<dyn ClientResolver>, pub upstream: Arc<rustls::ClientConfig>, pub max_conns: usize, pub idle_timeout: Duration }`. Tests inject an upstream config trusting a test CA.

Behaviour notes: peek the client ClientHello after `200 Connection established` (read the first TLS record(s) without consuming for tunnels; on Tunnel, forward the buffered bytes then `copy_bidirectional`). Intercept: rustls server with `ResolvesServerCert` from `LeafCache`, ALPN `http/1.1` only; upstream rustls client with SNI = host, ALPN `http/1.1`. If the client aborts with a TLS alert before completing our handshake → `PinSet::mark` + `ProxyEvent::Pinned`. Upstream verify failure → close client, `UpstreamCertInvalid`.

- [ ] **Step 1: Tests:** unit `decide_order_*` (one per rule, plus precedence: other-uid beats selected); `bind_rejects_non_loopback`; integration over loopback with a local TLS test server: `tunnel_is_byte_identical` (client sees the server's own cert; bytes equal both ways), `intercept_records_exchange` (client trusting the test CA gets the response unchanged; one `Exchange` event with method/target/status), `upstream_invalid_fails_client`, `upstream_chain_to_own_ca_rejected`, `pinned_client_abort_then_tunnel`, `no_http1_alpn_tunnels`, `bypass_suffix_tunnels`, `parse_failure_does_not_break_relay`, `connection_event_carries_client_hello_and_ports`, `max_conns_enforced`.
- [ ] **Step 2–5:** Fail, implement, pass (+clippy), commit.

### Task 5: App identity for proxy clients (`crates/procmap`)

**Files:**
- Modify: `crates/procmap/src/{lib.rs, details.rs}`; Create: `crates/procmap/src/responsible.rs`

**Interfaces:**
- Produces:
  - `pub fn responsible_pid(pid: i32) -> Option<i32>` — FFI to `responsibility_get_pid_responsible_for_pid` (resolved with `dlsym`; `None` if unavailable).
  - `pub fn uid_of(pid: i32) -> Option<u32>`.
  - `pub const SHARED_DAEMONS: &[&str]` — signing ids/exe basenames never matched through another app: `com.apple.nsurlsessiond`, `com.apple.trustd`, `com.apple.cloudd`, `com.apple.apsd`, `com.apple.akd`, `com.apple.mDNSResponder` (exe basenames: `nsurlsessiond`, `trustd`, `cloudd`, `apsd`, `akd`, `mDNSResponder`).
  - `pub fn app_keys_for(pm: &mut ProcMap, pid: i32) -> Vec<String>` — the pid's own app key, plus the responsible process's key unless the pid's own key is in `SHARED_DAEMONS`; also the outermost-bundle app key as fallback. App key = signing identifier else executable path (same as the rules engine).

- [ ] **Step 1: Tests:** `own_pid_keys` (current test process), `uid_of_self`, `shared_daemon_not_promoted` (pure function over a fake lookup), `helper_maps_to_bundle_key` (pure: exe inside `/Applications/Foo.app/Contents/Frameworks/…Helper.app/…` → includes Foo.app's key).
- [ ] **Step 2–5:** Fail, implement, pass (+clippy), commit.

### Task 6: System proxy override and existing-proxy detection (`crates/dns/src/sysdns`)

**Files:**
- Create: `crates/dns/src/sysdns/proxy.rs`; Modify: `crates/dns/src/sysdns/{mod.rs, ffi.rs}` (share the store session helpers)

**Interfaces:**
- Produces:
  - `pub const PROXY_KEY: &str = "State:/Network/Service/netsec/Proxies"` (or what Task 1 proved).
  - `pub struct ProxyOverride` — `pub fn start(port: u16) -> Result<ProxyOverride, String>` (writes the temporary value), `pub fn stop(self)`; `impl Drop` removes the value.
  - `pub fn existing_proxy() -> Result<Option<String>, String>` — reads `State:/Network/Global/Proxies`; returns a human description if any of `HTTPEnable`, `HTTPSEnable`, `ProxyAutoConfigEnable`, `ProxyAutoDiscoveryEnable`, `SOCKSEnable` is set by something other than netsec.
  - `pub fn proxies_dict(port: u16) -> Plist` (pure, testable).

- [ ] **Step 1: Tests:** `proxies_dict_shape` (pure); `existing_proxy_parses_flags` (pure over a dictionary fixture); `override_removed_on_drop` (marked `#[ignore]` — needs root; document the manual command in the test doc comment).
- [ ] **Step 2–5:** Fail, implement, pass (+clippy), commit.

### Task 7: Protocol additions (`crates/proto`)

**Files:**
- Modify: `crates/proto/src/v1/{mod.rs, types.rs, validate.rs}`, `crates/proto/src/fixtures.rs`, `crates/proto/tests/validation.rs`, `schema/v1.json`, `schema/fixtures/*`, `docs/PROTOCOL.md`

**Interfaces:**
- Produces (wire names snake_case, appended):
  - Client: `GetTlsiStatus`, `CreateCa`, `RemoveCa`, `ExportCaCert`, `SetInspectedApps { apps: Vec<String> }`, `SetBypassDomains { domains: Vec<String> }`, `GetExchanges { app_key: Option<String>, host: Option<String>, since_id: Option<u64>, limit: u32 }`, `RevealHeader { exchange_id: u64, name: String }`, `ClearExchanges`.
  - Server: `TlsiStatus { ca: CaState /* missing|present */, ca_fingerprint: Option<String>, active: bool, inactive_reason: Option<String>, port: Option<u16>, apps: Vec<String>, bypass: Vec<String>, pinned: Vec<PinnedHost>, cert_errors: Vec<CertError>, counters: TlsiCounters }`, `CaCert { pem: String }`, `Exchanges { items: Vec<ProtoExchange> }`, `HeaderValue { exchange_id: u64, name: String, value: String }`.
  - `ProtoExchange` mirrors Task 3 `Exchange` (masked headers; previews as `{kind: none|text|binary|compressed, text?, content_type?, encoding?, truncated}`).
  - Topic `Tlsi`; capability string `"tlsi"`; error codes appended: `ExistingProxy`, `CaMissing`.
- Validation: `SetInspectedApps` ≤ 64 keys, each ≤ 512 chars; bypass entries are hostnames or `*.suffix`, ≤ 256; `limit` 1..=1000; `name` is a header token.

- [ ] **Step 1: Tests:** round-trip every new message; schema additive check (existing schema keys unchanged — reuse Phase 6's comparison approach); validation rejects bad input; masked fixture never contains a credential value.
- [ ] **Step 2–5:** Fail, implement (daemon gets a temporary `Unavailable` stub arm only for compilation), pass, commit.

### Task 8: Daemon `tlsi` actor, attribution link, config, IPC

**Files:**
- Create: `crates/daemon/src/tlsi.rs`
- Modify: `crates/daemon/src/{main.rs, config.rs, ipc.rs, hub.rs, attrib.rs}`, `packaging/netsecd.toml.example`

**Interfaces:**
- Consumes: Tasks 2–7.
- Produces:
  - Config `[tlsi]`: `enabled` (default true), `port` (default 8443), `max_exchanges` (5000), `max_bytes` (64 MiB), `max_conns` (512), `bypass_default` (default `["*.apple.com", "*.icloud.com", "*.mzstatic.com", "*.apple-cloudkit.com"]`), paths `ca_dir` (`CONF_DIR`), `state_path` (`CONF_DIR/tlsi.json`: selected apps + bypass list, 0600). Flag `--no-tlsi`.
  - `ProcClientResolver` implementing `ClientResolver` via `procmap` (`SocketTable` local-port lookup → pid → `uid_of` + `app_keys_for`); a client matches the policy if **any** of its keys is selected.
  - Hub input `HubMsg::ProxyLink { upstream_local: SocketAddr, upstream_remote: SocketAddr, client_local: SocketAddr, app: p::AppRef, client_hello: Option<Vec<u8>> }` and `HubMsg::ProxyUnlink { client_local }`. The hub (a) attributes the flow whose local/remote equal `upstream_local`/`upstream_remote` to `app` and sets its TLS info (SNI/ALPN/version/JA4) from `client_hello` via `netsec_core::parse::tls::parse_client_hello` + `ja4`, overriding anything parsed from netsecd's own handshake, before rules evaluate it; (b) hides flows between the client and the proxy port on loopback from snapshots/topics.
- Activation rule: active iff `enabled` && CA present && `apps` non-empty && `existing_proxy()` is `None` (re-checked on network change); start order listener → override; stop order override → listener. Inactive reason reported in `TlsiStatus`.

- [ ] **Step 1: Tests:** `inactive_without_ca`, `inactive_with_existing_proxy` (fake env), `activation_order` (fake override records calls: start after bind, stop before close), `reveal_returns_single_value`, `export_ca_returns_public_pem_only` (no `PRIVATE KEY`), `remove_ca_deactivates_and_deletes`, `state_persists_apps_and_bypass`, hub `proxy_link_relabels_flow_and_tls` (flow shows the client app and the client's JA4, rules see app_key), `loopback_proxy_leg_hidden`, `no_exchange_content_in_logs` (capture tracing output during an intercepted test exchange; assert no body/header values appear).
- [ ] **Step 2–5:** Fail, implement, pass (`cargo test --workspace --offline`, clippy), commit.

### Task 9: App — TLS Inspection page and Flow inspector section

**Files:**
- Create: `app/Sources/NetsecKit/TlsiModel.swift`, `app/Sources/NetsecApp/Views/TlsiView.swift`, `app/Sources/NetsecApp/Views/CaTrust.swift`, `app/Tests/NetsecAppTests/TlsiModelTests.swift`
- Modify: `app/Sources/NetsecKit/Protocol.swift`, `app/Sources/NetsecApp/Views/{RootView.swift, FlowInspector.swift}`

**Interfaces:**
- Consumes: Task 7 wire types.
- Produces: `TlsiModel` (`@MainActor @Observable`, mirrors `AssessModel`): status, exchanges (incremental by `since_id`), actions for each client message. `CaTrust.evaluate(certDER:) -> TrustState` using `SecTrust` as the user (`.trusted | .notTrusted | .unknown`).
- UI per spec §7: CA card (Create → Export certificate via save panel + numbered trust steps for Keychain Access → live trust state → Remove CA, which also tells the user to delete it from Keychain); app picker (apps from the Apps/Live Flows data, by name + key) **disabled until trust == .trusted**; bypass list editor; pinned hosts and cert errors lists; exchanges table + detail with masked headers and Reveal; Clear; Export HAR (save panel, app-side). A visible "Inspection active" badge when `active`. Flow inspector: "Exchanges" section filtered by the flow's app and host.

- [ ] **Step 1: Tests:** decode every server fixture; `selectionBlockedUntilTrusted`; `revealOnlyOnRequest`; `harExportHasNoMaskedValues` (masked stays masked unless revealed); `incrementalExchanges`.
- [ ] **Step 2–5:** `swift build` + `swift test` in `app/`, commit.

### Task 10: Docs and Makefile

**Files:**
- Modify: `README.md`, `docs/PROPOSAL.md`, `Makefile`

- [ ] **Step 1:** README: TLS Inspection section (what it does and does not do, watch-only, per app, your traffic only, trust steps, bypass/pinned, existing-proxy refusal, limits: apps ignoring the system proxy, HTTP/1.1 only, QUIC not inspected, login-keychain-only roots), Phase list (Phase 5 built), crate table (`crates/tlsi`), Limitations, and the full-removal checklist: delete `tlsi-ca.key`/`tlsi-ca.pem`/`tlsi.json`, remove the cert from the login keychain (`security delete-certificate -c "netsec local inspection CA"` + verify with `security find-certificate -c …`), confirm `scutil --proxy` shows no 127.0.0.1 entry.
- [ ] **Step 2:** Makefile `verify-removed` checks the three files; `status` reports CA present and whether a netsec proxy entry is set. `make -n verify-removed status` parses.
- [ ] **Step 3:** Commit.

## Notes for the executor

- Order: 1 (gate) → 2 → 3 → 4 → 5 → 6 → 7 → 8 → 9 → 10. Tasks 2–6 are independent crates/modules after Task 1; 8 integrates.
- Task 1 needs the user to run a root command; wait for their results before Task 6/8 depend on the key.
- Model guidance: T2, T3, T5, T6, T7, T10 standard; T4, T8 most capable (concurrency, TLS, integration); T9 standard; final review most capable.
