# Flow and App Inspector Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Clicking a row in Live Flows or Apps opens an inspector with everything netsec knows about the process and the remote host.

**Architecture:** The daemon adds optional process details (parent, user, start time, redacted command line) to `AppRef` and the default gateway to `InterfaceInfo`. The app classifies addresses and ports, resolves reverse DNS for the selected flow, and shows two inspector views using the Alerts inspector pattern.

**Tech Stack:** Rust (libproc, libc sysctl), serde/schemars protocol v1, SwiftUI on macOS 26, Swift Testing.

**Spec:** `docs/superpowers/specs/2026-12-16-flow-app-inspector-design.md`

## Global Constraints

- Protocol stays v1. Every new field is optional: `#[serde(default, skip_serializing_if = "Option::is_none")]` in Rust, optional in Swift.
- Command line capped at 1024 bytes after joining with spaces. A value is redacted to `•••` when it follows an argument whose name contains `token`, `password`, `passwd`, `secret`, `key` or `auth` (case-insensitive), either as `--name=value` or as the next argument after `--name`.
- No online lookups. Reverse DNS uses the system resolver, runs only for the selected flow, and is cached for the session.
- Process details are read once per PID (inside the existing `ProcMap::app_info` cache).
- After any proto change: `make schema`, then commit `schema/`.

## Review Focus

- A process that exits before details are read → `details: None`; the inspector shows what it has, with no error.
- An argument list with a secret in it (`--token abc`, `--api-key=abc`, `-p` followed by a password is *not* covered and stays visible) → covered by `redact_args` tests.
- PID 0 / "Unknown" flows → the Process section explains why there's no process instead of showing empty fields.
- IPv6 addresses (link-local `fe80::`, ULA `fd00::`, `::1`) → classified correctly; tests in Task 3.
- The selected flow closes and disappears from `store.flows` → the inspector shows "Flow Closed", not a crash or a stale view.

---

### Task 1: Process details in procmap

**Files:**
- Create: `crates/procmap/src/details.rs`
- Modify: `crates/procmap/src/lib.rs`, `crates/procmap/Cargo.toml` (add `libc.workspace = true`)

**Interfaces:**
- Produces:
  ```rust
  pub struct ProcDetails { pub ppid: i32, pub parent_name: Option<String>, pub uid: u32,
      pub user: Option<String>, pub start_secs: i64, pub args: Option<Vec<String>> }
  pub fn details(pid: i32) -> Option<ProcDetails>
  pub fn redact_args(args: &[String]) -> Vec<String>
  pub fn cap_args(args: Vec<String>, max_bytes: usize) -> Vec<String>
  // AppInfo gains: pub details: Option<ProcDetails>
  ```

- [ ] **Step 1: Write failing tests** in `details.rs`:
  - `redact_args(["curl","--token","abc","-v"]) == ["curl","--token","•••","-v"]`
  - `redact_args(["x","--api-key=abc"]) == ["x","--api-key=•••"]`
  - `redact_args(["x","--Password","p","--name","n"]) == ["x","--Password","•••","--name","n"]`
  - `redact_args(["x","--auth"])` (no value) is unchanged
  - `cap_args` of 10 × 200-byte args at 1024 keeps whole args whose joined length ≤ 1024, then appends `"…"`
  - `details(std::process::id() as i32)` is `Some`, with `ppid > 0`, `uid == libc::getuid()`, `args` non-empty and `start_secs > 0`
  - `details(i32::MAX)` is `None`
- [ ] **Step 2:** `cargo test -p netsec-procmap details` fails (module missing).
- [ ] **Step 3: Implement.** `details` uses `libproc::proc_pid::pidinfo::<BSDInfo>(pid, 0)` for `pbi_ppid`, `pbi_uid`, `pbi_start_tvsec`; parent name via `libproc::proc_pid::name(ppid)`; user via `libc::getpwuid_r`; args via `sysctl([CTL_KERN, KERN_PROCARGS2, pid])`, parsed as: `argc` (i32), exec path (NUL-terminated), NUL padding, then `argc` NUL-terminated strings. Keep parsing in a safe `fn parse_procargs2(buf: &[u8]) -> Option<Vec<String>>` with its own test on a hand-built buffer. Args then go through `redact_args`, then `cap_args(.., 1024)`. If argument reading fails (EPERM, process gone), set `args: None` and still return the rest.
- [ ] **Step 4:** In `ProcMap::app_info`, set `details: details::details(pid)` when building a new `AppInfo`; `pub use details::ProcDetails`.
- [ ] **Step 5:** `cargo test -p netsec-procmap` and `cargo clippy -p netsec-procmap -- -D warnings` pass.
- [ ] **Step 6: Commit** `feat(procmap): parent, user, start time and redacted command line per process`.

### Task 2: Protocol fields, daemon conversion, Swift models

**Files:**
- Modify: `crates/proto/src/v1/types.rs`, `crates/proto/src/fixtures.rs`, `crates/daemon/src/convert.rs`, `crates/daemon/src/engine.rs` (interfaces), `schema/` (regenerated), `app/Sources/NetsecKit/Protocol.swift`, `app/Tests/NetsecAppTests/ProtocolTests.swift`

**Interfaces:**
- Consumes: `ProcDetails` (Task 1), `netsec_scan::route::default_gateway(iface: &str) -> Option<Ipv4Addr>`.
- Produces:
  ```rust
  pub struct ProcessDetails { pub ppid: i32, pub parent_name: Option<String>, pub uid: u32,
      pub user: Option<String>, pub start_ms: i64, pub args: Option<Vec<String>> }
  // AppRef gains: pub details: Option<ProcessDetails>
  // InterfaceInfo gains: pub gateway: Option<String>
  ```
  Swift: `ProcessDetails` (`ppid: Int32, parentName: String?, uid: UInt32, user: String?, startMs: Int64, args: [String]?`), `AppRef.details: ProcessDetails?`, `InterfaceInfo.gateway: String?`.

- [ ] **Step 1: Failing Swift test** `appDetailsDecode`: in `server_flows_snapshot.json`, the first flow's `app.details` has the fixture values set in step 3: `ppid 1`, `parentName "launchd"`, `user "alex"`, `args == ["/Applications/Safari.app/Contents/MacOS/Safari"]`; and `server_status.json` `interfaces.first?.gateway == "192.168.1.1"`.
- [ ] **Step 2:** `cd app && swift test` fails.
- [ ] **Step 3:** Add the Rust types, set them in `fixtures.rs` `safari()` and the status fixture, convert in `convert::app` (`start_ms = start_secs * 1000`), keep `unknown_app()` at `details: None`, fill `gateway` in `engine.rs` with `default_gateway(&name).map(|g| g.to_string())`. Run `make schema`.
- [ ] **Step 4:** Add the Swift models.
- [ ] **Step 5:** `cargo test --workspace` and `cd app && swift test` pass.
- [ ] **Step 6: Commit** `feat(proto): process details and interface gateway`.

### Task 3: Address and port facts (NetsecKit)

**Files:**
- Create: `app/Sources/NetsecKit/AddressFacts.swift`, `app/Tests/NetsecAppTests/AddressFactsTests.swift`

**Interfaces:**
- Produces:
  ```swift
  public enum AddressKind: Sendable { case loopback, privateNet, linkLocal, multicast, broadcast, cgnat, gateway, publicNet, unknown }
  public enum AddressFacts {
      public static func kind(_ ip: String, gateway: String?) -> AddressKind
      public static func service(port: UInt16, proto: L4Proto) -> String?
  }
  extension AddressKind { public var label: String; public var explanation: String }
  ```

- [ ] **Step 1: Failing tests:** `127.0.0.1`, `::1` → loopback; `10.0.79.1`, `172.16.5.5`, `192.168.1.20`, `fd12::1` → privateNet; `10.0.79.1` with gateway `10.0.79.1` → gateway; `169.254.3.3`, `fe80::1` → linkLocal; `224.0.0.251`, `ff02::fb` → multicast; `255.255.255.255` → broadcast; `100.64.1.1` → cgnat; `1.1.1.1`, `2606:4700::1111` → publicNet; `"nope"` → unknown. Services: 443/tcp "HTTPS", 443/udp "QUIC (HTTP/3)", 53 "DNS", 5353/udp "mDNS (Bonjour)", 123/udp "NTP", 22/tcp "SSH", 3389 "RDP", 5223/tcp "Apple Push", 49152 → nil.
- [ ] **Step 2:** `swift test --filter AddressFacts` fails.
- [ ] **Step 3:** Implement with `inet_pton` into `in_addr` / `in6_addr`. Services from a fixed table (not `getservbyport`, which names 5223 wrongly and depends on `/etc/services`).
- [ ] **Step 4:** Tests pass.
- [ ] **Step 5: Commit** `feat(app): address kind and port service facts`.

### Task 4: Inspectors in Live Flows and Apps

**Files:**
- Create: `app/Sources/NetsecApp/Views/FlowInspector.swift`, `app/Sources/NetsecApp/Views/AppInspector.swift`, `app/Sources/NetsecApp/Support/ReverseDNS.swift`
- Modify: `LiveFlowsView.swift`, `AppsView.swift`, `AppRouter.swift`, `RootView.swift` (navigation to flows)

**Interfaces:**
- Consumes: Tasks 2 and 3.
- Produces: `struct FlowInspector: View { let flow: Flow }`, `struct AppInspector: View { let stats: AppStats }`, `@MainActor final class ReverseDNS { static let shared; func name(for ip: String) async -> String? }` (cached, `getnameinfo` with `NI_NAMEREQD` off the main actor), `AppRouter.showFlow(_ id: FlowID)` setting `focusFlow: FlowID?` that RootView uses to switch to Live Flows and LiveFlowsView uses to select the row.

- [ ] **Step 1:** Live Flows: `@SceneStorage("flows.inspector") showInspector = true`, toolbar toggle "Details" (`sidebar.trailing`), `.inspector` with `FlowInspector` for one selected flow, else `ContentUnavailableView` ("No Flow Selected" / "N Flows Selected" / "Flow Closed" when the selected id is gone).
- [ ] **Step 2:** `FlowInspector` sections, `Form` `.grouped`, values selectable:
  - **Process**: icon and name, PID, path, bundle, signature (status, Team ID, signing ID, "Apple system binary"), parent ("launchd (1)"), user ("alex (501)"), started (date), command line (monospaced). For PID 0: the sentence "netsec couldn't find which process owns this connection. Usually the connection closed before it could be checked, or it belongs to macOS itself (the kernel)."
  - **Connection**: protocol, direction, local ip:port, remote ip:port, interface, state, first seen, last seen, duration, received and sent with packet counts.
  - **Remote Host**: name with source ("from TLS (SNI)" / "from an earlier DNS answer"), address kind label plus explanation, service for the port, reverse DNS ("Looking up…" / name / "No name"), other flows to this IP now (count and the process names).
  - **TLS** (when present): SNI, version, ALPN, JA4.
  - **Alerts**: findings with `flowId == flow.id`, each as `SeverityLabel` + title.
  - **Actions** row: copy address, show in Finder, Block…, Alert When…, reusing the context-menu logic (move it into a shared helper so both use one implementation).
- [ ] **Step 3:** Apps: same toggle and `.inspector` with `AppInspector`: identity and signature, process details (from `stats.app.details`), totals (received, sent, active flows, flows), a single-app throughput `Chart` of `stats.series`, "Talking To Now" list grouping `store.flows` whose `app` matches `stats.key` (add `AppRef.statsKey` in NetsecKit mirroring the daemon's `convert::app_key`: signing ID when status is valid, else exe path, else name, with a test) by remote name or IP with bytes (each row a button calling `router.showFlow(firstFlowID)`), and alerts whose `app` matches.
- [ ] **Step 4:** `cd app && swift build` succeeds with no new warnings; `swift test` passes.
- [ ] **Step 5: Commit** `feat(app): flow and app inspectors`.

### Task 5: Verify in the app

- [ ] **Step 1:** `make demo`; select a TLS flow, an "Unknown" flow, and an app; screenshot each inspector in light and dark.
- [ ] **Step 2:** Against the installed daemon (built from this branch), check a real system process shows parent, user and a command line, and that a `--token` argument appears as `•••`.
- [ ] **Step 3:** Fix anything found; commit.
