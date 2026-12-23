# netsec: Phase 1 proposal

Status: **approved 2026-12-15.** Decisions: name `netsec` kept; Rust already installed (1.100.1); test pcaps recorded locally by script; pktap is the primary capture mode; first planned tool is network-scan detection (section 9).
Working name: `netsec` (daemon `netsecd`, socket `/var/run/netsecd.sock`). Change it before we start if you want a different one (see Open questions).

---

## 0. Environment findings (this Mac, 2026-12-15)

| Item | State |
|---|---|
| macOS | 27.2.1 (target stays macOS 26+) |
| Xcode / Swift | Xcode 27.2, Swift 6.4.2 |
| Rust | **Not installed.** Needs `rustup` plus targets `aarch64-apple-darwin` and `x86_64-apple-darwin` |
| `just` | Not installed, so we use a **Makefile** (`make` is present) |
| libpcap | System libpcap in the SDK (`/usr/bin/pcap-config` present). Apple's libpcap supports the **`pktap`** pseudo-interface |

---

## 1. Key design decisions (please review these first)

1. **Capture via `pktap,all` where possible, per-interface BPF as a fallback.**
   Apple's libpcap has a `pktap` pseudo-interface (see `man tcpdump`). As root, it captures all interfaces, including `lo0`, `utun*` and interfaces that appear later (VPNs). Each packet carries a header with the **PID and process name** of the owning socket. That makes app attribution exact, including short-lived connections, which polling with libproc cannot guarantee.
   - The `pktap` header layout is Apple-specific and not formally documented as ABI. The first Phase 1 task is a **spike** to confirm it works with the `pcap` crate on this Mac.
   - `procmap` (libproc) stays the source of executable path and code signature, and becomes the PID source when `pktap` is unavailable.
   - All of this lives in `capture-bpf`. `core` only sees an optional `ProcHint { pid, comm }` on each packet.

2. **The pf anchor is placed under `com.apple/`** (Phase 2, but it affects the design now). The stock `/etc/pf.conf` already evaluates `anchor "com.apple/*"`. Loading our rules into `com.apple/netsec` makes them take effect **without touching the main ruleset**. pf gets enabled with the reference-counted start (`DIOCSTARTREF`, which is what `pfctl -E` uses), and that reference is released on shutdown, so we never leave pf enabled if it was off before. Whether the `pfctl` crate exposes this is checked in Phase 2. If it does not, we add a thin ioctl.

3. **Hot path: zero allocations per packet.**
   - Capture runs on plain OS threads (blocking `pcap`), not on tokio.
   - A preallocated **buffer pool** of fixed slots (snaplen 4 KiB × N slots), plus two lock-free SPSC rings (`rtrb`): `free` (slot indices) and `ready` (slot index + `PacketMeta`). The producer takes a free slot, copies the packet into it and pushes the index. If no slot is free, it **drops and increments a counter**. It never blocks.
   - One analysis thread owns the flow table (no locks). It parses in place over `&[u8]` with `etherparse` slices and `tls-parser` / `hickory-proto` on borrowed data.
   - Allocation happens only on flow *creation* (new key, SNI string) and in bounded per-flow TLS reassembly buffers. ClientHellos with post-quantum key shares can be larger than one segment, so reassembly is capped at 16 KiB and stops once the hello has been parsed.
   - The analysis thread publishes batched deltas every 250 ms through a bounded `tokio::sync::mpsc` to the IPC layer. Slow IPC clients get a coalesced snapshot instead of a backlog.

4. **Extensibility for future security tools.** `core` defines an **`Analyzer` trait**. Every detection or inspection feature is one analyzer registered in a pipeline:
   ```rust
   pub trait Analyzer: Send {
       fn id(&self) -> &'static str;                // "tls.ja4", "dns.log", ...
       fn interests(&self) -> Interests;            // which events it wants (bitflags)
       fn on_packet(&mut self, ctx: &mut Ctx, pkt: &ParsedPacket) {}
       fn on_flow_event(&mut self, ctx: &mut Ctx, ev: &FlowEvent) {}
       fn on_tick(&mut self, ctx: &mut Ctx, now: Timestamp) {}
       fn config_schema(&self) -> Option<serde_json::Value> { None }
       fn configure(&mut self, cfg: &serde_json::Value) -> Result<(), ConfigError> { Ok(()) }
   }
   // Ctx lets an analyzer annotate flows, emit Findings (alerts), propose Verdicts, and update counters.
   ```
   In Phase 1, SNI, DNS name mapping and flow accounting are analyzers too, so the pattern is proven from day one. On the IPC side, analyzers report through **generic `Finding` / `ToolStatus` / `ToolConfig` messages** keyed by `tool_id`. A new tool needs no protocol version bump, and the app can show an unknown tool's findings with a generic view until it gets a dedicated one.

5. **Swift side without Xcode project files.** The app is a SwiftPM package (`app/`). A make target assembles the `.app` bundle (Info.plist, resources), builds it universal (`--arch arm64 --arch x86_64`) and signs it ad hoc. The app is **not sandboxed**, because a sandboxed app cannot reach `/var/run`. IPC uses `Network.framework` (`NWEndpoint.unix(path:)`), with no third-party code.

6. **Swift/Rust schema sync without codegen tools.** `proto` exports a JSON Schema (`schemars`) to `schema/v1.json` and writes **golden fixture messages** to `schema/fixtures/*.json`. A Rust test fails if the schema changes without the snapshot being updated. A Swift test decodes every fixture with the hand-written `Codable` models. Drift therefore breaks a test on one side or the other.

---

## 2. Folder structure

```
netsec/
├── Cargo.toml                  # workspace, shared [workspace.dependencies], lints
├── rust-toolchain.toml         # pinned stable + both darwin targets
├── Makefile
├── README.md                   # build, install, uninstall, full removal checklist
├── docs/
│   ├── PROPOSAL.md             # this file
│   └── PROTOCOL.md             # IPC framing + message reference
├── schema/
│   ├── v1.json                 # exported JSON Schema (generated, committed)
│   └── fixtures/*.json         # golden messages shared by Rust + Swift tests
├── crates/
│   ├── proto/                  # netsec-proto: IPC types, framing, schema export
│   │   └── src/{lib.rs, frame.rs, v1/mod.rs, v1/flow.rs, v1/app.rs, v1/dns.rs, v1/tool.rs}
│   │   └── src/bin/export-schema.rs
│   ├── core/                   # netsec-core: no OS code
│   │   ├── src/lib.rs
│   │   ├── src/source.rs       # PacketSource trait, PacketMeta, SourceEvent
│   │   ├── src/verdict.rs      # VerdictSink trait, Verdict, NoopSink
│   │   ├── src/pool.rs         # slot pool + SPSC rings, drop counters
│   │   ├── src/parse/{mod.rs, l2l4.rs, tls.rs, dns.rs, reassembly.rs}
│   │   ├── src/flow/{mod.rs, key.rs, table.rs}   # 5-tuple table, idle expiry
│   │   ├── src/analyzer/{mod.rs, accounting.rs, sni.rs, dns_names.rs}
│   │   ├── src/names.rs        # IP → name cache from DNS answers (TTL, bounded LRU)
│   │   └── src/pipeline.rs     # analysis loop: rings → parse → flows → analyzers → deltas
│   │   └── tests/{parsers.rs, flows.rs, fixtures/*.pcap}
│   ├── capture-bpf/            # netsec-capture-bpf: PacketSource over pcap
│   │   └── src/{lib.rs, pktap.rs, interfaces.rs}
│   ├── enforce-pf/             # netsec-enforce-pf: VerdictSink (Phase 1: compiles, NoopSink only)
│   │   └── src/lib.rs
│   ├── procmap/                # netsec-procmap: socket → pid → exe/signature
│   │   └── src/{lib.rs, sockets.rs, cache.rs, codesign.rs}   # codesign = small Security.framework FFI
│   └── daemon/                 # netsecd
│       └── src/{main.rs, config.rs, logging.rs, wiring.rs,
│                ipc/{mod.rs, server.rs, session.rs, peer.rs}}
├── app/                        # SwiftUI client (SwiftPM)
│   ├── Package.swift           # platforms: .macOS(.v26)
│   ├── Sources/NetsecApp/
│   │   ├── NetsecApp.swift
│   │   ├── IPC/{Protocol.swift, Framing.swift, DaemonClient.swift}  # actor, reconnect with backoff
│   │   ├── Stores/{FlowStore.swift, AppStore.swift}                  # @Observable, @MainActor
│   │   ├── Views/{RootView.swift, SidebarView.swift, LiveFlowsView.swift,
│   │   │          AppsView.swift, ConnectionBadge.swift, ComingSoonView.swift}
│   │   └── Support/{AppIconCache.swift, Formatters.swift}
│   ├── Resources/Info.plist
│   └── Tests/NetsecAppTests/{FramingTests.swift, FixtureDecodingTests.swift}
├── packaging/
│   ├── com.netsec.daemon.plist.in
│   └── netsecd.toml.example
└── scripts/
    ├── bundle-app.sh
    └── capture-fixtures.sh     # records the test pcaps (see Open questions)
```

Installed locations:

| What | Path | Owner / mode |
|---|---|---|
| Daemon binary | `/usr/local/libexec/netsecd` | root:wheel 0755 |
| LaunchDaemon | `/Library/LaunchDaemons/com.netsec.daemon.plist` | root:wheel 0644 |
| Config | `/usr/local/etc/netsec/netsecd.toml` | root:wheel 0644 |
| Logs | `/var/log/netsec/netsecd.log` (rotated daily, kept 7 days) | root:wheel 0640 |
| Socket | `/var/run/netsecd.sock` | **your uid**:staff **0600** |
| App | `~/Applications/Netsec.app` (or `/Applications`) | you |

---

## 3. Crate dependencies (latest stable on crates.io, checked 2026-12-15)

Shared through `[workspace.dependencies]`. Rust edition 2024.

| Crate | Version | Used in | Why |
|---|---|---|---|
| serde | 1.0.230 (derive) | proto, core, daemon | serialization |
| serde_json | 1.0.157 | proto, daemon | JSON encoding v1 |
| schemars | 1.2.3 | proto | JSON Schema export |
| thiserror | 2.0.21 | all libs | error types |
| anyhow | 1.0.105 | daemon, bins | top-level errors |
| etherparse | 0.21.1 | core | L2–L4 slicing without copies |
| nom | 8.0.0 | core | custom parsers (pktap header, TLS record framing) |
| tls-parser | 0.12.2 | core | ClientHello / ServerHello |
| hickory-proto | 0.26.4 | core | DNS message parsing |
| rtrb | 0.4.1 | core | SPSC lock-free rings |
| ahash | 0.8.17 | core | fast flow-table hashing |
| lru | 0.19.2 | core, procmap | bounded caches |
| smallvec | 1.16.6 | core | small inline collections (ALPN etc.) |
| bitflags | latest 2.x | core | analyzer interests |
| sha2 | 0.11.3 | core | JA4 hashes (Phase 2, listed now) |
| pcap | 2.5.0 | capture-bpf | BPF / pktap capture |
| pfctl | 0.7.0 | enforce-pf | pf anchors (used from Phase 2) |
| libproc | 0.15.0 | procmap | pids, fds, socket info, exe path |
| core-foundation | 0.10.1 | procmap | CF types for the Security FFI |
| security-framework-sys | 2.17.0 | procmap | `SecStaticCode*` signing info |
| libc | 0.2.191 | capture-bpf, daemon | `getpeereid`, `chown`, `getifaddrs` |
| tokio | 1.54.2 (rt-multi-thread, net, signal, sync, time, macros, fs) | daemon | async runtime |
| tokio-util | 0.7.20 (codec) | daemon | `LengthDelimitedCodec` framing |
| futures | 0.3.34 | daemon | stream / sink helpers |
| bytes | 1.12.2 | proto, daemon | frame buffers |
| arc-swap | 1.9.5 | daemon | lock-free config / status snapshots |
| toml | 1.2.3 | daemon | config file |
| clap | 4.6.10 (derive) | daemon | `--config`, `--check-config`, `--foreground` |
| tracing | 0.1.45 | all | structured logging |
| tracing-subscriber | 0.3.24 (json, env-filter) | daemon | log output |
| tracing-appender | 0.2.6 | daemon | rotating file + non-blocking writer |
| **dev:** pcap-file | 3.0.0 | core tests | read fixture pcaps with no libpcap dependency |
| **dev:** insta | 1.49.0 (json) | proto, core | snapshot tests (schema, parsed output) |
| **dev:** proptest | 1.12.0 | core | fuzz-style parser robustness |
| **dev:** tempfile | 3.27.0 | daemon | socket tests |
| **dev:** criterion | 0.8.2 | core | hot-path benchmarks |

Not used: `dashmap` (the flow table is single-owner), `nix` (a few `libc` calls are enough), `crossbeam-channel` (`rtrb` plus tokio channels cover it).
Swift: no packages. SwiftUI, Swift Charts, Network.framework, AppKit (`NSWorkspace` for icons) and Swift Testing only.

---

## 4. IPC protocol v1

### Framing
```
┌──────────────┬───────────────────────────┐
│ u32 BE len   │ payload (len bytes)       │   len ≤ 1 MiB (else: error + disconnect)
└──────────────┴───────────────────────────┘
```
The payload encoding is negotiated in the handshake. v1 supports only `"json"` (UTF-8). A future `"msgpack"` or `"postcard"` is just another value, and the framing stays the same.

### Handshake (must be the first frame each way, within 2 s)
```json
→ {"type":"hello","protocol":1,"encodings":["json"],"client":"NetsecApp/0.1.0"}
← {"type":"welcome","protocol":1,"encoding":"json","daemon":"0.1.0","capabilities":["flows","apps","dns","tools"]}
```
If the protocol version is unsupported, the daemon replies `{"type":"error","code":"unsupported_protocol","supported":[1]}` and closes the connection.

### Envelope
Every later message is `{"type": "...", "id": <u64, optional>, ...fields}`. Requests carry an `id` and responses echo it. Pushed events have no `id`. Unknown fields are rejected on daemon input (`deny_unknown_fields`) and ignored by the app on output (forward-compatible).

### Client → daemon
| type | fields | notes |
|---|---|---|
| `subscribe` | `topics: ["flows","apps","dns","status","findings"]` | starts pushes |
| `unsubscribe` | `topics` | |
| `get_flows` | `filter?: FlowFilter, limit ≤ 5000` | one-off snapshot |
| `get_apps` | `window_secs: 60…86400` | per-app aggregates |
| `get_dns` | `limit ≤ 5000, since_ms?` | |
| `get_status` | | |
| `get_tools` | | lists analyzers and their config schemas (future tools) |
| `ping` | | |

### Daemon → client
| type | fields |
|---|---|
| `status` | `uptime_ms, interfaces[{name, kind, up}], capture_mode: "pktap"/"bpf", counters{pkts, bytes, dropped_ring, dropped_kernel, parse_errors}, flows_active` |
| `flows_snapshot` | `flows: [Flow]` |
| `flows_delta` | `upserts: [Flow], closed: [FlowId], seq` (every 250 ms) |
| `apps_snapshot` | `apps: [AppStats]` |
| `apps_delta` | `apps: [AppStats], seq` (every 1 s) |
| `dns_events` | `events: [DnsEvent]` |
| `finding` | `tool_id, severity, title, detail, flow_id?, app?, ts_ms, data: {}` (generic, used from Phase 2) |
| `tools` | `tools: [{id, name, enabled, config_schema?}]` |
| `pong` / `error{code, message}` | |

### Core types
```jsonc
Flow {
  "id": 812734,                          // u64, unique for the daemon's lifetime
  "proto": "tcp" | "udp" | "icmp" | "other",
  "local":  {"ip":"192.168.1.20","port":53122},
  "remote": {"ip":"142.250.180.78","port":443},
  "direction": "outbound" | "inbound" | "unknown",
  "iface": "en0",
  "first_seen_ms": 1765823000123, "last_seen_ms": 1765823004567,
  "bytes_out": 1820, "bytes_in": 48211, "pkts_out": 14, "pkts_in": 41,
  "state": "active" | "closed",
  "remote_name": {"name":"www.google.com","source":"sni" | "dns" | "none"},
  "tls": {"sni":"www.google.com","alpn":["h2","http/1.1"],"version":"1.3"} | null,
  "app": AppRef | null
}
AppRef {
  "pid": 412, "name": "Safari", "exe_path": "/Applications/Safari.app/Contents/MacOS/Safari",
  "bundle_path": "/Applications/Safari.app" | null,   // the app gets icons from this with NSWorkspace
  "signing": {"status":"valid"|"adhoc"|"unsigned"|"invalid"|"unknown",
              "team_id":"..."|null, "signing_id":"com.apple.Safari"|null, "platform_binary": true}
}
AppStats { "key": "<signing_id or exe_path>", "app": AppRef, "bytes_in", "bytes_out",
           "flows_active", "flows_total", "series": [{"t_ms", "in", "out"}] }   // 10 s buckets
DnsEvent { "ts_ms", "query", "qtype", "rcode", "answers": ["ip or name"], "app": AppRef | null, "server": {"ip","port"} }
```
All timestamps are Unix epoch milliseconds (i64). Byte counters are u64.

### Socket security
- The daemon creates the socket under `umask 077`, then sets owner `allowed_uid` (from config, written by `make install` with `id -u`) and mode `0600`.
- Every accepted connection is checked with **`getpeereid()`**. A uid other than `allowed_uid` (or 0) is closed right away and logged.
- Limits: 8 concurrent clients, 1 MiB per frame, 2 s handshake timeout, per-connection request rate limit. Every request field is range-checked (`limit`, `window_secs`, filter string lengths, topic enums).
- The daemon never runs a shell. Any later `Command` use (Phase 4 `networksetup`) uses a fixed binary path and fixed argv, with values checked against an allowlist. Nothing taken from packets is ever passed to a process.

---

## 5. Core traits (sketch)

```rust
// source.rs
pub struct PacketMeta { pub ts: Timestamp, pub iface: IfaceId, pub caplen: u32, pub origlen: u32,
                        pub link: LinkType, pub dir: Option<Direction>, pub proc: Option<ProcHint> }
pub enum SourceEvent<'a> { Packet(PacketMeta, &'a [u8]),            // BPF/pktap
                           FlowOpened(FlowMeta), FlowClosed(FlowMeta) } // future NE backend
pub trait PacketSource: Send {
    fn name(&self) -> &str;
    /// Runs on its own thread until `stop` is set. Must not block on a full pool: drop and count.
    fn run(&mut self, out: &mut PoolProducer, stop: &AtomicBool) -> Result<SourceExit, SourceError>;
    fn stats(&self) -> SourceStats;
}

// verdict.rs
pub enum Verdict { Allow(Target), Block { target: Target, ttl: Option<Duration>, rule_id: RuleId } }
pub enum Target { Ip(IpAddr), IpPort(IpAddr, u16, L4Proto), Flow(FlowKey) /* NE only */ }
pub trait VerdictSink: Send {
    fn capabilities(&self) -> SinkCaps;          // pf: ip/port only; NE later: per-flow/per-app
    fn apply(&mut self, v: &Verdict) -> Result<(), SinkError>;
    fn clear(&mut self) -> Result<(), SinkError>; // called on shutdown
}
```

---

## 6. Phase 1 task list

Each task ends with passing tests. ⚑ marks your decision or action.

1. ⚑ **Toolchain**: install `rustup` (stable) and both darwin targets. Needs your OK, because it downloads software.
2. **Workspace skeleton**: `Cargo.toml`, `rust-toolchain.toml`, all six crates compiling, workspace lints (`unsafe_code` denied everywhere except `procmap` and `capture-bpf`, where `unsafe` is commented and minimal), Makefile `build` / `test` / `fmt` / `clippy`.
3. **Spike: pktap**. Small `capture-bpf` example that opens `pktap,all`, decodes the header (pid, comm, interface name, direction) and prints 20 packets. Run with `sudo`. Outcome: pktap becomes the primary mode, or per-interface BPF plus libproc. *(About 1 hour. I report back before going further only if it fails.)*
4. ⚑ **Test fixtures**: `scripts/capture-fixtures.sh` records small pcaps (TLS 1.2 / 1.3 ClientHello with SNI and ALPN, a large post-quantum ClientHello split across segments, DNS A / AAAA / CNAME / HTTPS-record responses, QUIC Initial for later). See Open questions for where they come from.
5. **proto**: v1 types, framing codec, handshake, validation, schema export, golden fixtures, snapshot tests.
6. **core / parse**: L2–L4 (Ethernet, null/loopback, raw IP, pktap, **ARP** so the Phase 2 scan detector can see ARP sweeps) with `etherparse`. TLS ClientHello / ServerHello with bounded reassembly. DNS responses. Tests run against the fixture pcaps, plus proptest showing no parser panics on random input.
7. **core / pool + flow table**: slot pool and rings with drop counters. 5-tuple table with canonical key, direction inference, idle expiry (TCP FIN/RST plus timeouts), capacity limit with eviction. Delta generation. Criterion benchmark for the hot path.
8. **core / analyzers**: `Analyzer` trait and pipeline. Accounting, SNI and DNS-name analyzers. IP→name cache.
9. **capture-bpf**: `PacketSource` in pktap mode, or per-interface mode with interface hot-plug (rescan every 5 s). Sets the BPF buffer size and reports kernel drops.
10. **procmap**: libproc socket enumeration → `(proto, local, remote) → pid`. Exe path and bundle path. Code-signing info through Security.framework. Caches: pid→exe (pid + start-time key, so PID reuse is caught), exe→signature (path + mtime). Short-lived connections: retry within 200 ms, then a tombstone, so the flow is marked unattributed instead of stalling the pipeline.
11. **daemon**: config (TOML, validated, `--check-config`), tracing (JSON to a rotating file and stderr), wiring (capture threads → analysis thread → tokio IPC), IPC server with peer-uid check, limits, subscriptions and deltas. Clean shutdown on SIGTERM / SIGINT (stop sources, `VerdictSink::clear`, remove socket). Integration test using an in-process fake `PacketSource` that replays the fixture pcaps.
12. **SwiftUI app**: `DaemonClient` actor (NWConnection, framing, handshake, reconnect with exponential backoff up to 5 s), `FlowStore` / `AppStore` (`@Observable`, delta merging). Sidebar with all six sections (Alerts, Rules, DNS and Settings show "Coming in Phase 2/3" placeholders). **Live Flows** `Table` (icon, process, remote host, protocol, bytes, duration) with search, a protocol filter, sortable columns and a pause button. **Apps** view with a Swift Charts per-app throughput line and a top-talkers bar chart. Connection badge. Liquid Glass on the toolbar, sidebar, floating filter bar and stat cards (`GlassEffectContainer`, `.glassEffect()`, `.buttonStyle(.glass)`). Swift tests for framing and fixture decoding.
13. **Makefile**: `build` (universal with lipo for the daemon, universal SwiftPM build for the app), `sign` (`codesign -s - --force --timestamp=none`), `install`, `uninstall`, `logs`, `status`, `test`, `schema`.
14. **README**: what it does, requirements, build, install, the macOS "Background item added" notice and approving it in System Settings → General → Login Items & Extensions, uninstall, and a **full-removal checklist**: launchctl bootout, binary, plist, config, logs, socket, pf anchor flushed and pf reference released, `networksetup` DNS restored (Phase 4), local CA removal (Phase 5). Each item has a command to verify it is gone.
15. **End-to-end check with you**: install, open the app, browse, confirm that flows, names and apps are correct, then uninstall and run the removal checklist.

Out of Phase 1 (unchanged from your plan): JA4, rule engine, alerts, pf blocking (Phase 2), DNS resolver (Phase 4), TLS proxy (Phase 5). The `enforce-pf` crate exists in Phase 1 but only builds and does nothing at runtime.

---

## 7. Known limitations (stated up front)

- **QUIC / HTTP/3**: the SNI is inside the encrypted Initial packet. It can be decrypted, because the Initial keys come from the public DCID, but that is Phase 2 or later. Until then, QUIC flows are named from DNS only.
- **Encrypted DNS** (DoH / DoT, iCloud Private Relay, some browsers' secure DNS): passive capture cannot see those names. Phase 4's local resolver partly covers this.
- **ECH**: when a site uses Encrypted ClientHello, the visible SNI is the outer, public name.
- **pf blocks by IP/port, not by app or domain.** App or domain rules in Phase 2 become IP blocks resolved at runtime. That is best-effort, especially for shared CDN IPs.
- **Ad-hoc signing**: every rebuild changes the code signature, so macOS may show the background-item notice again after each `make install`.
- **Private Relay / VPN**: traffic shows on `utun*` with the relay or VPN endpoint as the remote, not the real destination.

---

## 8. Open questions

1. **Name**: is `netsec` / `netsecd` / `com.netsec.daemon` fine, or do you want another name or bundle ID prefix?
2. **Rust toolchain**: may I install `rustup` (downloads from rust-lang.org) and add the two targets?
3. **Test pcaps**: (a) you run `sudo scripts/capture-fixtures.sh`, which records only traffic to specific test hosts (`curl` / `dig` against example domains), on your Mac. Real, and contains nothing personal beyond your LAN IP, which the script rewrites. Or (b) I download public sample captures (for example, the Wireshark sample captures; each file's license is checked). Recommendation: **(a)**.
4. **pktap**: OK to use it as the primary capture mode if the spike works, with per-interface BPF plus libproc as the fallback?
5. **Future tools**: if you already know which tools come next (for example port-scan detection, ARP / DHCP spoofing, beaconing, new-device discovery), tell me now and I'll make sure the `Analyzer` interests and `Finding` shape cover them. They don't change Phase 1's scope.

---

## 9. Planned tool: network scan detection (Phase 2)

Goal: alert when someone is scanning this network or this Mac.

**What a passive capture on this Mac can and cannot see** (to set expectations):
- **Visible:** scans aimed at this Mac (any source); **ARP sweeps** on the local segment (ARP requests are broadcast, so every host sees them); ICMP/ping sweeps when they hit this Mac or go to broadcast; mDNS/SSDP/NetBIOS discovery floods (multicast/broadcast).
- **Not visible on a switched or Wi-Fi network:** TCP/UDP port scans between *other* hosts. Seeing those needs a mirror/SPAN port or running the sensor on the router. The detector would work unchanged on such a feed, because it only consumes `PacketSource` events (changed in Phase 8, see section 16).

**Detector design (`analyzer/scan.rs`):**
- Per source IP/MAC, sliding windows (bounded memory, LRU of sources) counting: distinct destination ports on this Mac; half-open or rejected TCP attempts (SYN followed by RST from us, or no SYN-ACK); distinct UDP ports that got ICMP port-unreachable from us; distinct target IPs in ARP requests; distinct ICMP echo targets.
- Classification: vertical port scan, horizontal sweep, ARP sweep, ping sweep, plus scan-type hints from TCP flags (SYN, FIN, NULL, Xmas, ACK).
- Thresholds and windows configurable (defaults such as more than 20 distinct ports in 10 s, or more than 30 distinct ARP targets in 10 s), an allowlist (your router, known management hosts), and alert de-duplication (one ongoing finding per source, updated rather than repeated).
- Output: `finding` with `tool_id = "scan.detect"`, the source IP/MAC (plus vendor from OUI if we add a local table), scan type, target count, and port/IP samples.
- Tests: synthetic pcaps generated in the test code (SYN sweeps, ARP sweeps, normal browsing as a negative case) to check thresholds and false positives.

**What Phase 1 does for it:** ARP and ICMP parsing, TCP flags kept in the parsed packet, and the `Analyzer` interests include `ARP | ICMP | TCP_CONTROL` events, so the detector drops in as one new file in Phase 2.

---

## 10. Phase 2 as built (2026-12-15)

- **Scan detection** (`core/analyzer/scan.rs`) as designed in section 9.
  - Sources are tracked in an LRU (4096 by default).
  - Each window that crosses a threshold produces one alert keyed `scan:<kind>:<source>`, which is updated while the scan goes on.
  - There is no separate cooldown, because de-duplication by key covers it.
- **JA4** (`core/parse/ja4.rs`) is computed from every ClientHello. It is shown on flows, usable in rules, and copyable from Live Flows.
- **Rules.** Matching lives in `core/rules.rs` and has no OS code. Storage, hit counting and learned block targets live in `daemon/rules.rs`. Rules are persisted to `rules.path` (JSON, 0600).
- **Alerts.** `daemon/alerts.rs` holds them in memory, bounded, and de-duplicates by key. A repeat re-opens an acknowledged alert.
- **Enforcement.**
  - `VerdictSink` is now `sync(&[Target])`, where `Target` is a network, a protocol and an optional port. It replaces the whole anchor in one pf transaction.
  - `enforce-pf` uses the `pfctl` crate for rules. The reference-counted enable uses two ioctls whose codes were read from `/sbin/pfctl`, because the crate only wraps DIOCSTART/DIOCSTOP.
  - pf is touched only while there is something to block.
- **Protocol.** It is still protocol 1, because every change is an addition: 6 client messages, 5 server messages, the `rules` topic, and new fields on `finding`, `status` and `tls`.
- **App.**
  - Alerts page: a list, a detail inspector, acknowledge and delete, and a sidebar badge.
  - Rules page: a table, an on/off toggle, an editor sheet, delete with Undo, and an enforcement status bar.
  - Live Flows context menu: "Block …" and "Alert When … Connects Here…".

---

## 11. Phase 3 as built (2026-12-16)

Phase numbering changed when Devices was added: **Phase 3 Devices, Phase 4 DNS resolver, Phase 5 TLS proxy, Phase 6 vulnerability assessment and reports.** The earlier sections keep their original text, with their phase references updated to this list. The design is in `docs/superpowers/specs/2026-12-16-device-scanner-design.md`.

- **Phase plan now.**
  1. Phase 1: live flows and apps.
  2. Phase 2: alerts, scan detection, rules, pf blocking.
  3. Phase 3: Devices (below).
  4. Phase 4: local DNS resolver.
  5. Phase 5: optional TLS proxy.
  6. Phase 6: vulnerability assessment and reports. Nothing in Phase 3 exploits or assesses vulnerabilities; it records configuration risks it can read safely.
- **Scanner crate `netsec-scan`.**
  - Target validation: private IPv4 only, an attached `en*` interface, at most a /20.
  - ARP discovery over pcap.
  - A rate-limited tokio TCP connect scanner (top 100 ports, or all ports of one host).
  - Read-only probes: banner, HTTP `GET`, TLS handshake, SMB2 negotiate, RDP negotiation, Redis `PING`.
  - Pure risk checks and an OS guess. mDNS, NetBIOS and reverse DNS give names.
  - `unsafe` is confined to `route.rs` (sysctl and interface FFI).
- **Daemon.** A `devices` actor owns the persistent inventory (`inventory.json`, root 0600, atomic writes) and runs one scan job at a time. A network is keyed `<cidr>@<gateway mac>`. The actor merges results, tracks each risk as `open`, `acknowledged` or `resolved`, detects new devices and new open ports, and raises alerts (`tool_id = "devices.scan"`) through the hub. If the network changes mid-scan (checked about once a second: attached network, this Mac's address, default gateway), the scan fails with `network changed`; if discovery finds another network than the one the client chose, it fails with `different network` before any port scan. The daemon stopping mid-scan records the scan as `cancelled` and leaves the inventory parseable. A host that answers every port (more than 256 open ports, or 90 or more of the top 100 on a quick scan) gets `answers_all_ports`, and only 256 of its ports are inspected. Printer ports 9100-9107 and 515 are connect-only; reverse DNS goes only to a resolver on the scanned network. At 8 networks the one scanned longest ago is forgotten.
- **Configuration and flags.** A `[devices]` section (`enabled`, `max_hosts`, `rate_per_sec`, `max_in_flight`, `connect_timeout_ms`, `path`), and the flags `--no-scan` and `--inventory <path>`. Replay mode refuses scans.
- **Protocol.** Still protocol 1, because every change is an addition: the `devices` topic, the `devices` capability, 7 client messages (`get_networks`, `start_scan`, `cancel_scan`, `get_devices`, `get_device`, `forget_device`, `rename_network`), the matching server messages, and the error codes `busy` and `unavailable`. See `docs/PROTOCOL.md`.
- **App.** A Devices page with a network picker, scan controls and progress, a device table and an inspector showing ports, services, names, the OS guess with its evidence, and risks with their state.
- **Known limits.** IPv6 devices are not discovered; devices behind other routers are not found; connect scans appear in the logs of the devices scanned.

---

## 12. Phase 4 as built (2026-12-16)

The design is in `docs/superpowers/specs/2026-12-16-dns-resolver-design.md`. Its section 11 (spike results) replaces sections 7.2, 7.4 and 7.6 where they differ.

- **Resolver crate `netsec-dns`.**
  - A forwarder on `127.0.0.1:53`, UDP and TCP, concurrent, with reply matching by id and question, a per-query upstream timeout and a limit on queries in flight (the excess gets SERVFAIL). It has no OS code and calls a decision trait for every query.
  - `sysdns` owns the configd session. `unsafe` is confined to `sysdns/ffi.rs`. It reads the network's own servers and adds and removes the override.
- **Override.** One temporary key, `State:/Network/Service/netsec/DNS`, with `ServerAddresses = [127.0.0.1]`, `SupplementalMatchDomains = [""]`, `SupplementalMatchOrders = [0]` and `SearchOrder = 1`. It is added with `SCDynamicStoreAddTemporaryValue`. No `Setup:` key and no preference is written, and the daemon runs no `networksetup` or `scutil`. Stop removes it first; if the daemon dies, configd drops it. The spike measured DNS recovering within 2 seconds.
- **Upstreams.** The network's own servers on the primary interface, read from `State:/Network/Service/<id>/DNS`: IPv4 (primary service first), then IPv6 including link-local with scope. Servers set by hand (`Setup:/Network/Service/<id>/DNS`, read only) replace a service's DHCP servers, as configd's IPMonitor does. Loopback (also IPv4-mapped) and unspecified addresses are dropped. There is no fallback server. With none, the override is taken off (fail-open; the forwarder stays bound) and the status is "no DNS servers found; DNS goes straight to the network"; it comes back when servers return. The servers are polled every 2 seconds, so a network change is picked up within one poll. `[::1]` is not bound, because it is not advertised.
- **Daemon actor** (`daemon/dns.rs`).
  - It owns the on/off choice (`resolver.json`, off by default) and the lifecycle. A resolver task that stops while the daemon lives has its override removed within a second, and the status says why. A failed bind of port 53 adds no override. A failed start, or a resolver that stopped, is retried after 5 seconds and then every 30 seconds while the resolver is turned on.
  - The marker `/usr/local/var/netsec/resolver.marker` is written while the resolver is on, with a heartbeat at most once a minute, and removed on a clean stop. A marker found at start raises the alert `dns:gap` (medium): DNS protection was off.
  - The daemon raises its open-file soft limit at start (8192 since Phase 5), or lowers `max_in_flight` to fit (see section 14).
- **Hub.** Resolver records feed the DNS log (memory only, `log_len` = 10,000), the app attribution (a connection within 2 seconds of an answer), pf target learning from answers, and rule decisions. Enabled block rules with only a host get NXDOMAIN without an upstream query. Other rules still go through pf. When enforcement is off, the query is forwarded and logged "Would Block", and the rule alert is marked not enforced. Pf learning continues. Rule hits keep the key `rule:<id>:dns:<name>`. Rules take effect on the next query after a change.
- **Configuration and flags.** A `[dns]` section (`allowed`, `upstream_timeout_ms`, `max_in_flight`, `log_len`, `state_path`, `marker_path`) and the flag `--no-dns`. Replay mode implies `--no-dns`, and `set_resolver {enabled: true}` then returns `unavailable`.
- **Protocol.** Still protocol 1, because every change is an addition (`DnsEvent.server` stays required). See `docs/PROTOCOL.md`. The resolver status has no network name; the summary shows the upstream servers only.
- **App.** The DNS page replaces the placeholder: a resolver toggle with its status, the query log with a name search and a "blocked only" filter, and the blocking state of each query.
- **Install.** `make install` creates `/usr/local/var/netsec`. `make uninstall` removes it and the resolver choice, and `make verify-removed` also checks that netsec's own key `State:/Network/Service/netsec/DNS` is gone (a failed `scutil` read counts as a failure).
- **Known limits.** Apps with their own DNS or DoH, and iCloud Private Relay, bypass the resolver. VPN split DNS uses the same supplemental mechanism but was not tested with it. Full-tunnel VPNs and DNS settings profiles (DoH/DoT) were not tested: while the resolver is on, queries may go to the local network's DNS instead of the VPN's or the encrypted resolver, so the resolver should stay off on such setups until tested. The Devices scanner's reverse DNS uses the network's own servers directly.

## 13. Phase 6 as built (2026-12-17)

The design is in `docs/superpowers/specs/2026-12-16-vuln-assessment-design.md`. Where it differs, the user decisions below apply: no built-in credential login and no shipped exploit code.

- **Crate `netsec-assess`.** It holds the SQLite CVE store (`cvedb`: NVD API 2.0 and CISA KEV updates, CPE version matching), the engagement record, the gate, the append-only audit log, the check plugins and the HTML report. It has no FFI and no OS code.
- **Checks.**
  - `cve.match` (passive): matches the version a service reports against the local database. A match is "potential" confidence and carries the KEV flag.
  - `cred.exposure` (passive): flags a device as likely exposed to default credentials from existing probe data (a login surface on a product that ships with factory defaults, or a service with no authentication). It performs no login. Active credential login is a documented plugin point and is not built in.
  - `verify.http.unauth` and `verify.banner` (intrusive, opt-in per engagement): a plain `GET /` or a banner read, with no payload. A confirmed result raises a CVE finding to "confirmed". Raw-print and LPD ports are only connected to, never written to.
  - Finding identity is `<ip>|<port>|cve|<cve_id>` for CVE findings and `<ip>|<port>|check|<check_id>` otherwise, so a verification folds into the CVE finding it confirms. Resolution is scoped to the check: a finding is resolved only when its own check ran and no longer produced it, and a confirmed finding is not downgraded.
- **Gate.** Enforced in the daemon, per target: an active engagement, the address inside a scope CIDR, the time inside the window, the check opted in (intrusive checks), and for any check that sends traffic a live attachment to an in-scope network whose gateway MAC matches the inventory key. The attachment is re-checked during a run, including an ARP check of the gateway; a change stops the run with `network_changed`. Version matching needs an active engagement but no attachment and no window. A denied check sends nothing and is counted in the run summary.
- **Daemon actor** (`daemon/assess.rs`).
  - It takes a snapshot of the scoped network from the Devices actor when a run starts. A missing inventory refuses the run; an inventory older than 24 hours is assessed with a warning. A run on an empty CVE database is refused with `unavailable`.
  - The checks run on their own thread with a current-thread runtime, because the CVE store is not `Sync`. Rate and timeout come from `[assess]`.
  - State: `engagements.json`, `assessments.json` and `cve.db` in `/usr/local/etc/netsec` (0600, atomic writes), and `assess-audit.log` in `/usr/local/var/netsec` (0600). The audit log records activity actually performed, not gate denials, and never a credential value.
  - The optional NVD API key comes from `[assess] nvd_api_key` or from the update request. It is never logged, echoed or written to a report. A key kept in the config file is protected only by the file mode: `make install` writes `netsecd.toml` as root-only (0600). Entering it on the Assessment page is preferred, because it is sent once and never stored.
- **Report.** A pure function returns BACKLOG-branded HTML: executive summary, findings by severity, per-device detail with evidence, and the authorisation record with the audit entries. Every dynamic value is escaped. Resolved findings are left out. The daemon returns it in the reply (one frame, 1 MiB). If the audit appendix has to be trimmed, a note says how many entries are omitted; if it still does not fit, the reply is `unavailable` with advice to acknowledge or resolve findings or narrow the scope. The app saves the HTML or prints it to PDF.
- **Protocol.** Still protocol 1: every change is an addition (capability and topic `assess`). See `docs/PROTOCOL.md`. `get_assess_findings` is the findings request, because `get_findings` is the alerts request.
- **App.** The Assessment page (sidebar, under Protect): engagements, CVE database state and update, run controls, findings with acknowledge, and report save and print.
- **Flag and configuration.** `--no-assess` and replay mode turn the actor off (requests return `unavailable`). The `[assess]` section holds `enabled`, `rate_per_sec`, `max_in_flight`, `connect_timeout_ms`, `nvd_api_key` and the four paths.
- **Install.** `make uninstall` removes all assess state with the two directories. `make verify-removed` also checks `cve.db` (and its `-wal` and `-shm` files), `engagements.json`, `assessments.json` and `assess-audit.log` by name, and `make status` reports whether a CVE database is present and its CVE count.
- **Known limits.** Matches come from reported version text and can be false positives or misses. Credential login is not built in. The CVE database is updated by hand. Only IPv4 devices on an attached network can be assessed. Authenticated scanning and scheduled runs are out of scope.

## 14. Phase 5 as built (2026-12-17)

The design is in `docs/superpowers/specs/2026-12-17-tls-inspection-design.md`.

- **Crate `netsec-tlsi`.** The local CA (ECDSA P-256) and leaf certificates, the CONNECT proxy that either tunnels or intercepts, the HTTP/1.1 exchange parser, body previews and the bounded in-memory exchange store. It has no FFI.
- **Daemon.** A `tlsi` actor runs the proxy on `127.0.0.1` and `::1` and sets a temporary system proxy entry only while the CA exists and at least one app is selected. If another proxy is in effect, it stays off. The entry disappears when the daemon stops. The hub receives the real app and the ClientHello of proxied connections, so Live Flows, JA4, rules and alerts work as before. A `[tlsi]` section and the flag `--no-tlsi` control it.
- **Open files.** Each proxied connection uses two descriptors. The daemon raises its open-file limit to 8192 (the defaults need 4480: resolver 1024, device scan 256, assessment 64, proxy 2 x (512 + 1024), reserve 64) and, if it gets less, lowers `tlsi.max_tunnels`, then `tlsi.max_conns`, then `assess.max_in_flight`, then `devices.max_in_flight`, then `dns.max_in_flight` to fit, each to a floor, with a warning naming each configured and lowered value. With every part enabled the floors need 250 open files; below that the limit can still be overrun.
- **Watch-only.** Nothing is modified or blocked. Decrypted content stays in memory and is never written to disk or logs. Credential headers are masked until the user asks for one value.
- **Trust.** The user trusts the CA in their own login keychain. netsec never changes trust settings.
- **Protocol.** Still protocol 1: every change is an addition. See `docs/PROTOCOL.md`.
- **Install and removal.** `make uninstall` removes `tlsi-ca.key`, `tlsi-ca.pem` and `tlsi.json` with the configuration directory. The keychain certificate is removed by the user (`security delete-certificate`). `make verify-removed` checks the files and that no netsec proxy entry is set; `make status` shows whether the CA exists and whether a proxy entry is set. The README lists the steps.
- **Known limits.** Apps that ignore the system proxy, QUIC and HTTP/3, and HTTP/2-only hosts are not inspected. Roots only in a login keychain are not seen by the daemon's upstream check.

## 15. Phase 7 as built (2026-12-20)

The design is in `docs/superpowers/specs/2026-12-20-nis2-readiness-design.md`.

Goal: help BACKLOG run NIS2 readiness work for clients. netsec collects technical evidence, maps it to the Article 21(2) measures, tracks the gaps and produces a report the client can act on. A tool cannot make a client compliant or certify compliance: most NIS2 obligations are organisational, and the client's management body stays accountable (Article 20). The page and the report say so.

- **Catalogue** (`crates/assess/src/nis2/`). Versioned data (`catalogue.json`, version 2026.1, status `draft`): the ten Article 21(2) measures and 44 controls, 8 automatic and 36 manual. Unit tests check its integrity (unique ids, rules named, 3–6 controls per measure). The page shows the draft status and the report prints it.
- **Evidence rules.** Eight rules read results netsec already stores, per engagement: `assets.inventory`, `vuln.kev`, `vuln.high`, `access.default_creds`, `comms.insecure`, `email.spoofing`, `crypto.certs` and `exposure.public`. A device scan counts as current for 90 days and an assessment for 30; an older clean result is partly met. An automatic control is never met from data that was not read, and the evidence is this client's: the engagement's networks are those its device assessments ran on (recorded by inventory key in `assessments.json`, `network_keys`), not those whose range overlaps the scope, and only devices inside the scope count. Open findings count from any source (unfinished runs and scans, imports without a netsec run, dated by their import); a clean result needs a finished assessment that covered at least one device in scope (and CVE and KEV data for the vulnerability rules), a completed scan with devices in scope, or an external step that ended ok (a skipped or missing step is not assessed, a failed one is judged only by open findings). When a network's device risks could not be read in full, or its device list was capped at 1024, `comms.insecure` is not assessed rather than met. Each result carries evidence lines with source and date.
- **Answers and gap register.** Manual controls are answered by the consultant with a status, note, owner, target date and priority (high, medium or low); automatic controls can be overridden with a reason. A view merges the catalogue, the computed results and the answers; the gap register lists every control not met, partly met, not yet answered or not assessed (automatic controls with no data), ordered by priority and then target date. An unanswered automatic control ranks by its computed status (not met: high, partly met: medium, not assessed: low); unanswered manual controls come last. The report caps evidence at 25 lines per control and lists its sources (linked scans, the assessment, the external run and its steps, imports). Answers are kept per engagement in `nis2.json` (root, 0600, atomic), never logged and never written to the audit log. A damaged file refuses requests and is never overwritten. Nothing is sent to client hosts, so it works on an engagement in any state.
- **Report.** A pure function returns BACKLOG-branded HTML on the Phase 6 pipeline: the "readiness assessment, not a certification" statement, the draft marker, status per measure, gap register, detail per measure and evidence sources. English only; every dynamic value is escaped; one frame, 1 MiB.
- **Protocol.** Still protocol 1: every change is an addition (capability `nis2`; requests `get_nis2`, `set_nis2_answer`, `get_nis2_report`). See `docs/PROTOCOL.md`.
- **App.** The NIS2 page (sidebar, under Protect): engagement picker, draft banner, summary, controls by measure, an inspector with the answer form and overrides, and Export NIS2 Report… (`BACKLOG-NIS2-Readiness-<client>-<date>.html` or `.pdf`).
- **Configuration.** `[nis2]` holds `enabled` and `path`. `--no-assess`, replay mode, `[assess] enabled = false` and `[nis2] enabled = false` make the requests return `unavailable`.
- **Install.** `make uninstall` removes `nis2.json` with the configuration directory; `make verify-removed` checks it by name and `make status` reports whether answers exist.
- **Not built.** The incident reporting aid for the Article 23 stages (early warning within 24 hours, notification within 72 hours, final report within one month). netsec would never submit anything to an authority. Engagement deletion, so answers stay with the engagement id.
- **Known limits.** The catalogue is a draft and has not had legal review. The rules read only stored netsec results. The report is English only. No framework mapping (ISO/IEC 27001, CIS Controls) is included.

**Open questions.**
- Legal review of the catalogue wording against Directive (EU) 2022/2555, Implementing Regulation (EU) 2024/2690 where it applies, and the Greek transposition law and the national authority's guidance. Which client types to target first.
- Whether CLIENTLOG or another BACKLOG product should hold the gap register and follow-up instead of netsec.
- How catalogue updates ship (today the catalogue is compiled into the daemon).

## 16. Phase 8 as built (2026-12-23): AI usage sample

The design is in `docs/superpowers/specs/2026-12-23-ai-usage-sample-design.md`.

Goal: help BACKLOG show a client which AI services the devices on its network use, as a starting point for an AI-use policy and follow-up work. It is a timed sample from a switch mirror port, not complete monitoring, and it records no content. The user guide, with the counting rules, limits and a hardware check, is the "AI usage sample" section of the README.

- **Crate** (`crates/aiusage`). The service catalogue (`ai-services.json`, version 2026.1, status `draft`, 21 services, each with the vendor page its domains come from), the packet counter (no I/O, time taken from the packets), the store and the report.
- **Actor** (`netsecd`). One sample at a time, on its own promiscuous libpcap capture with the filter `udp port 53 or tcp port 53 or tcp port 443 or udp port 443`, untagged or single-tagged. A sample needs an engagement that is active, inside its dates and lists `traffic_sample` in `intrusive`; it lasts 900 to 86,400 seconds and never past the engagement's end. Progress is saved and the engagement checked again every 60 seconds.
- **Isolation.** The actor has no handle to the flow table, rules, pf, alerts, threat intel or process attribution, and only reads device names from the inventory. Because promiscuous mode belongs to the interface, the live capture now always drops Ethernet frames that are neither to nor from this Mac, except broadcast and multicast. This changes live monitoring for everyone: bridged virtual machines with their own adapter address no longer show, and on a mirror port the scan detector no longer sees other hosts' unicast scans (section 9).
- **Counting.** Per device (MAC) and service: connections on port 443, DNS lookups, bytes of IP packets up and down, first and last seen. Connections are named by SNI, or by DNS answers when the address served only that service. A MAC with more than 4 in-scope addresses at once is a router, listed by address. Of other traffic only run totals are kept.
- **Storage.** `ai-usage.json` (root, 0600, atomic): at most 20 samples per engagement and the approved services. A damaged file is refused and never overwritten.
- **Report.** BACKLOG-branded HTML, devices numbered unless the consultant chooses to show names. Engagement fields are printed as entered.
- **Protocol.** Still protocol 1: every change is an addition (capability `ai_usage`; seven requests). See `docs/PROTOCOL.md`.
- **App.** The AI Usage page under Protect: engagement picker, start sheet, running sample, samples by device or service, approval inspector and Export AI Usage Report… (`BACKLOG-AI-Usage-<client>-<date>.html` or `.pdf`).
- **Configuration and install.** `[ai_usage]` holds `enabled`, `path` and `max_duration_s`. `make uninstall`, `make verify-removed` and `make status` cover `ai-usage.json`.
- **Not built.** Content inspection (no payloads, URLs or prompts); live monitoring of other devices; blocking or alerting from a sample; Windows agents; log import; NIS2 linking; multi-day samples.
- **Known limits.** The catalogue is a draft and some services are undercounted (Cursor lists one host). Encrypted DNS, VPNs, Private Relay, Encrypted ClientHello and unseen QUIC lookups hide use. Routers and firewalls seen on both sides of a mirror can in some cases be credited with a device's use. The report is English only. The live open of the adapter, the interface list, the address lookup and whether pktap receives mirrored frames have not been verified on real mirror-port hardware.

**Open questions.**
- Who reviews the service catalogue before it leaves draft, and how it is kept up to date and shipped (today it is compiled into the daemon).
- The wording of the client's written consent and of the information to staff. netsec records who authorised the engagement. It cannot check that consent was obtained or that staff were informed. It supplies no text.
- How the sample pairs with the Microsoft 365 tools in the BACKLOG service, which cover company-wide use for clients that license them.

