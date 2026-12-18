# Passive Fingerprinting Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Identify devices (maker, OS, name, role) from traffic the capture already hears, and show that evidence on devices a scan has found.

**Architecture:** A new OS-independent crate `netsec-fingerprint` holds every parser, table and the in-memory store. A core analyzer turns packets into `Observation`s that ride on the pipeline `Delta`. The hub forwards them to the Devices actor, which enriches inventory devices by MAC.

**Tech Stack:** Rust 2024 (no new third-party dependencies), SwiftUI.

**Spec:** `docs/superpowers/specs/2026-12-18-passive-fingerprint-design.md`

## Global Constraints

- No packet is sent by any code in this plan.
- A device that was only heard never enters the inventory.
- `unsafe_code = "deny"`; parsers never panic on any input.
- All stored text is printable ASCII, at most 256 bytes.
- Store: at most 4096 MAC addresses. Pending observations per delta: at most 4096.
- Same value for a MAC and slot is re-reported at most every 10 minutes.
- No data is fetched at build or run time. `oui.tsv` may be empty.
- Inventory file stays version 1.
- Only `netsec-proto`, `netsec-core`, `netsec-fingerprint` compile on Linux; daemon and app tasks are verified on a Mac (`make test`, `make lint`).

## Review Focus

1. A remote server's SYN+ACK arriving through the router: must not be recorded for the router's MAC (Task 4 test `forwarded_tcp_is_not_attributed`).
2. A randomised (locally administered) MAC: no maker lookup, reported as private (Task 1 test `local_admin_is_private`).
3. Truncated or hostile DHCP/LLDP/CDP/SSDP/TCP input: no panic, no observation (Task 2 and 3 proptests `*_never_panics`).
4. A flood of spoofed source MACs: the store and the analyzer's tables stay bounded (Task 2 `store_is_bounded`, Task 4 `tables_are_bounded`).
5. An old `inventory.json` without the new field loads unchanged; a device forgotten and rescanned gets its stored evidence back (Task 6 tests).

---

### Task 1: `netsec-fingerprint` crate, OUI table and importer

**Files:** Create `crates/fingerprint/{Cargo.toml,src/lib.rs,src/oui.rs,src/bin/oui-import.rs,data/oui.tsv}`, `scripts/update-oui.sh`. Modify root `Cargo.toml` (workspace dependency `netsec-fingerprint`).

**Produces:**
- `pub fn clean(bytes: &[u8], max: usize) -> String` (printable ASCII, capped) and `pub const TEXT_MAX: usize = 256`.
- `oui::Table::parse(text: &str) -> Table`, `Table::lookup(&self, mac: [u8; 6]) -> Option<&str>` (longest prefix of 36, 28, 24 bits), `oui::is_private(mac: [u8; 6]) -> bool`, `oui::vendor(mac) -> Option<&'static str>` over the embedded table.
- `oui::import(csv: &str, out: &mut BTreeMap<(u64, u8), String>)` reading IEEE CSV rows `Registry,Assignment,Organization Name,Address` (quoted fields, doubled quotes), and `oui::render(&BTreeMap<..>) -> String`.

- [ ] Tests: `lookup_prefers_longest_prefix`, `local_admin_is_private`, `import_handles_quoted_names`, `render_parse_round_trip`, `empty_table_is_valid`.
- [ ] Implement; `cargo test -p netsec-fingerprint`.
- [ ] `scripts/update-oui.sh`: curl `oui.csv`, `mam.csv`, `oui36.csv` from `https://standards-oui.ieee.org/{oui,oui28,oui36}/` with `--proto '=https'`, run `oui-import`, stage next to the destination and rename.
- [ ] Commit.

### Task 2: Observations, store, TCP signatures

**Files:** Create `crates/fingerprint/src/{observe.rs,tcp.rs}`, `crates/fingerprint/data/tcp.fp`.

**Produces:**
- `enum Slot { TcpSyn, TcpSynAck, Dhcp, Lldp, Cdp, SsdpServer, SsdpAgent }` with `Slot::source(self) -> &'static str` (`"tcp"`, `"dhcp"`, `"lldp"`, `"cdp"`, `"ssdp"`).
- `struct Observation { mac: [u8; 6], slot: Slot, text: String, guess: Option<String>, name: Option<String>, broad: bool }`.
- `struct Store`; `Store::new(max_macs)`, `record(&mut self, obs: Observation, now_ms: i64)`, `get(&self, mac) -> Vec<(&Observation, i64)>`, `len()`.
- `tcp::signature(ip_packet: &[u8]) -> Option<(bool /* syn+ack */, TcpSig)>`, `TcpSig: Display` in p0f notation, `tcp::classify(synack: bool, &TcpSig) -> Option<(&'static str, bool /* broad */)>`, `tcp::observe(mac, ip_packet) -> Option<Observation>`.

- [ ] Tests: signatures built from etherparse packets for Linux, macOS and Windows option layouts give the expected strings and labels; unknown layout gives a raw signature and no guess; `store_is_bounded`; `store_keeps_newest_per_slot`; proptest `tcp_never_panics`; every entry of `tcp.fp` parses.
- [ ] Implement; test; commit.

### Task 3: DHCP, LLDP, CDP, SSDP readers

**Files:** Create `crates/fingerprint/src/{dhcp.rs,lldp.rs,cdp.rs,ssdp.rs}`.

**Produces:** `dhcp::observe(udp_payload: &[u8]) -> Option<Observation>` (MAC from `chaddr`), `lldp::observe(mac, payload)`, `cdp::observe(mac, payload)` (payload starts at the CDP version byte), `ssdp::observe(mac, udp_payload)`.

- [ ] Tests: one hand-built message per protocol with exact expected `text`, `guess` and `name`; relayed DHCP and server replies give `None`; proptests `*_never_panics`.
- [ ] Implement; test; commit.

### Task 4: Core parsing and analyzer

**Files:** Modify `crates/core/{Cargo.toml,src/parse/packet.rs,src/analyzer/mod.rs,src/pipeline.rs}`. Create `crates/core/src/analyzer/fingerprint.rs`.

**Produces:** `Net::Discovery(DiscoveryProto)` with `enum DiscoveryProto { Lldp, Cdp }`; `ParsedPacket::net_bytes: &'a [u8]`; `Interests::L2_DISCOVERY`; `Ctx::observations: &mut Vec<Observation>`; `Delta::observations: Vec<Observation>`; `FingerprintAnalyzer::new()` with id `fingerprint.passive`.

- [ ] Tests: `lldp_frame_parses_as_discovery`, `cdp_frame_parses_as_discovery`, `net_bytes_starts_at_ip_header` (plain and VLAN-tagged); pipeline tests `arp_bound_synack_is_observed`, `forwarded_tcp_is_not_attributed`, `own_packets_are_skipped`, `repeat_is_suppressed_for_ten_minutes`, `tables_are_bounded`, `dhcp_needs_matching_source_mac`.
- [ ] Implement; `cargo test -p netsec-core`; commit.

### Task 5: Protocol

**Files:** Modify `crates/proto/src/v1/types.rs`, `crates/proto/src/fixtures.rs`, `docs/PROTOCOL.md`; regenerate `schema/` with `cargo run -p netsec-proto --bin export-schema`.

**Produces:** `DeviceSummary { vendor: Option<String>, private_mac: bool }`, `struct FingerprintEvidence { source: String, text: String, guess: Option<String>, seen_ms: i64 }`, `DeviceDetail { fingerprints: Vec<FingerprintEvidence> }`.

- [ ] Add fields with serde defaults; update fixtures; `cargo test -p netsec-proto`; commit.

### Task 6: Daemon

**Files:** Modify `crates/daemon/{Cargo.toml,src/config.rs,src/engine.rs,src/hub.rs,src/devices.rs,src/inventory.rs,src/main.rs}`, `packaging/netsecd.toml.example`, every `DeviceSummary`/`DeviceDetail` literal in `crates/daemon` and `crates/assess`.

**Produces:** `Config.fingerprint.enabled` (default `true`); `Inventory::apply_fingerprints(&mut self, mac: &str, evidence: &[p::FingerprintEvidence]) -> bool`; hub-to-actor channel `mpsc::Sender<Vec<Observation>>` (capacity 64, `try_send`).

- [ ] Tests (run on a Mac): `old_inventory_without_fingerprints_loads`, `fingerprint_only_enriches_known_devices`, `scan_copies_stored_evidence`, `os_guess_prefers_scan_then_dhcp_then_tcp`, `dhcp_name_is_last_resort`.
- [ ] Implement; commit.

### Task 7: App and docs

**Files:** Modify `app/Sources/NetsecKit/Protocol.swift`, `app/Sources/NetsecApp/Views/{DevicesView,DeviceDetail}.swift`, `app/Tests/NetsecAppTests/ProtocolTests.swift`, `README.md`.

- [ ] Decode the new fields (all optional); Maker column; Fingerprint section; one decoding test.
- [ ] README: status line, repository layout row, a "Passive fingerprinting" part under Devices, known limitations.
- [ ] Commit.
