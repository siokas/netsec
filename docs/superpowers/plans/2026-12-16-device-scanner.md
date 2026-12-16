# Devices (network discovery and port scanner) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A Devices tool. On demand, it scans the private Wi-Fi or Ethernet network this Mac is on: it finds devices with ARP, checks the top 100 TCP ports (or all 65,535 ports of one host), inspects each open service read-only, records risks, and remembers devices so it can alert on changes.

**Architecture:**
- A new crate `netsec-scan` holds the scanner: target validation, ARP discovery over pcap, a rate-limited tokio connect scanner, pure probe parsers with thin async probe functions, risk checks and the OS guess.
- In the daemon, a `devices` actor owns the persistent inventory (network key, merging, change detection, risk state). It runs one scan job at a time, streams progress over a new `devices` topic, and raises alerts through the hub.
- The SwiftUI app gets a Devices page (table plus inspector) on new protocol-1 messages.

**Tech Stack:**
- Rust: tokio, pcap 2.5 (`Device::list`, `sendpacket`), etherparse, hickory-proto (DNS/mDNS messages), rustls with ring, tokio-rustls, x509-parser, serde, schemars, libc (one sysctl).
- SwiftUI on macOS 26, Swift Testing.

**Spec:** `docs/superpowers/specs/2026-12-16-device-scanner-design.md`. Section numbers like §7.3 below refer to it.

## Global Constraints

- Allowed targets:
  - only IPv4 inside `10.0.0.0/8`, `172.16.0.0/12` or `192.168.0.0/16`;
  - only inside a network attached to an `en*` interface that is up and running and not loopback;
  - at most 4096 addresses (`/20`);
  - never public, link-local (`169.254/16`), loopback, `utun*`/`ipsec*`/`ppp*`/`bridge*`/`vmnet*`/`awdl*`/`llw*`/`anpi*`/`ap*`.
- Validated in the daemon at scan start and before each phase. The network changing mid-scan gives status `failed` with the message `network changed`.
- Read-only probes. The only command sent to a service is Redis `PING`. No logins, no writes.
- Rates:
  - ARP: at most 200 requests/s, 2 rounds, a 2 s tail.
  - TCP: at most 256 connects in flight, 16 per host, 500 new connects/s, connect timeout 1500 ms.
  - Inspection: at most 32 probes in flight, a 3 s deadline per probe, at most 64 KB read per probe.
- Stored detail caps: banner 1 KB, HTTP title 256 B, 32 SANs, 16 mDNS services per host. All text is sanitised to printable ASCII before storage.
- One scan at a time. Cancel takes effect within 1 s. Replay mode and `--no-scan` refuse scans with `unavailable`, message `scanning is off`.
- Inventory file `/usr/local/etc/netsec/inventory.json`: root 0600, atomic write, a corrupt file is moved aside as `.bad-<ts>`. At most 8 networks and 4096 devices per network. Last 20 scan summaries per network.
- Network key = `<cidr>@<gateway-mac>`, or `<cidr>@<interface>` when there is no gateway.
- Alert `tool_id = "devices.scan"`. Alert key `device:<netkey>:<mac>:<check>[:<port>]`.
- Protocol stays `1`, and every change is an addition. `unsafe` is denied in new code except in `crates/scan/src/route.rs`, which has a comment for each block.
- No external programs, ever. Packet and banner data never reaches paths, commands or format strings.
- This folder is not a git repo. Skip commit steps, and run `cargo fmt --all` plus `cargo clippy --workspace --all-targets -- -D warnings` at the end of every task instead.

## Review Focus

1. **Wi-Fi changes mid-scan** (laptop moves from office to home): the job must stop with `failed: network changed` and must not continue scanning the new network. Pinned by `job::tests::aborts_when_target_check_fails` (Task 8).
2. **A device that accepts every port** (firewall SYN proxy, tarpit): a full scan must not try to inspect 65,535 "open" ports. Cap inspection at 256 open ports per host and set `answers_all_ports = true`. Pinned by `job::tests::caps_inspection_on_all_open_host` (Task 8).
3. **Hostile or endless service output** (a port that streams forever or trickles bytes): probes stop at 64 KB or 3 s, whichever comes first, and the scan continues. Pinned by `probe::tests::endless_stream_is_capped` (Task 5).
4. **The app disconnects or relaunches mid-scan:** the scan keeps running, and a reconnecting client sees `active_scan` in `networks_snapshot`. Pinned by `devices::tests::snapshot_reports_active_scan` (Task 10).
5. **The daemon stops mid-scan:** the inventory stays parseable, and the scan is recorded with status `cancelled`. Pinned by `inventory::tests::save_during_scan_is_consistent` (Task 9).

---

### Task 1: `netsec-scan` crate, dependencies, targets and the port table

**Files:**
- Modify: `Cargo.toml` (workspace members and deps: `netsec-scan = { path = "crates/scan" }`, `rustls = { version = "<latest>", default-features = false, features = ["ring", "std", "tls12"] }`, `tokio-rustls = { version = "<latest>", default-features = false, features = ["ring", "tls12"] }`, `x509-parser = "<latest>"`). Run `cargo add --dry-run`/`cargo search` to pin the latest stable.
- Create: `crates/scan/Cargo.toml` (deps: netsec-core, pcap, etherparse, hickory-proto, tokio, rustls, tokio-rustls, x509-parser, serde, thiserror, tracing, libc; dev: tempfile). Lints are inherited, except `unsafe_code = "allow"` with the comment "only route.rs: sysctl routing-table dump".
- Create: `crates/scan/src/lib.rs`, `crates/scan/src/target.rs`, `crates/scan/src/ports.rs`

**Interfaces:**
- Produces:
  - `pub struct Ipv4Net { addr: Ipv4Addr, prefix: u8 }` with `contains`, `hosts() -> impl Iterator<Item=Ipv4Addr>` (excludes network and broadcast for prefix ≤ 30), `len()`, `FromStr`, `Display`. Reuse `netsec_core::net::IpNet` if it covers this; otherwise wrap it.
  - `pub struct Attached { pub iface: String, pub kind: IfaceKind, pub addr: Ipv4Addr, pub net: Ipv4Net }`.
  - `pub enum IfaceKind { WiFi, Ethernet }`.
  - `pub fn is_private(a: Ipv4Addr) -> bool`.
  - `pub fn iface_allowed(name: &str) -> bool`.
  - `pub fn validate_target(target: Ipv4Net, iface: &str, attached: &[Attached], max_hosts: usize) -> Result<Attached, TargetError>`.
  - `pub enum TargetError { NotPrivate, NotAttached, InterfaceNotAllowed, TooLarge { hosts, max }, Empty }`, with Display text suitable for the UI.
  - `pub const TOP_100: [u16; 100]`.

- [ ] **Step 1: Write failing tests in `target.rs`**
  - `rejects_public`: `8.8.8.0/24` on en0 gives `NotPrivate`.
  - `rejects_link_local`: `169.254.1.0/24` gives `NotPrivate`.
  - `rejects_unattached`: `10.9.0.0/24`, when only `192.168.1.0/24` is attached, gives `NotAttached`.
  - `rejects_wider_than_attached`: `192.168.0.0/16`, when `/24` is attached, gives `NotAttached`.
  - `rejects_vpn_iface`: `utun3` gives `InterfaceNotAllowed`. Every listed prefix plus `lo0` gives false from `iface_allowed`.
  - `rejects_too_large`: a `/19` inside an attached `/16` with max 4096 gives `TooLarge { hosts: 8190, max: 4096 }`.
  - `accepts_subrange`: `192.168.1.64/26` inside an attached `/24` is Ok.
  - `hosts_skip_network_and_broadcast`: `/24` yields 254 addresses, `.1` through `.254`. `/32` yields 1.
  - `top100_is_sorted_unique_and_has_core_ports`: no duplicates, and it contains 21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995, 1433, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 27017. 6379, 9200 and 27017 are added if the published list lacks them, replacing its least common entries.
- [ ] **Step 2: Run** `cargo test -p netsec-scan`. Expected: compile failure or FAIL.
- [ ] **Step 3: Implement** the items listed in Interfaces. `TOP_100` is the commonly published top-100 TCP list, written as numbers and adjusted as above.
- [ ] **Step 4: Run** `cargo test -p netsec-scan`. Expected: PASS. Run `cargo tree -p netsec-scan | grep -E "rustls|x509"` to confirm the new crates resolved.

### Task 2: Attached networks and default gateway

**Files:**
- Create: `crates/scan/src/attached.rs`, `crates/scan/src/route.rs`

**Interfaces:**
- Consumes: `Attached`, `IfaceKind`, `iface_allowed`, `is_private` (Task 1).
- Produces:
  - `pub fn attached_networks() -> Vec<Attached>`. Built from `pcap::Device::list()`: name passes `iface_allowed`, `UP|RUNNING` set, not `LOOPBACK`, IPv4 address private with a netmask. Kind is `WiFi` when `IfFlags::WIRELESS` is set, else `Ethernet`.
  - `pub fn from_devices(devs: &[pcap::Device]) -> Vec<Attached>`: the pure part, for tests.
  - `pub fn default_gateway(iface: &str) -> Option<Ipv4Addr>` in `route.rs`: `sysctl` `CTL_NET, PF_ROUTE, 0, AF_INET, NET_RT_FLAGS, RTF_GATEWAY`. It walks `rt_msghdr` records and returns the gateway of the default route (destination 0.0.0.0) whose interface index matches `if_nametoindex(iface)`.
  - `pub fn parse_route_dump(buf: &[u8], ifindex: u16) -> Option<Ipv4Addr>`: pure, for tests.

- [ ] **Step 1: Write failing tests:**
  - `from_devices_filters`: build `pcap::Device` values by hand for en0 (wireless, up, 192.168.1.20/24), en5 (wired, up, 10.0.0.5/16), utun2 (10.8.0.2), lo0, and en1 (down). Expect exactly en0 as WiFi `192.168.1.0/24` and en5 as Ethernet `10.0.0.0/16`.
  - `public_address_iface_is_dropped`: en0 with 203.0.113.5/24 gives an empty result.
  - `parse_route_dump_finds_default`: a hand-built buffer with two `rt_msghdr` records (a default route on ifindex 4 via 192.168.1.1, and a host route) returns `Some(192.168.1.1)` for 4 and `None` for 7.
  - `parse_route_dump_truncated_is_none`: a buffer cut mid-record gives `None`, not a panic.
- [ ] **Step 2: Run** `cargo test -p netsec-scan attached route`. Expected: FAIL.
- [ ] **Step 3: Implement.** `route.rs` holds the only `unsafe` in the crate (the `sysctl` and `if_nametoindex` calls), each with a `// SAFETY:` comment. Parsing is safe code over `&[u8]` with bounds checks, using `rtm_msglen` to step through records.
- [ ] **Step 4: Run** the tests again. Expected: PASS. Manual smoke test: `cargo test -p netsec-scan -- --ignored live_attached`, an `#[ignore]` test that prints `attached_networks()` and `default_gateway("en0")` on this Mac.

### Task 3: ARP discovery

**Files:**
- Create: `crates/scan/src/arp.rs`

**Interfaces:**
- Consumes: `Attached`, `Ipv4Net::hosts`.
- Produces:
  - `pub fn arp_request(src_mac: [u8;6], src_ip: Ipv4Addr, target: Ipv4Addr) -> [u8; 42]`.
  - `pub fn parse_arp_reply(frame: &[u8]) -> Option<(Ipv4Addr, [u8;6])>`.
  - `pub struct Found { pub ip: Ipv4Addr, pub mac: [u8;6], pub rtt_ms: u32 }`.
  - `pub async fn discover(att: &Attached, targets: Vec<Ipv4Addr>, cancel: &CancellationToken, progress: impl Fn(usize, usize)) -> Result<Vec<Found>, ScanError>`.
  - `pub enum ScanError { Cancelled, NetworkChanged, Io(String) }`.
  - `CancellationToken` is `tokio_util::sync::CancellationToken`. Add `tokio-util` to the scan crate's deps.

  `discover` runs pcap on a blocking thread: open `att.iface` (promisc off, immediate mode, filter `arp and arp[6:2] = 2`), read this Mac's MAC from the interface (pcap `Device` addresses do not include it; use `getifaddrs` `AF_LINK` in `route.rs`, exposed as `pub fn iface_mac(iface) -> Option<[u8;6]>` under the same unsafe rules). It sends at ≤200/s, two rounds, and collects until 2 s after the last send or cancel. This Mac's own address is added as `Found` without sending.

- [ ] **Step 1: Write failing tests:**
  - `request_layout`: broadcast destination, ethertype 0x0806, op 1, sender and target fields at the right offsets.
  - `parses_reply`: a hand-built reply gives `(ip, mac)`.
  - `ignores_request_and_gratuitous`: op 1 gives `None`, and a reply with sender ip == target ip gives `None`.
  - `short_frame_is_none`.
- [ ] **Step 2: Run** `cargo test -p netsec-scan arp`. Expected: FAIL.
- [ ] **Step 3: Implement** the pure functions, then `discover`.
- [ ] **Step 4: Run** the tests again. Expected: PASS.

### Task 4: Rate-limited TCP connect scanner

**Files:**
- Create: `crates/scan/src/connect.rs`

**Interfaces:**
- Produces:
  - `pub struct Limits { pub rate_per_sec: u32, pub max_in_flight: usize, pub per_host: usize, pub connect_timeout: Duration }`, with `Default` = 500 / 256 / 16 / 1500 ms.
  - `pub enum PortState { Open, Closed, Filtered }`.
  - `pub async fn scan_ports(hosts: &[Ipv4Addr], ports: &[u16], limits: &Limits, cancel: &CancellationToken, on_result: impl FnMut(Ipv4Addr, u16, PortState)) -> Result<(), ScanError>`.

  It takes `IpAddr` internally, so tests can use 127.0.0.1. Rate is enforced with a `tokio::time::interval` token bucket. Per-host limits use a `Semaphore` per host, and the global limit one shared `Semaphore`. `ConnectionRefused` means Closed; timeout, `HostUnreachable` or `NetworkUnreachable` mean Filtered. An open socket is shut down immediately.

- [ ] **Step 1: Write failing tests** (tokio, loopback):
  - `finds_open_and_closed`: bind two listeners on ephemeral ports, pick one port known closed (bind, then drop). Results: Open, Open, Closed.
  - `respects_rate`: 300 closed-port probes at `rate_per_sec = 1000` take ≥ 250 ms.
  - `cancel_stops_quickly`: probes to a blackhole address (`10.255.255.1`, timeout 1500 ms) with cancel after 100 ms; the call returns `Err(Cancelled)` within 1 s.
- [ ] **Step 2: Run** `cargo test -p netsec-scan connect`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the tests again. Expected: PASS.

### Task 5: Service probes (banner, HTTP, SMB, RDP, Redis)

**Files:**
- Create: `crates/scan/src/probe/mod.rs`, `banner.rs`, `http.rs`, `smb.rs`, `rdp.rs`, `redis.rs`, `text.rs`

**Interfaces:**
- Produces:
  - `pub fn sanitize(bytes: &[u8], max: usize) -> String` in `text.rs`: printable ASCII; other bytes become `·`; truncated at a char boundary.
  - `pub async fn read_capped(stream, max: usize, deadline: Duration) -> Vec<u8>` in `mod.rs`.
  - `pub enum Service { Ssh, Ftp, Smtp, Pop3, Imap, Mysql, Vnc, Http, Https, Smb, Rdp, Redis, Telnet, Unknown }`.
  - `pub fn identify_banner(b: &[u8]) -> (Service, Option<String /*version*/>)`.
  - `pub struct HttpInfo { status: u16, server: Option<String>, title: Option<String>, auth_scheme: Option<String>, location: Option<String>, password_form: bool }`, plus `pub fn parse_http(resp: &[u8]) -> Option<HttpInfo>`.
  - `pub struct SmbInfo { dialects: Vec<u16>, smb1: bool, signing_required: bool, guid: Option<String> }`, plus `pub fn smb2_negotiate_request() -> Vec<u8>`, `pub fn parse_smb2_negotiate(resp: &[u8]) -> Option<SmbInfo>`, `pub fn smb1_negotiate_request() -> Vec<u8>` and `pub fn smb1_accepted(resp: &[u8]) -> bool`.
  - `pub enum RdpProto { Standard, Tls, Nla }`, plus `pub fn rdp_request() -> Vec<u8>` and `pub fn parse_rdp(resp: &[u8]) -> Option<RdpProto>`.
  - `pub enum RedisAuth { Open, Required }`, plus `pub fn parse_redis(resp: &[u8]) -> Option<RedisAuth>`.
  - `pub struct PortInfo { port, service, version, banner: Option<String>, http: Option<HttpInfo>, tls: Option<TlsInfo> /* Task 6 */, smb: Option<SmbInfo>, rdp: Option<RdpProto>, redis: Option<RedisAuth> }`.
  - `pub async fn inspect_port(ip: IpAddr, port: u16) -> PortInfo`: runs probes per spec §7.3 and calls `tls::probe` (Task 6) on TLS ports.

  All the info structs derive `Serialize`, `Deserialize`, `Clone`, `Debug` and `PartialEq`.

- [ ] **Step 1: Write failing parser tests** with literal byte fixtures under `crates/scan/tests/fixtures/` (hand-built from the protocol specs, or captured from local services):
  - `ssh_banner`: `SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n` gives `(Ssh, Some("OpenSSH_9.6p1 Ubuntu-3ubuntu13"))`.
  - `ftp_banner`: `220 (vsFTPd 3.0.5)` gives Ftp.
  - `rfb_banner`: `RFB 003.008\n` gives Vnc.
  - `http_title_and_server`: status 200, `Server: lighttpd/1.4`, title `Router Login`; a password input sets `password_form`.
  - `http_basic_auth`: 401 with `WWW-Authenticate: Basic realm="x"` gives `auth_scheme = "Basic"`.
  - `http_garbage_is_none`.
  - `smb2_signing_required` and `smb2_signing_not_required`: fixture responses; dialect 0x0311 is parsed.
  - `smb1_rejected`.
  - `rdp_nla` and `rdp_standard`.
  - `redis_open` (`+PONG\r\n`) and `redis_noauth` (`-NOAUTH Authentication required.\r\n`).
  - `sanitize_strips_control_and_caps`.
  - `endless_stream_is_capped` (Review Focus 3): a loopback listener writes 1 MB in a loop; `read_capped(.., 65536, 3s)` returns exactly 65,536 bytes in under 3.5 s.
- [ ] **Step 2: Run** `cargo test -p netsec-scan probe`. Expected: FAIL.
- [ ] **Step 3: Implement** the parsers, then `inspect_port`. Order: read the banner for 2 s; if the service is Unknown and the port is in the HTTP list, or the banner is empty, send the HTTP GET. Run port-specific probes for 445 (SMB2 negotiate, then a separate connection for SMB1), 3389 and 6379.
- [ ] **Step 4: Run** the tests again. Expected: PASS.

### Task 6: TLS probe

**Files:**
- Create: `crates/scan/src/probe/tls.rs`

**Interfaces:**
- Produces:
  - `pub struct TlsInfo { version: String, cipher: String, subject: String, sans: Vec<String> /* ≤32 */, issuer: String, not_before_ms: i64, not_after_ms: i64, self_signed: bool, key: String /* "RSA 2048", "EC P-256" */, rsa_bits: Option<u32>, sha256: String }`.
  - `pub fn cert_info(der: &[u8]) -> Option<CertFields>`.
  - `pub async fn probe(stream: TcpStream, sni: Option<&str>) -> Option<(TlsInfo, tokio_rustls::client::TlsStream<TcpStream>)>`.

  The returned stream lets the HTTP probe continue over TLS. It uses a rustls `ClientConfig` with a custom `ServerCertVerifier` that accepts any certificate and records the chain. Name it `RecordingVerifier`, and document that it is used only to read certificates, never to trust them. The TLS 1.2 and 1.3 protocol versions are enabled.

- [ ] **Step 1: Write failing tests:**
  - `cert_info_self_signed`: a test certificate generated once with `openssl` and stored as `crates/scan/tests/fixtures/selfsigned.der` gives `self_signed = true`, the right subject CN and SANs, and `rsa_bits = Some(2048)`.
  - `cert_info_garbage_is_none`.
  - `probe_reads_cert_from_local_server`: a tokio-rustls server on loopback with that certificate and key (`selfsigned.key.der`); `probe` returns the same sha256 and version `TLSv1_3`.
- [ ] **Step 2: Run** `cargo test -p netsec-scan tls`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the tests again. Expected: PASS.

### Task 7: Names, OS guess and risk checks

**Files:**
- Create: `crates/scan/src/names.rs`, `crates/scan/src/risk.rs`

**Interfaces:**
- Produces:
  - `pub struct Names { mdns: Option<String>, netbios: Option<String>, workgroup: Option<String>, rdns: Option<String>, services: Vec<String>, model: Option<String> }`.
  - `pub fn mdns_services_query() -> Vec<u8>`, `pub fn parse_mdns(resp: &[u8], into: &mut Names)`. Uses hickory-proto, PTR/SRV/TXT/A; `model=`/`md=`/`ty=` TXT keys set `model`.
  - `pub fn nbstat_query() -> Vec<u8>`, `pub fn parse_nbstat(resp: &[u8]) -> Option<(String, Option<String>)>`.
  - `pub fn dns_servers() -> Vec<IpAddr>`: parses `/etc/resolv.conf` `nameserver` lines.
  - `pub fn ptr_query(ip: Ipv4Addr) -> Vec<u8>`, `pub fn parse_ptr(resp: &[u8]) -> Option<String>`.
  - `pub async fn resolve_names(ip: Ipv4Addr) -> Names`: runs the three UDP probes concurrently with a 3 s deadline.
  - `pub fn os_guess(names: &Names, ports: &[PortInfo]) -> Option<(String, Vec<String> /*evidence*/)>`.
  - `pub struct Risk { check_id: &'static str, port: Option<u16>, severity: Severity, title: String, evidence: String, remediation: &'static str }`.
  - `pub fn risks(ports: &[PortInfo], now_ms: i64) -> Vec<Risk>`: all checks in spec §7.4 except `change.*`, which the daemon owns.
  - `pub enum Severity { Low, Medium, High }`.

- [ ] **Step 1: Write failing tests:**
  - `parse_mdns_model`: a fixture answer with `_device-info._tcp` TXT `model=MacBookPro18,1` and SRV/A records gives the model and name.
  - `parse_nbstat_name_workgroup`: a fixture.
  - `resolv_conf_parsing`.
  - `os_guess_ubuntu_from_ssh`.
  - `os_guess_windows_from_netbios`.
  - One test per risk check (`telnet.open` High, `smb.v1` High, `smb.signing_not_required` Medium, `rdp.no_nla` High, `rdp.open` Low, `redis.no_auth` High, `db.exposed` Medium for each of 3306/5432/1433/27017/9200, `vnc.open` Medium, `ftp.open` Medium, `http.login_cleartext` Medium, `tls.expired` Medium, `tls.self_signed` Low, `tls.weak_key` Medium for 1024-bit RSA). Each asserts check_id, port and severity.
  - `clean_host_has_no_risks`: SSH plus HTTPS with a valid certificate.
- [ ] **Step 2: Run** `cargo test -p netsec-scan names risk`. Expected: FAIL.
- [ ] **Step 3: Implement.** The remediation strings are short imperative sentences (for example, "Disable SMB1 on this device."), fixed in code.
- [ ] **Step 4: Run** the tests again. Expected: PASS.

### Task 8: Scan job

**Files:**
- Create: `crates/scan/src/job.rs`

**Interfaces:**
- Consumes: everything above.
- Produces:
  - `pub enum Profile { Quick, Full }`.
  - `pub struct JobConfig { limits: Limits, max_hosts: usize }`.
  - `pub enum Phase { Discovery, Ports, Inspection }`.
  - `pub enum JobEvent { Progress { phase, done, total, hosts_up, open_ports }, Host(HostResult) }`.
  - `pub struct HostResult { ip, mac: Option<[u8;6]>, is_self: bool, ports_checked: PortSet, open: Vec<PortInfo>, names: Names, os: Option<(String, Vec<String>)>, risks: Vec<Risk>, answers_all_ports: bool }`.
  - `pub enum PortSet { Top100, All }`.
  - `pub struct JobOutcome { status: JobStatus, gateway_mac: Option<[u8;6]>, hosts_up: usize, open_ports: usize }`.
  - `pub enum JobStatus { Completed, Cancelled, Failed(String) }`.
  - `pub trait Env: Send + Sync { fn attached(&self) -> Vec<Attached>; fn discover(...) -> BoxFuture<Result<Vec<Found>, ScanError>>; }`. The real implementation uses Tasks 2–3; the test implementation returns fixed loopback hosts.
  - `pub async fn run(env: &dyn Env, target: Ipv4Net, iface: &str, profile: Profile, cfg: &JobConfig, cancel: CancellationToken, events: mpsc::Sender<JobEvent>) -> JobOutcome`.

  `run` re-validates the target before each phase with `validate_target(target, iface, &env.attached(), cfg.max_hosts)`; on Err it returns `Failed("network changed")`. Full profile requires a `/32`. The gateway MAC is taken from `Found` for `default_gateway(iface)`. Progress is throttled to 4/s. Inspection is capped at 256 open ports per host, with `answers_all_ports` set.

- [ ] **Step 1: Write failing tests**, using a test `Env` whose `attached()` returns a fake `Attached` for `127.0.0.0/8` on `en0`. The test bypasses `validate_target`'s private check through a `#[cfg(test)]` constructor `JobConfig::loopback_for_tests()`; it is not reachable from the daemon.
  - `quick_scan_finds_services`: loopback listeners for a fake SSH banner, a tiny HTTP server with `<title>NAS</title>`, and Redis `+PONG` on fixed high ports. The ports list is injected via `#[cfg(test)]` override. Expect one `Host` event with those 3 open ports, a `redis.no_auth` risk, the HTTP title, and `JobStatus::Completed`.
  - `aborts_when_target_check_fails` (Review Focus 1): the env's `attached()` returns empty after discovery; the outcome is `Failed("network changed")` and no Ports-phase progress is emitted.
  - `caps_inspection_on_all_open_host` (Review Focus 2): bind 300 listeners, full profile; at most 256 ports are inspected and `answers_all_ports = true`.
  - `cancel_mid_scan`: the outcome is `Cancelled` within 1 s.
- [ ] **Step 2: Run** `cargo test -p netsec-scan job`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `cargo test -p netsec-scan`. Expected: all PASS.

### Task 9: Protocol types, messages and inventory model

**Files:**
- Modify: `crates/proto/src/v1/mod.rs`, `types.rs`, `validate.rs`, `fixtures.rs`; `crates/proto/tests/validation.rs`; regenerate `schema/` with `cargo run -p netsec-proto --bin export-schema`.
- Create: `crates/daemon/src/inventory.rs`

**Interfaces:**
- Produces, in proto:
  - `ErrorCode::Busy` and `ErrorCode::Unavailable`. `Topic::Devices`.
  - `ScanNetwork { key, name, iface, kind: "wifi"|"ethernet", cidr, address, hosts, attached: bool, devices, open_risks, last_scan: Option<ScanSummary> }`.
  - `ScanSummary { scan_id, target, profile, started_ms, finished_ms: Option, status: "running"|"completed"|"cancelled"|"failed", message: Option, hosts_up, open_ports }`.
  - `DeviceSummary { mac, ip, name: Option, os_guess: Option, open_ports: Vec<u16>, top_risk: Option<Severity>, online: bool, first_seen_ms, last_seen_ms, is_self }`.
  - `DeviceDetail { summary, names, os_evidence, ports: Vec<PortDetail>, risks: Vec<DeviceRisk>, answers_all_ports }`.
  - `PortDetail` mirrors `PortInfo`.
  - `DeviceRisk { check_id, port, severity, title, evidence, remediation, state: "open"|"acknowledged"|"resolved", first_seen_ms, last_seen_ms }`.
  - Client messages:
    - `GetNetworks(Simple)`,
    - `StartScan { id, target, interface, profile }`,
    - `CancelScan { id, scan_id }`,
    - `GetDevices { id, network }`,
    - `GetDevice { id, network, mac }`,
    - `ForgetDevice { id, network, mac }`,
    - `RenameNetwork { id, network, name }`.
  - Server messages:
    - `NetworksSnapshot { id: Option, networks, active_scan: Option<ScanSummary> }`,
    - `ScanStarted { id, scan }`,
    - `ScanProgress { scan_id, phase, done, total, hosts_up, open_ports }`,
    - `ScanFinished { scan: ScanSummary, network }`,
    - `DevicesSnapshot { id, network, devices: Vec<DeviceSummary> }`,
    - `Device { id, network, device: DeviceDetail }`,
    - `DeviceUpdated { network, device: DeviceSummary }`.
  - Validation:
    - `target` parses as an IPv4 CIDR;
    - `interface` matches `^[a-z]{1,8}[0-9]{0,3}$`;
    - the network key is at most 64 chars;
    - the network name has 1–32 printable chars;
    - `mac` matches `^([0-9a-f]{2}:){5}[0-9a-f]{2}$`.
- Produces, in daemon `inventory.rs`:
  - `pub struct Inventory`, loaded from and saved to the path, following the `rules.rs` pattern.
  - `pub fn network_key(cidr, gateway_mac: Option<[u8;6]>, iface) -> String`.
  - `pub fn begin_scan(&mut self, key, ..) -> ScanSummary`.
  - `pub fn apply_host(&mut self, key, &HostResult, now_ms) -> Applied { summary: DeviceSummary, alerts: Vec<NewAlert> }`.
  - `pub fn finish_scan(&mut self, key, outcome, now_ms)`.
  - `pub fn acknowledge(&mut self, alert_key) -> bool`.
  - `pub fn open_risk_alerts(&self) -> Vec<NewAlert>`.
  - `pub fn forget`, `pub fn rename`, `pub fn summaries(key)`, `pub fn detail(key, mac)`.
  - `pub fn interrupt_running(&mut self)`: marks any `running` scan `cancelled`; called on load and shutdown.

- [ ] **Step 1: Write failing tests.**
  - In proto `tests/validation.rs`: `device_messages_validate` covers good and bad CIDR, interface, mac, an empty name and an over-long key.
  - In fixtures: one fixture per new message.
  - In `inventory.rs` tests, implementing spec §7.5:
    - `same_cidr_different_gateway_are_separate`.
    - `first_scan_no_new_device_alerts`.
    - `new_device_alert_only_in_covered_range`: scan `.0/26`, then the full `/24`. Devices in `.64–.254` get no alert. A device that newly appears in `.0/26` does get one.
    - `quick_after_full_keeps_extra_ports`.
    - `new_port_only_if_previously_checked_closed`: a full scan after a quick one gives no alert for 8123; a quick scan where 22 was previously closed gives `change.new_port:22`.
    - `known_risk_stays_acknowledged`.
    - `resolved_risk_removes_alert`: the alert key is listed in `Applied::resolved`.
    - `open_risks_reraised_after_reload`.
    - `limits_enforced`: the 9th network and the 4097th device are refused with an error, not a panic.
    - `corrupt_file_moved_aside`.
    - `save_during_scan_is_consistent` (Review Focus 5): `begin_scan`, `apply_host`, save, then reload gives the scan status `cancelled`, and the host is present.
- [ ] **Step 2: Run** `cargo test -p netsec-proto` and `cargo test -p netsecd inventory`. Expected: FAIL.
- [ ] **Step 3: Implement.** `Applied` also carries `resolved: Vec<String /*alert keys*/>`.
- [ ] **Step 4: Run** the same commands. Expected: PASS. The schema and fixtures are regenerated, and `git diff`-style inspection shows only additions.

### Task 10: Daemon wiring

**Files:**
- Create: `crates/daemon/src/devices.rs`
- Modify:
  - `config.rs`: a `[devices]` section `{enabled=true, max_hosts=4096 (1..=4096), rate_per_sec=500 (10..=2000), max_in_flight=256 (1..=1024), connect_timeout_ms=1500 (200..=10000), path="/usr/local/etc/netsec/inventory.json"}`.
  - `main.rs`: the `--no-scan` and `--inventory <path>` flags, and starting and shutting down the actor. Shutdown calls `interrupt_running` and saves.
  - `hub.rs`: a new `HubReq::RaiseAlerts(Vec<NewAlert>)` and `HubReq::RemoveAlerts(Vec<String /*keys*/>)`. On `ack_findings`, the keys of acknowledged `devices.scan` alerts are forwarded to the devices actor through an `mpsc::Sender<String>` passed to `Hub::new`.
  - `ipc.rs`: route the new messages and the `devices` topic to `DevicesHandle`, add `"devices"` to capabilities, and list `devices.scan` in `get_tools` with `enabled`.
  - `packaging/netsecd.toml.example`: add `[devices]`.
  - `crates/daemon/tests/replay_e2e.rs`.

**Interfaces:**
- Produces:
  - `pub struct DevicesHandle { tx: mpsc::Sender<DevReq> }`, with `async fn call(&self, ClientMessage) -> ServerMessage`.
  - `pub fn start(cfg, inventory: Inventory, enabled: Result<(), String /*why off*/>, hub: HubHandle, events: broadcast::Sender<Event>, acks: mpsc::Receiver<String>) -> (DevicesHandle, JoinHandle<()>)`.

  The actor is one tokio task owning the `Inventory` and an `Option<(scan_id, CancellationToken, network key)>`. `StartScan` validates through `netsec_scan::validate_target`, maps `TargetError` to `InvalidRequest` with its Display text, and spawns `job::run`. Job events update the inventory, publish `ScanProgress`/`DeviceUpdated` on `Topic::Devices`, and send `RaiseAlerts`/`RemoveAlerts` to the hub. The inventory is saved after each host and at the end. On start, `open_risk_alerts()` is sent to the hub.

- [ ] **Step 1: Write failing tests.**
  - Unit tests in `devices.rs`, with a fake `Env`:
    - `snapshot_reports_active_scan` (Review Focus 4): after `StartScan`, a new subscriber's `NetworksSnapshot` has `active_scan.status == "running"`.
    - `second_scan_is_busy`.
    - `public_target_is_invalid`: `8.8.8.0/24` gives `InvalidRequest` with text containing "private".
    - `ack_forwards_to_inventory`.
  - In `replay_e2e.rs`, `devices_refused_in_replay`: the welcome capabilities include `devices`; `get_networks` replies `networks_snapshot`; `start_scan` gives `error unavailable` with "scanning is off"; `get_tools` shows `devices.scan` disabled.
- [ ] **Step 2: Run** `cargo test -p netsecd`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `cargo test --workspace`. Expected: all PASS. `target/debug/netsecd --config packaging/netsecd.toml.example --check-config` prints OK.

### Task 11: App protocol and store

**Files:**
- Modify: `app/Sources/NetsecKit/Protocol.swift`, `NetworkStore.swift`, `app/Tests/NetsecAppTests/ProtocolTests.swift`

**Interfaces:**
- Produces, in Swift:
  - Types: `ScanNetwork`, `ScanSummary`, `DeviceSummary`, `DeviceDetail`, `PortDetail`, `DeviceRisk`, `ScanProgress`, `Topic.devices`, and the matching `ClientMessage`/`ServerMessage` cases with snake_case keys.
  - In `NetworkStore`:
    - state: `networks: [ScanNetwork]`, `activeScan: ScanSummary?`, `scanProgress: ScanProgress?`, `devices: [String: [DeviceSummary]]` (by network key), `deviceDetail: [String: DeviceDetail]` (by `"\(key)/\(mac)"`);
    - methods: `loadDevices(network:)`, `loadDevice(network:mac:)`, `startScan(target:interface:profile:completion:)` returning `Result<ScanSummary, RuleError>` (rename `RuleError` to `RequestError` across the app), `cancelScan()`, `forget(network:mac:)`, `rename(network:name:)`;
    - subscribe adds `.devices`.

- [ ] **Step 1: Write failing tests:**
  - every new server fixture decodes (the server fixture count assertion is raised to the new total);
  - each new client message equals its Rust fixture;
  - `deviceUpdatedReplacesSummary` (store-level apply).
- [ ] **Step 2: Run** `cd app && swift test`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `swift test`. Expected: PASS.

### Task 12: Devices page

**Files:**
- Create: `app/Sources/NetsecApp/Views/DevicesView.swift`, `DeviceDetail.swift`, `ScanConfirm.swift`
- Modify:
  - `RootView.swift`: add `SidebarItem.devices` ("Devices", `desktopcomputer`) under Protect, before Alerts. Change the DNS placeholder phase to "Phase 4".
  - `NetsecApp.swift`: a `Network` `CommandMenu` with Scan Network (⌥⌘S) and Stop Scan, both disabled when they don't apply.
  - `LiveFlowsView.swift`: no change.

The UI follows spec §7.8 and the mac-design rules: glass only on controls, severity always shown with icon and word, `.help` on toolbar items, `ContentUnavailableView` empty states, `.noInitialFocus()` on the confirmation sheet, `@SceneStorage` for the selected network and inspector visibility.

**Behaviour:**
- **Scan confirmation.** The first scan of a network key shows `ScanConfirm` with the spec's exact text. "Don't ask again for this network" is stored in `@AppStorage("scan.confirmed")` as a comma-joined key set.
- **Custom range.** "Custom Range…" opens a small sheet with a CIDR field, validated locally with the same rules (private, inside the selected network, ≤4096). The daemon still has the final word.
- **Context menu.**
  - Full Port Scan… (with a confirmation that it takes a few minutes),
  - Copy IP Address, Copy MAC Address,
  - Open in Browser (shown when 80/443/8080/8443 are open),
  - Block Address… (`router.newRule(RuleSpec(name:"Block \(ip)", action:.block, match: RuleMatch(ip: ip)))`),
  - Forget Device (with Undo, which re-runs nothing; it only shows a note that the device returns at the next scan).
- **Rename.** Double-clicking the network name in the picker menu's "Rename Network…" item opens a name sheet.

- [ ] **Step 1: Build** with `cd app && swift build`. Expected: success with no warnings.
- [ ] **Step 2: Visual check.** Run `make build-native`, then run the demo daemon (`make demo`). Open Devices: the empty state "Scanning is off in replay mode" shows, and the toolbar Scan is disabled with that help text. Snapshot light and dark.
- [ ] **Step 3: Fix** whatever the snapshot shows against the mac-design checklist.

### Task 13: Docs, Makefile and final checks

**Files:**
- Modify:
  - `README.md`: status, Phase list renumbered (3 Devices, 4 DNS, 5 TLS proxy, 6 vulnerability assessment and reports), a "Devices" section (what it sends, the limits, refusals, inventory, alerts), install table row for `inventory.json`, removal checklist, known limitations (IPv6 not discovered, devices behind other routers not found, connect scans appear in device logs).
  - `docs/PROTOCOL.md`: the new messages and the `devices` topic.
  - `docs/PROPOSAL.md`: section 11, "Phase 3 as built", plus the renumbered phase plan.
  - `Makefile`: `status` prints whether `inventory.json` exists. Uninstall already removes `CONF_DIR`.

- [ ] **Step 1: Run** `make lint`. Expected: no warnings.
- [ ] **Step 2: Run** `make test`. Expected: all Rust and Swift tests pass.
- [ ] **Step 3: Run** `make build-native`. Expected: both artifacts `valid on disk`.
- [ ] **Step 4: Hand over** to the user for the manual test: `sudo make install`, scan the office network, then `sudo make uninstall && make verify-removed`.
