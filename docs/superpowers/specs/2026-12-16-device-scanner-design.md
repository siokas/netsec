# Devices: network discovery and port scanner — design

Date: 2026-12-16. Status: draft for approval.

## 1. Intent

netsec so far only listens. This tool **actively scans** the private networks this Mac is attached to (the user's home and company office) to answer:

- Which devices are on this network?
- Which of the 100 most common TCP ports are open on each?
- What runs on each open port, and is any of it a known risky exposure?

The user already knows which device has which IP address. What matters is seeing exposed services and getting told when something changes: a new device, or a newly opened port.

Planned later phase (not built here): **vulnerability assessment** with active checks, including exploit attempts, and **reports** of the findings for the company. This design keeps findings structured (check id, evidence, remediation) so that phase can build on them. See section 12.

## 2. Goals

1. Discover live hosts on a chosen attached network (ARP).
2. Scan the top 100 TCP ports of every live host. On request, scan all 65,535 TCP ports of one host.
3. Deep inspection of each open port:
   - service banner and version,
   - HTTP status, server and title,
   - TLS certificate,
   - SMB and RDP security settings,
   - Redis authentication,
   - device names (mDNS, NetBIOS, reverse DNS),
   - an OS guess drawn from that evidence.
4. Risk notes per device (section 7), raised as alerts.
5. Remember devices between scans. Alert on new devices and on newly opened ports.
6. A **Devices** page in the app, with a network picker, progress, cancel, a device table and an inspector.

## 3. Non-goals (this phase)

- Hardware-vendor names (OUI database). The user will add it later.
- CVE or version-to-vulnerability lookup.
- Exploit attempts, logins, brute force, default-credential checks and SNMP community guessing. These are for the later vulnerability-assessment phase.
- UDP port scanning, except the two name probes (mDNS 5353, NetBIOS 137).
- IPv6 host discovery.
- Scheduled or recurring scans. Scans start only when the user clicks **Scan**.
- Report export (PDF/HTML).

## 4. Anti-goals (a failure even if it works)

- **Scanning anything outside the user's own LAN.** The tool must refuse:
  - any public address,
  - any network not attached to this Mac,
  - VPN or tunnel interfaces (`utun*`, `ipsec*`, `ppp*`),
  - bridges and virtual interfaces (`bridge*`, `vmnet*`, `awdl*`, `llw*`, `anpi*`, `ap*`),
  - loopback.
- **A probe that changes anything on a target.** No writes, no logins, no commands with side effects. Redis `PING` is the only command sent, and it has none.
- **Flooding the office network or knocking over fragile devices** (printers, IoT). Probe rate is capped.
- **Treating packet or banner data as trusted.** It must never reach a shell, a file path or a format string, and the daemon runs no external programs.

## 5. Constraints

- Everything runs inside the existing root daemon (`netsecd`). There is no new process and no `nmap`.
- No Network Extension or entitlements.
- The macOS 26 SwiftUI app talks over the existing IPC protocol. Protocol version stays 1, and every change is an addition.
- `unsafe` stays denied in new code.
- The configuration and state files must be removed by `make uninstall`, which already deletes `/usr/local/etc/netsec`.
- New crates need the user's OK before download (section 11).

## 6. Approaches

| | How | Trade-off |
|---|---|---|
| **A. TCP connect scan + ARP discovery (chosen)** | ARP requests sent with `pcap` `sendpacket` on the chosen interface, replies read from an `arp`-filtered capture. Ports probed with ordinary `tokio` TCP connects. | No raw-packet code, no `unsafe`, and the OS handles retransmits. Deep inspection needs full connections anyway. Each open port completes a handshake, so it may appear in the target's logs. A /24 at the top 100 ports finishes in under a minute. |
| B. Raw SYN ("half-open") scan | Craft SYNs with pcap, match SYN-ACK/RST in a capture. | Faster and quieter, but the macOS kernel answers unexpected SYN-ACKs with RST anyway. It also needs a second packet engine beside the pktap pipeline, and gains little on a LAN. |
| C. Run `nmap` | | Excluded by the project rule: never run external programs. |

The user handed the how to the builder. A was chosen as the simplest safe option.

## 7. Design

### 7.1 Scannable networks

- **List.** The daemon lists candidate networks with `getifaddrs`. It keeps interfaces that are up and running, of link type Ethernet (`IFT_ETHER`; on macOS this includes Wi-Fi), and named `en*`, with an IPv4 address inside an RFC 1918 range: `10/8`, `172.16/12` or `192.168/16`. Each entry is `{interface, display name (Wi-Fi / Ethernet), address, network CIDR, host count}`. The display name comes from the interface's media type; the builder picks the API.
- **Target.** A scan target is one listed network, or a narrower CIDR inside it. At most 4,096 addresses (`/20`). Larger office subnets are scanned in parts.
- **Re-checks.** The daemon validates the target again at scan start, and before each phase. If the interface loses that network mid-scan, the scan stops with status `failed: network changed`.
- **Skipped addresses.** The network and broadcast addresses are never probed. This Mac's own address is included and marked "This Mac".

### 7.2 Scan phases

1. **Discovery.**
   - Two rounds of ARP who-has for every address in the target, at most 200 requests/s.
   - Collect replies for 2 s after the last request.
   - A host is live if it answers ARP. Record IP, MAC and response time.
2. **Ports.**
   - TCP connect to each live host on the 100-port list, a fixed embedded table of the 100 most common TCP service ports.
   - Limits: at most 256 connects in flight overall, 16 per host, and 500 new connects/s. Connect timeout 1.5 s.
   - Outcomes: `open` (connected), `closed` (refused) or `filtered` (timeout or unreachable). Only `open` is shown, with closed and filtered counts as summary numbers.
3. **Inspection.**
   - For each open port, run the probes in 7.3, at most 32 in flight.
   - The name probes (mDNS, NetBIOS, reverse DNS) run once per host.
   - Each probe has a 3 s deadline and reads at most 64 KB.

**Profiles:**
- `quick`: the three phases above.
- `full`: one host, TCP 1–65535, then inspection of whatever is open. It uses the same rate limits; expected time is a few minutes.

**One scan at a time.** A second `start_scan` gets `error busy`. `cancel_scan` stops a scan within 1 s, and the results so far are kept with status `cancelled`. Daemon shutdown cancels the running scan. Replay mode and `--no-scan` refuse scans with the reason "scanning is off".

### 7.3 Inspection probes (read-only)

| Probe | When | What it records |
|---|---|---|
| Banner | every open port | Wait up to 2 s for server-first data, then keep the first line(s), at most 1 KB, sanitised to printable ASCII. Identifies SSH, FTP, SMTP, POP3, IMAP, MySQL and VNC (RFB) by banner. |
| HTTP | ports 80, 8000, 8008, 8080, 8081, 8888, and any port whose banner is empty and that accepts an HTTP request | `GET / HTTP/1.1` with `Host: <ip>`. Records status, `Server`, `<title>`, `WWW-Authenticate` scheme and `Location`. Redirects are not followed. |
| TLS | 443, 465, 636, 853, 993, 995, 5986, 8443, 9443, and HTTP ports that answered with a TLS alert | TLS handshake that accepts any certificate, only to read it. Records negotiated version and cipher, plus the leaf certificate's subject, SANs, issuer, not-before/not-after, self-signed flag, key type and size, and SHA-256 fingerprint. HTTPS then gets the HTTP probe over TLS. |
| SMB | 445 | SMB2 NEGOTIATE. Records the dialects offered (including whether SMB1 is accepted, via a separate SMB1 negotiate), whether signing is required, and the server GUID. No session setup. |
| RDP | 3389 | X.224 Connection Request with RDP Negotiation Request. Records the selected protocol (Standard RDP, TLS or CredSSP/NLA). If TLS, the certificate is recorded. |
| Redis | 6379 | `PING`. A `+PONG` reply means no authentication is required; `-NOAUTH` means authentication is on. |
| mDNS | once per host, UDP 5353 unicast | `_services._dns-sd._udp.local` PTR, then the instance names and TXT records (`model=`, `md=`, `ty=`) for up to 16 services. Gives the host name, service list and model. |
| NetBIOS | once per host, UDP 137 | NBSTAT query. Records the computer name and workgroup. |
| Reverse DNS | once per host | PTR query to the DNS servers this Mac uses for that interface. The builder picks how to read them (system configuration or `/etc/resolv.conf`). |

**OS guess**, a one-line string plus the evidence it came from, marked "guess" in the UI:
- SSH banner distribution tag (for example "Ubuntu"),
- SMB/NetBIOS (Windows),
- mDNS model (Apple and printer models),
- HTTP `Server` (for example a router web UI).

### 7.4 Risk checks (alerts)

Each check has an id, severity, title, evidence (the observed facts) and a one-line remediation.

| Check id | Condition | Severity |
|---|---|---|
| `telnet.open` | port 23 open | High |
| `smb.v1` | SMB1 dialect accepted | High |
| `smb.signing_not_required` | SMB2 signing not required | Medium |
| `rdp.no_nla` | RDP selects Standard RDP or TLS without NLA | High |
| `rdp.open` | RDP reachable | Low |
| `redis.no_auth` | `+PONG` without auth | High |
| `db.exposed` | MySQL 3306, PostgreSQL 5432, MSSQL 1433, MongoDB 27017, Elasticsearch 9200 open | Medium |
| `vnc.open` | RFB banner | Medium |
| `ftp.open` | FTP banner (cleartext) | Medium |
| `http.login_cleartext` | HTTP (not HTTPS) page returns 401 Basic, or has a password form | Medium |
| `tls.expired` | leaf not-after in the past | Medium |
| `tls.self_signed` | self-signed leaf | Low |
| `tls.weak_key` | RSA under 2048 bits | Medium |
| `change.new_device` | device not seen on this network before (never on a network's first scan) | Low |
| `change.new_port` | port open now that was closed or filtered in the previous scan of that device | Medium |

**Alert keys** are `device:<mac>:<check>[:<port>]`. Alerts go through the existing AlertStore with `tool_id = "devices.scan"`, so the same issue updates one alert instead of repeating.

### 7.5 Device inventory (persistent)

**What a network is** (builder's call, decided at review): a network is keyed by **its CIDR plus the MAC address of its default gateway**.
- Home and office can both be `192.168.1.0/24`, but their routers differ, so their inventories, histories and "don't ask again" settings stay apart. No SSID is needed, and reading the SSID needs Location permission on macOS.
- With no gateway, the fallback key is CIDR plus interface.
- The user can give each network a display name ("Office", "Home") in the app. By default it shows "Wi-Fi — 192.168.1.0/24".

**Partial scans merge, they never replace** (builder's call):
- A scan updates only the addresses and ports it actually checked. Ports it didn't check keep their earlier state, so a quick scan never drops port 8123 found by an earlier full scan.
- "Online" means the device answered in the latest scan that covered its address.
- The inventory keeps, per network, the set of addresses ever covered. `change.new_device` fires only for a device found at an address that an earlier scan covered without finding it, or for a new MAC address at a known address. Devices in parts of the range never scanned before are just added, without an alert.
- `change.new_port` fires only when a port is open now and the previous scan that *checked that port* on that device saw it closed or filtered. Ports never checked before are recorded without an alert.

**Risk state is persistent** (builder's call, matches "tell me when something changes"):
- Each device keeps its risks as `{check_id, port, state: open | acknowledged | resolved, first_seen, last_seen, evidence}`.
- An alert is raised only when a risk is new or comes back after being resolved. A rescan that finds an already-known risk only updates `last_seen`, and its acknowledged state stays.
- Acknowledging the alert also acknowledges the risk in the inventory.
- A risk whose condition is gone in a scan that checked it becomes `resolved`. Its alert is removed, and the inspector shows it under "Resolved".
- After a daemon restart, risks that are `open` (not acknowledged) are raised as alerts again from the inventory.
- This tracking lives in `daemon/devices.rs`. The shared AlertStore is unchanged.

- **Device identity:** the MAC address within a network. Fallback is the IP, for this Mac's own interface.
- **Per device:** IP, MAC, names (mDNS, NetBIOS, reverse DNS), OS guess, first seen, last seen, last scan id, and the open ports with their inspection results. For change detection, it also keeps the set of ports scanned in the last scan and their state.
- **Per network:** the last 20 scan summaries `{scan_id, target, profile, started, finished, status, hosts_up, open_ports, counts}`.
- **File:** `/usr/local/etc/netsec/inventory.json`. root 0600, written atomically. A file that can't be parsed is moved aside, the same way as `rules.json`.
- **Limits:** at most 8 networks and 4,096 devices per network. A **Forget Device** action removes one device.

### 7.6 Configuration (`[devices]` in `netsecd.toml`)

```toml
[devices]
enabled = true
max_hosts = 4096          # largest target, refused above this
rate_per_sec = 500        # new TCP connects per second
max_in_flight = 256
connect_timeout_ms = 1500
```

Values are range-checked like the other sections. The 100-port list is built in and cannot be configured in this phase.

### 7.7 IPC additions (protocol 1, additive)

**Client messages:**
- `get_networks` → `networks {networks: [...]}`.
- `start_scan {id, target: "192.168.1.0/24", interface: "en0", profile: "quick" | "full"}`. `full` requires the target to be a single host (`/32`). Replies `scan_started {scan_id}`, or `error` with one of:
  - `invalid_request`: not private, not attached, wrong interface type or too large,
  - `busy`,
  - `unavailable`: scanning off or replay mode.
- `cancel_scan {id, scan_id}` → `ok`.
- `get_devices {id, network}` → `devices_snapshot` for one network: summary rows only.
- `get_device {id, network, mac}` → `device` with full detail: ports, banners, HTTP, TLS, SMB/RDP results, risks, names.
- `forget_device {id, network, mac}` → `ok`.
- `rename_network {id, network, name}` → `ok`.

Frames are limited to 1 MiB, so (builder's call) snapshots carry summary rows only: IP, MAC, best name, OS guess, open port numbers, highest open risk, last seen. That is about 200 bytes × 4,096 devices. Full detail is fetched per device when the inspector opens. Each port's detail is capped (banner 1 KB, title 256 B, at most 32 SANs).

**Topic** `devices`:
- On subscribe, the server sends `networks_snapshot {networks, scans, active_scan?}`. Each network entry carries its key, name, CIDR, device count, open-risk count and last scan. The app then asks `get_devices` for the network on screen.
- During a scan, it sends `scan_progress {scan_id, phase, done, total, hosts_up, open_ports}` at most 4 times a second.
- Then `device_updated {device}` as each host's inspection finishes.
- At the end, `scan_finished {summary}`.

Validation follows the existing `validate.rs` style. Fixtures and schema are regenerated, and Swift tests compare client messages against them, as for rules.

### 7.8 App: Devices page

- **Sidebar.** A **Devices** item under *Protect*, with the `desktopcomputer` / `network` symbol.
- **Toolbar** (over the table):
  - a network picker menu, listing only scannable networks ("Wi-Fi — 192.168.1.0/24, 254 addresses") plus "Custom Range…" for a narrower CIDR;
  - a **Scan** button, which becomes **Stop** while running;
  - an inspector toggle.
- **Confirmation.** The first scan of each network asks in a dialog:

  > Scan 192.168.1.0/24? netsec will contact every address on this network and connect to common ports on each device it finds. Only scan networks you are responsible for.

  The dialog has a "Don't ask again for this network" checkbox.
- **Progress.** A bar below the toolbar shows the phase, `done/total`, and hosts found so far.
- **Table.** Columns: status dot (online in last scan), name (best of mDNS, NetBIOS, reverse DNS, else the IP), IP, MAC, open ports (count plus the first few numbers), risk (highest severity, with icon and word), last seen. Sortable, searchable, multi-select.
- **Inspector:**
  - Overview: names, IP, MAC, OS guess with evidence, first and last seen.
  - Ports list: each row shows port, service and version, with a disclosure for details (banner, HTTP, TLS certificate, SMB/RDP findings).
  - Risks, with severity, evidence and remediation.
- **Context menu:** Full Port Scan…, Copy IP Address, Copy MAC Address, Open in Browser (web ports), Block Address… (prefills a rule), Forget Device.
- **Empty states:**
  - not connected;
  - no scannable network ("Connect this Mac to a Wi-Fi or Ethernet network with a private address");
  - never scanned ("Scan" action).
- **Menu bar:** Scan Network (⌥⌘S) and Stop Scan in a **Network** menu.

### 7.9 Code layout

- New crate **`crates/scan`** (`netsec-scan`), which holds:
  - target validation (pure, testable),
  - the port table,
  - discovery (pcap ARP),
  - the connect scanner,
  - the probes,
  - the risk checks.

  Every probe parser is a pure function over bytes, unit-tested with recorded or hand-built responses. Network I/O sits behind a small trait, so the scanner can be tested against local listeners.
- **`daemon/devices.rs`:** inventory, scan job orchestration, alerts and change detection.
- **`hub.rs` / `ipc.rs`:** the new messages and topic.
- **`proto`:** types, validation, fixtures and schema.
- **App:** `DevicesView.swift`, `DeviceDetail.swift`, store state, protocol types and tests.
- **Makefile:** nothing new to remove, since `inventory.json` lives in `CONF_DIR`. The README removal checklist gets updated.

### 7.10 Testing

- **Unit tests:**
  - target validation (public, VPN, too large, outside the attached network, broadcast, own address),
  - every probe parser (SSH/FTP/SMTP banners, HTTP title and headers, TLS certificate fields, SMB2/SMB1 negotiate responses, RDP negotiation responses, Redis replies, mDNS answers, NBSTAT answers),
  - risk-check rules,
  - change detection,
  - inventory load/save and corruption handling.
- **Scanner test:** against listeners on `127.0.0.1` (a fake SSH banner, a tiny HTTP server, a TLS server with a self-signed certificate, Redis `PONG`). Loopback is refused by target validation, so the scanner core takes an already-validated target list and the test builds one directly. The IPC path cannot do this.
- **Daemon e2e** (replay mode): `get_networks` works, `start_scan` returns `unavailable`, and an invalid target returns `invalid_request`.
- **Manual test by the user:** `sudo make install`, then scan the home or office network.

## 8. Security notes

- All banner, HTTP, TLS, mDNS and NetBIOS data is untrusted:
  - length-capped,
  - sanitised to printable text before storage or display,
  - never used in paths, commands or log format strings.
- Target checks run in the daemon (not only the app), at scan start and before each phase.
- IPC limits and per-connection rate limits apply as today. `start_scan` is limited to one active scan.

## 9. Phase placement (builder's call, to confirm)

This becomes **Phase 3: Devices**. The DNS resolver moves to Phase 4, the TLS proxy to Phase 5, and vulnerability assessment and reports become Phase 6. The README and proposal phase lists change to match.

## 10. Left to the builder

- Exact API for interface type and display name.
- Where DNS servers are read from.
- The exact 100-port table: the commonly published "top 100 TCP ports" list, written down as plain numbers.
- Progress message pacing.
- Inspector layout details within the mac-design rules.

## 11. New dependencies (need the user's OK before download; pending)

- `rustls` with the `ring` provider, plus `tokio-rustls`: a TLS client that can read certificates on TLS 1.3 servers. TLS 1.3 encrypts the certificate, so the existing `tls-parser` cannot see it.
- `x509-parser`: certificate fields. It comes from the same family as the `tls-parser` already in use.

Without these, the TLS probe would be limited to TLS 1.2 servers.

## 12. Later: vulnerability assessment phase (not built now)

Expected shape, recorded so this phase does not block it:

- An **engagement** record (scope CIDRs, who authorised it, time window). Active checks are refused outside an engagement.
- A **check plugin** model: each check declares id, severity, what it sends, and whether it is intrusive. Intrusive checks need per-engagement opt-in.
- Findings reuse this phase's `{check_id, severity, evidence, remediation}` plus affected device and port.
- A **report** export (HTML/PDF) with an executive summary, findings by severity, per-device detail and evidence.
