# AI usage sample — design

Date: 2026-12-23. Status: approved.

## Intent and why

BACKLOG is building a cybersecurity service for its clients from several kinds of tools: questionnaires (the EU AI Act checker), netsec (devices, vulnerabilities, NIS2 readiness) and others. One question clients now ask is which AI their employees use, and how much company data goes to it. Microsoft 365 tools answer this company-wide for clients that license them. netsec's part is a **sample**: during an engagement, the consultant plugs their Mac into a switch mirror (SPAN) port at the client for a set time. netsec then reports which devices used which AI services, how often, and how much data they uploaded. The result is its own report file, delivered alongside the assessment and NIS2 reports, and starts the conversation about an AI-use policy, data-loss controls and AI Act literacy.

## Goals

- Measure AI service use **per device** on the client network from mirrored traffic, during a sample run the consultant starts and stops, tied to one engagement.
- For each device and AI service: first and last seen, number of connections, bytes uploaded and bytes downloaded.
- Tell **chat in a browser** apart from **API and agent use** (for example `chatgpt.com` versus `api.openai.com`), because API traffic usually means tools, scripts or agents.
- Let the consultant mark which services the client has **approved**, so the report shows unapproved use.
- Export a BACKLOG-branded HTML report for the sample, in the same style as the NIS2 report.

## Non-goals

- What was sent: no payloads, prompts, URLs or file names. TLS inspection is not used here.
- Live, always-on monitoring of other devices (option 2 in the discussion was rejected for its risk to the Mac's own monitoring).
- Identifying apps on other devices. On a mirror port only the device is known.
- Blocking or alerting. The sample is watch-only.
- Company-wide coverage, Windows agents or log imports. Other tools in the service cover these.
- Linking results into the NIS2 controls (possible later).

## Anti-goals (a failure even if it works)

- Other devices' traffic reaching the live pipeline: the flow table, rules, pf blocking, alerts, threat intel, procmap attribution or the inventory. The sample runs beside the live pipeline and shares no state with it except read-only device names. *(Amended 2026-12-23: promiscuous mode belongs to the interface, so the live capture now always drops foreign Ethernet frames, those neither to nor from this Mac, except broadcast and multicast.)*
- Storing anything about non-AI traffic beyond counts: no non-AI domain names, addresses or per-device browsing history.
- Capturing without the client's recorded authorisation, outside the engagement's dates, or for devices outside its scope.
- A report that reads as complete monitoring, or names employees by default.

## Constraints

- macOS app plus `netsecd`, protocol 1 with additions only, the existing engagement model, and the existing NIS2 and assessment report style.
- libpcap is already used (`pcap` crate). The live BPF source sets promiscuous mode off (`capture-bpf/src/lib.rs:193`). The sample opens its own capture.
- The TLS and DNS parsers in `netsec-core` (`parse/tls.rs` `extract_handshake`/`parse_client_hello`, `parse/dns.rs` `parse_response`, `parse/packet.rs` `parse_packet`) are reused as a library. The live analyzers are not.
- Org rules: write the company name as BACKLOG, invent no vendors' domains (see Catalogue), and keep client data confidential.

## Approaches considered

1. **Separate sampling run (chosen).** A dedicated capture and counter, started per engagement, isolated from the live pipeline. Small, safe and testable. Live viewing of other devices is not included.
2. **Make all of netsec mirror-aware.** Fix promiscuous capture, flow direction, attribution, rules, intel and scan detection for third-party traffic. This would give a live view of every device, but it touches the hot path that watches the Mac. Today's code mislabels third-party flows, attributes some to local apps by port, and lets rules block on them. The table refuses new flows (the Mac's own included) at 65,536. Rejected for risk and size.
3. **Import a capture file.** Record with Wireshark or a firewall, then analyse the file. There's no capture code, but a full packet file of everyone's traffic is large and sensitive to carry, and it needs a second tool on site. Not chosen. The sampler's offline file input for tests (below) keeps this open as a later addition.

The user chose 1.

## Design

### Authorisation

- A sample runs only for an engagement that is **active** and within its dates, using the same check as assessment runs.
- The engagement needs a new opt-in permission, **`traffic_sample`**, in its existing `intrusive` list. The app explains it as "Watch mirrored network traffic to count AI service use per device. No content is recorded."
- Only devices whose IPv4 address is **inside the engagement scope** are counted. A connection counts when one side is in scope and the other is a public address. Everything else is dropped on arrival.

### Capture

- The consultant picks an interface from the Mac's interfaces, usually a wired adapter on the mirror port. It may have no IP address.
- The daemon opens it with libpcap, promiscuous, with the capture filter `udp port 53 or tcp port 53 or tcp port 443 or udp port 443` (IPv4 and IPv6). Other traffic never reaches the process. *(Amended 2026-12-23: the filter also accepts the same traffic in single-tagged 802.1Q VLAN frames.)*
- A capture thread feeds a counting thread over a bounded channel. Drops are counted and shown, never silent.
- The run ends at its chosen length (15 minutes to 24 hours, and never past the engagement's end), on Stop, or when the daemon stops. Progress is saved every 60 seconds. A run cut short is saved with state `stopped` or `interrupted` and its partial counts.
- Only one sample runs at a time. A sample is refused in replay mode and with `--no-assess`.

### Counting

- **Connection key:** client IPv4 and port, server IPv4 and port, protocol. The client is the in-scope side. Direction never depends on this Mac's addresses.
- **Naming a connection:**
  - TCP 443: the SNI from the ClientHello.
  - Any connection: DNS answers seen during the sample map server addresses to names. These answers can come from any resolver the in-scope device used. This covers QUIC (UDP 443) and connections whose ClientHello was missed.
  - DNS queries from in-scope devices for AI names also count as **lookups**, so a device that only resolves an AI name still shows up. *(Amended 2026-12-23: lookups count A and AAAA responses, not queries, and are credited to the device that received the response.)*
- **Matching:** names are matched against the AI service catalogue by domain suffix (`openai.com` matches `api.openai.com`).
- **Counters:** per (device, service): connections, lookups, bytes uploaded (client to server, IP payload length) and bytes downloaded, plus first and last seen. *(Amended 2026-12-23: bytes are whole IP packet lengths, headers included, not payload.)* A connection that never matches is dropped.
- **Run totals:** devices seen in scope, connections seen, connections matched, packets dropped by capture, connections not counted because a limit was reached, AI connections over IPv6 not attributed, and connections not counted because the address was shared.
- **Device identity** *(designer's call)*: a device is a source MAC that has been seen with an in-scope IPv4 address. If that MAC changes IPv4 during the sample, it stays one device. The display name is the inventory name for that MAC if one exists, otherwise its latest IPv4 address. The sample only reads the inventory; it never writes to it.
  - **Routed traffic:** a MAC seen with more than 4 in-scope IPv4 addresses at once is a router, so the mirror sits behind a layer-3 hop. For that MAC, each IPv4 address is its own device, with no inventory name. The page and report say "devices are identified by address only on this sample".
- **IPv6** *(designer's call)*: engagement scope is IPv4 only. An IPv6 connection is counted for a device when its source MAC is already a known device (same layer-2 segment). Other IPv6 connections to AI names are not attributed. They are counted in the run total "AI connections over IPv6 not attributed to a device", which the report shows.
- **Shared addresses** *(designer's call)*: a connection named only from DNS (no SNI) counts only when every name seen for that server address during the sample belongs to the same AI service. If the address also answered for any other name, the connection is not counted for a device. It is added to the run total "not counted: address shared with other names". The cache keeps, per address, the matched service id and a "has other names" flag in memory only. No non-AI name is kept.
- **Limits:**
  - 100,000 open connections; new ones beyond that are counted as "not counted", never silently lost.
  - 4,096 devices.
  - 200 services per device.
  - A 65,536-entry DNS name cache, evicting oldest entries first.

### AI service catalogue

- A data file shipped with netsec: `ai-services.json`, with a version (`2026.1`) and a status of `draft`, like the NIS2 catalogue.
- Each entry has: id, display name, vendor, kind (`chat`, `api`, `coding`, `other`), and a list of domain suffixes.
- The catalogue's contents are compiled during implementation **only from domains the vendors publish** (help pages, firewall and allow-list documentation). Each entry records its source URL in the file. An entry whose domains can't be sourced is left out, never guessed.
- Unit tests check unique ids, no overlapping suffixes between services, and a source URL on every entry.

### Approved services

- Per engagement, the consultant can mark catalogue services as **approved by the client**. The default is "not set" for every service.
- The page and report show Approved, Not approved or Not set next to each service. Not approved is the case the client acts on.
- Approval belongs to the engagement, not the sample, so it applies to every sample of that engagement.

### Storage

- A new file `ai-usage.json` in the netsec state directory: root, 0600, atomic writes, loaded at start. A damaged file is refused and never overwritten, as with `nis2.json`.
- It holds per engagement: the approved list and up to 20 samples. Each sample has id, interface name, start, end, state, totals, catalogue version and the counter rows. The oldest sample is removed only by the consultant's Delete.
- Nothing about non-matching traffic is stored. The run totals are the only record that other traffic existed.

### Protocol (protocol 1, additions only)

- Capability: `ai_usage`.
- Client messages:
  - `GetAiUsage { engagement_id }` returns samples (rows included), approved list, catalogue summary and the running sample's status. *(Amended 2026-12-23: rows are sent for one sample, the one the request names, and at most 2,000 of them.)*
  - `ListCaptureInterfaces` returns names and descriptions of interfaces the daemon can open, wired first. Reuse an existing call if one already lists interfaces.
  - `StartAiSample { engagement_id, interface, duration_s }`
  - `StopAiSample`
  - `DeleteAiSample { engagement_id, sample_id }`
  - `SetAiApproved { engagement_id, service_id, approved: Option<bool> }`
  - `GetAiUsageReport { engagement_id, sample_id }`
- Errors use the existing codes. Refusals name the reason: no permission, engagement not active, interface not found, a sample already running, or a damaged file.
- Schema and golden fixtures are regenerated with `make schema`, and PROTOCOL.md gets a section.

### App

- A new sidebar item **AI Usage** under Protect, next to NIS2, with the engagement picker.
- The top of the page shows the running sample with its interface, elapsed and remaining time, devices seen, matched connections and drops, plus a Stop button. When none is running, a **Start Sample…** sheet asks for the interface and duration, and shows the permission text and the engagement's scope.
- Below that is the list of samples. A selected sample shows a table grouped by device, with a service row for each device (connections, lookups, uploaded, downloaded, approval) and a second view grouped by service. Selecting a service in the inspector shows its approval control.
- **Export AI Usage Report…** produces `BACKLOG-AI-Usage-<client>-<date>.html`.

### Report

- The BACKLOG header and footer match the NIS2 report.
- A fixed statement:
  - This is a **sample** of network traffic over the stated period, on the mirrored ports only, not complete monitoring.
  - No content was recorded.
  - The client authorised it, with the authoriser and note from the engagement.
- Includes: the period, devices seen, and a summary by service (devices, connections, upload, approval) that puts not-approved services first. Then a table per device.
- **Device names are pseudonymised by default** ("Device 1…n", with the mapping only in the app). The consultant can choose "show device names" on export. *(Designer's call.)*
- Includes the limits section (below), the catalogue version and its draft status.
- Rows are capped per device and per service as in the NIS2 report, with "N more; see the app".

### Configuration

`[ai_usage]` in `netsecd.toml` has `enabled` (default `true`), `path`, and `max_duration_s` (default 86,400). `--no-assess` turns it off. The Makefile's `verify-removed` and `status` include the new file.

## Limits (to show on the page, in the report and in the README)

- **Only what the mirror port carries.** The switch must mirror both directions of the right ports or VLAN. Behind NAT, every device appears as one. Behind a router, devices are told apart by address only, and IPv6 traffic can't be tied to a device.
- **Hidden names:** encrypted DNS (DoH and DoT), iCloud Private Relay, VPNs, Encrypted ClientHello and QUIC whose DNS lookup was not seen all hide names, so those connections are missed. Counts are a lower bound.
- **No content:** upload volume is a signal of risk, not proof of what was sent.
- **The catalogue covers known services only.** AI features inside other products (for example an office suite's assistant on the suite's own domains) may not be told apart.

## Testing

- The counter takes packets from a trait. Tests feed it packets built in code, and `.pcap` fixtures through an offline libpcap reader that exists for tests and for a later import feature. The cases tested are:
  - SNI match
  - DNS-only (QUIC) match
  - lookup-only device
  - out-of-scope device dropped
  - non-AI traffic leaves no trace beyond totals
  - limits counted
  - MAC with a changed IP
  - a router MAC with many addresses falls back to per-address devices
  - IPv6 from a known MAC is counted, from an unknown MAC goes to the total
  - a DNS-only connection to a shared address is not counted
- The daemon tests cover:
  - authorisation refusals
  - one run at a time
  - the run stops at its duration and at the engagement's end
  - interrupted state after restart
  - storage round-trip and damaged-file refusal
  - the report with pseudonymised names
- Isolation test: while a sample runs over a fixture, the live flow table, alerts and pf targets are unchanged.
- Promiscuous capture on real hardware is checked by hand on a switch with a mirror port. That is the user's step, as with the NIS2 GUI walkthrough.

## Designer's calls for the user to check

1. Device names in the report are pseudonymised by default; the consultant can show them on export.
2. A sample lasts at most 24 hours. Multi-day samples (surviving sleep and restarts) are left out.
3. The report is its own file, not a section inside the assessment or NIS2 report.
4. Device identity, IPv6 and shared addresses are handled as described under Counting.

## Left to the builder

The thread and actor layout inside `netsecd`, the exact counter data structures, the HTML layout details within the NIS2 style, and the SwiftUI layout within the existing page patterns.
