# netsec

A network security monitor for your own Mac. A Rust daemon running as root captures and analyses traffic. A SwiftUI app (macOS 26+, Liquid Glass) shows it. The app never touches traffic itself; it only talks to the daemon over a Unix socket.

It needs no paid Apple Developer account: no Network Extension, no Endpoint Security, no special entitlements. Everything is signed ad hoc (`codesign -s -`).

**Status: Phases 1 to 8 are built.**
- Phase 1: live flows with process attribution, TLS SNI/ALPN, DNS-based names, and per-app traffic.
- Phase 2: alerts, network scan detection, JA4 TLS fingerprints, rules that alert on or block traffic, and blocking through a pf anchor.
- Phase 3: Devices. On demand, it finds the devices on your private Wi-Fi or Ethernet network, scans their ports and inspects the services it finds, read-only. It remembers devices and alerts on changes.

- Phase 4: a local DNS resolver, off until you turn it on. It forwards queries to the network's own DNS servers, keeps a query log in memory, and answers names blocked by your host-only block rules with NXDOMAIN.

- Phase 5: TLS inspection. A watch-only HTTPS proxy, off until you create a local CA, trust it yourself and select apps. It shows the decrypted requests and responses of those apps in memory only. See [TLS inspection](#tls-inspection).

- Phase 6: Assessment. It matches the services found by a Devices scan against a local CVE database, flags devices that are likely exposed to default credentials, optionally confirms a suspected CVE with a safe active check, and produces a BACKLOG-branded report for the client. Every active step is held inside an engagement (scope, time window, authorisation). See [Assessment](#assessment).
- Imported results (part of Assessment): you can import an Nmap XML file or a Nessus `.nessus` file into an engagement. The hosts inside its scope and their findings are stored, matched against the CVE database where that applies, and shown and reported with netsec's own findings, marked with their source. See [Imported results](#imported-results).

- Phase 7: NIS2 readiness. For each engagement it records where the client stands against the ten measures of Article 21(2) of the NIS2 Directive. Eight technical controls are filled in from results netsec already holds, the other 36 are answered by the consultant, and a BACKLOG-branded readiness report lists the gaps. It does not make a client compliant and certifies nothing. See [NIS2 readiness](#nis2-readiness).

- Phase 8: AI usage sample. For an engagement that allows it, a timed capture on a switch mirror port counts which devices used which AI services (connections, DNS lookups, bytes), with the client's approvals and a BACKLOG-branded report. It is a sample, not complete monitoring, and it records no content. See [AI usage sample](#ai-usage-sample).

Threat intel: on request, it downloads public abuse.ch lists (Feodo Tracker, and with your own Auth-Key URLhaus and ThreatFox) and alerts when this Mac connects to or looks up a listed address or host. See [Threat intelligence](#threat-intelligence).
- Passive fingerprinting. It adds the maker, operating system evidence and names to devices a scan has found, from traffic it already hears, without sending anything. See [Passive fingerprinting](#passive-fingerprinting).

The design and the phase history are in [docs/PROPOSAL.md](docs/PROPOSAL.md).

## How it works

```
 pktap,all (libpcap, root) ──► capture thread ──► preallocated packet pool (lock-free rings, drops are counted)
                                                        │
                                                        ▼
          analysis thread: parse L2–L4 → flow table → analyzers (TLS hello + JA4, DNS, scan detection, fingerprints)
                                                        │ deltas every 250 ms
                                                        ▼
       attribution thread (libproc + Security.framework) ◄──► hub (tokio): rules, alerts ──► Unix socket ──► Netsec.app
                                                        │ block set
                                                        ▼
                                  enforce thread ──► pf anchor com.apple/netsec
```

- **Capture.** On macOS, Apple's `pktap` pseudo-interface sees every interface, including `lo0`, `utun*` and interfaces that appear later, and tags each packet with the process that owns the socket. If pktap cannot be opened, the daemon falls back to one BPF capture per active interface and finds processes with libproc. Either way, the live capture drops Ethernet frames that are neither to nor from this Mac's own adapter address, except broadcast and multicast, so other devices' traffic stays out of flows, alerts and rules (see [AI usage sample](#ai-usage-sample)).
- **Analysis.** The analysis thread does no allocation per packet. It tracks flows by 5-tuple. TLS ClientHello/ServerHello are reassembled within a bounded buffer to read SNI, ALPN and version. DNS answers name the remote addresses.
- **Attribution.** Each flow gets a pid, an executable path, the enclosing `.app` bundle and the code signature (valid, ad hoc, unsigned or invalid; team ID; signing ID; platform binary).
- **Scan detection.** For each source address, the daemon counts what it probes within a time window: ports on one host, hosts, ARP targets and ping targets. Only probe-like packets count: TCP without ACK (SYN, FIN, NULL, Xmas), the first packet of a UDP flow the remote side started, ICMP echo requests and ARP requests. A window over a threshold raises one alert per source and scan type. If the scan keeps going, that same alert is updated instead of repeated. Thresholds and an allowlist (for example your router) are in the `[scan]` section of the configuration.
- **Rules.** A rule names any of these: an app, a domain (subdomains included), an address or network, a port, a protocol, a direction and a JA4 fingerprint. Every condition you give must match. Its action is **Alert** or **Block**. Rules run on each flow once its app is known, and again when its name or fingerprint changes. Each rule counts a flow at most once.
- **Blocking.** pf can only filter by address and port, so a block rule blocks remote addresses:
  - **Domain rules** block the addresses in matching DNS answers before the first connection, plus the addresses of matching connections.
  - **App rules** block only the exact address, port and protocol the app used. That service is blocked for every app, because pf cannot tell apps apart.
  - **Address-only rules** are loaded as soon as they are saved.

  Loopback, unspecified and very wide networks are refused.
- **IPC.** Messages are length-prefixed JSON on `/var/run/netsecd.sock`, versioned with a handshake. See [docs/PROTOCOL.md](docs/PROTOCOL.md).

## Repository layout

| Path | What |
|---|---|
| `crates/proto` | IPC message types, framing, JSON Schema export (`schema/v1.json`) and golden fixtures (`schema/fixtures/`) |
| `crates/core` | OS-independent parsing, flow table, analyzers, `PacketSource` / `VerdictSink` traits |
| `crates/capture-bpf` | `PacketSource` over libpcap (pktap, or per-interface BPF) |
| `crates/procmap` | socket → pid → executable / bundle / code signature |
| `crates/scan` | `netsec-scan`: the Devices scanner (target checks, ARP discovery, TCP connect scan, read-only service probes, risk checks, OS guess) |
| `crates/fingerprint` | `netsec-fingerprint`: passive device fingerprinting (the bundled IEEE MAC address table and its importer, p0f-style TCP signatures, DHCP, LLDP, CDP and SSDP readers, the in-memory evidence store). No I/O |
| `crates/assess` | `netsec-assess`: the Assessment engine (SQLite CVE store with NVD, CISA KEV and EPSS updates, product recognition with bundled Rapid7 Recog fingerprints, version matching, the check plugins `cve.match`, `cred.exposure`, `verify.*` and `nuclei.http` (with a bundled safe subset of the Nuclei templates), the engagement gate, the audit log, the HTML report, and the import of Nmap and Nessus results: stored hosts, staging, conversion to findings, merge) |
| `crates/aiusage` | `netsec-aiusage`: the AI service catalogue (data), the packet counter for mirrored traffic, the `ai-usage.json` store and the HTML report. The counter does no I/O |
| `crates/intel` | `netsec-intel`: the abuse.ch list parsers (Feodo Tracker, URLhaus, ThreatFox), a single-file ZIP reader, the local list store, the exact-match matcher and the update job. No FFI |
| `crates/tlsi` | `netsec-tlsi`: the local CA and leaf certificates, the CONNECT proxy (tunnel or intercept), the HTTP/1.1 exchange parser, body previews and the bounded in-memory exchange store. No FFI |
| `crates/dns` | `netsec-dns`: the forwarder (UDP and TCP on loopback, limits, decision trait) and `sysdns`, the configd session that adds and removes the DNS override |
| `crates/enforce-pf` | `VerdictSink` over the pf anchor `com.apple/netsec`, with the reference-counted pf enable |
| `crates/daemon` | `netsecd`: config, logging, threads, hub, rules, alerts, enforcement thread, Devices actor and inventory, DNS actor, TLS inspection actor, Assessment actor, AI usage actor, threat-intel actor, IPC server |
| `app/` | SwiftUI app (SwiftPM). `NetsecKit` holds the protocol and client code; `NetsecApp` holds the UI |
| `packaging/` | LaunchDaemon plist template, example config |
| `scripts/` | app bundling, fixture capture, `update-recog.sh`, `update-oui.sh` |

## Devices

The Devices page scans the network this Mac is on, when you ask it to. Nothing is scanned in the background and nothing is scanned on a schedule. It is a read-only inventory tool: it finds devices and open ports, reads what the services say about themselves, and flags configurations that deserve a look. It does not try to exploit anything, and it is not a vulnerability assessment (that is the Assessment page, below).

**What it sends.**
1. **Discovery:** ARP requests for each address in the target, at most 200 per second, in 2 rounds. The default gateway is always asked too, so the network can be identified.
2. **Ports:** a plain TCP connect to each port. A *quick* scan checks the top 100 ports of every host. A *full* scan checks all 65,535 ports of one host. By default at most 256 connects are in flight (`devices.max_in_flight`), 16 per host, 500 new connects per second (`devices.rate_per_sec`), with a 1.5 s connect timeout (`devices.connect_timeout_ms`). Every connect leaves from this Mac's own address on the scanned network.
3. **Inspection** of each open port, with at most 32 probes in flight, a 3 s deadline and 64 KB read per probe:
   - a banner read (SSH, FTP, SMTP and similar);
   - an HTTP `GET` (status, `Server`, page title, `WWW-Authenticate`, redirects, whether there is a password form);
   - a TLS handshake that reads the version, cipher and the leaf certificate;
   - an SMB2 negotiate (dialects, signing, SMB1);
   - an RDP negotiation (which security the server selects);
   - a Redis `PING`, the only command ever sent to a service.

   Printer ports 9100-9107 (raw printing) and 515 (LPD) are only connect-scanned: nothing is sent to them and nothing is read, because a printer prints whatever arrives there.
4. **Names:** per host, an mDNS query to the host (UDP 5353), a NetBIOS name query (UDP 137), and a reverse DNS query (UDP 53), only to a DNS server inside the scanned network (normally the router). If this Mac's DNS servers are elsewhere (a public resolver, IPv6, a VPN), reverse DNS is skipped.

No logins are attempted and nothing is written to a service. Stored text is reduced to printable ASCII and capped (banner 1 KB, HTTP title 256 bytes, 32 certificate names, 16 mDNS services). No external program is run.

**Limits and refusals.** The daemon refuses a scan unless the target:
- is IPv4 inside `10.0.0.0/8`, `172.16.0.0/12` or `192.168.0.0/16`;
- lies in a network attached to an `en*` interface (Wi-Fi or Ethernet) that is up and running. Public, link-local, loopback and VPN, bridge, virtual machine, AWDL and other interfaces are refused;
- has at most 4096 addresses (a /20) by default; `devices.max_hosts` can lower this, never raise it;
- for a full scan, is a single host (/32).

One scan runs at a time; a second request gets `busy`. Cancel takes effect within a second. The network is checked again before each phase and about once a second during it: the target must still be attached on the same interface, with the same address for this Mac and the same default gateway. If you change network mid-scan, the scan stops with `failed` and the message `network changed`, and it does not continue on the new network. When you scan a network the app remembers and discovery finds a different one (another gateway), the scan stops right after discovery with `failed` and `different network`: no port is scanned and nothing is recorded.

A host with more than 256 open ports, or 90 or more of the top 100 on a quick scan, is marked "answers all ports" (a firewall or tarpit). Only its lowest 256 open ports are inspected, it raises no new-port alerts, and an open Telnet or database port counts as a risk only when a banner or a recognised service confirms it.

When the daemon runs with `--no-scan`, in replay mode, or with `devices.enabled = false`, scans are refused with `unavailable` ("scanning is off"), but the saved inventory stays readable.

**What it looks for.** Per open port, the scanner records the service and version, and may add a risk with a severity and a suggested fix: Telnet, FTP, VNC or a database port reachable on the network, SMB1 or SMB signing not required, RDP open or without NLA, Redis without authentication, a login form over plain HTTP, and TLS certificates that are expired, self-signed or have a weak key. It also guesses the operating system from names, banners and ports, and shows the evidence for the guess.

**Inventory.** The daemon remembers networks and devices in `/usr/local/etc/netsec/inventory.json` (root, mode 0600, written atomically). A corrupt file is moved aside as `inventory.bad-<timestamp>`. It keeps at most 8 networks, 4096 devices per network and the last 20 scan summaries per network. Scanning a ninth network forgets the network scanned longest ago, with its devices and alerts. A network is identified by `<cidr>@<gateway MAC>`, or `<cidr>@<interface>` when there is no gateway, so the same office network is recognised again. A device is identified by its MAC address; a MAC that answers at several addresses in one scan (a proxy-ARP router or bridge) identifies none of them, so those hosts are listed by address. This Mac is always one device, whatever address it has. Each risk is `open`, `acknowledged` or `resolved`. You can rename a network or forget a device in the app. For development, `--inventory <path>` overrides the file, and `--no-scan` refuses scans.

**Alerts.** Alerts use the tool `devices.scan` and appear on the Alerts page. They are raised for risks found on a device, for a new device on a network that was scanned before (never on the first scan of a network), and for a new open port on a known device. An alert is removed when its risk is resolved by a later scan or its device is forgotten. Acknowledging or deleting the alert acknowledges the risk, so it is not raised again after a restart.

### Passive fingerprinting

The capture already hears what other devices on your network send on their own. The `fingerprint.passive` analyzer reads five kinds of it and adds what it learns to devices **a scan has already found**. It sends nothing: no probe, no UPnP search, no fetch of a device description. A device that was only heard never appears in Devices, so the inventory still grows only when you scan.

**What it reads.**
- **Maker**, from the MAC address: the IEEE registry (24, 28 and 36-bit assignments), bundled in `crates/fingerprint/data/oui.tsv`. A private (randomised) address, as phones and laptops use on Wi-Fi, names no maker and is shown as "Private address".
- **TCP handshakes**: the SYN a device sends when it connects to this Mac, and the SYN+ACK it answers with. The signature is written in p0f's notation, for example `4:64:0:1460:65160,7:mss,sok,ts,nop,ws:df:0`, and matched against `crates/fingerprint/data/tcp.fp`. A Devices scan makes every open port answer, so scanned devices normally get this during the scan.
- **DHCP requests**: the vendor class (`MSFT 5.0`, `android-dhcp-13`, `udhcp ...`), the list of options the device asks for, and its host name.
- **LLDP and CDP**: the name, port, model and software a switch, access point or phone announces.
- **SSDP (UPnP)**: the `SERVER` line of announcements and the `USER-AGENT` line of searches.

**Where it shows.** The device table has a Maker column. The device inspector has a Fingerprint section: each line shows the protocol, what it points to, the raw value and when it was last heard. The OS guess of a device is the scan's own guess when there is one, else the best passive one in this order: DHCP, an exact TCP match, SSDP, a CDP platform, a broad TCP match ("probably ..."). A device without a Bonjour, NetBIOS or reverse DNS name is listed by the host name from its DHCP request.

**What keeps it honest.**
- A TCP or SSDP packet is attributed to a device only when ARP has named that device's MAC for the packet's source address. A server on the internet answers through your router, with the router's MAC; such a packet is never attributed to the router.
- DHCP is attributed to the client address inside the message, and only when the frame comes from that same address. Relayed messages are ignored.
- Packets this Mac sent are skipped.
- A guess always stands next to the raw value it came from. A value no rule knows is shown without a guess.
- Text from the wire is reduced to printable ASCII and capped at 256 bytes.

**Limits kept.** Evidence is held in memory for at most 4096 MAC addresses, one line per kind (TCP SYN, TCP SYN+ACK, DHCP, LLDP, CDP, SSDP server, SSDP user agent). The same value is recorded again at most every 10 minutes. Evidence for a device in the inventory is saved with it in `inventory.json`; forgetting the device removes it.

**Tables.** `tcp.fp` is a small table kept by hand in this repository, not p0f's database (which is LGPL and stopped around 2014). The IEEE table is refreshed by hand with `scripts/update-oui.sh`, which downloads the three registry files from `standards-oui.ieee.org` over HTTPS and converts them; rebuild afterwards. Nothing is fetched at build or run time. With an empty table the Maker column stays empty.

**Configuration.** `[fingerprint] enabled = true` in `netsecd.toml`. With `false` the analyzer is left out and devices keep the evidence they have. In replay mode nothing is recorded, because replayed traffic is not this network.

## DNS

The DNS page runs a small forwarding resolver inside `netsecd`. It is **off until you turn it on** in the app, and the choice is saved in `/usr/local/etc/netsec/resolver.json`. It does not run in replay mode.

**What turning it on changes.** The daemon adds one temporary entry to the live network state (configd), under the key `State:/Network/Service/netsec/DNS`. It makes macOS send every DNS query to `127.0.0.1`. Nothing is written to your saved network settings, so the DNS servers you see in System Settings stay as they were. Turning it off removes the entry first.

**If netsecd stops.** The daemon removes the entry before it stops anything else. If it crashes or is killed, configd drops the entry together with the daemon's session, and DNS goes back to the network's own servers. In a test this took less than 2 seconds. After a crash or power loss the next start raises the alert "DNS protection was off" (key `dns:gap`, severity medium), based on the marker file `/usr/local/var/netsec/resolver.marker`.

**Where queries go.** The resolver listens on `127.0.0.1:53` (UDP and TCP) only. It forwards to the DNS servers this Mac uses on its primary interface: IPv4 first (the primary service first), then IPv6, including link-local addresses. DNS servers you set by hand in System Settings take the place of the ones the network gave (DHCP), as macOS does; the daemon only reads those settings and never changes them. There is no built-in fallback server. The servers are polled every 2 seconds, so a network change is picked up within a few seconds.

**When the resolver cannot do its job.** If no DNS servers are found, the daemon takes its entry out again, so DNS goes straight to the network (which then has none to offer either), and the page says "no DNS servers found; DNS goes straight to the network". The resolver stays turned on and puts the entry back as soon as servers appear. If the resolver cannot start (port 53 is already taken by another program, or the configd session fails), it leaves your DNS untouched, says why, and tries again after 5 seconds and then every 30 seconds until it starts or you turn it off. The same retry follows a resolver that stopped on its own.

**What is logged.** Every query: time, name, type, answer, which server answered and how long it took. The log lives in memory only, holds the last 10,000 queries (`dns.log_len`) and is gone when the daemon stops. A query is attributed to an app when a connection to one of its answers follows within 2 seconds, so the app is a good guess, not a certainty. The daemon raises its open-file limit to 8192 at start; if it gets less, it lowers the TLS inspection proxy's limits first, then `assess.max_in_flight`, then `devices.max_in_flight`, then `dns.max_in_flight`, so a burst of queries or proxied connections cannot run it out of file descriptors.

**Blocking.** A block rule that is enabled and has only a host (no app, JA4 fingerprint, network, direction, protocol or port) is applied at the DNS level: the name and its subdomains get NXDOMAIN and no query goes upstream. Other rules keep working through pf as before. When enforcement is off (`--no-enforce`, backend `none`), the query is forwarded, logged as "Would Block", counted, and the alert is marked "Not enforced". Learning of addresses from answers for pf rules continues either way.

**Configuration.** In `[dns]` of `netsecd.toml`: `allowed` (default `true`; `false` means the resolver can never be turned on), `upstream_timeout_ms` (default 1000), `max_in_flight` (default 512, the excess gets SERVFAIL) and `log_len` (default 10000), plus the paths `state_path` and `marker_path`. `--no-dns` has the same effect as `allowed = false`: the daemon never binds port 53 and never touches configd, and turning the resolver on returns `unavailable`.

**Limits.**
- Apps that use their own DNS or DNS over HTTPS, and iCloud Private Relay, do not use the system resolver, so they bypass it.
- A VPN with split DNS uses the same kind of configd entry. It was not tested together with the resolver.
- Full-tunnel VPNs and DNS settings profiles (encrypted DNS: DoH or DoT set by a configuration profile or an app) were not tested. While the resolver is on, queries may go to the local network's DNS servers instead of the VPN's or the encrypted resolver. On such setups, turn the resolver off until this has been tested.
- `[::1]` is not used: macOS does not advertise it for this entry, so only `127.0.0.1` is bound.
- The Devices scanner's reverse DNS keeps using the network's own servers, not the resolver.
- The status shows the upstream servers but not the network's name.

## Assessment

The Assessment page turns the device inventory from a Devices scan into a vulnerability assessment and a client report. It runs only when you click Run. Nothing is assessed in the background or on a schedule.

**What it does.**
- **Version to CVE matching.** The services and versions found by the Devices scan are matched against a local CVE database. Each finding says how sure the match is (a version match is "potential", not proof) and whether the CVE is on the CISA list of vulnerabilities known to be exploited and its EPSS score (see below).
- **Default-credential exposure.** A device is flagged as likely exposed to default credentials from what the Devices probes already saw: a login page on a product known to ship with factory defaults, or a service that asks for no authentication. netsec never tries a login.
- **Safe active verification.** An opt-in check can confirm that a service behaves like a vulnerable version. It sends a plain `GET /` or reads a banner. It sends no payload and never logs in.
  An enabled verify check now also reaches ports that were recognised from a `Server` header (`verify.http.unauth`) or from a banner (`verify.banner`), not only the ports it reached before. It never acts on a product recognised from a page title, and never on the raw-print and LPD ports. It sends one probe and writes one audit entry per port and check. A finding from a Recog recognition is confirmed only when the live reply is recognised as the same product and version and, for banners, the same service. A finding from the built-in alias list is confirmed when the live reply shows the same version text, as before this change. It stays inside the engagement gate and the audit log.
- **Web interface checks with Nuclei templates.** An opt-in check, `nuclei.http`, requests fixed paths on each web port and reports exposed files, misconfigurations and admin panels. It sends plain `GET` requests only. See [Nuclei templates](#nuclei-templates).

**Authorised use only.** Use it only on networks you own or have written permission to assess. The daemon enforces this itself; the app cannot widen it. An assessment belongs to an **engagement**, which records the client, the scope (private IPv4 CIDRs), who authorised the work, an optional reference (ticket or statement of work line) and the time window. Before any active check:
- an engagement must be active and the device must be inside its scope;
- the current time must be inside its window;
- an intrusive check must be switched on for that engagement;
- for any check that sends traffic, this Mac must be attached to a network in scope right now, and that network's gateway MAC must match the network the inventory was scanned on. This stops a stored `192.168.1.50` from reaching the wrong host when two sites use the same address range. If the network changes during a run, the run stops.

Version matching sends nothing, so it works on the stored inventory without attachment, but it still needs an active engagement that covers the device. Every active probe is written to an append-only audit log, `/usr/local/var/netsec/assess-audit.log` (root, 0600): time, engagement, target address and port, check, and a one-line description of what was sent. A captured credential is never logged, because none is ever captured.

**The CVE database.** It is a SQLite file, `/usr/local/etc/netsec/cve.db`, built from three public sources: the NVD API 2.0 (the CVEs and the affected products), the CISA Known Exploited Vulnerabilities list and the FIRST.org EPSS scores. It is empty until you update it, and an update runs only when you press Update on the page. Updating downloads the feeds and uploads nothing. An NVD API key is optional and only raises the download rate: enter it on the page, which is the recommended way (it is kept in memory, sent once with the update and never stored), or set `nvd_api_key` in `[assess]` of `netsecd.toml`. The file is the only thing that protects a key kept there: `install` makes `netsecd.toml` root-only (mode 0600), so keep it that way. The daemon does not log the key, show it in a status or write it to a report. A run is refused while the database is empty.

**EPSS.** EPSS (Exploit Prediction Scoring System) is a score from 0 to 1 that estimates the probability that a CVE is exploited in the next 30 days. Update also downloads the whole EPSS score file from the publisher of the FIRST.org EPSS scores (`epss.empiricalsecurity.com`) and uploads nothing, so no list of a client's CVEs leaves the machine. A failed EPSS download does not fail the update: NVD and KEV are still stored, the old scores stay, and the CVE database card on the page shows the error. A finding shows its score as `EPSS 94.4%` and the finding detail adds the percentile. Within a severity, findings are sorted known exploited first, then by EPSS (highest first), then by device address and title; findings without a score come after those with one. The report carries the same score and ends with the attribution line "EPSS scores: FIRST.org".

**Product recognition.** To match a service against the CVE database, netsec first has to know which product it is. It does this with a bundled copy of the Rapid7 Recog fingerprints, together with the 16 built-in name patterns it used before (the alias path). Recog runs on text the Devices scan already stored and sends nothing. The copy is pinned: `crates/assess/recog/COMMIT` names the Recog commit, and it is refreshed only when someone runs `scripts/update-recog.sh <commit>` by hand. Fingerprints are never downloaded at build time or at run time. A finding that comes from Recog says so in its evidence ("Recognised as ... by the Recog fingerprint ...") and lists `recog` among its sources.

Evidence that is fed to Recog, and the bundled file it is matched against:

| Stored text | Recog file |
|---|---|
| SSH banner (the text after `SSH-2.0-`) | `ssh_banners` |
| HTTP `Server` header | `http_servers` |
| HTML page title | `html_title` |
| FTP, SMTP, POP3, IMAP and MySQL banners | `ftp_banners`, `smtp_banners`, `pop_banners`, `imap_banners`, `mysql_banners` |

What this does not cover:
- Telnet. No Telnet file is bundled, so a Telnet banner is not recognised.
- A banner needs the service name the scan assigned (`ssh`, `ftp`, `smtp`, `pop3`, `imap`, `mysql`). A banner on a port whose service is `unknown` is only looked at by the built-in name patterns, as before.
- A `220` greeting counts as SMTP when it contains `smtp` or the port is 25, 465 or 587, and as FTP otherwise, so an SMTP server on another port can be read with the FTP file.
- A recognition counts only when the fingerprint gives a CPE vendor and product and the version starts with digits. The version is cut to its leading digits and dots (`8.9p1` becomes `8.9`). POP3 and page titles recognise few products with a version, so most findings come from SSH, `Server` headers, FTP, SMTP and MySQL.
- Where Recog and the built-in patterns agree on vendor, product and version, one entry is used. Where they name the vendor differently, both are looked up, and a CVE reached both ways on one port is reported once.

Recognising products compiles the fingerprint patterns the first time they are needed in a run. This was measured at about 66 MB in the worst case. The patterns are released when the run ends, but macOS may keep showing that memory as used by the daemon afterwards.

Includes fingerprints from Rapid7 Recog (BSD-2-clause), see `crates/assess/recog/LICENSE`.

#### Nuclei templates

The check `nuclei.http` runs a safe subset of the [ProjectDiscovery Nuclei templates](https://github.com/projectdiscovery/nuclei-templates). netsec does not run the `nuclei` program: it reads the templates itself, so every request goes through the engagement gate, the rate limit and the audit log. The check is off until you switch on "Check web interfaces with Nuclei templates" for an engagement.

**What is bundled.** A pinned copy, converted to netsec's own format: `crates/assess/nuclei/templates.json`. `COMMIT` names the upstream commit, and `SKIPPED` lists what was left out and why. The copy is refreshed only when someone runs `scripts/update-nuclei.sh <commit>` by hand; templates are never downloaded at build time or at run time. The current copy has 1,616 templates (989 info, 185 low, 166 medium, 258 high, 18 critical) out of 3,361 read from the upstream folders `http/exposures`, `http/misconfiguration` and `http/exposed-panels`. The `cves`, `default-logins` and `technologies` folders are not read.

**What counts as safe.** A template is accepted only when all of this holds:

- It is one HTTP `GET` request block with no raw request, body, custom header, cookie, payload list, fuzzing, variable or scripting.
- It does not ask to follow redirects.
- Every path starts at the site root and uses only letters, digits and `/ . - _ ~`. No query string, no `%`, no `..`. At most 8 paths.
- Every matcher is a word, a regular expression or a status code, on the body, the headers or both.
- At least one word or regular expression must be found in the reply. A template that would match on a status code alone is refused.
- It is not tagged as intrusive, as an attack class (for example `rce`, `sqli`, `lfi`) or as a CVE.

The bundled format has no field for a method, a header, a body or a variable, so it cannot carry one. The daemon checks each template again when it loads the file. Extractors are dropped: nothing is pulled out of a reply.

**What it sends.** On each port where the Devices scan saw HTTP (never the raw-print and LPD ports), one `GET` per distinct path, over TLS on an HTTPS port (certificate not validated, as in Devices). Many templates share a path, so `/` is requested once for all of them. Each request is written to the audit log before it is sent, and is paced by `rate_per_sec`. A run sends at most `nuclei_max_requests_per_port` requests to one port (default 200): `/` first, then the paths of the most severe templates. The default reaches 725 of the 1,616 templates, including every critical one and 242 of the 258 high ones. Covering all of them takes 1,259 requests per web port, about a minute per port at the default rate; set the limit to 1300 for that.

**What a finding says.** One finding per matched template and port: the template's name and severity, and the evidence "Nuclei template <id> matched: GET <path> answered <status>". Nothing from the reply is stored, because an exposed file can contain secrets. The confidence is "likely": the reply was seen live, but a template can match a page that only looks like the product. A finding is resolved when the check runs on that port again and the template no longer matches.

Includes templates from ProjectDiscovery nuclei-templates (MIT), see `crates/assess/nuclei/LICENSE`.

**No exploits, no logins.** netsec ships no exploit code and performs no logins. Default-credential risk is detected from existing probe data only. Trying credentials against a device is not built in: it is a documented plugin point that BACKLOG can supply for an engagement, and nothing in this repository does it. The Nuclei check keeps to this: it reads fixed paths with plain `GET` requests, and templates that exploit, inject or log in are not bundled.

**Active checks need the network.** Checks that send traffic run only while this Mac is on the scoped network (see the gate above). Without it they are skipped and counted in the run summary, and the passive findings still appear.

**What to do.** Each CVE finding carries numbered steps, shown under "What to do" in the finding detail and under "Remediation" in the report: check the installed version on the device, upgrade, reduce exposure until the update is installed, and run the assessment again. The upgrade step names the fixed version when the CVE record gives one (the first version outside the affected range that matched); when the record names only a last affected version, or none, the step says so and does not guess. The exposure step depends on the service (SSH, Telnet, FTP, web, SMB, Remote Desktop, VNC, databases, mail). These are general hardening steps: netsec does not sign in to devices and cannot see how one is configured, so check each step against the device before applying it. A finding that is known exploited or has an EPSS score of 10% or more is marked "Fix first". Findings stored before this change keep their single line until the next run.

**The report.** The report is a BACKLOG-branded HTML document: an executive summary, recommended actions, findings by severity, per-device detail with evidence, and the engagement's authorisation record with the audit entries. "Recommended actions" lists the first step for each affected service, most urgent first; several findings that one upgrade settles are one row naming the newest fixed version. On screen and as HTML the report is dark navy; printed or saved as PDF it uses dark text on white, because a PDF does not carry the dark page background. The app saves it or prints it to PDF; the daemon writes no report file. Resolved findings are left out of it. Findings can be acknowledged on the page.

**Configuration.** In `[assess]` of `netsecd.toml`: `enabled` (default `true`), `rate_per_sec` (default 20, probes per second during a run), `max_in_flight` (default 64, range 1 to 256), `connect_timeout_ms` (default 3000), `nuclei_max_requests_per_port` (default 200, range 1 to 2000), `nvd_api_key`, and the paths `engagements_path`, `assessments_path`, `cve_db_path` and `audit_path`. `--no-assess` and replay mode turn the actor off, and the Assessment requests then return `unavailable`.

**Limits.**
- A run needs a device inventory from a Devices scan. It warns when that inventory is more than 24 hours old, and still runs.
- A run is refused when the CVE database is empty. Update it first, otherwise "no findings" would mean nothing.
- The report travels to the app in one IPC frame (1 MiB). If an oversized audit appendix has to be trimmed, the report says how many entries were left out. If it still does not fit, the app is told to acknowledge or resolve findings, or to narrow the scope, and ask again.
- Matching works from the version text a service reports. A backported fix, a missing or vague version, or a product name the database does not know can give a false positive or a miss. The confidence level on each finding shows how much to trust it.
- Only IPv4 devices on a network this Mac is attached to can be assessed, as in Devices.
- netsec does not read patch levels from inside a device (no SSH or WinRM), and it does not fix anything.

### External posture

An engagement can also list the client's public **domains** and **public addresses**. The External posture card on the Assessment page checks them, separately from the device assessment, when you click Run External Checks. Every check is a lookup at a third party; no request goes to the client's web, mail or other hosts. Two caveats: when this Mac is on the client's network, its DNS resolver may be the client's own server, and DNS lookups are answered by the domain's own name servers, which the client may run. An engagement may list no private ranges when it lists domains or public addresses; a device assessment of such an engagement is refused. In the app, the domain and address fields appear only when the daemon supports external checks. The checks answer three questions for the report:

1. Can someone send email that pretends to come from the client's domain? (SPF, DMARC, DKIM)
2. Which hostnames of the client appear in public certificate logs, and is a certificate about to lapse? (crt.sh)
3. What does Shodan already list for the client's public addresses? (Shodan InternetDB, off by default)

**What is checked.** Each finding carries numbered steps to fix it.

| Check | Raises |
|---|---|
| SPF (`ext.spf`, TXT at the domain) | Medium: no SPF record, more than one, `?all`, or no `all` and no `redirect`. High: `+all` or a bare `all`. Low: more than 10 DNS-querying terms counted through `include` and `redirect` (followed to depth 10 and at most 30 lookups, loops detected), or the `ptr` mechanism. `~all` and `-all` raise nothing. A `redirect` is ignored, neither followed nor counted, when the record has an `all` term (RFC 7208). Targets that are single-label names or under `.local`, `.lan`, `.internal`, `.home.arpa` or `.localhost` are counted but never queried, and the evidence names them |
| DMARC (`ext.dmarc`, TXT at `_dmarc.<domain>`) | Medium: no DMARC record, more than one, `p=none`, or no valid `p=`. Low: `pct` below 100 with `quarantine` or `reject`, `sp=none` while `p` is stricter, no `rua` address |
| DKIM (`ext.dkim`, TXT at `<selector>._domainkey.<domain>`) | Tries 20 common selectors plus `external.dkim_selectors`. Info: no key found among them, with the note that a key under another selector cannot be ruled out. Medium: an RSA key shorter than 1024 bits. Low: a key of 1024 bits. The size is estimated from the length of `p=`; `ed25519` keys raise nothing. An empty `p=` (a revoked key) raises nothing and counts as a key that exists, so it never leads to a "no key found" finding. When a lookup fails, DKIM stops there and claims nothing missing |
| Certificate transparency (`ext.ct`, crt.sh) | Info per domain: how many hostnames appear in the logs (up to 500 stored, 50 listed in the evidence). The answer is filtered as it is read; at most 1,000 names per certificate and 200,000 per answer are examined, and an answer that hits a cap counts as cut. Low per hostname (at most 20 per domain) whose newest logged certificate expired in the last 30 days or expires within 14 days; the wording says a renewal may not be logged yet |
| Exposure (`ext.exposure`, Shodan InternetDB) | Info per address: the ports, hostnames, tags and software Shodan lists. One finding per address when Shodan lists CVEs (up to 30 named; all of them, up to 1,000, are checked against the known-exploited list), worded "not verified by netsec": High when one of them is in the local CVE database's known-exploited (CISA KEV) list, otherwise Medium (also when there is no CVE database). A 404 answer is taken as "no data for this address" |

Whether the domain has MX records goes into the evidence; no MX is not a finding. The domain entered is taken as the organisational domain: DMARC is not looked up at a parent domain. SPF `include` targets with underscores are followed.

**What is sent, and to whom.**
- TXT and MX queries for each domain to this Mac's DNS resolvers, or to `external.resolvers` when set. The resolvers are read when the run starts; when netsec's own DNS resolver is on, the run uses the servers it forwards to, never `127.0.0.1`. **When this Mac is on the client's network, its DNS resolver may be the client's own server.** Either way, the resolver asks the domain's own name servers, which the client may run.
- One HTTPS request per domain to crt.sh, with the domain name.
- When switched on, one HTTPS request per public address to Shodan InternetDB, with the address.
- At most one request per second to each HTTPS service. No request goes to the client's web, mail or other hosts (apart from the two DNS caveats above), and addresses that hostnames resolve to are not looked up.

The DNS client asks one question per query over UDP (3 s timeout, one retry, at the next resolver when there is one), switches to TCP when the answer is truncated, reads at most 64 KiB, and accepts a reply only when its id and question match. The HTTPS client uses https only, sends no `Referer`, follows a redirect only to the same host over https (at most 5), stops after 30 s and reads at most 16 MiB from crt.sh (a longer answer is read up to its last whole entry) and 64 KiB from InternetDB. Its errors are categories and never carry a URL.

**When a run may start.** Assessment must be allowed (not replay mode, not `--no-assess`, `assess.enabled = true`), `external.enabled` must be true, the engagement must be active and the current time inside its window (checked once, when the run starts), and it must list at least one domain or public address. Only the domains and addresses on the engagement are looked up. Device assessments, CVE database updates and external runs share one job slot, so only one of them runs at a time. A run needs no network attachment, no device inventory and no CVE database; it reads the known-exploited list from the CVE database when the file is there. Each check of each target writes one audit entry (`ext.spf`, `ext.dmarc`, `ext.dkim`, `ext.ct`, `ext.exposure`) naming where it sent what, for example "14 DNS queries to 192.0.2.53" or "1 HTTPS request to crt.sh". If the audit log cannot be written, the run stops. Changing an engagement's ranges, domains or addresses also writes an audit entry.

**Steps fail on their own.** The run has three steps, `email` (DNS), `ct` (crt.sh) and `exposure` (InternetDB). A step that cannot run is shown as not run with the reason (no domains, no addresses, switched off). A step whose lookups fail is shown as failed with the first error, and the other steps still run.

**Stored results.** The last run of each engagement is kept in `/usr/local/etc/netsec/external.json` (root, 0600, written atomically): when it ran, how each step ended, the hostnames per domain and the findings. A finding from an earlier run that is not raised again becomes resolved only when its check finished for that domain or address in this run; a failed, skipped or cancelled check resolves nothing, and a hostname's certificate finding resolves only when the domain's crt.sh answer was read whole (not cut at 500 hostnames or 16 MiB, and no cap on names examined hit). Findings of a domain or address taken off the engagement are dropped by the next run, and the report never shows them. If `external.json` is damaged, external runs are refused with a message saying so, and the file is never overwritten; move it aside to start again. The report gains an External posture section with the sources, what was sent, the findings and the hostnames, and its executive summary counts the open external findings.

**Shodan InternetDB is off by default.** Its terms (read on 2026-12-19): it is free for non-commercial use; Shodan says that if you use the InternetDB API to make money you need an enterprise licence. Switch it on with `internetdb = true` only when your use fits those terms. Shodan says it refreshes this data weekly, so it may be out of date, and the CVEs it lists are not verified by netsec.

**Configuration.** In `[external]` of `netsecd.toml`: `enabled` (default `true`), `path` (default `/usr/local/etc/netsec/external.json`), `crtsh` (default `true`), `crtsh_url` (an `https://` address with `{domain}` once), `internetdb` (default `false`), `internetdb_url` (an `https://` address with `{address}` once), `dkim_selectors` (at most 32, of `a-z 0-9 . _ -`) and `resolvers` (at most 8 IP addresses, no loopback; empty means this Mac's resolvers). Unknown keys are refused.

**Not verified.**
- How InternetDB answers for an address it has no data on (taken to be 404), its rate limits, and IPv6.
- crt.sh states no terms or limits, and the query form used, `?Identity=<domain>&deduplicate=Y&output=json`, is not documented by crt.sh, so it is a config value.
- No test contacts a live DNS server, crt.sh or InternetDB: the tests use canned DNS answers and canned HTTPS answers. Apart from two format checks made while designing this (2026-12-19), the feature has not been run against the live services.

### Imported results

A consultant often has results from another scanner for the same client: an Nmap scan of a subnet behind another router, or a Nessus scan with credentials. The Imported results card on the Assessment page (in an engagement's detail) takes an Nmap XML file (`-oX`) or a Nessus v2 file (`.nessus`) and adds what it says about hosts inside the engagement's scope to the engagement's findings. They are shown with netsec's own findings, marked with the tool ("Nmap" or "Nessus"), and printed in the same report. The card appears only when the daemon has the `import` capability.

An import sends nothing on the network. No active check (`verify.*`, `nuclei.http`, `cred.exposure`) ever runs on an imported host, and imported hosts are not added to the Devices inventory. The app reads the file; the daemon never parses it and never runs a program. It receives bounded records from the app and keeps those inside the scope. The app does not resolve external entities, and a file whose DOCTYPE declares entities is refused.

**What is read from an Nmap file.** The root element must be `nmaprun`. For each `host` with `status state="up"` and an IPv4 `address`:
- the MAC address, when there is one, and up to 8 `hostname` names;
- for each `port` with `state="open"`: the number, `tcp` or `udp`, and from `service` the `name`, `product`, `version` and up to 8 `cpe` values. `http` with `tunnel="ssl"` is sent as `https`;
- three single values that feed product recognition, from the scripts `banner`, `http-server-header` and `http-title`;
- from scripts that report in Nmap's structured vulnerability form (a table with a `state` element): the script id, the title, the state and the CVE ids. `VULNERABLE` and `VULNERABLE (Exploitable)` are imported as "likely", `LIKELY VULNERABLE` as "potential". Other states are not imported.

From the header it reads the Nmap version and the start time, and from `runstats` the finish time.

**What is read from a `.nessus` file.** The root element must be `NessusClientData_v2`. For each `ReportHost` whose `host-ip` is an IPv4 address: the first `mac-address`, `host-fqdn` and `netbios-name` (as names), and `HOST_START_TIMESTAMP` and `HOST_END_TIMESTAMP` for the scan time. For each `ReportItem` with severity 1 to 4 (Low, Medium, High, Critical): `pluginID`, `pluginName`, `port`, `protocol`, the score (`cvss3_base_score`, else `cvss_base_score`), every `cve`, and the `synopsis` and `solution` texts. Items of severity 0 (informational) and compliance items are skipped.

**What is never read.** Nessus `plugin_output`, `description` and `see_also`, and every other Nessus element. Nmap script output other than the three single values and the structured vulnerability tables above. Plugin output and free-form script output can hold passwords, hashes and configuration, and netsec needs none of it. The app does not put them in a record, so they never reach the daemon, `imports.json`, `assessments.json`, the audit log or the report. A host whose address is IPv6 is skipped and only counted.

**Scope.** A host is kept when its address is inside one of the engagement's private ranges or is exactly one of its public addresses. Any other host is counted and dropped. Its address is not written to `imports.json`, `assessments.json` or the audit log: the preview shows up to 20 dropped addresses on screen, from memory, and the audit entry carries only the count. The scope is read again at commit, so a host that left it in between is dropped. The engagement's time window is not checked, because nothing is sent; the preview warns when the scan was taken outside it.

**The import session.** The app picks the file, reads it (at most 512 MiB) and sends it in four steps. Nothing is stored before the last one.
1. `import_begin` opens a session for one engagement and file. The app sends the tool, the file's SHA-256 and the minimum severity. The picker offers Low (the default), Medium, High and Critical; changing it sends the file again.
2. `import_batch`, repeated: the app sends up to 512 hosts each (fewer when the batch would not fit in one 1 MiB frame). The daemon keeps hosts inside the scope and, for Nessus, findings at or above the minimum, and counts the rest. Nmap script findings are checked against the minimum at commit, once their severity is known (High when a CVE is known-exploited), so the preview counts none of them as below the minimum.
3. `import_finish` returns a preview: hosts kept, hosts outside the scope, hosts skipped as IPv6, ports, findings by severity, findings below the minimum and warnings.
4. `import_commit` stores it, or `import_cancel` drops it.

The app starts the requests of a session at least 100 ms apart, well under the daemon's limit of 20 requests a second. If the daemon still answers with an error it cannot tie to a request (for example `rate_limited`), the import stops with that error's text.

The preview's warnings are: the scan was taken outside the engagement's time window; this file (same SHA-256) was imported before; the CVE database is empty, so Nmap hosts are matched only after you update it and press Match Again. A commit also warns when the CVE database could not be read, so known-vulnerability matching was skipped.

Only one session is open at a time (`busy` for a second one). A session is dropped when it sees no request for 10 minutes (checked when the next import request arrives), when its connection closes, or when its engagement is closed. A commit needs an active engagement and the daemon's job slot, which it shares with device runs, CVE updates and external runs (`busy` when taken). It runs inside the daemon's assessment actor, so nothing else starts while it runs.

**Limits.**
- File: 512 MiB (checked by the app).
- Per staged import: 4,096 hosts, 5,000 findings and 65,536 open ports. Past one of them the session is dropped, with a message that suggests a higher minimum severity or a narrower file (for ports: split the file).
- Per host: 1,024 ports, 2,000 findings and 8 names. Per port: 8 CPEs. Per finding: 100 CVE ids.
- Text, reduced to printable ASCII: title 256 bytes; synopsis, solution and banner 1 KiB; `Server` header and page title 256 bytes. The file name keeps any character except control and format characters, up to 128 bytes; the app cuts a longer name on a character boundary, keeping the extension.
- A commit is refused when it would leave more than 4,096 stored hosts, or more than 262,144 stored open ports, for one tool in one engagement. The staged import is kept, so you can remove the earlier import and commit again.
- `imports.json` keeps the last 20 import records of each engagement. When a record has to go, the oldest one that is not the newest of its tool goes, so a tool with stored hosts always keeps its newest record. The card shows a row for each tool with stored hosts: its stored host total and its newest file.

**What is stored.** `imports.json` holds, per engagement, the import records (tool, scanner version, file name, SHA-256, scan start, import time, minimum severity, counts) and, per tool, the kept hosts: address, MAC and names. Nmap hosts also keep their ports (service, product, version, CPEs, banner, `Server` header and page title), because Match Again needs them. Nessus hosts keep no ports. Each stored host also keeps the file it came from (name, SHA-256, scanner, scan times) and that import's minimum severity, for Match Again. The findings are stored with the assessment, in `assessments.json`. A finding now keeps one contribution for each reporting party (`netsec`, `import.nmap`, `import.nessus`), and what the app and the report show is derived from them: the highest severity and confidence, the evidence of each party, and the union of the sources. An `assessments.json` written by an earlier build loads unchanged.

**What becomes a finding.**

| From | Check id | Confidence | Notes |
|---|---|---|---|
| Nessus item | `import.nessus/<plugin id>` | likely (always; the daemon does not take another value from the app) | One finding per plugin and port, not per CVE. Severity from the plugin. The evidence starts "Reported by Nessus plugin ... not verified by netsec." and continues with the synopsis; the remediation is the plugin's `solution`. The CVE ids are listed in the evidence and kept on the finding as `cves`. Known-exploited and EPSS are read from the local CVE database when it has the ids |
| Nmap vulnerability script | `import.nmap/<script id>` | likely or potential, from the state (anything else the app sends becomes likely) | Medium, or High when one of its CVEs is in the local known-exploited list. The remediation is a fixed line: confirm on the device, then update or restrict the service |
| Nmap service matched by netsec | `cve.match` | potential | An open port with an application CPE is looked up by that vendor, product and version. Other ports are turned into the record a Devices scan would store and go through product recognition. Known-exploited, EPSS and the remediation steps are as for a Devices finding. The title uses Nmap's product text when there is one |

Imported findings list `import.nessus` or `import.nmap` in `sources`, and not the per-plugin check id. A CVE finding matched from an imported Nmap service that netsec's own device run also reports (same address, port and CVE) stays one finding and names the tool as a further source. Nessus items and Nmap script findings have their own check ids, so they are always findings of their own. UDP ports are imported and matched, and the title says UDP. The finding key has no protocol, so the same check on TCP and UDP of one port number is one finding. Imported findings can be acknowledged on the page, as before.

**The replace rule.** Importing a file from a tool replaces what that tool said about each host in the file. Hosts of that tool that are not in the file stay as they are. A host's MAC is the one in the file, else the one that existing findings of the engagement carry for that address.

**When a finding is resolved.**
- A device run resolves only what netsec reported. It never resolves what Nmap or Nessus reported.
- A newer file of a tool removes that tool's contribution from the findings of every host the file contains and that it no longer reports. A host the file does not contain is not touched.
- A finding with no contribution left is resolved. It keeps its last text in the list and reopens when any party reports it again.
- **Minimum severity.** A finding left out of a file because of the minimum severity is not "no longer reported". When a newer file covers a host with a higher minimum, that tool's earlier findings of the host below the new minimum are deleted, not resolved, because nothing was fixed. A finding no other party reports goes with them.

**Match Again.** After a CVE database update, Match Again matches the stored Nmap hosts again. It also refreshes known-exploited and EPSS on every imported finding from its CVE ids, and the severity of Nmap script findings. It needs an active engagement and a CVE database with data, is refused with `busy` while the job slot is taken, and sends nothing. Each host is matched with the file it was imported from and that import's minimum severity: findings below it are left out, and an Nmap CVE finding of the host that is no longer matched is deleted when below that minimum, else resolved. Hosts whose address is no longer in the engagement's scope are skipped, and their findings are left as they are. A commit of an Nmap file while the CVE database is empty matches nothing and keeps the existing Nmap CVE findings. A vulnerability-database error never resolves existing findings: a commit and Match Again both say so in their result's `warnings`, and the card shows it. Match Again, like a commit and a removal, announces `assessment_status` on the `assess` topic.

**Remove.** Remove deletes everything one tool imported into the engagement: its hosts, its import records and its contribution to every finding. A finding no other party reports is deleted, not resolved. Already-resolved findings that the tool reported are deleted too, so no finding names the tool or its files afterwards. Use it after importing into the wrong engagement. It is allowed on a closed engagement.

**The report.** Findings reported only by imports are printed in their own section, "Reported by other tools", grouped by tool, with the sentence that netsec did not verify them. The executive summary counts them separately, and they are not under "Confirmed and likely findings". The authorisation section gains an "Imported results" table: tool and version, file name, the first 16 characters of the SHA-256, scan date, import date, hosts kept, hosts out of scope and the minimum severity. An import never changes the start or finish time of a device run. When the assessment exists only because of an import, the methodology line says that netsec ran no device assessment for this engagement and that the findings come from the imported files.

**Audit.** Each import writes one audit entry before anything is stored: check id `import.nmap` or `import.nessus`, target the file name and the first 16 hex characters of its SHA-256, `intrusive` false, and "nothing (imported N hosts and M findings from a file; K hosts outside the scope were dropped)". A removal writes one with target `removed`. If the entry cannot be written, nothing is stored. If saving fails after the entry was written, a second entry records that nothing was stored.

**Configuration.** In `[import]` of `netsecd.toml`: `enabled` (default `true`) and `path` (default `/usr/local/etc/netsec/imports.json`, absolute). Unknown keys are refused. Import also needs assessment to be allowed (not replay mode, not `--no-assess`, `assess.enabled = true`); otherwise the import requests reply `unavailable`. `get_tools` lists `assess.import`. If `imports.json` is damaged, import requests are refused with a message naming the file, and the file is never overwritten; move it aside to start again.

**Not verified.**
- The Nmap XML and `.nessus` element and attribute names were written from the formats' published layout without a sample file, not checked against real exported files: no `nmap` binary and no sample `.nessus` file were available. Least certain are, for Nessus, `HOST_START_TIMESTAMP` and `HOST_END_TIMESTAMP`, `cvss3_base_score`, the compliance markers and a `mac-address` tag with several lines; for Nmap, the layout and state strings of the vulnerability tables, `hostscript`, `@tunnel` and `runstats/finished@time`. The test files are synthetic and hand-written. If a real file differs, the import may skip data.
- The import flow in the app was compiled and unit-tested, but not clicked through by hand against a running daemon.
- How long a commit takes for the largest allowed import (4,096 hosts) was not measured. It runs inside the daemon's assessment actor.
- Whether the licence terms of the scanner vendors allow their plugin texts (titles, synopsis, solution) to be reproduced in a report delivered to a client was not checked. The person using the import has to confirm it.

### NIS2 readiness

NIS2 is Directive (EU) 2022/2555. Article 21(2) lists ten cybersecurity risk-management measures. The NIS2 page (sidebar, under Protect) records, per engagement, how the client stands against them, and **Export NIS2 Report…** produces the readiness report.

**What it does not claim.** netsec does not make a client NIS2 compliant and certifies nothing. Most NIS2 obligations are organisational (governance, policies, training, supplier contracts), and the client's management body stays accountable (Article 20). The report says it is a readiness assessment against Article 21(2), not a certification. The control catalogue is a **draft (version 2026.1)** that has not had legal review; the page shows a draft banner and the report prints the draft marker. The wording has not been checked against Commission Implementing Regulation (EU) 2024/2690 or the Greek transposition law.

**The catalogue.** It is data, not code: 10 measures and 44 controls, 8 automatic and 36 manual. Manual controls (policies, incident handling, backups, supplier review, training, and so on) are answered in the inspector with a status (met, partly met, not met, not applicable), a note (up to 2000 characters), an owner (up to 120), a target date (`YYYY-MM-DD`) and a priority (high, medium or low). The priority is required.

**Automatic controls.** Each reads only what netsec already stored for the engagement; nothing is sent to client hosts, so the page works on an engagement in any state. An automatic control is never met from data that was not read: with no data, or data that cannot show a clean result, it is **not assessed**.

The engagement's networks are the Devices networks its device assessments ran on: each run records the network (its inventory key, not its address range), so another site's network with the same range never feeds this client's results. Until a device assessment has run, the inventory and insecure-protocol controls say "No device scan is linked to this engagement: run a device assessment for it". Only devices whose address is inside the engagement's private ranges count, and this Mac never does. Open findings count from any source: a cancelled or unfinished run, an unfinished scan, an import. A clean result (met) needs a finished netsec run: an assessment in state done, a Devices scan that completed with devices in scope, or an external step that ended ok.

| Control | Reads | Result |
|---|---|---|
| `i.assets` Asset inventory | The newest completed Devices scan of the engagement's networks that found devices in scope | Met when it is at most 90 days old, otherwise partly met ("older than 90 days"). A network whose latest scan did not complete, or found no devices in scope, is not assessed |
| `e.kev` Known exploited vulnerabilities | Open assessment findings flagged in the CISA KEV list | Any open: not met |
| `e.high` Critical and high vulnerabilities | Open assessment findings | Any High or Critical: not met; any open Low or Medium: partly met |
| `i.default_creds` Default and weak credentials | Open `cred.exposure` findings | Any open: not met |
| `j.insecure_protocols` Insecure protocols | Open device risks `telnet.open`, `smb.v1`, `smb.signing_not_required`, `rdp.no_nla`, `redis.no_auth` and any other `*.no_auth` risk; each line names the device's address | Any open: not met. A clean result is met when every network's latest scan completed, found devices in scope and had their risks read in full, and the oldest scan is at most 90 days old (older: partly met); otherwise not assessed. A device list capped at 1024 counts as not read in full |
| `j.email_spoofing` Email spoofing protection | Open `ext.spf`, `ext.dmarc` and `ext.dkim` findings; the run's email step | High or above: not met; lower: partly met. No domains in scope: not assessed |
| `h.certificates` Certificates | Open `ext.ct` findings; the run's certificate transparency step | Any open: partly met. No domains in scope: not assessed |
| `e.public_exposure` Public exposure | Open `ext.exposure` findings; the run's exposure step | High or above: not met; lower: partly met. No public addresses in scope: not assessed |

The three external controls follow their own step of the last external run. A step that was skipped (crt.sh or InternetDB lookups are off, for example) or is not recorded is not assessed, with the step's reason in the evidence. A failed step is judged only by open findings; without one it is not assessed with the failure. Met needs a finished run whose step ended ok, and the evidence line counts that control's own findings ("no open certificate findings; 0 open of 2 certificate findings").

For the three vulnerability and credential rules, a clean result is met when the netsec assessment finished (state done) at most 30 days ago, otherwise partly met ("older than 30 days"); the line says how many of the engagement's in-scope devices were assessed. A cancelled or unfinished run, a run that covered no devices inside the scope, or only imported results, is not assessed. For `e.kev` and `e.high` a clean result also needs CVE and KEV data in the CVE database (the same counts the CVE status shows); without them it is not assessed. Imported Nmap and Nessus findings count even with no netsec run, are dated by their import and are marked "imported, not verified by netsec" in the evidence. Each result lists its evidence lines with source and date. The consultant can override an automatic control with a status and a reason (up to 500 characters; required); clearing the answer returns it to the computed status.

**The report.** One HTML page, English only (`<html lang="en">`), saved from the app as `BACKLOG-NIS2-Readiness-<client>-<date>.html` or `.pdf`. It holds the "not a certification" statement, the draft marker, the status per measure, the gap register (every control not met, partly met, not yet answered or, for automatic controls, not assessed, ordered by priority and then target date), the detail per measure (at most 25 evidence lines per control, then a line saying how many more there are) and the evidence sources: each linked Devices scan with its range and date, the netsec assessment with its date and state, the external run with its date and how many steps ended ok, skipped or failed, and each import with its tool, file name and date. An unanswered automatic control takes its priority from its computed status (not met: High, partly met: Medium, not assessed: Low), shown as "High (default)"; an answer's priority wins, and unanswered manual controls come last. It must fit one frame (1 MiB); the reply is `unavailable` otherwise. The protocol is in [docs/PROTOCOL.md](docs/PROTOCOL.md#nis2-readiness-still-protocol-1).

**Where answers are stored.** In `/usr/local/etc/netsec/nis2.json` (root, 0600, written atomically), per engagement. Answers are never written to the logs or the audit log. If the file is damaged, NIS2 requests are refused with a message saying so and the file is never overwritten; move it aside to start again. An answer for a control id the catalogue does not have is refused; stored answers for ids a later catalogue drops are kept and not shown. There is no engagement deletion yet, so answers stay with the engagement id.

**Configuration.** In `[nis2]` of `netsecd.toml`: `enabled` (default `true`) and `path` (default `/usr/local/etc/netsec/nis2.json`). `--no-assess`, replay mode, `[assess] enabled = false` and `[nis2] enabled = false` make NIS2 requests return `unavailable`.

**Removal.** `make uninstall` removes `nis2.json` with the configuration directory, `make verify-removed` checks it by name, and `make status` says whether answers exist.

### AI usage sample

The AI Usage page (sidebar, under Protect) answers one question a client asks: which devices on their network use which AI services, how often, and how much they send to them. It is a **sample**: the consultant connects the Mac to a mirror port on the client's switch, runs a capture for a set time and exports a report. It is **not complete monitoring**: it sees only what the mirror port carries during that time, and its counts are a lower bound. No payloads, URLs or prompts are read or stored, TLS inspection is not used, and netsec blocks nothing and raises no alerts from the sample.

**Before you start.** Only start a sample the client has agreed to in writing and has told its staff about. netsec records who authorised the engagement. It cannot check that consent was obtained or that staff were informed.

**Set up the mirror port.** On the client's managed switch, set up a mirror (SPAN) session that copies both directions of the traffic you want to sample to a spare port, and plug a wired adapter of the Mac into that port. The setting differs between switch makers, and netsec does not configure switches. Mirror the inside (LAN-facing) port of the uplink to the router or firewall, and only that port. Mirroring a whole VLAN shows most packets twice, once entering and once leaving the switch, which doubles the byte counts. A mirror of both sides of the router, or of the outside, can credit use to the router or firewall instead of the device, and if the outside copy always arrives before the device's own packet it does not correct itself. Behind NAT every device looks like one. Many switches carry no normal traffic on a mirror destination port, so use a separate adapter if the Mac needs a network connection at the same time.

**Run a sample.**
1. On the Assessment page, create or pick an engagement. Its scope must hold the client's private IPv4 ranges, and you turn on **AI usage sample** (the `traffic_sample` permission). The engagement must be active and inside its dates.
2. On the AI Usage page, choose the engagement and press **Start Sample…**. Pick the interface (wired ones come first; an adapter on a mirror port often has no address, which is normal) and the duration: 15 minutes, 1, 4, 8 or 24 hours. A sample never runs past the end of the engagement.
3. Watch the elapsed time, devices, matched connections and dropped packets, or press **Stop…**.

One sample runs at a time, and an engagement keeps at most 20; only **Delete Sample…** makes room, and a running sample has to be stopped first. The adapter is in promiscuous mode for the duration. A sample is refused if the MAC address of the chosen interface cannot be read, in replay mode, and when assessment is off.

**How a sample ends.** Progress is saved every 60 seconds, and the engagement is checked again at the same time.

| State | When |
|---|---|
| Completed | The chosen time is up, or the engagement's end is reached |
| Stopped | You press Stop, or the engagement no longer allows the sample: it was closed, the permission was removed, its dates or scope no longer cover it, or it could not be read for over a minute |
| Interrupted | The capture failed (for example the adapter or cable was removed), the Mac slept or its clock was changed, or the daemon stopped or restarted |

The counts up to that point are kept. After a crash or power loss they are the ones of the last save. A stopped or interrupted sample cannot be resumed. The capture ends by itself at the planned time, and if the part of the daemon that controls it stops.

**What is counted.** The sample captures only `udp port 53 or tcp port 53 or tcp port 443 or udp port 443`, untagged or with one 802.1Q VLAN tag (frames with two tags, QinQ, are not counted). Only devices with an IPv4 address inside the engagement scope are counted, and this Mac is not. Per device and service it keeps:

- **Connections** from the device to a public address on port 443, matched to a service by the server name in the TLS ClientHello, or by DNS answers seen during the sample (this covers QUIC and connections whose ClientHello was missed). A connection over UDP counts only once the server has answered.
- **Lookups**: DNS answers for A and AAAA records of an AI service. A lookup is counted for the device that received the answer, so an internal DNS server shows lookups it made for other devices. A device that only looked a name up still appears.
- **Uploaded and downloaded** bytes: whole IP packet sizes, protocol headers included. If the mirror delivers each packet twice (for example when a whole VLAN is mirrored), byte counts are doubled. High upload volume is a signal to look into, not proof of what was sent.
- **First and last seen.**

Reading the numbers:

- A connection named only from DNS is not counted if the address also answered for another name. It can be withdrawn after it was counted, when the address later proves shared, so **the numbers of a running sample can go down**.
- A connection that the client's firewall blocked after it was named can still be counted as one connection with a small upload.
- DNS over TCP is read only when a message fits in one packet. Encrypted DNS (DoH and DoT) is not read at all.
- A quiet matched connection is followed for 10 minutes; one that closed, or was never matched, for 60 seconds. Traffic after that counts as a new connection if it can be named again.
- IPv6 is counted only for a device whose adapter (MAC) address is already known from its IPv4 traffic. IPv6 connections from an unknown adapter are not counted for a device, including QUIC; those named by a ClientHello appear only in the total "AI connections over IPv6 that could not be tied to a device".
- The other run totals are: devices seen, connections seen (to public addresses on port 443) and matched, connections and lookups not counted because a limit was reached, connections not counted because the address is shared, and packets lost by the capture. They are the only record that other traffic existed; no names or addresses of non-AI traffic are stored or logged.

**How devices are identified.** A device is a MAC address seen with an in-scope IPv4 address; it stays one device if its address changes. It is shown by its name from the Devices inventory, if a scan has one, else by its latest address (the sample only reads the inventory). A MAC with more than 4 in-scope addresses at once is treated as a router: each address behind it is listed as its own device, without a name, IPv6 cannot be tied to them, and the page and report say that devices are identified by address only. In rare cases a device's use can be credited to a router or firewall that the mirror sees on both sides: after retransmissions, until the device's next normal connection if that comes within 60 seconds (otherwise those counts stay with the router); or, for a firewall or proxy that keeps the TTL and whose copy came first, until two matched packets or 60 seconds of silence. If DHCP hands an address to another device within 60 seconds of the earlier device's last packet, the earlier device's counts for that address can move to the new one.

**The service list.** It is data shipped with netsec ([`ai-services.json`](crates/aiusage/src/ai-services.json)), version 2026.1, **draft**: 21 services of OpenAI, Anthropic, Google, Microsoft, Mistral, DeepSeek, Perplexity, xAI, GitHub, Cursor and Hugging Face, each with its kind (chat, API, coding, other) and the vendor page its domains come from. It covers these services only, and AI features inside other products may not be told apart. Cursor is undercounted, because only one of its hosts is listed.

**Approvals.** Select a row and record the client's answer in the inspector: **Approved**, **Not approved** or **Not set** (the default). The answer belongs to the engagement, so it applies to all its samples. Not approved services come first in the report and in the by-service table.

**In the app.** The selected sample is shown by device or by service. Each device carries its "Device N" number from the report, so you can tell which device a numbered report means; the numbers are hidden while a sample runs, because the order can still change, and when not all rows are loaded. A report exported while a sample runs can number devices differently from a later one, so match numbers with a report made after the sample ended. **Limits** on the page lists the same limits as the report. The tables show at most 2,000 of its rows and then say "showing N of M"; the sample's totals and the exported report cover all of it, but the report has its own caps.

**The report.** **Export AI Usage Report…** asks whether to **Show device names** (off by default), shows the report and saves it as `BACKLOG-AI-Usage-<client>-<date>.html` or `.pdf`. It is in English and says that it is a sample, not complete monitoring, and that no content was recorded. It holds the authoriser, note and scope of the engagement, the period, state and interface of the sample, the catalogue version and draft status, the totals, a summary by service, a table per device (heaviest uploader first) and the limits. A sample that captured no connection from a device in scope says so, instead of reporting that no AI use was seen. With names off, devices appear as "Device 1", "Device 2" and so on. **The engagement's own fields (client name, scope, authoriser, note) are printed as entered**, so a scope of one address, or a note naming a machine, identifies a device. To fit in 1 MiB the report holds at most 200 device tables of 50 services each, and says how many it left out. The protocol is in [docs/PROTOCOL.md](docs/PROTOCOL.md#ai-usage-still-protocol-1).

**Limits.** 100,000 open connections; 4,096 devices; 200 services per device; 65,536 addresses remembered from DNS answers (the oldest are dropped first); 64 MiB of unfinished ClientHellos (beyond that, a ClientHello split over several packets is not read). What does not fit is counted in the "limit was reached" total where it is a connection or lookup. A ClientHello that was not read is not in that total.

**What is not seen.** Encrypted DNS, iCloud Private Relay, VPNs, Encrypted ClientHello and QUIC whose DNS lookup was not seen all hide names, so those connections are missed. Traffic that does not cross the mirrored ports is not seen.

**Effect on live monitoring.** This applies always, not only during a sample: the live monitor drops Ethernet frames that are neither to nor from this Mac's own adapter address, except broadcast and multicast. Promiscuous mode belongs to the interface, so without this the live monitor could take mirrored frames for this Mac's own traffic. As a result:

- Traffic of bridged virtual machines that have their own adapter address no longer shows in the live view.
- Other devices' broadcast and multicast on a mirror still reaches the live monitor.
- If this Mac's address changes (private Wi-Fi address) while other devices' frames arrive, up to about a second of its own traffic can be missed.
- On a very busy mirror the live capture's buffer can overflow and lose some of this Mac's own packets (counted as kernel drops).

**Check it on a real mirror port.** This is **not yet verified on hardware**: opening the adapter for a sample, the interface list, reading the adapter's address, and whether the default (pktap) capture receives mirrored frames at all. Before the first client use, on a switch you control:

1. Set up the mirror, connect the adapter and open **Start Sample…**. Check that the adapter is listed as wired.
2. Start a 15-minute sample on an engagement whose scope holds a test device's address. On that device, not on the Mac, open an AI service on the list, for example `chatgpt.com`.
3. Check that the device appears with that service, that this Mac does not, and that dropped packets stay at or near zero.
4. While the sample runs, look at Live Flows: the test device's connections must not be there, and this Mac's own traffic must still be.
5. Do steps 2 to 4 in both capture modes: set `mode = "pktap"`, then `mode = "bpf"`, under `[capture]` in `/usr/local/etc/netsec/netsecd.toml`, restarting the daemon each time (`sudo launchctl kickstart -k system/com.netsec.daemon`). Put it back to `"auto"` afterwards.
6. In each mode, follow the daemon log with `sudo make logs` while the sample runs and look for the line `foreign frames dropped` with the mirror adapter as `device`. It is written at the first dropped frame of an interface and then at most once a minute while the count (`foreign_dropped`) changes. If it appears, the live capture did receive other devices' frames and dropped them. If it never appears although the sample counts devices, the live capture did not receive them.
7. Pass or fail: during a sample on a loaded mirror, watch **Dropped** under Settings, Daemon. It is the sum of `dropped_kernel` and `dropped_ring` in the daemon's status and covers the live capture only; the sample has its own "Dropped packets" on the AI Usage page. It must not rise. If it does, the live monitor is losing this Mac's own packets.

**Where it is stored.** `/usr/local/etc/netsec/ai-usage.json` (root, 0600, written atomically) holds the samples, their counts, **device names and addresses**, and the approvals, per engagement. A damaged file is refused, with a message saying so, and never overwritten; move it aside to start again. Log lines carry ids, the interface, states and totals, never an address or name seen in traffic.

**Configuration.** In `[ai_usage]` of `netsecd.toml`: `enabled` (default `true`), `path` (default `/usr/local/etc/netsec/ai-usage.json`) and `max_duration_s` (the longest sample, default `86400`, allowed `900` to `86400`; a longer choice in the app is refused). `--no-assess`, replay mode, `[assess] enabled = false` and `[ai_usage] enabled = false` turn AI usage off.

**Removal.** `make uninstall` removes `ai-usage.json` with the configuration directory, `make verify-removed` checks it by name, and `make status` says whether samples or approvals exist.

## TLS inspection

The TLS Inspection page shows the HTTPS requests and responses of apps you select. It is off until you create a local CA, trust it yourself and select at least one app. It is watch-only: nothing is modified, blocked or injected.

**What it does.**
- A proxy listens on `127.0.0.1` and `::1`, port 39443 by default (`tlsi.port`). If that port is already in use, inspection stays off ("the local proxy could not start"); pick another `tlsi.port`. While it is on, a temporary system proxy entry points HTTP and HTTPS at it.
- Only HTTPS from processes of the allowed user (`socket.allowed_uid`) whose app is selected is decrypted. The app is the one macOS reports for the connection, or its responsible app (for example Safari for its WebKit networking helper). Exchanges, pinned hosts and failures are filed under the app you selected (Safari), not the helper.
- Deselecting an app or adding a host to the bypass list takes effect at once, also for connections that are already open: netsec closes them, and the app reconnects without inspection.
- Everything else passes through untouched, with the server's own certificate: other apps, other users, hosts on the bypass list, pinned hosts, connections that do not offer `http/1.1`, and connections whose SNI does not match the CONNECT host. Plain HTTP is forwarded and never inspected.
- The bypass list defaults to `*.apple.com`, `*.icloud.com`, `*.mzstatic.com` and `*.apple-cloudkit.com`. You can edit it in the app.

**The CA.** You create it on the page. Remove it there too. The daemon writes the key `tlsi-ca.key` (root, 0600) and the certificate `tlsi-ca.pem` in `/usr/local/etc/netsec`, with the subject `netsec local inspection CA (<computer name>)`. It is ECDSA P-256, valid 2 years, and can only sign leaf certificates (`pathlen:0`). Leaf certificates last at most 7 days and are cached in memory. netsec never changes trust settings. You trust the certificate yourself: add it to your login keychain and set it to Always Trust. The app checks that it is trusted.

**Trusting the CA.** After Create Certificate, use Export Certificate… to save it as a file, then trust it in Keychain Access (the page lists the steps). App selection stays locked until the app sees the CA as trusted; press Check Again after changing the trust setting.

**Turning it on.** Inspection starts when all of this is true:
- the CA exists;
- at least one app is selected;
- `socket.allowed_uid` is set (otherwise the status is "disabled");
- no other proxy, PAC file, auto-discovery or SOCKS proxy is in effect. If one is, the status says "existing proxy" and inspection stays off. It starts by itself within about 10 seconds after the other proxy is gone. If another proxy appears while inspection is on, inspection stops (within about 10 seconds) and leaves the other proxy in charge.

The proxy setting is temporary. It lives only in the memory of the daemon's configd session, so it disappears when the daemon stops, even after a crash. Apps then connect directly. The setting excludes `localhost`, `127.0.0.1`, `::1`, `*.local` and `169.254/16`.

**Upstream certificates.** netsec checks the server's certificate against the macOS system trust store, as root sees it. A chain that ends at netsec's own CA is rejected. There is no unverified fallback: if the server's certificate is invalid, the app's connection fails.

**What is kept.** Exchanges are kept in memory only: at most 5,000 and 64 MiB (`tlsi.max_exchanges`, `tlsi.max_bytes`), oldest dropped first. A body preview is at most 16 KiB per direction. gzip, deflate and brotli are decompressed for the preview. Brotli with a window over 4 MiB, and zstd, are shown compressed. They are cleared when inspection stops or the daemon restarts. Nothing is written to disk or to the logs. The headers `Authorization`, `Proxy-Authorization`, `Cookie` and `Set-Cookie` are masked until you press Reveal. Exporting a HAR file is your own action.

**Pinned and failing hosts.** An app that rejects netsec's certificate (pinning) is detected and passed through for the rest of the session. A host that cannot do HTTP/1.1 through the proxy (h2 only), or that keeps failing, also falls back to pass-through. These hosts are listed on the page.

**Configuration.** In `[tlsi]` of `netsecd.toml`: `enabled` (default `true`), `port` (default 39443), `max_exchanges`, `max_bytes`, `max_conns`, `max_tunnels`, `bypass_default`, `proxy_target`, `ca_dir` and `state_path`. `max_conns` (default 512) limits decrypted connections; past it, new connections of selected apps pass through untouched instead of being refused. `max_tunnels` (default 1024) limits the connections passed through untouched (and those not yet decided); past it, new connections are refused. Each proxied connection uses two open files: at start the daemon lowers `max_tunnels`, then `max_conns`, to fit its open-file limit (8192) next to the resolver, device scans and assessments, and logs a warning with the configured and lowered values. Decrypted connections close after 120 seconds without traffic; connections passed through have no idle limit (TCP keepalive is on for both sides). `proxy_target` is `"primary"` (default: the primary service's own key, only when it has no proxy value) or `"own"` (`State:/Network/Service/netsec/Proxies`). macOS may publish the `"own"` entry without applying it; then the page says On but nothing is read. Check with `scutil --proxy` that the proxy and its port show up while inspection is on. `--no-tlsi` and replay mode turn the actor off. The selected apps and the bypass list are saved in `tlsi.json`.

**Check it after install (by hand).** Select Safari, trust the CA, then open an https site in Safari. Open Live Flows and confirm the connection shows Safari, not `com.apple.WebKit.Networking`. Use Safari or `nscurl https://example.com` for tests, not `curl`.

**Limits.**
- Apps that ignore the system proxy are not inspected. `curl` is one of them.
- QUIC and HTTP/3 are not inspected.
- Only HTTP/1.1 is parsed. Bodies with a `Transfer-Encoding` other than chunked are not decoded.
- Plain-HTTP forwarding handles one request per connection and does not strip the headers named in `Connection:`.
- Live Flows shows the app that the capture reports for the client side. If macOS reports only a helper process, the helper is shown.
- Roots that exist only in a user's login keychain (for example a corporate root) are not in the system trust store that root sees. Those sites fail and show as certificate errors. Add them to the bypass list.
- The bypass list takes hostnames and `*.suffix` only. IPv6 literals (a CONNECT to `[2001:db8::1]:443`) cannot be bypassed; IPv4 literals can be added as written.
- netsec finds the app behind each new proxy connection from the socket table. Under a burst of new connections this lookup can queue, which only delays the decision for new connections; open ones are not affected.
- When an app closes a connection and opens another from the same local port within about 30 seconds, Live Flows may briefly show the earlier connection's app for it.

## Threat intelligence

The Threat Intel page compares this Mac's own connections with three public abuse.ch lists of malicious addresses and hosts. A match is shown on the Alerts page. It is watch-only: nothing is blocked. The lists are downloaded only when you press Update on the page, never in the background.

**What it checks.** For each connection, the remote address and port, the TLS server name and the DNS name netsec has for the remote. It also checks the names in DNS queries and answers that netsec sees. Matching is exact: a listed `evil.example` does not match `www.evil.example`, and a URL on a list counts only by its host. One alert is raised per listed entry and app, and repeats raise its count. The alert names the entry, the list, the threat and when the list was last updated.

**The lists.**

| List | What it holds | Key | Licence |
|---|---|---|---|
| Feodo Tracker | addresses of botnet command-and-control servers | none | CC0, commercial use allowed |
| ThreatFox | addresses (with port), domains and URLs reported as indicators of compromise | abuse.ch Auth-Key | see below |
| URLhaus | URLs that served malware; netsec uses their host | abuse.ch Auth-Key | see below |

Feodo Tracker currently holds a handful of entries (5 when this was written). abuse.ch says commercial use of URLhaus and ThreatFox "may require a paid subscription, which will be managed by Spamhaus". Check the abuse.ch terms before using these two lists commercially. abuse.ch asks that a list is not fetched more often than every 5 minutes, so the daemon refuses an update sooner than that after a successful one.

**Severity.** A match on Feodo Tracker or on a ThreatFox `botnet_cc` entry is High; every other match is Medium. Many hosts on URLhaus are compromised legitimate sites, and the alert says so.

**A match is not proof of infection.** It means this Mac talked to, or looked up, something on a public list. The list can be out of date, a shared address can serve other sites, and a URLhaus host may have been cleaned since.

**Nothing is uploaded.** Each list is downloaded whole over HTTPS and matched on this Mac. No address, name or other part of your traffic is sent to abuse.ch or anyone else. netsec only sees this Mac's traffic, not that of other devices on the network.

**The Auth-Key.** URLhaus and ThreatFox need your own abuse.ch Auth-Key; without one they are shown as "Needs an abuse.ch Auth-Key" and Feodo Tracker is still updated. Enter the key on the page, which is the recommended way: it is kept in memory, sent once with the update and never stored. Or set `abuse_ch_key` in `[intel]` of `netsecd.toml`; the file is the only thing that protects a key kept there, so keep it root-only (mode 0600, as `install` makes it). The key travels inside the download address, so the daemon never logs an address, never puts one in an error, and never shows the key in a status or an alert. Download errors are kept as categories that carry no text (an HTTP status, a timeout, a failed connection and the like); tests check these categories and their messages with a stand-in fetcher, and check the redirect rule, without downloading anything. The download follows a redirect only over HTTPS, only to the host it started on and at most 5 times, and it sends no `Referer` header, so the address with the key is not passed to another host.

**Stored lists.** The lists are kept in `/usr/local/etc/netsec/intel.json` (root, 0600), written atomically. A list that fails to update keeps its previous entries and shows the reason. A list that comes back empty counts as a failed update, so its previous entries stay in use. If the file is damaged, matching stops until the next update that brings data, and the file is not overwritten before then.

**Memory.** The daemon holds the lists in memory twice: once in their stored form and once as the lookup table used for matching. At most 2,000,000 entries are kept over all lists together (a list that would go over fails to update), an entry is at most 253 characters with a threat text of at most 64, and a download may be at most 64 MB, or 512 MB once unpacked.

**Configuration.** In `[intel]` of `netsecd.toml`: `enabled` (default `true`; `false` turns matching and updates off), `path`, `feodo_url`, `urlhaus_url`, `threatfox_url` (each `https://`; `{key}` in the URLhaus and ThreatFox addresses is replaced by the Auth-Key) and `abuse_ch_key`. In replay mode updates are refused, but lists stored earlier are still matched.

**Not verified.** The URLhaus and ThreatFox parsers were written from the column layouts abuse.ch publishes and have been tested only with sample files made from those layouts. They have not been verified against a live keyed download. If abuse.ch changes a layout, that list fails to update with "the file did not have the expected columns" and keeps its previous entries.

## Requirements

- macOS 26 or later, Xcode 26 or later (for Swift 6.2 and the macOS 26 SDK).
- Rust stable, installed with rustup.
- For the universal (arm64 + Intel) build, the Intel target: `rustup target add x86_64-apple-darwin`. `make build-native` skips it.

## Build and test

```bash
make test            # Rust workspace + Swift tests
make build-native    # this Mac's architecture: build/netsecd and build/Netsec.app, signed ad hoc
make build           # universal binaries (needs the x86_64 Rust target)
make lint            # rustfmt + clippy -D warnings
```

### Try it without installing anything

```bash
make demo
```

This generates `build/demo.pcap`, which holds synthetic traffic from a few named apps plus a port scan and an ARP sweep from a neighbour. It then runs the daemon in replay mode on `build/netsecd-demo.sock` without root, and opens the app connected to it. Rules you create in the demo are saved to `build/demo-rules.json`. Replay mode never blocks anything: block rules raise alerts marked "Not enforced". You can replay any pcap the same way:

```bash
target/debug/netsecd --config packaging/netsecd.toml.example --no-file-log --foreground \
  --socket /tmp/netsecd-dev.sock --replay capture.pcap --replay-loop
open -n --env NETSEC_SOCKET=/tmp/netsecd-dev.sock build/Netsec.app
```

### Check pktap on your Mac

```bash
make spike           # asks for sudo; prints 40 packets with interface, direction, pid/process
```

### Parser tests on real captures

```bash
make fixtures        # asks for sudo; records HTTPS to example.com / wikipedia.org and a few DNS lookups
make test-fixtures   # runs the parser tests against them
```

The script captures only that test traffic (tcpdump filters on the resolved addresses and port 53). It also replaces your Mac's IP and MAC addresses with documentation addresses (`192.0.2.10`, `2001:db8::10`, `02:00:00:00:00:10`) before writing `crates/core/tests/fixtures/*.pcap`. Without the files, those two tests are skipped; `make test-fixtures` makes them fail instead.

## Install

```bash
make build-native          # or: make build
sudo make install
make status
```

`install` does the following, and nothing else:

| Change | Path |
|---|---|
| Daemon binary (root:wheel 0755) | `/usr/local/libexec/netsecd` |
| Configuration (kept on reinstall; `allowed_uid` is set to your uid) | `/usr/local/etc/netsec/netsecd.toml` |
| LaunchDaemon (starts at boot, restarts on crash) | `/Library/LaunchDaemons/com.netsec.daemon.plist` |
| Logs (JSON lines, rotated daily, 7 days kept) | `/var/log/netsec/` |
| App | `/Applications/Netsec.app` |
| Created by the running daemon: IPC socket (owned by you, mode 0600) | `/var/run/netsecd.sock` |
| Created by the daemon when you add a rule: rules file (root, 0600) | `/usr/local/etc/netsec/rules.json` |
| Created by the daemon after your first device scan: device inventory (root, 0600) | `/usr/local/etc/netsec/inventory.json` |
| Created by the daemon when you turn the DNS resolver on or off: the saved choice (root, 0600) | `/usr/local/etc/netsec/resolver.json` |
| Created by the daemon when you create the TLS inspection CA: key (root, 0600) and certificate | `/usr/local/etc/netsec/tlsi-ca.key`, `/usr/local/etc/netsec/tlsi-ca.pem` |
| Created by the daemon when you select apps for TLS inspection: selected apps and bypass list (root, 0600) | `/usr/local/etc/netsec/tlsi.json` |
| Created by the daemon when you use Assessment: engagements (root, 0600) | `/usr/local/etc/netsec/engagements.json` |
| Created by the daemon when you run an assessment: findings per engagement (root, 0600) | `/usr/local/etc/netsec/assessments.json` |
| Created by the daemon when you import Nmap or Nessus results: the imported hosts and import records per engagement (root, 0600). The imported findings are in `assessments.json` | `/usr/local/etc/netsec/imports.json` |
| Created by the daemon when you run external checks: the last external result per engagement (root, 0600) | `/usr/local/etc/netsec/external.json` |
| Created by the daemon when you save a NIS2 answer: the answers per engagement (root, 0600) | `/usr/local/etc/netsec/nis2.json` |
| Created by the daemon when you start an AI usage sample or record an approval: samples (device names and addresses included) and approved services per engagement (root, 0600) | `/usr/local/etc/netsec/ai-usage.json` |
| Created by the daemon when you update the threat-intel lists: the lists (root, 0600) | `/usr/local/etc/netsec/intel.json` |
| Created by the daemon when you update the CVE database: the CVE store (root, 0600), with SQLite's `cve.db-wal` and `cve.db-shm` beside it while it is open | `/usr/local/etc/netsec/cve.db` |
| Created by `install`: directory for the resolver marker and the assessment audit log (root:wheel, 0755). The daemon writes `resolver.marker` there while the resolver is on, and `assess-audit.log` (root, 0600) when an active check runs | `/usr/local/var/netsec/` |
| Created by the daemon while block rules are installed: pf rules | anchor `com.apple/netsec` |
| Created by the daemon while block rules are installed: pf enable token (root, 0600) | `/var/run/netsecd.pftoken` |

macOS may show a **"Background Items Added"** notice for `netsecd`. Allow it in **System Settings › General › Login Items & Extensions**. Because the daemon is signed ad hoc, the notice can come back after each reinstall.

### What blocking changes in pf

- The daemon touches pf only while at least one block rule has something to block. Until then pf is left exactly as it was.
- Rules go into the anchor `com.apple/netsec` only. The stock `/etc/pf.conf` already evaluates `anchor "com.apple/*"`, so neither `/etc/pf.conf` nor the main ruleset is edited.
- pf is switched on with a reference token, which is what `pfctl -E` does, and the token is written to `/var/run/netsecd.pftoken`. When the last block goes away, or the daemon stops, the anchor is flushed and the token released. If nothing else holds a reference, pf turns off again.
- If the daemon crashes, it releases the old token at its next start. `make uninstall` releases it as well.
- Blocked connections fail at once: TCP gets a reset and other traffic an ICMP unreachable.

Check what is loaded:

```bash
sudo pfctl -a com.apple/netsec -s rules     # netsec's rules (empty when nothing is blocked)
sudo pfctl -s References                    # pf enable references, including netsec's token
```

To switch blocking off without uninstalling, set `backend = "none"` under `[enforce]` in `/usr/local/etc/netsec/netsecd.toml` and restart the daemon (`sudo launchctl kickstart -k system/com.netsec.daemon`). Block rules then only raise alerts.

The daemon never changes your saved DNS or network settings, and does not touch the keychain. Only when you turn the DNS resolver on does it add one temporary entry to the live network state (see [DNS](#dns)).

Logs:

```bash
sudo make logs
```

## Uninstall and full removal

```bash
sudo make uninstall
make verify-removed
```

`uninstall` does the following:
1. Stops the daemon (`launchctl bootout system/com.netsec.daemon`). A daemon that stops normally removes its pf rules and releases its pf token itself.
2. Flushes the pf anchor `com.apple/netsec`.
3. Releases a leftover pf token from `/var/run/netsecd.pftoken`, if one exists (`pfctl -X <token>`, only when the file holds a plain number).
4. Deletes every path in the install table above, including the configuration, your rules, the device inventory, the resolver choice, the engagements, findings, imported results, external results, NIS2 answers, AI usage samples and approvals, CVE database and threat-intel lists, `/usr/local/var/netsec` (with the audit log) and the logs. The DNS override itself needs no cleanup: it exists only in the memory of the running daemon's configd session.

`verify-removed` checks each one (including `cve.db`, `intel.json`, `external.json`, `imports.json`, `nis2.json`, `ai-usage.json` and `assess-audit.log` by name), checks that netsec's own DNS entry `State:/Network/Service/netsec/DNS` is gone (a failed `scutil` read counts as a failure, not as clean), and prints `netsec is fully removed.` when nothing is left.

To check by hand:

```bash
launchctl print system/com.netsec.daemon        # "Could not find service"
pgrep -x netsecd                                 # no output
ls /usr/local/libexec/netsecd /usr/local/etc/netsec /var/log/netsec \
   /Library/LaunchDaemons/com.netsec.daemon.plist /var/run/netsecd.sock \
   /var/run/netsecd.pftoken /Applications/Netsec.app   # "No such file or directory" for each
ls /usr/local/var/netsec                         # "No such file or directory"
ls /usr/local/etc/netsec/cve.db /usr/local/etc/netsec/intel.json \
   /usr/local/etc/netsec/external.json /usr/local/etc/netsec/imports.json \
   /usr/local/etc/netsec/nis2.json /usr/local/etc/netsec/ai-usage.json \
   /usr/local/var/netsec/assess-audit.log         # "No such file or directory" for each
echo "show State:/Network/Service/netsec/DNS" | scutil   # "No such key"
sudo pfctl -a com.apple/netsec -s rules          # no output
sudo pfctl -s References                         # no token owned by netsecd
```

If pf was off before you installed netsec, `sudo pfctl -s info` shows `Status: Disabled` again once the token is released.

TLS inspection (Phase 5) adds two things that `make uninstall` cannot remove for you. First, a CA that you trust yourself in your login keychain. Second, while inspection is on, a temporary proxy entry in the daemon's memory.

Do these in order, before `sudo make uninstall`:
1. In the app, turn inspection off and remove the CA. Or delete the files by hand:
   ```bash
   sudo rm -f /usr/local/etc/netsec/tlsi-ca.key /usr/local/etc/netsec/tlsi-ca.pem /usr/local/etc/netsec/tlsi.json
   ls /usr/local/etc/netsec/tlsi-* 2>/dev/null     # no output
   ```
2. Remove the certificate from your login keychain. It is your own keychain, so no sudo:
   ```bash
   security delete-certificate -c "netsec local inspection CA"
   security find-certificate -c "netsec local inspection CA"   # "could not be found"
   ```
   If you created the CA more than once, run the first command again until the second one finds nothing.
3. Check that no netsec proxy is set: `scutil --proxy` shows no `127.0.0.1` or `::1` entry with port 39443 (or your `tlsi.port`). The entry is removed when the daemon stops.

`make uninstall` deletes the files in step 1 with the rest of `/usr/local/etc/netsec`, and `make verify-removed` checks them and the proxy entry. It does not touch your keychain: step 2 is yours to do.

One trace stays outside this list. macOS keeps a record of past background items, which you can see under Login Items & Extensions. It disappears on its own once the plist is gone. Do not reset it with `sfltool resetbtm`: that resets the records of every app.

## Security notes

- The DNS resolver binds `127.0.0.1` only, so other machines on the network cannot use it. It sends queries only to the DNS servers the network gave this Mac (or the ones you set by hand in System Settings), and never to a server it picked itself.
- Only root and the configured user can connect. The socket is mode 0600 and owned by that user, and every connection's peer uid is checked again (`getpeereid`).
- Frames are limited to 1 MiB. The handshake must finish within 2 s. Requests are rate limited, unknown fields are rejected, every value is range-checked, and a client that sends too many invalid requests is disconnected.
- The daemon never runs a shell or an external program. Nothing taken from packet data reaches a process, a path or a log format string. Hostnames from packets are checked against a strict character set.
- Rules are validated twice, by the protocol layer and again when they are compiled: names, domains, addresses, ports and JA4 strings must have the right shape. Block rules for loopback, unspecified addresses or networks wider than /8 (IPv4) or /16 (IPv6) are refused. Addresses learned from DNS answers get the same check.
- The rules file is written atomically with mode 0600. If the file cannot be parsed, it is moved aside instead of being overwritten.
- `unsafe` is denied across the workspace with four exceptions:
  - `procmap` needs FFI to libproc unions and Security.framework.
  - `enforce-pf` needs two pf ioctls the `pfctl` crate does not wrap. Their request codes were read from this macOS's `/sbin/pfctl`.
  - `scan` needs sysctl and interface FFI in `route.rs`.
  - `dns` needs FFI to SystemConfiguration.framework (`crates/dns/src/sysdns/ffi.rs`) for the configd session.

  Each `unsafe` block has a comment explaining why it is safe.
- Parsers are fuzzed with proptest on random input (no panics), and pcap parsing tolerates truncated packets.

## Known limitations

- **QUIC / HTTP/3**: the SNI sits inside the encrypted Initial packet, so QUIC flows are named from DNS only (for now).
- **Encrypted DNS** (DoH/DoT, iCloud Private Relay): passive capture cannot see those names, and the local resolver is bypassed by apps that use them.
- **ECH**: the visible SNI is the public outer name.
- **VPNs / Private Relay**: traffic appears on `utun*` with the relay or VPN endpoint as the remote address.
- **Scans between other hosts** on a switched network or Wi-Fi are not visible from this Mac. The scan detector covers scans aimed at this Mac, ARP sweeps and ping sweeps. It does not see other hosts' port scans on a mirror port either, because the live capture drops their frames; their broadcasts, such as ARP sweeps, still reach it.
- **Scan thresholds** are a trade-off. A busy router that ARPs for many hosts can look like an ARP sweep: add it to `scan.allow`.
- **Blocking is by address.** Sites on shared CDNs share addresses with other sites, so a domain block can also block other sites on the same addresses. Learned addresses are kept until the rule is turned off, changed or deleted, up to 1024 per rule, and they are learned again after a restart.
- **The first connection of a rule without a domain** (app or fingerprint rules) gets through: the rule matches it, then blocks the address for later connections.
- **Devices: IPv6 is not discovered.** Discovery is ARP, so only IPv4 devices are found.
- **Devices: other routers' networks.** Devices behind another router or in another subnet do not answer ARP and are not found. Only networks this Mac is attached to can be scanned.
- **Devices: scans leave traces.** A TCP connect scan shows up in the logs of the devices and firewalls it touches, and a device that detects scans may report this Mac. Scan only networks you are allowed to scan.
- **Devices: guesses.** The OS guess and the service version come from what the device says about itself and can be wrong. A device that does not answer ARP (for example one that sleeps) is shown offline until a scan finds it again.
- **Fingerprints: only what is broadcast or sent to this Mac.** DHCP and SSDP are heard when a device joins, renews or announces itself. LLDP and CDP are heard only on wired Ethernet, from the switch this Mac is plugged into; whether `pktap` delivers those frames has not been tested (`make spike` on wired Ethernet prints an "Lldp announcement" or "Cdp announcement" line when it does), and per-interface BPF capture (`capture.mode = "bpf"`) does.
- **Fingerprints: guesses.** The TCP and DHCP rules are few. A signature says which TCP stack answered, which can be a firewall or proxy in front of the device, and a device can lie in DHCP and SSDP. IPv6 packets are not fingerprinted.
- **Assessment: matches are leads, not proof.** A CVE match comes from the version a service reports, so a backported fix or an unclear version can give a false positive or a miss. Only a verification that confirms it raises the confidence.
- **Assessment: no credential login and no exploits.** Default-credential findings are exposure only. Whether a default login works is not tested.
- **Assessment: Nuclei templates are a subset.** About half of the upstream templates in the three folders are left out, most of them because they follow redirects. A device that redirects `/` to a login page is therefore missed by many panel templates. A template match is a lead to check by hand, not proof. A request that gets no reply counts as "no match", so a finding can be marked resolved by a run in which the device did not answer; it comes back on the next run that reaches it.
- **Assessment: the CVE database is manual.** It is only as fresh as your last update, and an empty one blocks runs.
- **Assessment: reports are one frame.** A very large report may need findings acknowledged or resolved, or the scope narrowed. A device inventory older than 24 hours still runs, with a warning.
- **External posture: email records, certificate logs and Shodan only.** No DNSSEC, CAA, MTA-STS, TLS-RPT or BIMI checks. DKIM selectors cannot be listed, so "no key found" covers only the selectors tried. The domain entered is taken as the organisational domain. Public addresses are IPv4 only. There are no scheduled runs, and external findings cannot be acknowledged. See [External posture](#external-posture).
- **Imported results: a narrower file resolves what the earlier file reported.** A file replaces what its tool said about each host in it, so a rescan with fewer ports or plugins resolves the findings it no longer contains for those hosts. See [Imported results](#imported-results).
- **Imported results: no network identity.** A file does not say which network it was taken on, so two sites with the same private range cannot be told apart. You choose the engagement.
- **Imported results: the report is still one frame.** The findings list is paged, the report is not. A large import can push the report over 1 MiB; the message then suggests importing again with a higher minimum severity.
- **Imported results: TCP and UDP share a key.** The same check on TCP and UDP of one port number is one finding.
- **Imported results: a narrower scope does not prune them.** Results imported for an address later removed from the engagement's scope stay until the import is removed. Match Again skips such hosts.
- **Threat intel: exact hosts, public lists, this Mac only.** A subdomain of a listed host does not match, a match is not proof of infection, and the URLhaus and ThreatFox parsers have not been verified against a live keyed download. See [Threat intelligence](#threat-intelligence).
- **TLS inspection: your Mac only, selected apps only.** It does not see apps that ignore the system proxy, QUIC or HTTP/3, or HTTP/2-only hosts. See [TLS inspection](#tls-inspection).
- **Packets pf drops never reach capture**, so blocked connection attempts do not show up as flows.
- **NIS2 readiness: a draft catalogue, not a certification.** The catalogue (version 2026.1) awaits legal review. The report is in English only. The automatic controls read only the results netsec has stored, so an engagement without a device assessment (which links its network), a finished assessment or an external run shows them as not assessed. There is no Article 23 incident-reporting aid yet. See [NIS2 readiness](#nis2-readiness).
- **AI usage: a sample, not complete monitoring.** It counts only what the mirror port carries, misses hidden names, uses a draft service list, and has not yet been verified on real mirror-port hardware. The live view also no longer shows traffic of bridged virtual machines with their own adapter address. See [AI usage sample](#ai-usage-sample).
