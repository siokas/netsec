# netsec

A network security monitor for your own Mac. A Rust daemon running as root captures and analyses traffic. A SwiftUI app (macOS 26+, Liquid Glass) shows it. The app never touches traffic itself; it only talks to the daemon over a Unix socket.

It needs no paid Apple Developer account: no Network Extension, no Endpoint Security, no special entitlements. Everything is signed ad hoc (`codesign -s -`).

**Status: Phase 2.**
- Phase 1: live flows with process attribution, TLS SNI/ALPN, DNS-based names, and per-app traffic.
- Phase 2: alerts, network scan detection, JA4 TLS fingerprints, rules that alert on or block traffic, and blocking through a pf anchor.

The local DNS resolver is Phase 3; the optional TLS proxy is Phase 4. See [docs/PROPOSAL.md](docs/PROPOSAL.md).

## How it works

```
 pktap,all (libpcap, root) ──► capture thread ──► preallocated packet pool (lock-free rings, drops are counted)
                                                        │
                                                        ▼
          analysis thread: parse L2–L4 → flow table → analyzers (TLS hello + JA4, DNS, scan detection)
                                                        │ deltas every 250 ms
                                                        ▼
       attribution thread (libproc + Security.framework) ◄──► hub (tokio): rules, alerts ──► Unix socket ──► Netsec.app
                                                        │ block set
                                                        ▼
                                  enforce thread ──► pf anchor com.apple/netsec
```

- **Capture.** On macOS, Apple's `pktap` pseudo-interface sees every interface, including `lo0`, `utun*` and interfaces that appear later, and tags each packet with the process that owns the socket. If pktap cannot be opened, the daemon falls back to one BPF capture per active interface and finds processes with libproc.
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
| `crates/enforce-pf` | `VerdictSink` over the pf anchor `com.apple/netsec`, with the reference-counted pf enable |
| `crates/daemon` | `netsecd`: config, logging, threads, hub, rules, alerts, enforcement thread, IPC server |
| `app/` | SwiftUI app (SwiftPM). `NetsecKit` holds the protocol and client code; `NetsecApp` holds the UI |
| `packaging/` | LaunchDaemon plist template, example config |
| `scripts/` | app bundling, fixture capture |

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

The daemon does **not** touch DNS settings, the keychain or any other network configuration.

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
4. Deletes every path in the install table above, including the configuration, your rules and the logs.

`verify-removed` checks each one and prints `netsec is fully removed.` when nothing is left.

To check by hand:

```bash
launchctl print system/com.netsec.daemon        # "Could not find service"
pgrep -x netsecd                                 # no output
ls /usr/local/libexec/netsecd /usr/local/etc/netsec /var/log/netsec \
   /Library/LaunchDaemons/com.netsec.daemon.plist /var/run/netsecd.sock \
   /var/run/netsecd.pftoken /Applications/Netsec.app   # "No such file or directory" for each
sudo pfctl -a com.apple/netsec -s rules          # no output
sudo pfctl -s References                         # no token owned by netsecd
```

If pf was off before you installed netsec, `sudo pfctl -s info` shows `Status: Disabled` again once the token is released.

Later phases make more system changes. Each phase adds them to `make uninstall` and to this checklist:

- Phase 3: DNS servers changed with `networksetup`. The previous values are saved and restored on uninstall.
- Phase 4: a local CA that you install yourself. The removal steps for it will be listed here.

One trace stays outside this list. macOS keeps a record of past background items, which you can see under Login Items & Extensions. It disappears on its own once the plist is gone. Do not reset it with `sfltool resetbtm`: that resets the records of every app.

## Security notes

- Only root and the configured user can connect. The socket is mode 0600 and owned by that user, and every connection's peer uid is checked again (`getpeereid`).
- Frames are limited to 1 MiB. The handshake must finish within 2 s. Requests are rate limited, unknown fields are rejected, every value is range-checked, and a client that sends too many invalid requests is disconnected.
- The daemon never runs a shell or an external program. Nothing taken from packet data reaches a process, a path or a log format string. Hostnames from packets are checked against a strict character set.
- Rules are validated twice, by the protocol layer and again when they are compiled: names, domains, addresses, ports and JA4 strings must have the right shape. Block rules for loopback, unspecified addresses or networks wider than /8 (IPv4) or /16 (IPv6) are refused. Addresses learned from DNS answers get the same check.
- The rules file is written atomically with mode 0600. If the file cannot be parsed, it is moved aside instead of being overwritten.
- `unsafe` is denied across the workspace with two exceptions:
  - `procmap` needs FFI to libproc unions and Security.framework.
  - `enforce-pf` needs two pf ioctls the `pfctl` crate does not wrap. Their request codes were read from this macOS's `/sbin/pfctl`.

  Each `unsafe` block has a comment explaining why it is safe.
- Parsers are fuzzed with proptest on random input (no panics), and pcap parsing tolerates truncated packets.

## Known limitations

- **QUIC / HTTP/3**: the SNI sits inside the encrypted Initial packet, so QUIC flows are named from DNS only (for now).
- **Encrypted DNS** (DoH/DoT, iCloud Private Relay): passive capture cannot see those names.
- **ECH**: the visible SNI is the public outer name.
- **VPNs / Private Relay**: traffic appears on `utun*` with the relay or VPN endpoint as the remote address.
- **Scans between other hosts** on a switched network or Wi-Fi are not visible from this Mac. The scan detector covers scans aimed at this Mac, ARP sweeps and ping sweeps. It would also see scans between other hosts on a mirror port.
- **Scan thresholds** are a trade-off. A busy router that ARPs for many hosts can look like an ARP sweep: add it to `scan.allow`.
- **Blocking is by address.** Sites on shared CDNs share addresses with other sites, so a domain block can also block other sites on the same addresses. Learned addresses are kept until the rule is turned off, changed or deleted, up to 1024 per rule, and they are learned again after a restart.
- **The first connection of a rule without a domain** (app or fingerprint rules) gets through: the rule matches it, then blocks the address for later connections.
- **Packets pf drops never reach capture**, so blocked connection attempts do not show up as flows.
