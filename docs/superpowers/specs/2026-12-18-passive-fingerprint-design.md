# Passive fingerprinting: design

Date: 2026-12-18. Status: approved in conversation ("enrich only, run with it").

## Intent

Devices knows only what a scan reads from a device. It shows no maker, and the OS guess exists
only when a banner, a NetBIOS name, an mDNS model or an HTTP `Server` header gives one. The
capture already hears more than that. This tool identifies devices from traffic netsec already
receives, without sending anything, so the inventory used for client assessments is fuller.

## Goals

- Maker of every device with a MAC address, from the IEEE registry (MA-L, MA-M, MA-S).
- OS evidence from TCP SYN and SYN+ACK packets, in p0f's signature notation.
- OS, host name and vendor class from DHCP requests.
- Switch name, port, platform and software from LLDP and CDP.
- Device software from SSDP/UPnP announcements and searches.
- Every piece of evidence is shown with its source, the raw value and the time it was heard.

## Non-goals

- No packet is sent. No M-SEARCH, no fetch of a UPnP description URL, no DHCP probe.
- A device that was only heard does not appear in Devices. The README's promise that nothing
  is discovered in the background stays true: the inventory only grows when the user scans.
- No alerts, no risks and no Assessment changes from fingerprints.
- IPv6 TCP fingerprints (there is no neighbour table to tie an IPv6 address to a MAC).
- The p0f signature database is not bundled (LGPL, and last updated around 2014).

## Anti-goals

- A confident label on weak evidence. A guess is always shown next to the raw value it came
  from, and broad matches say "probably".
- Attributing a remote server's TCP stack to the router that forwarded its packets.
- Data fetched at build or run time.

## Approaches considered

1. **Bundle p0f's `p0f.fp` and parse it.** Largest ready-made set, but LGPL inside an MIT
   repository and too old to know Windows 10/11, current macOS, iOS or Android. Rejected.
2. **Own small signature tables in p0f notation, plus generic rules (chosen).** A curated
   `tcp.fp` and DHCP rules that we can keep current, MIT like the rest, and honest about what
   they cover: an unmatched signature is still shown raw.
3. **Query an online service (Fingerbank).** Best coverage, but it sends client network data
   to a third party and needs an account. Rejected.

For where passive evidence goes: enrich devices a scan already found (chosen by the user), not
a separate "heard" list.

## Design

### New crate `netsec-fingerprint` (OS-independent, no I/O)

- `oui`: the IEEE table. `crates/fingerprint/data/oui.tsv` is embedded at build time; one line
  is `<hex prefix>/<bits>\t<organisation>` with 24, 28 or 36 bits. Lookup takes the longest
  matching prefix. A locally administered address (bit 1 of the first byte) is reported as a
  private address and never looked up. `scripts/update-oui.sh` downloads the three IEEE CSV
  files over HTTPS and converts them with the crate's `oui-import` binary; it is run by hand,
  like `scripts/update-recog.sh`. An empty table is valid: no maker is shown.
- `tcp`: builds the signature `ver:ittl:olen:mss:wsize,scale:olayout:quirks:pclass` from an
  IPv4 packet carrying SYN or SYN+ACK, and matches it against `data/tcp.fp`. That file has a
  `[syn]` and a `[synack]` section of `label = ...` / `sig = ...` entries, first match wins,
  `*` matches any value in a field. A label starting with `g:` is a broad match and is shown
  as "probably ...".
- `dhcp`: reads a client BOOTP/DHCP message: client hardware address, message type, option 55
  (parameter request list), option 60 (vendor class) and option 12 (host name). Relayed
  messages (`giaddr` set) are ignored. Rules give an OS from the vendor class prefix or the
  shape of the option 55 list.
- `lldp`, `cdp`: TLV readers for system name, description, port, capabilities, platform and
  software version.
- `ssdp`: reads `SERVER` from NOTIFY and responses and `USER-AGENT` from M-SEARCH. When the
  value has the UPnP form `OS/version UPnP/x.y product/version`, the first token is the guess.
- `Observation`: `mac`, `slot` (tcp-syn, tcp-synack, dhcp, lldp, cdp, ssdp-server,
  ssdp-agent), `text`, optional `guess`, optional `name`, `broad`.
- `Store`: newest observation per MAC and slot, in memory, at most 4096 MAC addresses (the one
  heard longest ago is dropped). All text is reduced to printable ASCII and capped at 256
  bytes when the observation is built.

### Core

- `parse_packet` keeps LLDP (EtherType `0x88cc`) and CDP (SNAP `00:00:0c` / `0x2000`) frames
  as `Net::Discovery` instead of failing with "not IP". `ParsedPacket` gains `net_bytes`, the
  frame from the network header on, so an analyzer can read IP and TCP header details.
- `Interests::L2_DISCOVERY`, `Ctx::observations`, `Delta::observations` (at most 4096 pending).
- `FingerprintAnalyzer` (`fingerprint.passive`). Rules that keep it honest:
  - It learns IPv4-to-MAC bindings from ARP. A TCP or SSDP observation is recorded only when
    the frame's source MAC is the one ARP gave for the source address, so traffic forwarded by
    the router is never attributed to the router.
  - Packets this Mac sent are skipped.
  - DHCP uses the client hardware address in the message, and only when it equals the frame's
    source MAC.
  - The same value for a MAC and slot is reported again at most every 10 minutes.

### Daemon

- `[fingerprint] enabled = true` in the configuration. `false` leaves the analyzer out.
- The hub forwards a delta's observations to the Devices actor on a bounded channel; when the
  actor is busy they are dropped (they recur).
- The Devices actor owns the `Store`. An observation for a MAC that the inventory knows (in
  any saved network) is copied into that device and saved with the usual 5 s throttle. When a
  scan records a device, what the store holds for its MAC is copied in.
- A device keeps at most one line per slot. `os_guess` in the device table is the scan's
  guess, else the best passive one: DHCP, exact TCP, SSDP, broad TCP. The device name falls
  back to the DHCP host name after mDNS, NetBIOS and reverse DNS.
- The maker is computed from the MAC when a device is read, not stored.
- The inventory file stays version 1: the new field is optional.

### Protocol

- `DeviceSummary.vendor` (optional string) and `DeviceSummary.private_mac` (omitted when
  false).
- `DeviceDetail.fingerprints`: list of `{ source, text, guess?, seen_ms }` where `source` is
  `tcp`, `dhcp`, `lldp`, `cdp` or `ssdp`.

### App

- Devices table: a Maker column ("Private address" for a randomised MAC).
- Device inspector: a Fingerprint section listing each evidence line with source and time.

## Constraints and known limits

- DHCP and SSDP are heard only when a device broadcasts. LLDP and CDP are heard only on wired
  Ethernet, from the switch this Mac is plugged into. Whether `pktap` delivers LLDP frames has
  not been tested on a Mac; per-interface BPF capture does.
- A Devices scan makes every open port answer with a SYN+ACK, so scanned devices normally get
  a TCP fingerprint during the scan.
- The signature tables are small. An unknown stack shows its raw signature and no guess.
- Only `netsec-proto`, `netsec-core` and `netsec-fingerprint` compile outside macOS. The
  daemon and app parts must be built and tested on a Mac.

## Left to the builder

Exact table contents, struct layouts, and the SwiftUI layout of the Fingerprint section.
