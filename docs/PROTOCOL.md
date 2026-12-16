# IPC protocol v1

The source of truth is the Rust code in `crates/proto/src/v1`. `make schema` exports it as JSON Schema to `schema/v1.json`, and writes one example of each message to `schema/fixtures/`. Tests on both sides fail if the Rust types, the schema file, the fixtures and the Swift models drift apart.

## Transport and framing

- Unix domain socket `/var/run/netsecd.sock`, mode 0600, owned by the configured user.
- Each frame is `u32` big-endian payload length followed by the payload. Payloads are at most 1 MiB; a larger length ends the connection.
- The payload encoding is negotiated in the handshake. v1 defines only `json` (UTF-8). A binary encoding can be added later as another value without changing the framing.

## Handshake

The first frame in each direction must be:

```json
→ {"type":"hello","protocol":1,"encodings":["json"],"client":"NetsecApp/0.1.0"}
← {"type":"welcome","protocol":1,"encoding":"json","daemon":"0.1.0","capabilities":["flows","apps","dns","tools","findings","rules","devices"]}
```

The client has 2 seconds. If the protocol version or encoding is not supported, the daemon sends an `error` (`unsupported_protocol` or `unsupported_encoding`) and closes the connection.

## Messages

Every message is a JSON object with a `type`. Requests may carry an `id`, which the response echoes. Pushed events have no `id`.

| Client → daemon | Notes |
|---|---|
| `subscribe` / `unsubscribe` `{topics}` | topics: `flows`, `apps`, `dns`, `status`, `findings`, `rules`, `devices`. Subscribing sends a snapshot first, then deltas |
| `get_flows` `{limit 1..5000, filter?}` | filter: `text` (≤128 chars), `proto`, `active_only` |
| `get_apps` `{window_secs 60..86400}` | the series covers at most the last hour |
| `get_dns` `{limit 1..5000, since_ms?}` | |
| `get_status`, `get_tools`, `ping` | |
| `get_findings` `{limit 1..2000, since_ms?}` | alerts, most recently updated first |
| `ack_findings` / `delete_findings` `{finding_ids}` or `{all: true}` | at most 2000 ids; replies `ok` |
| `get_rules` | replies `rules` |
| `save_rule` `{rule: RuleSpec}` | without `rule.rule_id` creates a rule, with one replaces it; replies `rule_saved` or `error` (`invalid_request`, `not_found`, `limit_reached`) |
| `delete_rule` `{rule_id}` | replies `ok` or `error` `not_found` |
| `get_networks` | replies `networks_snapshot` |
| `start_scan` `{target, interface, profile, expected_network?}` | `target` is an IPv4 CIDR, `interface` an interface name, `profile` is `quick` (top 100 ports of every host) or `full` (all ports; the target must be a /32). `expected_network` is the key of the remembered network the client means; when discovery finds a network with another key, the scan ends `failed` with the message `different network` before any port is scanned, and nothing is recorded. Omit it for a network never scanned. Replies `scan_started`, or `error`: `invalid_request` (not private IPv4, not an attached `en*` interface, wider than the limit, bad profile), `busy` (a scan is running) or `unavailable` (scans are off) |
| `cancel_scan` `{scan_id}` | replies `ok`, also when that scan is not running; `error` `unavailable` when scans are off |
| `get_devices` `{network}` | replies `devices_snapshot`, or `error` `not_found` |
| `get_device` `{network, mac}` | replies `device`, or `error` `not_found`. `mac` is the device id: a lowercase colon-hex MAC, or `ip:<address>` for a device without one |
| `forget_device` `{network, mac}` | removes the device and its alerts; replies `ok` or `error` `not_found` |
| `rename_network` `{network, name}` | `name` is 1 to 32 printable characters; replies `ok` or `error` `not_found` |
| `set_resolver` `{enabled}` | turns the local DNS resolver on or off and saves the choice; replies `resolver_status`, or `error` `unavailable` (see Resolver) |
| `get_resolver` | replies `resolver_status` |

| Daemon → client | When |
|---|---|
| `flows_snapshot` | on subscribe, on `get_flows`, after the client lagged |
| `flows_delta` `{seq, upserts, closed}` | every 250 ms when something changed. Closed flows stay in `upserts` with `state: "closed"` for 10 s, then their ids appear in `closed` |
| `apps_snapshot` / `apps_delta` | on subscribe / every 1 s for apps that changed |
| `dns_events` | with each batch of DNS answers, captured or answered by the resolver |
| `resolver_status` `{allowed, enabled, active, upstream, message?, since_ms?}` | reply to `set_resolver` and `get_resolver`; pushed on the `status` topic on every change and in its snapshot |
| `status` | every 2 s |
| `finding` | an alert, new or updated (same `finding_id`, higher `count` and `last_ts_ms`) |
| `findings_snapshot` | on subscribe to `findings`, on `get_findings` |
| `findings_changed` `{acknowledged, removed}` | when any client acknowledges or deletes alerts |
| `rules` `{rules, enforcement}` | on subscribe to `rules`, on `get_rules`, when rules, their counters or the enforcement state change |
| `networks_snapshot` `{networks, active_scan?}` | on subscribe to `devices`, on `get_networks`. `active_scan` is the scan in progress, so a client that reconnects mid-scan sees it |
| `scan_started` `{scan}` | reply to `start_scan` |
| `scan_progress` `{scan_id, phase, done, total, hosts_up, open_ports}` | during a scan, at most 4 times a second. `phase` is `discovery`, `ports` or `inspection` |
| `device_updated` `{network, device}` | as each host's inspection finishes |
| `scan_finished` `{scan, network}` | when a scan ends. `scan.status` is `completed`, `cancelled` or `failed`; a failed scan has a `message` such as `network changed` or `different network` |
| `devices_snapshot` `{network, devices}` | reply to `get_devices` |
| `device` `{network, device}` | reply to `get_device` |
| `rule_saved`, `ok` | replies |
| `tools`, `pong`, `error {code, message}` | |

### Devices

The `devices` topic carries scan progress and device changes. Subscribing sends `networks_snapshot`; the client then asks `get_devices` for the network it shows. Another `networks_snapshot` is pushed right after a scan's discovery, so a network's `<cidr>@<gateway mac>` key is known during its first scan. A device's `mac` is its MAC address, or `ip:<address>` for this Mac, a device without a MAC, or a MAC that answered at several addresses in one scan. Scan messages are pushed to every client subscribed to `devices`.

- `ScanNetwork` (in `networks_snapshot`): `key` (`<cidr>@<gateway mac>`, or `<cidr>@<interface>`), `name`, `iface`, `kind` (`wifi` or `ethernet`), `cidr`, `address`, `hosts`, `attached`, `devices`, `open_risks` and `last_scan`.
- `ScanSummary`: `scan_id`, `target`, `profile`, `started_ms`, `finished_ms?`, `status` (`running`, `completed`, `cancelled`, `failed`), `message?`, `hosts_up`, `open_ports`.
- `DeviceSummary` (a table row): `mac`, `ip`, `name?`, `os_guess?`, `open_ports`, `top_risk?`, `online`, `first_seen_ms`, `last_seen_ms`, `is_self` and `answers_all_ports`. `answers_all_ports` is true when the host answers (nearly) every port, a firewall or trap: more than 256 open ports, or 90 or more of the top 100 on a quick scan. At most the lowest 256 open ports are inspected. It is omitted when false.
- `DeviceDetail` (in `device`): `summary`, `names` (`mdns`, `netbios`, `workgroup`, `rdns`, `services`, `model`), `os_evidence`, `ports`, `risks` and `answers_all_ports`. Each `PortDetail` has `port`, `service`, `version?`, `banner?` and, when found, `http`, `tls`, `smb`, `rdp` and `redis` results. Each `DeviceRisk` has `check_id`, `port?`, `severity`, `title`, `evidence`, `remediation`, `state` (`open`, `acknowledged`, `resolved`) and first and last seen times.
- Large replies are shortened to fit in one frame. A `device` loses banners first, then certificate names, then its highest ports and risks. A `devices_snapshot` shortens long `open_ports` lists, then drops devices from the end.

Error codes added with Devices: `busy` (another scan is running) and `unavailable` (the feature is off: `--no-scan`, replay mode or `devices.enabled = false`; the message is `scanning is off`). Reading the inventory still works then.

### Resolver

The daemon can run a local DNS resolver that the Mac uses through a temporary override. It is off until the user turns it on with `set_resolver`. The capability string is `resolver`; clients check `welcome.capabilities` for it.

`resolver_status` fields:
- `allowed`: false when the resolver cannot run at all.
- `enabled`: the user's choice.
- `active`: the override is in place and the resolver is answering. `since_ms` is when `active` last changed.
- `upstream`: the network's own DNS servers the resolver forwards to (`{ip, port}`); empty when the network has none.
- `message`: why the resolver is off or degraded, for example `no DNS servers on this network`.

`error` `unavailable` is the reply to `set_resolver` when `allowed` is false: `--no-dns`, `[dns] allowed = false` or replay mode. `get_resolver` still works then and reports `allowed: false`.

`DnsEvent` fields added for the resolver, all optional and omitted when absent:
- `source`: `capture` or `resolver`. Absent means `capture`.
- `seq`: resolver events only. A later event with the same `seq` replaces the earlier one; the daemon sends one again when the app that made the query is identified.
- `upstream`: the server that answered.
- `blocked_by`: id of the block rule that matched. The answer is `NXDomain` and no upstream was asked.
- `enforced`: with `blocked_by`, false when blocking is off and the query was forwarded anyway.
- `duration_ms`: time from query to reply.

For resolver events `server` is `{ip: "127.0.0.1", port: 53}`.

### Assessment (Phase 6, still protocol 1)

Vulnerability assessment is additive: nothing in v1 changed. The capability string is `assess` and the topic is `assess`; clients check `welcome.capabilities`. The daemon enforces the engagement gate itself: scope, window, opt-in and the live network are checked per target, never taken from the client. With `--no-assess`, in replay mode or with `assess.enabled = false`, `start_assessment`, `update_cve_db` and the engagement edits reply `unavailable`. `get_report` returns the HTML in the reply (one frame; an oversized audit appendix is trimmed, and an `internal` error is returned if it still does not fit). A run stopped because the Mac left the network pushes an `error` `network_changed` on the `assess` topic, then `assessment_status` `cancelled`.

| Client → daemon | Notes |
|---|---|
| `list_engagements` | replies `engagements` |
| `create_engagement` `{client, scope, authorised_by, note?, starts_ms, ends_ms, intrusive}` | `scope` is 1..=64 private IPv4 CIDRs; `ends_ms` after `starts_ms`; `intrusive` lists opted-in check ids. Replies `engagements` (the full list) |
| `update_engagement` `{engagement_id, client?, scope?, authorised_by?, note?, starts_ms?, ends_ms?}` | omitted fields stay; replies `engagements` |
| `close_engagement` `{engagement_id}` | replies `engagements` |
| `set_intrusive` `{engagement_id, checks}` | replaces the opted-in intrusive check ids; replies `engagements` |
| `start_assessment` `{engagement_id, devices?}` | `devices` are IPv4 addresses; empty means every device in scope. Replies `assessment_status`; progress is pushed on the `assess` topic |
| `cancel_assessment` | replies `ok` |
| `get_assess_findings` `{engagement_id}` | replies `findings`. (`get_findings` is the alerts request and keeps its meaning) |
| `acknowledge_finding` `{engagement_id, key}` | replies `ok`. See the key format below |
| `update_cve_db` `{nvd_api_key?}` | replies `cve_db_status`; progress is pushed as `cve_db_status` on the `assess` topic |
| `cancel_cve_update` | replies `ok` |
| `get_cve_db_status` | replies `cve_db_status` |
| `get_report` `{engagement_id}` | replies `report` |

| Daemon → client | When |
|---|---|
| `engagements` `{items}` | reply to the engagement requests. Each item: `id`, `client`, `scope`, `authorised_by`, `authorisation_note?`, `starts_ms`, `ends_ms`, `intrusive`, `created_ms`, `state` (`active` or `closed`) |
| `assessment_status` `{engagement_id, state, device_done, device_total, finding_count}` | reply to `start_assessment` and pushed while it runs. `state` is `running`, `done` or `cancelled` |
| `findings` `{engagement_id, items}` | reply to `get_assess_findings`. Each item: `check_id`, `port?`, `severity`, `title`, `evidence`, `remediation`, `device_ip`, `device_mac`, `cve_id?`, `cvss?`, `kev`, `confidence` (`potential`, `likely`, `confirmed`), `state` (`open`, `acknowledged`, `resolved`), `first_seen_ms`, `last_seen_ms`, `sources` |
| `cve_db_status` `{cves, kev, nvd_last_ms?, kev_last_ms?, updating, progress?}` | reply to the CVE requests; pushed during an update |
| `report` `{html}` | reply to `get_report`. The daemon returns the HTML; it never writes a path a client names. The reply may be split into chunks if it does not fit one frame (decided when the daemon handler is built) |

**Finding key.** `acknowledge_finding.key` is `"<ip>|<port>|cve|<cve_id>"` when the finding has a `cve_id`, otherwise `"<ip>|<port>|check|<check_id>"`. A finding without a port uses `0`.

**Secret.** `nvd_api_key` may appear in the `update_cve_db` request only. It is never returned in any reply, push, finding or report, and never logged.

Error codes added with Assessment: `out_of_scope` (target outside the engagement scope), `not_authorised` (no active engagement covers the action, or it is outside its window), `no_inventory` (scan the network first), `needs_update` (the CVE database is empty or too old) and `network_changed` (the Mac left the network the assessment started on). `busy` and `unavailable` are reused.

### Alerts (`finding`)

`tool_id` names the source: `scan.detect`, `rules` or `devices.scan`. `title` and `detail` are ready to show. `data` holds tool-specific fields:

- `scan.detect`: `kind` (`port_scan`, `host_sweep`, `arp_sweep`, `ping_sweep`), `source_ip`, `source_mac`, `count`, `window_secs`, `probe_types` (`syn`, `fin`, `null`, `xmas`, `udp`) and `sample` (`target` and `ports`, or `targets`).
- `devices.scan`: `network`, `mac`, `ip`, `check_id`, `port`, `evidence` and `remediation`. The alert key is `device:<network>:<mac>:<check_id>[:<port>]`. `check_id` is a risk (for example `telnet.open`, `smb.v1`, `tls.expired`) or a change (`change.new_device`, `change.new_port`).
- `rules`: `rule_name`, `action`, `enforced`, `host`, `remote_ip`, `remote_port`, `proto` and `target` (the pf target). A block that came from a DNS answer has `addresses` and `source: "dns"` instead.

### Rules

```json
{"name": "Block tracker", "enabled": true, "action": "block", "severity": "medium",
 "match": {"host": "tracker.example", "port": 443, "proto": "tcp"}}
```

`match` fields are all optional, but at least one of `app`, `host`, `ip`, `port` or `ja4` is required.
- `app`: name, signing ID or path, compared case-insensitively.
- `host`: a domain, which also matches its subdomains.
- `ip`: an address or CIDR network.
- `port`: the remote port, 1–65535.
- `proto`: `tcp` or `udp`.
- `direction`: `outbound` or `inbound`.
- `ja4`: a JA4 fingerprint.

A stored `Rule` adds `rule_id`, `created_ms`, `updated_ms`, `hits`, `last_hit_ms` and `blocked` (the number of addresses it blocks right now). Rules persist; counters reset when the daemon restarts or the rule changes.

`enforcement` (also part of `status`) is `{backend: "pf" | "none", state, message?, blocked}`. `state` is one of:
- `disabled`: blocking is configured off, or the daemon runs in replay mode.
- `idle`: ready, with nothing to block.
- `active`: block rules are installed.
- `unavailable`: for example, the daemon is not root.
- `error`: an update failed; `message` says why.

Rules for compatibility:

- The daemon **rejects** unknown fields in client messages.
- Clients **ignore** unknown fields and unknown message types from the daemon, so new fields and new tools do not need a version bump.
- Removing or changing the meaning of a field needs `protocol: 2`.

Conventions: field names are `snake_case`; timestamps are Unix epoch milliseconds (`i64`); counters are `u64`; IP addresses are strings.
