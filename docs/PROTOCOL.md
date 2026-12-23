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
| `subscribe` / `unsubscribe` `{topics}` | topics: `flows`, `apps`, `dns`, `status`, `findings`, `rules`, `devices`, `assess`, `tlsi`, `intel`, `external`. Subscribing sends a snapshot first, then deltas |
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
| `device_updated` `{network, device}` | as each host's inspection finishes, and when passive fingerprint evidence changes what is shown for a known device |
| `scan_finished` `{scan, network}` | when a scan ends. `scan.status` is `completed`, `cancelled` or `failed`; a failed scan has a `message` such as `network changed` or `different network` |
| `devices_snapshot` `{network, devices}` | reply to `get_devices` |
| `device` `{network, device}` | reply to `get_device` |
| `rule_saved`, `ok` | replies |
| `tools`, `pong`, `error {code, message}` | |

### Devices

The `devices` topic carries scan progress and device changes. Subscribing sends `networks_snapshot`; the client then asks `get_devices` for the network it shows. Another `networks_snapshot` is pushed right after a scan's discovery, so a network's `<cidr>@<gateway mac>` key is known during its first scan. A device's `mac` is its MAC address, or `ip:<address>` for this Mac, a device without a MAC, or a MAC that answered at several addresses in one scan. Scan messages are pushed to every client subscribed to `devices`.

- `ScanNetwork` (in `networks_snapshot`): `key` (`<cidr>@<gateway mac>`, or `<cidr>@<interface>`), `name`, `iface`, `kind` (`wifi` or `ethernet`), `cidr`, `address`, `hosts`, `attached`, `devices`, `open_risks` and `last_scan`.
- `ScanSummary`: `scan_id`, `target`, `profile`, `started_ms`, `finished_ms?`, `status` (`running`, `completed`, `cancelled`, `failed`), `message?`, `hosts_up`, `open_ports`.
- `DeviceSummary` (a table row): `mac`, `ip`, `name?`, `os_guess?`, `open_ports`, `top_risk?`, `online`, `first_seen_ms`, `last_seen_ms`, `is_self`, `answers_all_ports`, `vendor?` and `private_mac`. `vendor` is the maker of the network adapter from the IEEE registry entry for the MAC address. `private_mac` is true for a locally administered (randomised) address, which names no maker; it is omitted when false. `os_guess` is the scan's guess, else the best passive one, and `name` falls back to the host name heard in a DHCP request. `answers_all_ports` is true when the host answers (nearly) every port, a firewall or trap: more than 256 open ports, or 90 or more of the top 100 on a quick scan. At most the lowest 256 open ports are inspected. It is omitted when false.
- `DeviceDetail` (in `device`): `summary`, `names` (`mdns`, `netbios`, `workgroup`, `rdns`, `services`, `model`), `os_evidence`, `ports`, `risks`, `answers_all_ports` and `fingerprints`. Each `FingerprintEvidence` is something the device sent on its own that this Mac heard: `source` (`tcp`, `dhcp`, `lldp`, `cdp` or `ssdp`), `text` (the raw value, printable ASCII, at most 256 bytes; for `tcp`, `SYN` or `SYN+ACK` and a p0f-style signature), `guess?` (starts with `probably ` when only a broad rule matched) and `seen_ms`. There is at most one entry per kind: TCP SYN, TCP SYN+ACK, DHCP, LLDP, CDP, SSDP server, SSDP user agent. Each `PortDetail` has `port`, `service`, `version?`, `banner?` and, when found, `http`, `tls`, `smb`, `rdp` and `redis` results. Each `DeviceRisk` has `check_id`, `port?`, `severity`, `title`, `evidence`, `remediation`, `state` (`open`, `acknowledged`, `resolved`) and first and last seen times.
- Large replies are shortened to fit in one frame. A `device` loses banners first, then certificate names, then its highest ports and risks. A `devices_snapshot` shortens long `open_ports` lists, then leaves out `vendor`, then drops devices from the end.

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
| `create_engagement` `{client, scope, authorised_by, note?, starts_ms, ends_ms, intrusive, domains?, public_addresses?}` | `scope` is 0..=64 private IPv4 CIDRs; at least one of `scope`, `domains` and `public_addresses` must be non-empty (`invalid_request` otherwise). `ends_ms` after `starts_ms`; `intrusive` lists opted-in check ids. `domains` and `public_addresses`: see External posture. Replies `engagements` (the full list) |
| `update_engagement` `{engagement_id, client?, scope?, authorised_by?, note?, starts_ms?, ends_ms?, domains?, public_addresses?}` | omitted fields stay; a list given replaces the stored one (an empty list clears it). The resulting engagement must keep at least one range, domain or public address (`invalid_request` otherwise). `busy` while an assessment or an external run of that engagement is in progress. A change of the ranges, domains or public addresses writes an audit entry (`engagement.scope`). Replies `engagements` |
| `close_engagement` `{engagement_id}` | replies `engagements` |
| `set_intrusive` `{engagement_id, checks}` | replaces the opted-in intrusive check ids; replies `engagements` |
| `start_assessment` `{engagement_id, devices?}` | `devices` are IPv4 addresses; empty means every device in scope. Replies `assessment_status`; progress is pushed on the `assess` topic |
| `cancel_assessment` | replies `ok` |
| `get_assess_findings` `{engagement_id, offset?, limit?}` | replies `findings`. (`get_findings` is the alerts request and keeps its meaning.) Without `offset` and `limit` the reply is the whole list, as before. With either, `offset` (default 0) and `limit` (1..=200, default 200) select a page and the reply carries `total`. A page that does not fit in one frame is shortened from its end, so the client advances by the number of items it received. A client sends `offset` and `limit` only to a daemon that lists `import` |
| `acknowledge_finding` `{engagement_id, key}` | replies `ok`. See the key format below |
| `update_cve_db` `{nvd_api_key?}` | replies `cve_db_status`; progress is pushed as `cve_db_status` on the `assess` topic |
| `cancel_cve_update` | replies `ok` |
| `get_cve_db_status` | replies `cve_db_status` |
| `get_report` `{engagement_id}` | replies `report` |

| Daemon → client | When |
|---|---|
| `engagements` `{items}` | reply to the engagement requests. Each item: `id`, `client`, `scope`, `authorised_by`, `authorisation_note?`, `starts_ms`, `ends_ms`, `intrusive`, `created_ms`, `state` (`active` or `closed`), `domains` and `public_addresses` (absent from a daemon without `external`) |
| `assessment_status` `{engagement_id, state, device_done, device_total, finding_count}` | reply to `start_assessment` and pushed while it runs. `state` is `running`, `done` or `cancelled` |
| `findings` `{engagement_id, items}` | reply to `get_assess_findings`. Each item: `check_id`, `port?`, `severity`, `title`, `evidence`, `remediation` (one step per line), `device_ip`, `device_mac`, `cve_id?`, `cvss?`, `kev`, `epss?` (0 to 1), `epss_percentile?` (0 to 1), `confidence` (`potential`, `likely`, `confirmed`), `state` (`open`, `acknowledged`, `resolved`), `first_seen_ms`, `last_seen_ms`, `sources`, `cves` (absent when empty: the CVE ids an imported finding names). `total?` (the number of findings the engagement has) is present when the request paged |
| `cve_db_status` `{cves, kev, epss, nvd_last_ms?, kev_last_ms?, epss_last_ms?, epss_error?, updating, progress?}` | reply to the CVE requests; pushed during an update. `epss` is the number of CVEs with an EPSS score (`0` from an older daemon), `epss_last_ms` when the scores were fetched, `epss_error` why the last EPSS step failed (the update itself still succeeded). `progress` reads `EPSS` while that step runs |
| `report` `{html}` | reply to `get_report`. The daemon returns the HTML; it never writes a path a client names. The reply may be split into chunks if it does not fit one frame (decided when the daemon handler is built) |

**Finding key.** `acknowledge_finding.key` is `"<ip>|<port>|cve|<cve_id>"` when the finding has a `cve_id`, otherwise `"<ip>|<port>|check|<check_id>"`. A finding without a port uses `0`.

**Secret.** `nvd_api_key` may appear in the `update_cve_db` request only. It is never returned in any reply, push, finding or report, and never logged.

Error codes added with Assessment: `out_of_scope` (target outside the engagement scope), `not_authorised` (no active engagement covers the action, or it is outside its window), `no_inventory` (scan the network first), `needs_update` (the CVE database is empty or too old) and `network_changed` (the Mac left the network the assessment started on). `busy` and `unavailable` are reused.

### External posture (still protocol 1)

External posture is additive: nothing in v1 changed. It checks an engagement's public domains and addresses through third parties only (DNS resolvers, crt.sh and, when switched on, Shodan InternetDB); no request goes to the client's web, mail or other hosts (this Mac's DNS resolver may be the client's own server, and DNS lookups are answered by the domain's own name servers, which the client may run). The capability string is `external` and the topic is `external`; clients check `welcome.capabilities`. `external_posture` is pushed on the `external` topic only, never on `assess`, so a client that knows only `assess` never receives it. Subscribing to `external` sends the posture of a run in progress, if there is one.

**Engagement fields.** `domains` (at most 16 DNS names: letters, digits and hyphens, at least two labels, IDNs in their `xn--` form; not an IP address and not under `.local`, `.lan`, `.internal`, `.home.arpa` or `.localhost`; lower-cased, one trailing dot dropped, duplicates dropped) and `public_addresses` (at most 32 single IPv4 addresses; private, loopback, link-local, CGNAT, multicast, reserved, benchmarking and documentation ranges are refused) on `create_engagement`, `update_engagement` and the `engagements` item. The protocol layer checks the syntax; the daemon checks the rest and answers `invalid_request` with the reason. A daemon without `external` rejects these fields (unknown fields are refused), so a client sends them only to a daemon that lists `external`, and omits them when empty.

| Client → daemon | Notes |
|---|---|
| `start_external` `{engagement_id}` | starts a run of the engagement's domains and public addresses. Replies `external_posture` (`running: true`); progress and the end are pushed on the `external` topic |
| `cancel_external` | replies `ok`, also when no run is in progress. The run stops between lookups |
| `get_external` `{engagement_id}` | replies `external_posture`: the stored result of the engagement's last run, with `running` and `progress` when a run of it is in progress |

| Daemon → client | When |
|---|---|
| `external_posture` `{engagement_id, running, progress?, started_ms?, finished_ms?, state?, steps, hostnames, findings, crtsh, internetdb}` | reply to `start_external` and `get_external`; pushed on the `external` topic when a run starts, at each lookup and when it ends (`running: false`). See the fields below |

Fields of `external_posture`:
- `progress`: while `running`, `starting`, `email: <domain>`, `ct: <domain>` or `exposure: <address>`.
- `started_ms`, `finished_ms`, `state`: of the last run; absent before the first. `state` is `done`, `cancelled` or `failed` (the audit log could not be written, so the run stopped).
- `steps`: one per step, in order `email` (SPF, DMARC and DKIM over DNS), `ct` (crt.sh) and `exposure` (Shodan InternetDB). Each is `{step, state, message?, at_ms}` with `state` `ok`, `failed` or `skipped`. A skipped step says why (`no domains on the engagement`, `no public addresses on the engagement`, `switched off in the daemon's config (external.crtsh = false)`, `switched off in the daemon's config (external.internetdb = false)`, `run cancelled`, `the audit log could not be written`). A failed step says how many lookups failed and the first error, for example `1 of 1 lookups failed; example.com: the request timed out`.
- `hostnames`: per domain, `{domain, names, truncated}`: the names found in certificate logs (at most 500 stored). `truncated` is true when the list was cut, the crt.sh answer was incomplete, or the list was shortened to fit the frame.
- `findings`: `{key, check_id, target, severity, title, evidence, remediation, state, first_seen_ms, last_seen_ms}`. `check_id` is `ext.spf`, `ext.dmarc`, `ext.dkim`, `ext.ct` or `ext.exposure`; `target` is a domain, a hostname or an address; `remediation` holds one step per line; `state` is `open` or `resolved`. `key` is `<target>|<check_id>|<condition>`. External findings cannot be acknowledged.
- `crtsh`, `internetdb`: whether those sources are switched on in the daemon's config.

A posture too large for one frame is shortened: evidence first, then each hostname list to 50 names (`truncated: true`), then resolved findings are left out, then the lowest-severity findings.

**Errors.**
- `start_external`: `unavailable` with `--no-assess`, in replay mode or with `assess.enabled = false` (message `assessment is off: <reason>`), with `external.enabled = false`, or when the stored `external.json` is damaged (the message says so; the file is never overwritten). `busy` while an assessment, another external run or a CVE update is in progress: device assessments, CVE updates and external runs share one job slot, and `start_assessment` and `update_cve_db` answer `busy` while an external run is in progress. `not_found` for an unknown engagement. `not_authorised` when the engagement is closed, when now is outside its window, or when it lists no domains or public addresses.
- `get_external`: `not_found` for an unknown engagement, `unavailable` when `external.json` is damaged.
- `close_engagement` cancels an external run of that engagement; `update_engagement` answers `busy` while one is in progress.
- A run that ends with an internal error pushes the stored posture and an `error` `internal` on the `external` topic.

The window is checked once, when the run starts; each target is checked against the engagement again inside the run. Each check of each target writes one audit entry (`ext.spf`, `ext.dmarc`, `ext.dkim`, `ext.ct` per domain, `ext.exposure` per address) with `intrusive: false` and the destination and amount sent, for example `14 DNS queries to 192.0.2.53` or `1 HTTPS request to crt.sh`. The `get_report` HTML gains an External posture section when the engagement has a stored external result, and `get_report` answers `not_found` only when neither a device assessment nor an external result exists. `get_tools` lists `assess.external`, enabled when assessment is allowed, `external.enabled` is true, `external.json` is not damaged and an HTTPS client could be built when the daemon started (each run then builds its own).

### NIS2 readiness (still protocol 1)

NIS2 readiness is additive: nothing in v1 changed. It records, per engagement, how the client stands against the measures of Article 21(2) of the NIS2 Directive. Technical controls are filled from results netsec already holds (device assessment, external posture, inventory); the rest are workshop answers entered by the user. Nothing is sent to client hosts, so `get_nis2*` and `set_nis2_answer` work on an engagement in any state (active or closed, inside or outside its window). The capability string is `nis2`; clients check `welcome.capabilities`. The result is a readiness assessment, not a certification.

| Request | Notes |
|---|---|
| `get_nis2` `{engagement_id}` | replies `nis2` |
| `set_nis2_answer` `{engagement_id, control_id, answer}` | `answer` is an object or `null`. An object records or replaces the answer; `null` clears it (an overridden automatic control returns to its computed status, a manual control to `not_answered`). Replies `nis2` with the refreshed snapshot |
| `get_nis2_report` `{engagement_id}` | replies `nis2_report` |

| Reply | Notes |
|---|---|
| `nis2` `{engagement_id, catalogue_version, draft, measures, controls}` | `draft` is true while the control catalogue has not been reviewed; clients show it. `measures`: `{id, article, title}`. `controls`: `{id, measure, kind, title, question, guidance?, auto?, answer?, effective}` |
| `nis2_report` `{html}` | the same `Report` shape as `get_report`: one frame holding a complete HTML page. English, `<html lang="en">` |

Fields:

- `kind` is `auto` or `manual`. `auto` (only on automatic controls) is `{status, evidence, as_of_ms?}`; `status` is `met`, `partly_met`, `not_met` or `not_assessed`, and `evidence` lists what it was computed from. With no data an automatic control is `not_assessed`, never `met`. The daemon reads only the Devices networks the engagement's device assessments ran on (by inventory key) and only devices inside the scope; a clean result needs a finished assessment (with CVE and KEV data for the vulnerability controls), a completed scan with devices in scope, or an external step that ended `ok`. Open findings count from any source, including imports without a netsec run. Evidence lines are plain text and may repeat.
- `answer` is `{status, note, owner, priority, target_date?, override_reason?, updated_ms}`. `status` is `met`, `partly_met`, `not_met` or `not_applicable`; `priority` is `high`, `medium` or `low`; `target_date` is `YYYY-MM-DD`. `updated_ms` is set by the daemon: the client's value is ignored and replaced by the daemon's time. An answer on an automatic control overrides the computed status and needs `override_reason`.
- `effective` is the status that counts: the answer's status when there is one, otherwise the computed status, otherwise `not_answered` (manual) or `not_assessed` (automatic). Values: `met`, `partly_met`, `not_met`, `not_applicable`, `not_assessed`, `not_answered`.
- Limits: `engagement_id` is checked like every other engagement request (letters, digits and hyphens, at most 64); `control_id` 1..=128 characters; `note` at most 2000 characters, `owner` 120, `override_reason` 500 (Unicode scalar values, not bytes). Control characters other than `\n` and `\t` (including `\r`) are refused; the app turns `\r\n` and `\r` into `\n` before sending. The daemon checks the rest.
- Gap order (page and report): an answer's priority; an unanswered automatic control ranks by its computed status (`not_met` high, `partly_met` medium, `not_assessed` low); then target date, then catalogue order.
- Answers are never logged and never written to the audit log.

Errors:

- `not_found`: unknown engagement.
- `invalid_request`: a bad answer (status, priority or date not valid, a limit exceeded), an unknown `control_id`, or an override of an automatic control without `override_reason`.
- `unavailable`: NIS2 is off (`--no-assess`, replay mode, `[assess] enabled = false` or `[nis2] enabled = false`), the stored `nis2.json` is damaged (the message says so; the file is never overwritten), or the report is too large for one frame. A `nis2` reply that would not fit in one frame has each `evidence` list cut to its first 20 lines plus a line saying how many more there are; if it still does not fit, `get_nis2` and `set_nis2_answer` answer `unavailable` (a saved answer stays saved).

### AI usage (still protocol 1)

AI usage is additive: nothing in v1 changed. For one engagement, a timed sample on an interface connected to a switch mirror port counts which in-scope devices used which AI services: connections, DNS lookups and bytes. No payloads, URLs or prompts are read or stored, and of other traffic only run totals are kept. The capability string is `ai_usage`; clients check `welcome.capabilities` and do not send these messages without it. It is advertised when `[ai_usage] enabled` is true, assessment is allowed and the daemon is not in replay mode.

| Request | Notes |
|---|---|
| `get_ai_usage` `{engagement_id, sample_id?}` | replies `ai_usage`; only the sample named by `sample_id` comes with its rows. A `sample_id` that the engagement does not have is not an error: no sample has rows |
| `list_capture_interfaces` `{}` | replies `capture_interfaces` |
| `start_ai_sample` `{engagement_id, interface, duration_s}` | the engagement must be active, inside its dates and list `traffic_sample` in `intrusive`; one sample runs at a time. The sample ends after `duration_s` or at the engagement's end, whichever comes first. Replies `ai_usage` |
| `stop_ai_sample` `{}` | stops the running sample and keeps its counts. Replies `ai_usage` for that sample's engagement, or `ok` when none is running |
| `delete_ai_sample` `{engagement_id, sample_id}` | the running sample must be stopped first (`busy`). Replies `ai_usage` |
| `set_ai_approved` `{engagement_id, service_id, approved}` | `approved` is `true`, `false` or `null` (not set). Belongs to the engagement, so it applies to all its samples. Replies `ai_usage` |
| `get_ai_usage_report` `{engagement_id, sample_id, show_device_names?}` | `show_device_names` defaults to `false`: devices are named "Device 1…n". Replies `ai_usage_report` |

| Reply | Notes |
|---|---|
| `ai_usage` `{engagement_id, catalogue_version, catalogue_status, services, approved, samples, running?, unavailable?}` | `catalogue_status` is `draft` while the service catalogue has not been reviewed; clients show it. `services`: `{id, name, vendor, kind}`, `kind` `chat`, `api`, `coding` or `other`. `approved` maps a service id to `true` or `false`; an absent service is not set. `samples` are newest first. `running` is the sample in progress, of any engagement. `unavailable` says why samples cannot be read or started |
| `capture_interfaces` `{interfaces}` | `{name, description?, wired, has_address}`, wired first. Loopback, tunnel, bridge and AirDrop interfaces are left out; a self-assigned (link-local) address does not count as an address |
| `ai_usage_report` `{html}` | the same `Report` shape as `get_report`: one frame holding a complete HTML page |

Fields:

- A sample is `{id, interface, started_ms, ended_ms?, planned_end_ms, state, by_address_only, totals, rows, rows_total}`. `state` is `running`, `done` (ran its whole duration), `stopped` (ended on request, or the engagement no longer allows it) or `interrupted` (capture error, the Mac slept or its clock was set, or the daemon stopped). `by_address_only` is true when a router sits between the mirror port and some devices, which are then told apart by address.
- An `ai_usage` reply must fit in one frame, so the daemon limits its rows. `rows` is empty on every sample except the one whose id is the request's `sample_id`; replies to other requests name no sample. `rows_total` is how many rows the sample has, set on every sample.
- The selected sample's `rows` are capped by the daemon at 2,000, chosen by `bytes_up`, then `connections`, then `lookups`, each descending. If the reply would still not fit in one frame, the daemon sends fewer. When `rows_total` is larger than the number of `rows`, the app says "showing N of M". While a sample runs, its rows and totals can also go down: a connection is withdrawn when its server address turns out to be shared. The full detail is in the exported report, which has its own caps.
- `totals`: `{devices, connections_seen, connections_matched, over_limit, ipv6_unattributed, shared_address, capture_dropped}`.
- `rows`, one per device and service: `{device, name?, ip, service_id, connections, lookups, bytes_up, bytes_down, first_ms, last_ms}`. `device` is a MAC address, or an IPv4 address behind a router or while the MAC is unknown; `name` is the inventory's name.
- `running`: `{sample_id, engagement_id, interface, started_ms, planned_end_ms, totals}`.
- Limits: `engagement_id` is checked like every other engagement request; `interface` 1..=32 characters from `A-Z a-z 0-9 _ . -`; `duration_s` 900..=86400 (the daemon's `max_duration_s` may be lower); `service_id` 1..=64 characters from `a-z 0-9 . _ -`; `sample_id` (also on `get_ai_usage`) 1..=64 characters from `A-Z a-z 0-9 -`. An engagement holds at most 20 samples.

Errors:

- `invalid_request`: a field outside the limits above, a duration over `max_duration_s`, an unknown `service_id`, or an interface that is not Ethernet.
- `not_authorised`: the engagement is unknown, closed or outside its dates, or does not list `traffic_sample` (`start_ai_sample` only).
- `out_of_scope`: the engagement has no private ranges, so there are no devices to count (`start_ai_sample`).
- `not_found`: the interface is not in the list (`start_ai_sample`); an unknown engagement (`get_ai_usage`, `delete_ai_sample`, `set_ai_approved`, `get_ai_usage_report`); an unknown sample (`delete_ai_sample`, `get_ai_usage_report`).
- `busy`: a sample is already running (`start_ai_sample`), or the sample to delete is the running one (`delete_ai_sample`).
- `limit_reached`: the engagement already has 20 samples.
- `internal`: the interfaces cannot be listed or opened, or `ai-usage.json` cannot be written.
- `unavailable`: AI usage is off or the daemon is in replay mode, the stored `ai-usage.json` is damaged (the message says so; the file is never overwritten; `get_ai_usage` still replies, with `unavailable` set and no samples), the MAC address of the chosen interface cannot be read (`start_ai_sample`), the engagements could not be read in time (the client may try again), or the report is too large for one frame.

### Imported results (still protocol 1)

Import is additive: nothing in v1 changed. It stores what an Nmap XML file or a Nessus `.nessus` file says about the hosts of an engagement's scope. The app parses the file and sends bounded records; the daemon never reads a file, never runs a program and sends nothing on the network. The capability string is `import` and is always advertised; `get_tools` lists `assess.import`, enabled when assessment is allowed, `import.enabled` is true and `imports.json` is not damaged. An app that talks to a daemon without `import` does not send these messages, and does not send `offset` or `limit` (see below). There is no import topic. A commit, `rematch_imports` and `remove_import` push `assessment_status` on the `assess` topic (`state` `done`, `device_done` and `device_total` 0, `finding_count` the open findings).

A session has four steps: `import_begin`, `import_batch` (repeated), `import_finish`, then `import_commit` or `import_cancel`. Nothing is stored before the commit. One session is open at a time. It is dropped when it sees no request for 10 minutes (checked when the next import request arrives), when the connection that opened it closes, or when its engagement is closed. Only that connection can use its `import_id`.

| Client → daemon | Notes |
|---|---|
| `import_begin` `{engagement_id, tool, file_name, file_sha256, min_severity, scanner?, scan_started_ms?, scan_ended_ms?}` | `tool` is `nmap` or `nessus`. `file_name` is 1 to 128 bytes, not blank, with no control or format characters; the daemon keeps its Unicode characters. `file_sha256` is 64 lower-case hex characters, computed by the app and kept as a label (the daemon cannot check it). `min_severity` is `info`, `low`, `medium`, `high` or `critical`. `scanner` is at most 64 bytes (for example `Nmap 7.95`). Replies `import_session` |
| `import_batch` `{import_id, hosts}` | at most 512 hosts. Replies `ok`. See the host record below |
| `import_finish` `{import_id, hosts_ipv6, scanner?, scan_started_ms?, scan_ended_ms?}` | ends the batches. `hosts_ipv6` counts the hosts the app skipped for lack of an IPv4 address. `scanner`, `scan_started_ms` and `scan_ended_ms`, when present, replace the values of `import_begin`: the app knows the scan times only after it has read the whole file. Replies `import_preview` |
| `import_commit` `{import_id}` | stores the staged import. Replies `import_result` |
| `import_cancel` `{import_id}` | drops the session. Replies `ok` |
| `rematch_imports` `{engagement_id}` | matches the stored Nmap hosts against the CVE database again and refreshes known-exploited, EPSS and the severity of Nmap script findings on imported findings. Each stored host is matched with the file and minimum severity of the import it came from; hosts now outside the scope are skipped. Replies `import_result` (`counts` all 0; `warnings` says when the vulnerability database could not be read) |
| `remove_import` `{engagement_id, tool}` | forgets everything that tool imported into the engagement. Replies `import_result` (`counts` all 0, `added` 0) |
| `get_imports` `{engagement_id}` | replies `imports` |

**Host record** (`hosts` of `import_batch`):
- `ip` (dotted IPv4), `mac?`, `names` (at most 8), `ports` (at most 1024), `findings` (at most 2000).
- port: `port`, `proto` (`tcp` or `udp`), `service` (at most 32 bytes), `product?` and `version?` (at most 128), `cpes` (at most 8, each at most 128), `banner?` (at most 1024), `http_server?` and `http_title?` (at most 256).
- finding: `port?`, `proto?`, `ref` (1 to 64 characters from `a-z 0-9 -`: the tool's own id, a plugin id or a script name), `title` (at most 256 bytes), `severity`, `confidence`, `cvss?` (0 to 10), `cves` (at most 100, each like `CVE-2021-41773`), `synopsis?` and `solution?` (at most 1024).
- Text must be printable and within these limits, or the request is `invalid_request`. The daemon reduces text to printable ASCII again when it stages it (the file name of `import_begin` excepted).
- `confidence` is the tool's: the daemon stores a Nessus finding as `likely` whatever is sent, and an Nmap finding as `potential` when sent so, else `likely`.
- The daemon drops Nessus findings below `min_severity` when it stages them. Nmap findings are staged whatever their severity and checked against `min_severity` at commit, once known-exploited CVEs have raised them to `high`.
- A client should leave about 100 ms between the requests of a session: the daemon allows 20 requests a second per connection (a burst of 40), and a request over the limit is answered `rate_limited` without an `id`.

| Daemon → client | When |
|---|---|
| `import_session` `{import_id}` | reply to `import_begin` |
| `import_preview` `{import_id, counts, by_severity, dropped_sample, warnings}` | reply to `import_finish`: what a commit would store. `by_severity` has five numbers: info, low, medium, high, critical. `dropped_sample` is at most 20 dropped addresses, for the screen only. `warnings` are texts for the user |
| `import_result` `{engagement_id, counts, added, updated, resolved, removed, warnings?}` | reply to `import_commit`, `rematch_imports` and `remove_import`. `added`, `updated`, `resolved` and `removed` count findings. `warnings` (at most 8, each at most 256 bytes) is absent when empty; for example, that the vulnerability database could not be read, so known-vulnerability matching was skipped |
| `imports` `{engagement_id, records, nmap_hosts, nessus_hosts}` | reply to `get_imports`. Each record: `tool`, `scanner?`, `file_name`, `file_sha256`, `scan_started_ms?`, `imported_ms`, `min_severity`, `counts`. At most 20 records are kept; the oldest record that is not the newest of its tool goes first, so a tool with stored hosts always keeps its newest record; `nmap_hosts` and `nessus_hosts` count the stored hosts per tool |

`counts` is `{hosts_kept, hosts_out_of_scope, hosts_ipv6, ports, findings_kept, findings_below_min}`.

**Preview warnings.** In this order: `The scan was taken outside the engagement's time window.`, `This file was imported before.`, `The CVE database is empty: Nmap hosts will be matched after you update it and press Match Again.` (Nmap only). A `rematch_imports` that meets a vulnerability-database error says so in the `warnings` of its `import_result`, as a commit does.

**Scope.** A host is kept when its address is inside one of the engagement's private ranges or is exactly one of its public addresses. The scope is read again at `import_commit`. Hosts outside it are counted, never stored, and never written to `imports.json`, `assessments.json` or the audit log.

**Caps and refusals.** A staged import holds at most 4,096 hosts, 5,000 findings and 65,536 open ports; past one of them the session is dropped and the request is `invalid_request`. `import_commit` is also `invalid_request` when it would leave more than 4,096 stored hosts, or more than 262,144 stored open ports, for one tool in the engagement; the session is kept, so the client can `remove_import` and commit again.

**Audit.** `import_commit` writes one audit entry (`check_id` `import.nmap` or `import.nessus`, `intrusive` false, `sent` "nothing (imported N hosts and M findings from a file; K hosts outside the scope were dropped)") before it stores anything; `remove_import` writes one with target `removed`. If the entry cannot be written the reply is `internal` and nothing is stored. If saving fails after the entry was written, a second entry records that nothing was stored.

**Errors.**

| Request | Reply | When |
|---|---|---|
| any import request | `unavailable` | assessment is off (`assessment is off: <reason>`), `import.enabled = false`, or `imports.json` is damaged (the message names the file, which is never overwritten) |
| any | `invalid_request` | a field fails the validation above |
| `import_begin` | `not_found` | unknown engagement |
| | `not_authorised` | the engagement is closed |
| | `busy` | another import session is open |
| `import_batch`, `import_finish`, `import_commit`, `import_cancel` | `not_found` | no session with that `import_id`, or it belongs to another connection |
| `import_batch` | `invalid_request` | after `import_finish`, or a staging cap was passed (the session is dropped) |
| `import_commit` | `invalid_request` | before `import_finish`, or the stored-host cap above |
| | `busy` | an assessment, an external run or a CVE update holds the job slot |
| | `not_authorised` | the engagement is closed (the session is dropped) |
| | `internal` | the audit entry or a file could not be written; nothing was stored |
| `rematch_imports` | `not_found` | unknown engagement |
| | `not_authorised` | the engagement is closed |
| | `busy` | the job slot is taken |
| | `unavailable` | the CVE database is missing or empty |
| | `internal` | the CVE database cannot be opened, or `assessments.json` could not be written |
| `remove_import` | `not_found` | unknown engagement |
| | `busy` | the job slot is taken |
| | `internal` | the audit entry or a file could not be written |
| `get_imports` | `not_found` | unknown engagement |

`remove_import` is allowed on a closed engagement, so that the way out of a wrong import does not depend on the engagement's state. `rematch_imports` and `import_commit` run inside the daemon's assessment actor and nothing else starts while they run.

**Removal and resolution.** `import_commit` replaces what the tool said about each host in the file; other hosts of that tool stay. A device run never resolves a finding that an import reported. A finding left out of a file only by `min_severity` is deleted, not resolved, when a newer file covers the host with a higher minimum. `remove_import` also deletes the tool's already-resolved findings. `rematch_imports` uses, for each stored Nmap host, the minimum severity of the import it came from (of the newest Nmap record for a host stored by an earlier build): an Nmap CVE finding no longer matched is deleted when below it, else resolved. An Nmap commit while the CVE database holds no CVE keeps the existing Nmap CVE findings. A vulnerability-database error never resolves existing findings.

### TLS inspection (Phase 5, still protocol 1)

TLS inspection is additive: nothing in v1 changed. It is watch-only and opt-in per app: the daemon runs a loopback CONNECT proxy and decrypts only the HTTPS traffic of the apps the user selected, using a local CA the user trusts themselves. The capability string is `tlsi` and the topic is `tlsi`; clients check `welcome.capabilities`. Subscribing to `tlsi` sends a `tlsi_status` first, then again whenever it changes. Exchanges are never pushed: clients fetch them with `get_exchanges` (use `since_id` to poll).

| Client → daemon | Notes |
|---|---|
| `get_tlsi_status` | replies `tlsi_status` |
| `create_ca` | creates the local CA; replies `tlsi_status`. If a CA already exists it is kept and the status is returned. `unavailable` when inspection is `disabled` |
| `remove_ca` | deletes the CA key and certificate and stops inspection; replies `tlsi_status`. Removing trust from the keychain is the user's step |
| `export_ca_cert` | replies `ca_cert`; `ca_missing` when there is no CA |
| `set_inspected_apps` `{apps}` | replaces the list. At most 64 app keys, each 1..=512 printable characters. Replies `tlsi_status`; `ca_missing` when the list is not empty and there is no CA (nothing is changed), `existing_proxy` when another proxy is configured on this Mac (the list is saved; inspection starts once the other proxy is gone, checked every 10 s) |
| `set_bypass_domains` `{domains}` | replaces the list of hosts that are never decrypted. At most 256 entries, each a hostname or `*.suffix`. Replies `tlsi_status` |
| `get_exchanges` `{app_key?, host?, since_id?, limit}` | `limit` 1..=1000; `since_id` returns only exchanges with a greater id. Replies `exchanges`, oldest first |
| `reveal_header` `{exchange_id, name}` | `name` is a header token. Replies `header_value`; `not_found` when the exchange or header is gone |
| `clear_exchanges` | drops the stored exchanges; replies `ok` |

| Daemon → client | When |
|---|---|
| `tlsi_status` `{ca, ca_fingerprint?, active, inactive_reason?, port?, apps, bypass, pinned, tls_failed, cert_errors, counters}` | reply to the requests above and the `tlsi` topic. `ca` is `missing` or `present`. `pinned` and `tls_failed` are lists of `{app_key, host}` that are relayed untouched (certificate pinning; a server that cannot speak HTTP/1.1 through the proxy or failed repeatedly). `cert_errors` is `{app_key, host, reason, at_ms}`. `counters` is `{intercepted, tunneled, exchanges, dropped_events}`; each is a monotonic total since the daemon started (`exchanges` counts every exchange ever recorded, not the number stored, and does not drop on `clear_exchanges`), so a changed value means there are new exchanges to fetch |
| `ca_cert` `{pem}` | reply to `export_ca_cert`. The public certificate only; the private key never leaves the daemon |
| `exchanges` `{items}` | reply to `get_exchanges`. See below |
| `header_value` `{exchange_id, name, value}` | reply to `reveal_header` only. Never pushed on a topic |

`inactive_reason` is set when `active` is false and is one of:
- `disabled`: inspection is switched off in the daemon configuration (`tlsi.enabled = false`, `--no-tlsi`, or no `socket.allowed_uid`), or replay mode.
- `no_ca`: there is no CA yet.
- `no_apps`: no app is selected.
- `existing_proxy`: another proxy is configured on this Mac; netsec does not override it.
- `listener_failed`: the loopback listener could not start.
- `proxy_setting_failed`: the temporary system proxy entry could not be set.

The proxy listens on `127.0.0.1` and `::1` only (`tlsi.port`, 39443 by default; `listener_failed` when that port is in use), and `port` is the port while `active`. The system proxy entry is temporary: the daemon removes it before it closes the listener, and it disappears if the daemon dies, so apps then connect directly.

**Exchange** (`exchanges.items[]`): `id`, `app_key`, `app_name`, `pid`, `host`, `port`, `method`, `target`, `status?`, `req_headers`, `resp_headers`, `req_size`, `resp_size`, `started_ms`, `duration_ms?`, `req_preview`, `resp_preview`, `state`.
- Headers are arrays of `[name, value]` pairs in wire order. The values of `Authorization`, `Proxy-Authorization`, `Cookie` and `Set-Cookie` are the literal string `"<masked>"`; the real value is only returned by `reveal_header`.
- `req_preview` / `resp_preview` are `{kind, text?, content_type?, encoding?, truncated}`. `kind` is `none`, `text` (with `text`), `binary` (with `content_type` when known) or `compressed` (with `encoding`, a `Content-Encoding` the daemon could not decode). The preview is at most 16 KiB after decompression; `truncated` is true when it is shorter than the content.
- `app_key` and `app_name` are the selected app the connection was inspected for (one of the client's keys in `apps`), not necessarily the process that opened the socket (for example a browser's networking helper); the same key is used in `pinned`, `tls_failed` and `cert_errors`, and it matches the `app` key the flow is shown under.
- `state` is `complete`, `partial` (the connection ended early) or `unparsed` (the bytes were relayed but are not HTTP/1.1 the daemon could parse).
- `req_size` and `resp_size` are the body bytes seen.

**Secrets.** Decrypted content is held in the daemon's memory only (at most 5,000 exchanges / 64 MiB, oldest dropped first); it is never written to disk or logged. Credential header values leave the daemon only in a `header_value` reply.

Error codes added with TLS inspection: `existing_proxy` (another proxy is already configured, so inspection did not start) and `ca_missing` (the action needs the CA and none exists). `unavailable`, `not_found`, `invalid_request` and `busy` are reused.

### Threat intel (still protocol 1)

Threat intel is additive: nothing in v1 changed. The daemon keeps a local copy of three abuse.ch lists (Feodo Tracker, URLhaus, ThreatFox), downloads them only on `update_intel`, and compares this Mac's connections and DNS names with them; a match is an alert (`tool_id` `intel.match`, see Alerts). Watch-only: nothing is blocked. The capability string is `intel` and the topic is `intel`; clients check `welcome.capabilities` before subscribing. Subscribing sends an `intel_status` first, then one as each list starts downloading and one when the update ends.

| Client → daemon | Notes |
|---|---|
| `get_intel_status` | replies `intel_status` |
| `update_intel` `{abuse_ch_key?}` | downloads the lists; replies `intel_status` (`updating: true`). `abuse_ch_key` is 1..=128 characters from `A-Z a-z 0-9 - _ .`; without it (and without `abuse_ch_key` in `netsecd.toml`) URLhaus and ThreatFox are skipped with the state `needs_key`. Errors: `unavailable` in replay mode or with `intel.enabled = false`, `busy` while an update runs, `rate_limited` less than 5 minutes after the last successful download (the message says when it can run again) |
| `cancel_intel_update` | replies `ok`, also when no update runs. Lists finished before the cancel are kept |

| Daemon → client | When |
|---|---|
| `intel_status` `{feeds, updating, total, progress?}` | reply to the requests above and the `intel` topic. `feeds` is one entry per list: `{id, name, entries, updated_ms?, state, error?}`. `id` is `feodo`, `threatfox` or `urlhaus`; `state` is `ok`, `needs_key`, `failed` or `never`; `entries` are the entries in use (a failed list keeps its previous ones); `error` says why the last update of that list failed and names the list, never a URL. `total` is the entries over all lists. `progress` is the list being downloaded while `updating`, otherwise a note such as `update cancelled` |

Each list is independent: one failing (HTTP error, a file without the expected columns, an empty file) keeps its previous entries and never affects the others. In replay mode stored lists are still matched; only updates are refused.

**Secret.** `abuse_ch_key` may appear in the `update_intel` request only. It travels inside the download URL, so the daemon never logs a URL or puts one in an error; it is never returned in any reply, push or alert.

### Alerts (`finding`)

`tool_id` names the source: `scan.detect`, `rules`, `devices.scan` or `intel.match`. `title` and `detail` are ready to show. `data` holds tool-specific fields:

- `scan.detect`: `kind` (`port_scan`, `host_sweep`, `arp_sweep`, `ping_sweep`), `source_ip`, `source_mac`, `count`, `window_secs`, `probe_types` (`syn`, `fin`, `null`, `xmas`, `udp`) and `sample` (`target` and `ports`, or `targets`).
- `devices.scan`: `network`, `mac`, `ip`, `check_id`, `port`, `evidence` and `remediation`. The alert key is `device:<network>:<mac>:<check_id>[:<port>]`. `check_id` is a risk (for example `telnet.open`, `smb.v1`, `tls.expired`) or a change (`change.new_device`, `change.new_port`).
- `rules`: `rule_name`, `action`, `enforced`, `host`, `remote_ip`, `remote_port`, `proto` and `target` (the pf target). A block that came from a DNS answer has `addresses` and `source: "dns"` instead.
- `intel.match`: `indicator`, `kind` (`ip`, `ip_port` or `host`), `feed` (`feodo`, `threatfox`, `urlhaus`), `feed_name`, `threat`, `first_seen`, `list_updated_ms` and `source`: `flow` (with `remote_ip`, `remote_port` and `host` when the match was the TLS server name or DNS name) or `dns` (with `host` and `query`). The alert key is `intel:<indicator>:<app key or ->`, so each indicator is one alert per app and repeats raise its `count`. Severity is `high` for Feodo Tracker and ThreatFox `botnet_cc` entries, `medium` otherwise.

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
