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
← {"type":"welcome","protocol":1,"encoding":"json","daemon":"0.1.0","capabilities":["flows","apps","dns","tools","findings","rules"]}
```

The client has 2 seconds. If the protocol version or encoding is not supported, the daemon sends an `error` (`unsupported_protocol` or `unsupported_encoding`) and closes the connection.

## Messages

Every message is a JSON object with a `type`. Requests may carry an `id`, which the response echoes. Pushed events have no `id`.

| Client → daemon | Notes |
|---|---|
| `subscribe` / `unsubscribe` `{topics}` | topics: `flows`, `apps`, `dns`, `status`, `findings`, `rules`. Subscribing sends a snapshot first, then deltas |
| `get_flows` `{limit 1..5000, filter?}` | filter: `text` (≤128 chars), `proto`, `active_only` |
| `get_apps` `{window_secs 60..86400}` | the series covers at most the last hour |
| `get_dns` `{limit 1..5000, since_ms?}` | |
| `get_status`, `get_tools`, `ping` | |
| `get_findings` `{limit 1..2000, since_ms?}` | alerts, most recently updated first |
| `ack_findings` / `delete_findings` `{finding_ids}` or `{all: true}` | at most 2000 ids; replies `ok` |
| `get_rules` | replies `rules` |
| `save_rule` `{rule: RuleSpec}` | without `rule.rule_id` creates a rule, with one replaces it; replies `rule_saved` or `error` (`invalid_request`, `not_found`, `limit_reached`) |
| `delete_rule` `{rule_id}` | replies `ok` or `error` `not_found` |

| Daemon → client | When |
|---|---|
| `flows_snapshot` | on subscribe, on `get_flows`, after the client lagged |
| `flows_delta` `{seq, upserts, closed}` | every 250 ms when something changed. Closed flows stay in `upserts` with `state: "closed"` for 10 s, then their ids appear in `closed` |
| `apps_snapshot` / `apps_delta` | on subscribe / every 1 s for apps that changed |
| `dns_events` | with each batch of DNS answers |
| `status` | every 2 s |
| `finding` | an alert, new or updated (same `finding_id`, higher `count` and `last_ts_ms`) |
| `findings_snapshot` | on subscribe to `findings`, on `get_findings` |
| `findings_changed` `{acknowledged, removed}` | when any client acknowledges or deletes alerts |
| `rules` `{rules, enforcement}` | on subscribe to `rules`, on `get_rules`, when rules, their counters or the enforcement state change |
| `rule_saved`, `ok` | replies |
| `tools`, `pong`, `error {code, message}` | |

### Alerts (`finding`)

`tool_id` names the source: `scan.detect` or `rules`. `title` and `detail` are ready to show. `data` holds tool-specific fields:

- `scan.detect`: `kind` (`port_scan`, `host_sweep`, `arp_sweep`, `ping_sweep`), `source_ip`, `source_mac`, `count`, `window_secs`, `probe_types` (`syn`, `fin`, `null`, `xmas`, `udp`) and `sample` (`target` and `ports`, or `targets`).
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
