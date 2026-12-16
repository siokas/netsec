# DNS: local resolver — design (Phase 4)

Date: 2026-12-16. Status: draft for approval.

## 1. Intent

Today netsec learns names only from the DNS packets it captures (`core/names.rs`, the `dns` topic). A domain block rule waits for a DNS answer and then blocks the returned IP addresses in pf (`dns_block_rules` in `daemon/rules.rs`). That is best effort: shared CDN addresses get blocked for other sites too, and new addresses slip through until they are learned.

Phase 4 makes the Mac send its DNS queries to a small resolver inside `netsecd`. That gives:

- a **log of every query** the Mac makes through the system resolver, shown on the DNS page (today a "Coming in Phase 4" placeholder in `RootView.swift`);
- **domain blocking that holds**: a domain block rule refuses the lookup itself, before any connection exists;
- **one place where names are known**, even when the answer never crosses a captured interface in the clear.

Decisions made with the user:

1. **Fail open.** If netsec's resolver is not running, the Mac's DNS goes back to the network's own servers. Blocking and logging stop until netsec is back. The internet never stops working because of netsec.
2. **Upstream = the current network's own DNS servers** (the ones DHCP / the network configuration provides, as macOS would use them without netsec). Not an encrypted outside provider.
3. **Own rules only.** No public blocklists in this phase.
4. **Takeover by a temporary override in the system's dynamic network state** (configd / `SCDynamicStore`), not by `networksetup`. See section 6.

## 2. Goals

1. A resolver on `127.0.0.1:53` and `[::1]:53` (UDP and TCP) inside `netsecd` that forwards to the current network's DNS servers.
2. Make macOS use it as the default resolver while netsec runs, through an entry that macOS removes by itself when `netsecd` exits for any reason (crash, kill, power loss).
3. Follow network changes: when the primary network or its DNS servers change, forward to the new servers within a few seconds.
4. Answer queries that match an enabled domain block rule with **NXDOMAIN** (no upstream query), log them as blocked, count the rule hit, and raise the rule's alert if it has one.
5. A query log on the DNS page: time, name, type, result (answers or rcode), allowed/blocked (and by which rule), upstream used, and the app when it can be matched (section 7.5). Search, filter by blocked, a "Block this domain…" action, and top-domain counts.
6. Status that is always visible: resolver on/off, which upstream servers are in use, and an alert when netsec finds that DNS protection was off (section 7.4).
7. The device scanner keeps doing reverse DNS against the network's own resolver.

## 3. Non-goals (this phase)

- Public blocklists (ads, trackers, malware). Possible later phase.
- Encrypted upstream (DoH / DoT) or a choice of outside provider.
- Full recursive resolution or DNSSEC validation. The resolver forwards; it does not validate.
- A response cache beyond what is needed (see section 10). macOS mDNSResponder already caches.
- Stopping apps that bypass the system resolver (hard-coded DNS servers, their own DoH, iCloud Private Relay). Those are still seen by passive capture where possible, and pf IP blocking still covers domain rules for them.
- Taking over split DNS: per-domain resolvers set by VPNs or `/etc/resolver/*` (supplemental resolvers) keep working as before and are not logged by the resolver.
- Persisting the query log to disk.
- Rewriting answers (local overrides, custom records).

## 4. Anti-goals (a failure even if it works)

- **Breaking the Mac's internet.** Any state where the system points at netsec while netsec cannot answer must end on its own within seconds, without the user doing anything and without a second process.
- **Leaving traces in the user's saved settings.** The saved network configuration (what System Settings → Network shows and edits) is never changed.
- **Sending the Mac's queries somewhere the user did not choose.** Queries go only to the servers the current network provides. With none available, queries fail (SERVFAIL); there is no built-in fallback server.
- **Keeping a browsing history on disk.** The query log is memory only.
- **Listening beyond this Mac.** The resolver binds loopback only.
- **Trusting packet data.** Names and answers from upstream are parsed with bounds and never reach a shell, path or format string. The daemon still runs no external programs.

## 5. Constraints

- Everything runs inside `netsecd` (root). No new process, no Network Extension, no entitlements.
- Protocol version stays 1; every change is an addition.
- `unsafe` stays confined to small FFI modules, as `scan/src/route.rs` does today.
- New crates need the user's OK before download.
- `make uninstall` and the README removal checklist must cover anything Phase 4 adds. With the temporary-override approach there is no saved DNS setting to restore; the checklist line about `networksetup` is replaced with a check that the override is gone.
- Replay mode (`--replay`) never touches system DNS.

## 6. Approaches

| | How | Trade-off |
|---|---|---|
| A. `networksetup` (the original plan) | Write `127.0.0.1` as the DNS servers of each network service, save the old values, restore them on stop and uninstall. | Simple and documented. Changes the user's saved settings. Failing open needs a separate watchdog that restores the settings after a crash; if both fail, the Mac is left pointing at a dead resolver. Also breaks the "never run external programs" rule unless done through the SystemConfiguration preferences API. |
| **B. Temporary override in the dynamic store (chosen)** | `netsecd` adds a DNS entry to configd's live state with `SCDynamicStoreAddTemporaryValue`, which configd removes when the session that added it goes away. | Fail-open is automatic and immediate, with no watchdog. Saved settings are untouched and nothing needs restoring on uninstall. Less documented: needs a spike (section 7.1) to prove the entry wins over the network's DNS and disappears when the daemon dies. If the spike fails, fall back to A. |
| C. Network Extension DNS proxy (`NEDNSProxyProvider`) | A system extension in the app receives all DNS flows. | Apple's supported route and the most robust; may give the originating app. Needs a system extension, an Apple entitlement, notarization and user approval, and moves DNS out of the daemon. Too large a change for this phase. |

The user chose B.

## 7. Design

### 7.1 Spike first (gates the plan)

Before the full plan, a throwaway spike in `netsecd` (or a small root test binary) must show on this Mac (macOS 26):

1. A temporary dynamic-store entry can make `127.0.0.1` the default resolver: `scutil --dns` lists it first for the default (non-scoped) resolver, and `dscacheutil -q host -a name example.com` goes through it.
2. Which key wins. Candidates, in the order to try: a `State:/Network/Service/<own-id>/DNS` entry made primary through `State:/Network/Global/IPv4` ordering; replacing `State:/Network/Service/<primary-service-id>/DNS`; a supplemental-match-domains entry with an empty domain and the highest `SearchOrder`. Record which one works and why.
3. `kill -9` of the process removes the entry, and DNS resolution goes back to the network's servers within 2 s.
4. Supplemental resolvers (a VPN's split DNS, `/etc/resolver/*`) still work while the override is active.
5. The network's own DNS servers can still be read while the override is active (from the service's DHCP / setup state, not from the overridden key or `/etc/resolv.conf`, which will show `127.0.0.1`).

The outcome is written into section 11 of this document.

**Pass rule (builder's call).** Every check must pass. Check 3 passes only if the network's own DNS is back in use after the kill; a key layout where configd removes the network's entry along with ours (for example replacing `State:/Network/Service/<primary-service-id>/DNS`) fails it, because DNS would stay broken until the next DHCP renewal. If any check fails, stop and bring the results to the user, with approach A as the proposed fallback. The work is therefore planned in two steps: a spike-only plan first, then the full plan written against the key layout the spike found.

### 7.2 Resolver

- Binds `127.0.0.1:53` and `[::1]:53`, UDP and TCP. If the port is taken, the resolver does not start, the override is not added, and status says why.
- For each query: parse with `hickory-proto` (already a dependency); check block rules (7.3); otherwise forward to the current upstream list and relay the answer unchanged (same ID, flags, records, EDNS).
- Upstream order: the network's servers in the order macOS lists them. Try the first; on timeout (1 s, configurable) try the next; UDP truncation retried over TCP. All fail → SERVFAIL.
- Queries from `netsecd` itself never go through the override: the forwarder and the scanner talk to upstream addresses directly.
- Limits: in-flight query cap, per-query deadline, message size limits. A query flood degrades to SERVFAIL, never to unbounded memory.

### 7.3 Blocking

- A query is blocked when an enabled **block** rule's only traffic condition is a host that matches the queried name (the same test `dns_block_rules` uses today: name or any subdomain, on label boundaries). Rules that also name an app, JA4, network, direction, protocol or port are **not** applied at DNS level; they keep working through pf.
- Blocked answer: NXDOMAIN, with no upstream query.
- **Enforcement off** (`enforce.backend = "none"` or `--no-enforce`; builder's call, matching how pf blocks behave today): the query is forwarded normally, logged as "would block" with the rule id, the hit is counted and the rule's alert is raised marked not enforced. The log entry carries `blocked_by` plus `enforced: false`.
- Each blocked query counts as a rule hit and raises the rule's alert with the existing key scheme (`rule:<id>:dns:<name>`), so repeats update one alert.
- The existing pf learning from DNS answers stays. It still catches apps that bypass the system resolver.

### 7.4 System takeover and fail-open

- The DNS manager owns the dynamic-store session and the override entry (mechanism from the spike).
- It watches configd for changes to the primary service and its DNS servers. On a change it updates the upstream list, and re-adds the override if the key layout changed. A network with no DNS servers leaves the resolver running with an empty upstream list (all queries SERVFAIL, status says "no DNS servers on this network").
- *Changed after the final review: see §12 (an empty server list now fails open, and a failed start is retried).*
- Clean shutdown: remove the override first, then stop the resolver.
- Crash or kill: configd removes the entry on its own (proven by the spike).
- **Gap alert.** At start, if the previous run did not shut down cleanly while the resolver was on (a marker file under `/usr/local/var/netsec/`, so it survives a reboot or kernel panic; removed on clean shutdown and by `make uninstall`), raise one alert: "DNS protection was off" with the time of the last heartbeat and the time it came back. A heartbeat timestamp is written to the marker at most once a minute.
- Turning the resolver off from the app removes the override immediately.

### 7.5 Query log and app attribution

- Every query handled becomes a log entry: `ts_ms`, `query`, `qtype`, `rcode`, `answers`, `server`, and new fields `source: "resolver"`, `upstream: Option<Endpoint>`, `blocked_by: Option<rule_id>`, `enforced: Option<bool>`, `duration_ms`.
- `server` stays required (protocol 1 is additive only). For resolver events it is the resolver's own address (`127.0.0.1:53` or `[::1]:53`), which is the server that actually answered the app; the upstream actually asked goes in `upstream`, absent when the query was blocked or no upstream was available (builder's call).
- Kept in memory, in the hub's existing DNS log (raised to 10,000 entries for resolver events, configurable).
- **App attribution.** Almost every query arrives from mDNSResponder, not from the app. The app is filled in when it can be matched: the first new flow from a process to an address in the answer within 2 s of the answer is attributed back to the query. The `app` field may be updated after the event is first sent (a delta). Unmatched entries show no app; this is stated in the UI, not hidden.
- **Duplicates with passive capture.** When the resolver is on, passive events for the same exchange (queries to `127.0.0.1:53`, and `netsecd`'s own upstream queries) are dropped, so each query appears once. Passive events from apps that bypass the resolver are kept and shown with `source: "capture"`.

### 7.6 Device scanner

`scan/src/names.rs` takes its DNS servers from `/etc/resolv.conf`, which will show `127.0.0.1`. The scan job gets the network's own servers from the DNS manager instead (and still applies `rdns_server`, so only a resolver inside the scanned network is used). With the resolver off, the current behaviour stays.

### 7.7 Configuration (`[dns]` in `netsecd.toml`) and flags

- `allowed` (default `true`): when `false`, the resolver can never be turned on and `set_resolver {enabled: true}` returns `unavailable`, like `--no-dns`. `upstream_timeout_ms` (1000), `max_in_flight` (512), `log_len` (10000).
- Whether the resolver is **on** is not a config key: it is the choice saved by `set_resolver` (off until the user turns it on in the app). So config and app never disagree: config only says whether it may run (builder's call).
- Flag `--no-dns`: same as `allowed = false`. Replay mode implies it.

### 7.8 IPC additions (protocol 1, additive)

- Capability `resolver`.
- Client → daemon: `set_resolver {enabled: bool}` (persisted so it survives restarts), `get_resolver`.
- Daemon → client: `resolver_status {enabled, active, listening, upstream: [Endpoint], network: Option<String>, message: Option<String>, since_ms}` pushed on the `status` topic on every change.
- `DnsEvent` gains optional `source`, `upstream`, `blocked_by`, `enforced`, `duration_ms`. Old clients ignore them.
- Error codes reuse `unavailable` (replay, `--no-dns`, port in use).
- `docs/PROTOCOL.md` updated.

### 7.9 App: DNS page

Replaces the placeholder.

```
┌ DNS ───────────────────────────────── [Resolver: On ●] [Search…] [Blocked only] ┐
│ Using 192.168.1.1 (Home Wi‑Fi) · 4,812 queries · 37 blocked                     │
├─────────┬───────────────────────────┬──────┬───────────────┬──────────┬────────┤
│ Time    │ Name                      │ Type │ Result        │ App      │ Status │
│ 14:02:11│ api.example.com           │ A    │ 93.184.216.34 │ Safari   │ ✓      │
│ 14:02:10│ ads.tracker.net           │ AAAA │ NXDOMAIN      │ —        │ ⛔ Rule │
└─────────┴───────────────────────────┴──────┴───────────────┴──────────┴────────┘
  Top domains (inspector): name, count, blocked count
```

- When off: a `ContentUnavailableView` that explains what turning it on does (the Mac's DNS goes through netsec; nothing is changed in saved settings; if netsec stops, DNS goes straight back) and a **Turn On** button. Passive DNS events are still listed below when available.
- Context menu on a row: "Block This Domain…" (opens the existing rule editor prefilled with the host), "Copy Name".
- Blocked rows show the rule name and link to it on the Rules page.
- Status is always shown with an icon and a word, following the mac-design rules used on the other pages.

### 7.10 Code layout (builder may adjust)

- `crates/dns/` (`netsec-dns`): resolver (forwarding, limits), block decision trait, upstream selection. No OS code, fully testable on loopback with a fake upstream.
- `crates/dns/src/sysdns.rs` or a module under `daemon`: the dynamic-store FFI and configd watch, with `unsafe` confined there.
- `daemon/src/dns.rs`: actor wiring resolver, rules, hub, marker file and status.

### 7.11 Testing

- Resolver: forwarding, ID/flags preserved, upstream failover, TCP fallback on truncation, SERVFAIL when no upstream, limits, blocked → NXDOMAIN with no upstream traffic. All against fake upstreams on loopback high ports.
- Block decision: same cases as `dns_block_rules` (subdomains, label boundaries, rules with extra conditions not applied).
- Attribution: a flow after an answer is matched; one after 2 s or to another address is not.
- Duplicate suppression with passive events.
- Gap alert from a stale marker.
- Sysdns: an ignored-by-default integration test (needs root) that adds the override, checks `scutil --dns`, kills a child process holding the session, and checks the entry is gone.
- Swift: decoding of the new fields and `resolver_status`.

## 8. Security notes

- Loopback only; no remote client can use the resolver.
- The resolver adds no new socket permissions on the IPC side; `set_resolver` is subject to the existing peer uid check.
- A local process could flood the resolver; limits in 7.2 bound the cost.
- Upstream answers are relayed, not trusted for anything else; names used for rule matching and display go through the existing hostname character check.

## 9. Docs to update

`README.md` (DNS section: what it changes, how fail-open works, limits such as apps that bypass the system resolver and Private Relay; removal checklist: `scutil --dns` shows no netsec resolver), `docs/PROTOCOL.md`, `docs/PROPOSAL.md` ("Phase 4 as built").

## 10. Left to the builder

- Whether to cache answers at all (default: no cache; mDNSResponder caches).
- Exact timeouts, limits and log length, within the defaults above.
- Whether the dynamic-store calls use a thin FFI module (preferred, no new crate) or the `system-configuration` crate (needs the user's OK).
- Where the saved on/off choice is persisted (a small file under `/usr/local/etc/netsec`, removed by uninstall).

## 11. Spike results (2026-12-16, macOS 26, Wi‑Fi on en0)

Run with a throwaway probe (plan `docs/superpowers/plans/2026-12-16-dns-override-spike.md`, removed after this section was written). Evidence is the probe output the user pasted into the session (both runs). Network: router 192.168.1.1, DHCP option 6 = 192.168.1.1, and an IPv6 DNS server announced by the router, `fe80::1%en0`.

**Layout tried: `supplemental`.** Key `State:/Network/Service/netsec-spike/DNS`, added with `SCDynamicStoreAddTemporaryValue`, value `{ServerAddresses: ["127.0.0.1"], SupplementalMatchDomains: [""], SupplementalMatchOrders: [0], SearchOrder: 1}` (as written by the probe's code; `State:/Network/Global/DNS` then showed `SearchOrder = 0`, so configd assigns the final order itself).

**Why it wins (check 2):** configd treats a supplemental entry for the empty domain as matching every name and gives it order 0, ahead of the network's default resolver (order 200000). Supplemental matching is by most specific domain, so an entry for a real domain (split DNS) still wins for that domain.

| Check | Result | What was seen |
|---|---|---|
| 1. Becomes the default resolver | Pass | `scutil --dns` resolver #1 = `127.0.0.1` (flags `Supplemental`). `State:/Network/Global/DNS` became `{ServerAddresses: [127.0.0.1], SearchOrder: 0, __CONFIGURATION_ID__: "Supplemental: netsec-spike 0", __ORDER__: 0}`. `dscacheutil -q host -a name example.com` resolved, and the relay logged it and all normal browsing (query types 1, 28, 65, 12 and 64: A, AAAA, HTTPS, PTR, SVCB). |
| 3. `kill -9` returns to the network's DNS | Pass | Within 2 s resolver #1 was `fe80::1%en0` again, `dig` and `dscacheutil` resolved, and the netsec key was gone. No recovery needed. |
| Clean stop (SIGINT) | Pass | Key removed, resolver #1 back to `fe80::1%en0`, `dig` resolves. The probe acted on SIGINT only after the query in progress finished. |
| 4. Split DNS still works | Pass (`/etc/resolver` only) | Run 1 was inconclusive: the check ran straight after the file was created, `scutil --dns` did not list it yet and `router.spike.test` reached the relay. Run 2 waited 5 s: `scutil --dns` listed `spike.test` as its own resolver and `router.spike.test` never reached the relay. **A VPN's split DNS was not tested** (no VPN available); it uses the same supplemental mechanism, so it is expected to behave the same, but this is unverified. |
| 5. Network's DNS readable during the override | Pass | `State:/Network/Service/<service>/DNS` keys of the network's own services keep their values (`DHCP-en0` → 192.168.1.1, read during the override), and DHCP `Option_6` stays readable. The IPv6 service key (`State:/Network/Service/D5099EFE-…/DNS`) was listed during the override but its value was not printed; after the kill, Global DNS showed `fe80::1%en0` from it. `State:/Network/Global/DNS` shows `127.0.0.1` during the override. `/etc/resolv.conf` was not checked; it is expected to show `127.0.0.1` too. |

**Layout `replace-primary`: not run.** `supplemental` passed every check under the pass rule (7.1). `replace-primary` could at best repeat that, and at worst leave the IPv4 service without DNS until a DHCP renew.

**Approach IPv4 ordering / `OverridePrimary`: not tried**, because the spike plan's constraints forbid writing `IPv4`/`IPv6` keys (it changes routing).

**Verdict: approach B holds, with the `supplemental` layout.** The full build uses an own-service key `State:/Network/Service/<netsec id>/DNS` with the value above.

**What this changes in the design:**

- **Upstream servers (7.2, 7.4; this replaces 7.4's "primary service" wording).** Read them from the DNS keys of all the network's own services on the primary interface, IPv4 and IPv6 (`State:/Network/Service/<id>/DNS`; never our key, never `State:/Network/Global/DNS` or `/etc/resolv.conf`). Watch all of them, not only the primary service. The ordering macOS would use without netsec is not measured here; the builder reproduces it from each entry's order and decides how. On this network the default is the **IPv6 link-local** server `fe80::1%en0`, so the forwarder must support IPv6 upstreams, including link-local addresses with their interface scope. DHCP `Option_6` is a fallback source.
- **Reply matching (7.2, 7.11).** The router sent many duplicate or late replies. The forwarder must match each reply to its query by ID and question, and drop the rest. This adds to 7.2's "relay the answer unchanged" (a matched answer is still relayed unchanged) and needs a test in 7.11.
- **Concurrency (7.2).** The single-threaded probe made mDNSResponder repeat queries while it waited. The real forwarder handles queries concurrently (within `max_in_flight`).
- **Shutdown (7.4).** Removing the key on SIGINT/SIGTERM works and DNS switches back at once. The probe waited for the query in progress before acting; the daemon must remove the key first, without waiting.
- **Loopback address.** The override advertises `127.0.0.1` only. Binding `[::1]:53` as well (Goal 1) is harmless but unused unless also advertised; the builder decides whether to keep it.
- **Device scanner (7.6).** It takes its servers from the same per-service source, since `/etc/resolv.conf` shows `127.0.0.1` while the override is on.
- **configd pick-up delay.** configd did not list a new `/etc/resolver` file immediately but did within 5 s (not measured more finely). Goal 3's "within a few seconds" stands; the network-change watch should expect such delays and not treat one stale read as final.

## 12. Changes after final review (2026-12-16)

These override the sections named.

- **Empty server list fails open (replaces the last sentence of 7.4's second bullet).** When the selected upstream list is empty while the resolver is turned on, the override is taken off first (the forwarder stays bound), `enabled` stays true, and the status is `active: false` with the message "no DNS servers found; DNS goes straight to the network". The marker is removed while the override is off. When servers appear again, the override is added back and the message clears.
- **A failed start is retried (adds to 7.4).** While the resolver is turned on but not running, because activation failed (port 53 busy, configd session error or the session ending before its first server list) or the resolver stopped on its own, the daemon tries again after 5 seconds and then every 30 seconds. Turning the resolver off stops the retries.
- **Servers set by hand (adds to §11's upstream rule).** `Setup:/Network/Service/<id>/DNS` is read (never written); a non-empty `ServerAddresses` there replaces the service's `State:` servers, as configd's IPMonitor does.
