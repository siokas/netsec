# External posture checks — design

Date: 2026-12-19. Status: awaiting approval.

## Intent

netsec's Assessment looks at devices on a customer's private network. It says
nothing about what the customer shows to the internet. This adds a second,
separate kind of check to an engagement: the **external posture** of the
customer's domains and public addresses.

It answers three questions for the report:

1. Can someone send email that pretends to come from the customer's domain?
   (SPF, DMARC, DKIM)
2. Which hostnames of the customer are publicly known, and is a certificate
   about to lapse? (certificate transparency)
3. What does the internet already know about the customer's public
   addresses? (Shodan InternetDB, off by default)

Every finding carries numbered steps to fix it, as device findings do.

## Goals

- Domains and public addresses are part of the engagement and its
  authorisation.
- A run needs no access to the customer's network, no inventory and no CVE
  database. It can run from BACKLOG's office.
- **No packet is sent to the customer's public hosts.** Everything is a lookup
  at a third party: this Mac's DNS resolvers, crt.sh, and (if switched on)
  internetdb.shodan.io. One exception is stated in the app, README and
  report: when the Mac is on the customer's network, its DNS resolver may be
  the customer's own server.
- Each source fails on its own. A source that fails keeps its earlier
  findings and is shown as failed; it never fails the run.
- The app and the report state plainly what was sent where.

## Non-goals

- Port scanning or connecting to the customer's public hosts.
- Subdomain brute forcing, zone transfers, DNSSEC, CAA, MTA-STS, TLS-RPT,
  BIMI.
- Looking up addresses that hostnames resolve to. Only addresses the user
  entered are looked up, because shared hosting and hosted-mail addresses
  belong to someone else.
- Acknowledging external findings (device findings can be acknowledged;
  external findings are only open or resolved in this version).
- A scheduled or automatic run.

## Anti-goals

- A claim the data cannot support. In particular: "no DKIM" (DKIM selectors
  cannot be listed), or "this host is vulnerable" from a Shodan record.
- A lookup the user did not ask for. Nothing runs outside an active
  engagement, outside its time window, in replay mode, or for a domain or
  address that is not on the engagement.
- Shodan InternetDB running by default. Its terms (read 2026-12-19): free for
  non-commercial use; "If you're using the InternetDB API to make money then
  you need an enterprise license." The switch is off, and the config comment,
  README and app say why.

## Constraints

- No new third-party package. `hickory-proto` (already a workspace
  dependency, used by `crates/dns`) builds and parses DNS messages; `reqwest`
  is already a dependency of `crates/assess`.
- The daemon runs as root. Every answer from the network is hostile input:
  size caps, no panics, no unbounded recursion.
- Old app with new daemon and new app with old daemon keep working: new
  fields are optional with defaults, new messages sit behind a capability.
- `engagements.json` written by the current build must still load.
- The company name is written BACKLOG. No invented facts about the outside
  services; where behaviour is unverified the README says so.

## Approaches considered

**A. A separate external run, inside `crates/assess` (chosen).** Its own
request, its own stored results, its own gate, its own finding type whose
target is a domain or a public address. Reuses the engagement, the audit log,
the remediation style and the report.

**B. External checks as ordinary check plugins in the device run.** Rejected:
the run loop is device × port, the gate takes a private IPv4 address and
requires being attached to the customer's network, and a finding requires a
device address and MAC. A domain would have to be forced into the device
address field, and an external run would need an inventory and a CVE database
it does not use.

**C. A new crate.** Rejected for now: the feature needs the engagement, the
audit log, the report and the remediation helpers, all in `crates/assess`. A
module keeps one owner for "what is authorised".

## Design

### Engagement

Two new optional lists on the engagement (stored, protocol, app):

- `domains`: up to 16 DNS names, lower-case, no trailing dot, at least two
  labels, letters/digits/hyphens only (IDNs are entered in their `xn--`
  form), not an IP address, not under `.local`, `.lan`, `.internal`,
  `.home.arpa`, `.localhost`.
- `public_addresses`: up to 32 single IPv4 addresses that are public (not
  private, loopback, link-local, CGNAT, multicast, reserved or documentation
  ranges).

Both default to empty, so stored engagements load unchanged
(`#[serde(default)]`).

The private ranges (`scope`) may now be empty when at least one domain or
public address is given, so an external-only engagement needs no made-up
range. An engagement with nothing in any of the three lists is refused. A
device assessment of an engagement without ranges is refused as today
(nothing is in scope). *(Author's call, not confirmed by the user.)*

Every change of ranges, domains or addresses on an existing engagement
writes an audit entry (check id `engagement.scope`, the new lists as the
target text, nothing sent). `create_engagement` and `update_engagement` take both
as optional fields. The engagement sent to the app carries both.

The same person and note authorise them: the report's Authorisation card
lists the domains and public addresses next to the private ranges.

### Gate

An external check may run only when all hold:

- assessment is allowed (not replay, not `--no-assess`, `assess.enabled`);
- `external.enabled` is true;
- the engagement is active and now is inside its time window;
- the target is on the engagement's `domains` or `public_addresses`;
- no device assessment and no other external run is in progress for any
  engagement (one job at a time, as today).

It does not require the customer's network, an inventory or a CVE database.

### The run

`start_external {engagement_id}` runs these steps in order; `cancel_external`
stops between lookups.

| Step | Source | Runs when | Sent |
|---|---|---|---|
| `email` | DNS | engagement has domains | TXT/MX queries for each domain to this Mac's resolvers |
| `ct` | crt.sh | domains, and `external.crtsh = true` (default) | each domain name, over HTTPS |
| `exposure` | Shodan InternetDB | public addresses, and `external.internetdb = true` (default **false**) | each address, over HTTPS |

A step that does not run is reported as `skipped` with the reason (no
domains, no addresses, switched off). The audit log gets one entry per check
per target, not per query: `ext.spf`, `ext.dmarc`, `ext.dkim` and `ext.ct`
per domain, `ext.exposure` per address. Each has `intrusive = false`, and its
`sent` text names the destination and the amount, for example "14 DNS queries
to 192.0.2.53" or "1 HTTPS request to crt.sh".

The window is checked once, when the run starts. There is no limit on how
often a run may be started beyond the one-request-per-second pacing.

**DNS client.** A small client in the new module: one question per query, UDP
with a 3 s timeout and one retry, TCP when the answer is truncated, answers
capped at 64 KiB, the reply's id and question must match. Resolver
addresses, in this order: `external.resolvers` from the config when not
empty; otherwise the system's resolvers, read at the start of the run through
the existing reader in `crates/dns` (`sysdns`), which works whether or not
netsec's forwarder is running; when the forwarder is on, the real upstreams
it forwards to, never 127.0.0.1. Loopback addresses are dropped. No resolver
left: the `email` step fails with that message. NXDOMAIN and
an empty answer are results, not failures; SERVFAIL, timeout and a malformed
reply are failures of that lookup.

**HTTPS client.** Same rules as the threat-intel download: https only, no
`Referer`, redirects only to the same host (at most 5), 30 s timeout, body
capped at 16 MiB for crt.sh and 64 KiB for InternetDB, errors reduced to a
category. At most one request per second per service.

### Checks and findings

Severity and wording below are the design; exact strings are the builder's.
Every finding has remediation steps (one per line).

**SPF** (`ext.spf`, TXT at the domain, records starting `v=spf1`):

| Condition | Severity |
|---|---|
| No SPF record | Medium |
| More than one SPF record (receivers treat this as an error) | Medium |
| Ends in `+all`, or has a bare `all` | High |
| `?all`, or no `all` and no `redirect` | Medium |
| More than 10 DNS-querying terms, following `include`/`redirect` (depth ≤ 10, ≤ 30 lookups in total, loops detected) | Low |
| Uses `ptr` | Low |

`~all` and `-all` raise nothing.

**DMARC** (`ext.dmarc`, TXT at `_dmarc.<domain>`, records starting
`v=DMARC1`):

| Condition | Severity |
|---|---|
| No DMARC record | Medium |
| More than one DMARC record | Medium |
| `p=none` | Medium |
| `p=quarantine` or `reject` with `pct` below 100 | Low |
| `sp=none` while `p` is stricter | Low |
| No `rua` address | Low |

The domain entered is taken as the organisational domain; there is no walk up
to a parent domain.

**DKIM** (`ext.dkim`, TXT at `<selector>._domainkey.<domain>`): tries a fixed
list of about 20 common selectors (for example `default`, `selector1`,
`selector2`, `google`, `k1`, `s1`, `s2`, `mail`, `dkim`, `smtp`) plus
`external.dkim_selectors` from the config.

| Condition | Severity |
|---|---|
| No key found among the selectors tried | Info, worded as "not found among N common selectors", with the note that a key under another selector cannot be ruled out |
| A key shorter than 1024 bits | Medium |
| A key of 1024 bits | Low |

Key size is estimated from the length of the decoded `p=` value (RSA only;
`k=ed25519` raises nothing; an empty `p=` is a revoked key and is ignored).

**No MX** is not a finding; whether the domain has MX records goes into the
evidence, because SPF and DMARC matter for spoofing either way.

**Certificate transparency** (`ext.ct`): one request per domain,
`https://crt.sh/?Identity=<domain>&deduplicate=Y&output=json` (this form
answered with JSON on 2026-12-19; it is not documented by crt.sh, so the URL
is a config value). From each entry: `name_value` (one name per line),
`not_before`, `not_after`. Names are kept when they are the domain or under
it; a leading `*.` is kept as written.

- The run stores up to 500 hostnames per domain (and says so when cut).
- Info finding per domain: "N hostnames appear in public certificate logs",
  evidence lists up to 50, remediation asks the customer to confirm each is
  known and still needed.
- Low finding per hostname (at most 20 per domain) when its newest
  certificate expired within the last 30 days or expires within 14 days, and
  no newer one is logged. Wording says a renewal may not be logged yet.

**Exposure** (`ext.exposure`): `GET https://internetdb.shodan.io/<address>`,
fields `ports`, `cpes`, `hostnames`, `tags`, `vulns`. Shodan says the data is
refreshed weekly.

- Info finding per address: the open ports, hostnames and tags Shodan lists.
- One finding per address when `vulns` is not empty: lists the CVE ids (up to
  30), worded as "Shodan associates these CVEs with the software it saw; not
  verified by netsec". Severity High when any listed CVE is in the local CVE
  store's known-exploited list, otherwise Medium. Works without a CVE store
  (Medium).
- The local CVE store is opened read-only when its file exists; a missing,
  empty or unreadable store means Medium, never a failed step.
- A 404 is taken as "no data for this address" and raises nothing. (How
  InternetDB answers for an unknown address is not confirmed; any other
  status is a failure of that lookup.)

### Stored results

`external.json` next to `assessments.json` (path in config, atomic write,
mode 0600), one record per engagement: when it last ran, per-step state
(`ok`, `failed`, `skipped`, with a message and the time), hostnames per
domain, and findings.

An external finding: `check_id`, `target` (the domain, hostname or address),
`severity`, `title`, `evidence`, `remediation`, `state` (`open` or
`resolved`), `first_seen_ms`, `last_seen_ms`. Its key is
`<target>|<check_id>|<condition>`.

A finding from an earlier run that is not raised again becomes `resolved`
only if its step finished `ok` for that target in this run. A failed,
skipped or cancelled step changes nothing. A hostname's certificate finding
resolves only when the domain's crt.sh answer was read whole (not cut at the
500-hostname or 16 MiB cap). A damaged `external.json` is
reported and never overwritten by a run.

### Protocol

Capability `external`. New client messages: `start_external {engagement_id}`,
`cancel_external`, `get_external {engagement_id}`. New server message
`external_posture` (the stored record plus `running` and a short `progress`
text), sent as the reply and pushed on a new topic `external` while a run is in
progress, so an app that only knows the `assess` topic never receives it.
Device runs and external runs share the daemon's existing single job slot;
starting one while the other runs answers `busy`. Errors use the existing codes (`not_authorised`, `busy`,
`unavailable`, `not_found`). `create_engagement`, `update_engagement` and
the engagement item gain `domains` and `public_addresses`. Schema and
fixtures are regenerated.

### Config

```toml
[external]
enabled = true
path = "/usr/local/etc/netsec/external.json"
crtsh = true
crtsh_url = "https://crt.sh/?Identity={domain}&deduplicate=Y&output=json"
# Shodan InternetDB is free for non-commercial use; Shodan says that if you use
# the InternetDB API to make money you need an enterprise licence. Off by default.
internetdb = false
internetdb_url = "https://internetdb.shodan.io/{address}"
dkim_selectors = []
# Empty: use this Mac's system resolvers.
resolvers = []
```

URLs must be `https://`. Unknown keys are rejected, as in the other sections.

### Report

- Authorisation card: adds the domains and public addresses.
- New section "External posture" after the device findings and before the
  appendix, only when the engagement has an external record: when it ran,
  one line per source with its state (and "not run: switched off" where that
  applies), the findings by severity with numbered steps, and the hostname
  list per domain.
- The executive summary gains one sentence with the count of open external
  findings by severity.
- A short "What was sent" note in that section: the three sources and that
  nothing was sent to the customer's systems.
- The audit appendix already prints every entry.

### App

- Engagement sheet: two more fields when creating (domains, public
  addresses), and an "Edit external scope" action on an active engagement
  that sends `update_engagement` with those two fields only.
- Assessment page, in the engagement's detail: an "External posture" card
  with Run / Cancel, one row per source with its state, the findings (same
  row and detail style as device findings, target in place of device), and a
  disclosure with the hostnames.
- Under the card, one line: what a run sends and to whom. When InternetDB is
  off, its row says it is switched off in the daemon's config and why.
- Hidden when the daemon lacks the `external` capability.

### Docs

README: a section "External posture" under Assessment (what is checked, what
is sent where, the gate, the Shodan licence note, what is not verified),
config reference, known limitations, install/uninstall file lists for
`external.json`. PROTOCOL.md: the new messages and fields.

## Not verified at design time

- InternetDB's answer for an address with no data, its rate limits, and IPv6.
- crt.sh states no terms or limits, and the query form used is not documented.
- Nothing here has been run against a live service except the two format
  probes on 2026-12-19.

## Left to the builder

File and type names inside `crates/assess/src/external/`, the exact selector
list, wording of titles and steps, how the daemon hands the resolver
addresses to the run, the app's layout details, and test structure (canned
DNS and HTTP stand-ins; no test contacts the network).
