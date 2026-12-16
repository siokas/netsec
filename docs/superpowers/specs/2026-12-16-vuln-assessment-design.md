# Phase 6: vulnerability assessment and reports — design

Date: 2026-12-16. Status: draft for approval.

## 1. Intent

Phase 3 (Devices) discovers hosts, open ports, service banners, TLS
certificates and configuration risks, and stores them in `inventory.json`.
It is deliberately read-only: it never logs in and never sends a payload.

Phase 6 turns that inventory into a **vulnerability assessment**: it matches
the detected services against a local database of known vulnerabilities
(CVEs), detects default-credential exposure and runs safe active
verification under authorisation, and produces a **client-facing report**.
netsec never attempts a login and ships no credential-attack or exploit code.

BACKLOG uses this for paid assessments on clients' networks and on its own
office. The report goes to a client, so it is BACKLOG-branded, has an
executive summary and technical detail, and records who authorised the
work and when.

The central control is the **engagement**: a record of scope (which
networks), who authorised it, and the time window. Nothing active happens
outside an in-scope, in-window engagement, and intrusive checks run only
when opted in for that engagement.

## 2. Goals

1. An **engagement** record: scope CIDRs, authorised-by, start/end time,
   client name, and a per-engagement set of enabled intrusive checks.
2. A local **CVE database** built from two public feeds, updated on the
   user's command:
   - **NVD** (National Vulnerability Database) API 2.0 — the CVE corpus and
     the affected-product (CPE) data that drives version matching.
   - **CISA KEV** (Known Exploited Vulnerabilities) — flags a CVE as known
     to be exploited in the wild.
3. A **check-plugin model**: each check declares its id, severity, what it
   sends, and whether it is intrusive. Intrusive checks need
   per-engagement opt-in.
4. The built-in checks:
   - **Version → CVE** matching against the local database (passive: uses
     only what Phase 3 already gathered).
   - **Default-credential exposure detection** (no login): flag a device as
     likely exposed to default credentials from what the safe probes already
     show — a login surface present (HTTP auth or a password form) on a
     product/version known to ship with factory defaults, or a service that
     requires no authentication at all. netsec does **not** attempt a login.
     (User decision, 2026-12-17: detect, don't log in. Active credential
     login is left as a documented plugin point BACKLOG supplies per
     engagement; it does not ship built-in.)
   - **Safe active verification**: confirm a service behaves consistently
     with a vulnerable version, without delivering a payload that could
     take it down (intrusive; opt-in).
5. **Findings** reusing Phase 3's shape (`check_id`, `severity`,
   `evidence`, `remediation`) plus the affected device, port, and — for
   CVE findings — the CVE id, a confidence level, and the KEV flag.
6. A **report** export: branded HTML, with PDF produced by the app.
   Executive summary, findings by severity, per-device detail, evidence,
   and the engagement's authorisation record.
7. An **Assessment** page in the app: engagements, the CVE-database state
   and update, run controls, a findings view, and report export.

## 3. Non-goals (this phase)

- **Shipping weaponised exploit modules for named CVEs.** The plugin model
  supports intrusive proof-of-concept checks, and the user can add their
  own per engagement, but netsec does not ship code that delivers an
  exploit payload for a specific CVE. (User decision, 2026-12-16.)
- Scanning or discovery of its own. Phase 6 reads the Phase 3 inventory;
  the user runs a Devices scan first. (Approach A.)
- Scheduled or recurring assessments. A run starts only when the user
  clicks **Run**.
- Authenticated scanning (SSH/WinRM into hosts to read their patch level).
- Agent-based assessment.
- Fixing anything. The report recommends; it does not remediate.

## 4. Anti-goals (a failure even if it works)

- An active check that runs against a host **outside** the engagement scope
  or **outside** the time window. The gate must make this impossible, not
  merely discouraged.
- An intrusive check that runs without explicit per-engagement opt-in.
- Locking out an account or crashing a device through a check the user
  believed was safe. Intrusive checks state what they send; the safe tier
  never sends anything that can take a service down.
- Sending any client or scan data to an external service. The CVE update
  only *downloads* public feeds; it uploads nothing.
- A report that overstates certainty — presenting a fuzzy version→CVE match
  as a proven vulnerability.

## 5. Constraints

- Builds on the existing workspace: Rust daemon (actor model, hub, topics,
  capabilities), protocol v1 (additive only), SwiftUI app
  (`NetsecKit` + `NetsecApp`).
- The daemon runs as root. Active checks reach the network; the engagement
  gate is enforced in the daemon, not the app.
- Offline build (`cargo --offline`); new crates need the user's OK before
  download.
- `#![deny(unsafe_code)]` stays; this phase adds no FFI.
- Commit by path; branch off `master`; never merge or push unasked.
- Report text is for external readers: professional, plain, no hype
  (BACKLOG house style). The report is BACKLOG-branded.

## 6. Approaches

- **A (chosen): a new `netsec-assess` crate and an `assess` actor that read
  the Phase 3 inventory.** Engagements, checks, CVE matching and the report
  generator live in the new crate. The read-only Devices tool stays
  read-only; everything active or intrusive sits behind one boundary with
  the engagement gate. Reuses all of Phase 3's scanning and its network
  guards.
- **B (rejected): fold assessment into `netsec-scan`.** Less wiring, but it
  merges the safe read-only inventory tool with the active/intrusive tool
  and erases the line the Devices design drew on purpose.
- **C (rejected): a standalone assessment that scans for itself.**
  Independent, but duplicates the scanner and its safety guards
  (private-IP-only, network-changed detection, rate limits); two copies is
  how a scan escapes scope.

## 7. Design

### 7.1 Engagement record (the gate)

An engagement is the authorisation envelope. Stored in
`engagements.json` (in `CONF_DIR`, root-owned 0600, atomic write, same
pattern as `inventory.json`).

```
Engagement {
  id,                  // uuid
  client,              // "Acme Ltd" (shown on the report)
  scope: [CIDR],       // private IPv4 only, validated like scan targets
  authorised_by,       // free text: name/role who signed off
  authorisation_note,  // optional: ticket, email ref, SOW line
  starts_ms, ends_ms,  // the window; active checks refused outside it
  intrusive: [check_id],  // which intrusive checks are opted in
  created_ms,
  state: active | closed,
}
```

The gate, enforced in the `assess` actor before any active check:
- There is an engagement whose state is `active`.
- The target device's IP is inside one of its `scope` CIDRs.
- `now` is within `[starts_ms, ends_ms]`.
- For an intrusive check, its `check_id` is in the engagement's
  `intrusive` list.
- **For any check that sends traffic** (every intrusive check, and any
  active verification), the Mac is **attached right now** to a network
  whose CIDR is in scope **and** whose gateway MAC matches the network key
  of the inventory being assessed. This reuses Phase 3's live
  network-changed check (gateway MAC + this Mac's address, re-checked about
  once a second). It is what stops a check against a stored
  `192.168.1.50` from hitting the wrong host when home and office are both
  `192.168.1.0/24` — an explicit anti-goal (§4). If the attached network
  stops matching mid-run, the run halts like a scan does on `network
  changed`. (Decision, not builder's call: dictated by the anti-goal.)

Scope stays a list of **CIDRs**, because that is what a statement of work
authorises. The home/office collision is resolved at run time, not by
pinning a gateway MAC at engagement creation (you may create the
engagement off-site): a run assesses only the **currently-attached**
network whose CIDR is in scope, against the inventory whose key
(`<cidr>@<gateway-mac>`) matches that attached network. Scope CIDRs are
validated the way scan targets are (private IPv4 only).

A **passive** check (version→CVE) sends nothing new, so it runs against the
stored inventory **without** requiring attachment, and is not blocked by
the time window — but it still requires an `active` engagement whose scope
covers the devices, so every finding in a report is tied to an
authorisation record.

Every active check writes an **audit line** to an append-only
`assess-audit.log` (`VAR_DIR`, 0600): timestamp, engagement id, target
IP:port, check id, intrusive flag, and a one-line description of what was
sent (never a captured credential value). This is the record that a
check ran within its authorisation.

### 7.2 Check-plugin model

```
trait Check {
    fn id(&self) -> &'static str;          // "cve.match", "cred.exposure", "verify.http.unauth", ...
    fn severity_hint(&self) -> Severity;   // may be overridden per finding
    fn intrusive(&self) -> bool;
    fn sends(&self) -> &'static str;        // human description for the gate/audit
    fn applies(&self, dev: &DeviceView, port: &PortView) -> bool;
    async fn run(&self, ctx: &CheckCtx) -> Vec<AssessFinding>;
}
```

**Where device data comes from (settles the crate boundary).** Phase 6
does not read `inventory.json` off disk and does not share Phase 3's live
in-memory `Inventory`. When a run starts, the `assess` actor asks the
`devices` actor over the hub for a snapshot of the scoped network, and the
checks see that snapshot — the serialized `proto` device/port detail
(`DeviceView`/`PortView` are thin wrappers over `proto::Device` /
`proto::PortDetail`). That is the lossier shape (banner, http `Server`,
tls, smb/rdp/redis results, and a free-form `version: Option<String>`),
which is all `cve.match` needs. `crates/assess` therefore depends on
`crates/proto` for the device data, and on `crates/scan` only for its
probe and connector code (below) — not for its live inventory types.

`CheckCtx` carries a rate-limited, timeout-bounded connector and the CVE
store handle; a check cannot open a raw socket outside it. The connector
**is** `netsec-scan`'s existing one (`crates/scan/src/connect.rs` +
`probe/`): `verify.*` checks re-probe a live service (HTTP GET, banner
read, TLS handshake) through the same code and the same guards Phase 3
uses, so "reuses Phase 3's guards" is real reuse, not a parallel
implementation (the Approach C hazard). `crates/assess` depends on
`crates/scan` for this.

Checks are registered in a table. The actor, for each device/port in the
snapshot, asks each check `applies`, runs the gate, and runs the check.

Built-in checks:
- `cve.match` (passive) — version→CVE from the local DB.
- `cred.exposure` (passive, no login) — from the existing device/port
  inventory only: flags a port whose product/version is on a **small,
  curated known-default-shipping list** AND that presents a login surface
  (HTTP `auth_scheme`/`password_form`), or a service exposed with no
  authentication. It sends no new traffic and attempts no login; the finding
  reads "potential — verify default credentials manually". Active login is a
  documented plugin point, not shipped.
- `verify.*` (intrusive, safe) — confirm a version/behaviour without a
  destructive payload (e.g. an unauthenticated endpoint returns the
  expected 200, a banner matches a build). Each states exactly what it
  sends.

### 7.3 CVE database (NVD + CISA KEV)

- Store: **SQLite** at `CONF_DIR/cve.db` (root-owned 0600), via `rusqlite`
  (bundled SQLite, no system dep).
- Tables: `cve(id, published, modified, cvss, severity, summary, kev bool,
  kev_added)`, `cpe(cve_id, vendor, product, version_start, version_end,
  version_start_incl, version_end_incl)`, `meta(key, value)` holding the
  last-update timestamps per feed.
- **Update** (user command `update_cve_db`):
  - NVD API 2.0, paged, `lastModStartDate` = last update (first run =
    full). Respects NVD rate limits (6 s between pages without a key; a
    user-supplied NVD API key, if present in config, raises the rate).
  - CISA KEV: one JSON file; sets `kev` on matching rows.
  - Download happens in a `spawn_blocking`/actor task, reports progress
    (`cve_update_status`: fetching, page X, done, error), and is
    cancellable. On failure the existing DB is untouched.
  - The daemon downloads public feed data only. It sends no scan results,
    device data, or client information. The request carries a generic
    User-Agent, not the user's identity.
- First full download is hundreds of MB and slow; later updates are
  incremental and small. (User OK, 2026-12-16.)

### 7.4 Version → CVE matching

- Phase 3 gives a service product + version string per port (banner, HTTP
  `Server`, TLS, etc.), often imprecise.
- `cve.match` normalises product/vendor to CPE terms and finds CVEs whose
  CPE version range contains the detected version.
- Match is **fuzzy** — product-name and version parsing are best-effort —
  so every CVE finding carries a **confidence**: `confirmed` (an active
  `verify.*` check proved it), `likely`, or
  `potential`. The report groups unconfirmed findings under "potential —
  needs confirmation". A KEV CVE is flagged regardless of confidence.
- **How an active check raises confidence (settles the finding contract).**
  A CVE finding is keyed by `(device, port, cve_id)`, not by `check_id`, so
  a later `verify.*` result that proves the same CVE
  does not create a second row: it raises that finding's `confidence` to
  `confirmed` in place, appends its evidence, and adds its id to the
  finding's `sources` list (the check ids that contributed). A pure
  configuration finding with no CVE (e.g. `telnet.open`) is keyed by
  `(device, port, check_id)` as before. So `verify.*` checks do not emit
  their own findings; they annotate the `cve.match` finding they confirm.

### 7.5 Assessment run

- Input: an active engagement + the Phase 3 inventory snapshot for the
  currently-attached, in-scope network (§7.1). If there is **no** inventory
  for that network, the run refuses with `no_inventory` and asks the user
  to scan first. If the inventory exists but its last scan is **older than
  24 h**, the run warns (`needs_update`) but proceeds if the user confirms —
  the age is shown in the report's methodology so the client sees how fresh
  the data was.
- One run at a time (like scans). Progress on a `assess` topic: device X of
  N, current check, findings so far. Cancellable; a cancelled run leaves a
  parseable partial result.
- Findings are merged into an `assessments.json` record keyed by engagement
  id, each finding keyed by `(device, port, check_id, cve_id?)` with state
  `open | acknowledged | resolved` and first/last seen, mirroring how
  Phase 3 handles device risks. Re-running updates `last_seen`; a finding
  whose condition is gone becomes `resolved`.

### 7.6 Findings

Reuse `proto::DeviceRisk`-style shape, extended:

```
AssessFinding {
  check_id, port, severity, title, evidence, remediation,  // as DeviceRisk
  device,                 // ip + mac
  cve_id?: String,
  cvss?: f32,
  kev: bool,              // CISA known-exploited
  confidence: confirmed | likely | potential,
  state, first_seen_ms, last_seen_ms,
}
```

### 7.7 Report export

- The daemon generates **branded HTML** (BACKLOG style: dark navy, cards
  with a coloured top border, a typographic **BACKLOG** wordmark header,
  page-numbered footer, Inter font, good contrast — matching the BACKLOG
  presentation style). The CSS carries a documented slot where an SVG logo
  can be inlined later; no raster asset ships in the daemon.
- **The root daemon never writes to a user-chosen path** (settles the
  security surface). `get_report {engagement_id}` returns the HTML
  **content** over IPC (one self-contained document, assets inlined). The
  **app**, running as the user, is what writes the file — through a native
  save panel — and what renders the PDF. So there is no path-traversal or
  root-owned-file surface, and the app already holds the HTML it needs to
  render. (Large reports exceed the 1 MiB frame; the builder streams the
  HTML in chunks on the `assess` topic, or writes it to a fixed
  app-readable temp file under `VAR_DIR` that the app reads then deletes —
  builder's call, but the daemon still never takes a destination path from
  the client.)
- Sections: cover (client, scope, authorised-by, window, date), executive
  summary (counts by severity, KEV highlights), findings by severity,
  per-device detail with evidence, methodology and tool version, and an
  appendix listing every check run (from the audit log) so the client sees
  exactly what was done.
- **PDF**: the app renders the HTML and exports PDF (WebKit print /
  `NSPrintOperation`), so the daemon needs no PDF engine. HTML is also
  offered as-is.
- Report text follows BACKLOG house style. Product names and URLs are real
  links.

### 7.8 Configuration (`[assess]` in `netsecd.toml`)

```
[assess]
enabled = true
engagements_path = "/usr/local/etc/netsec/engagements.json"
assessments_path = "/usr/local/etc/netsec/assessments.json"
cve_db_path      = "/usr/local/etc/netsec/cve.db"
audit_path       = "/usr/local/var/netsec/assess-audit.log"
rate_per_sec     = 20
max_in_flight    = 64
connect_timeout_ms = 3000
nvd_api_key      = ""   # optional; raises NVD update rate. Never logged.
```

Flags: `--no-assess` (build and route, but refuse all assessment),
`--engagements <path>`. Replay mode refuses assessment runs and CVE
updates. `nvd_api_key` is a credential: it is read from config, never
logged, never echoed in status, never written to the report.

### 7.9 IPC additions (protocol 1, additive)

- Capability `"assess"` in `welcome`.
- Topic `assess` (run progress + findings snapshots) and reusing `status`
  for `cve_db_status`.
- Client → daemon: `list_engagements`, `create_engagement`,
  `update_engagement`, `close_engagement`, `set_intrusive {id, [check_id]}`,
  `start_assessment {engagement_id}`, `cancel_assessment`,
  `get_findings {engagement_id}`, `acknowledge_finding`,
  `update_cve_db`, `cancel_cve_update`, `get_cve_db_status`,
  `get_report {engagement_id}`.
- Daemon → client: `engagements`, `assessment_status`, `findings`,
  `cve_db_status`, `report {html}` (the content, never a path the client
  chose; chunked or via a fixed temp file per §7.7), and error codes
  `busy`, `unavailable`, `out_of_scope`, `not_authorised`, `no_inventory`,
  `needs_update`, `network_changed`.
- Frames capped at 1 MiB: snapshots carry finding summaries; full evidence
  fetched per engagement. (Same pattern as Devices.)

### 7.10 App: Assessment page

- **Engagements list** with a "New engagement" sheet (client, scope CIDRs,
  authorised-by, note, window) and a per-engagement **intrusive-checks**
  toggle list that names what each check sends and warns which can lock
  accounts.
- **CVE database** card: last-updated date per feed, size, and an
  **Update** button with progress and cancel.
- **Run** controls: pick an engagement, see that its scope has a recent
  inventory, run, progress, cancel.
- **Findings** table: severity (icon + word), device, port, title, CVE id,
  KEV badge, confidence; inspector with evidence and remediation; acknowledge.
- **Export report**: choose HTML or PDF and a destination.
- Follows the native-Mac design rules (status always icon + word, `.help`
  on toolbar items, glass only on controls).

### 7.11 Code layout

- New crate `crates/assess`:
  `src/{lib.rs, engagement.rs, gate.rs, checks/mod.rs, checks/cve.rs,
  checks/cred.rs, checks/verify.rs, cvedb/{mod.rs, nvd.rs, kev.rs,
  match.rs}, run.rs, report.rs, audit.rs, error.rs}`.
- Daemon: `src/assess.rs` (the actor, the `AssessHandle`, the
  `SystemTime`/connector injection for tests), config `[assess]`,
  `main.rs` wiring + `--no-assess`, `ipc.rs` routing + capability,
  `convert.rs` for the new proto types.
- App: `Protocol.swift` additions, `AssessModel.swift`,
  `NetworkStore` routing, `AssessView.swift` + sheets, `RootView` entry.

### 7.12 Testing

- CVE matching: a fixture mini-DB and a table of (product, version) →
  expected CVE ids, including version-range edges and the KEV flag.
- The gate: out-of-scope IP, out-of-window, intrusive-not-opted-in — each
  refused; the matching in-scope case allowed; an audit line written.
- NVD/KEV parsing against small recorded JSON fixtures (no live network in
  tests).
- cred.exposure detection: against fixture device/port data only (no
  network, no login); flags a known-default product with a login surface;
  writes an audit line that records no credential value.
- Report generator: golden HTML for a small fixture engagement; asserts the
  authorisation record and the "potential" grouping appear.
- Swift: the model (finding merge, confidence grouping, run state) and
  protocol fixtures.

## 8. Security and responsible-use notes

- The engagement gate is the core control, enforced in the daemon. Active
  traffic is impossible without an active, in-scope, in-window engagement;
  intrusive checks additionally require per-engagement opt-in.
- netsec ships **no weaponised exploit modules** and **no credential-login code**. The active tier is safe verification only (re-probe, no payload, no login); default-credential risk is detected from existing probe data, never by logging in. The plugin model can host user-authored checks (including active credential checks) per engagement.
- Every active check is audited (append-only, root-only), so there is a
  record of exactly what was sent to whom and under which authorisation.
  The report's appendix is built from this log.
- The CVE update downloads public feeds only; no scan or client data
  leaves the Mac. The optional NVD API key is treated as a secret.
- netsec performs no logins, so it cannot lock accounts. The report states that the assessment was authorised and lists what ran (from the audit log).
- Removal: `make uninstall` already removes `CONF_DIR` and `VAR_DIR`, which
  now also hold `engagements.json`, `assessments.json`, `cve.db` and
  `assess-audit.log`. The removal checklist gains a line for the CVE DB and
  the audit log.

## 9. New dependencies (user approved download, 2026-12-16)

- `rusqlite` with the `bundled` feature (compiles its own SQLite, no system
  dependency) — the CVE store.
- `reqwest` with `rustls-tls` (async, matches the daemon's existing
  `tokio` + `rustls`) — the NVD and CISA feed downloads. Use
  `webpki-roots` for the CA trust anchors, so the client needs no platform
  certificate store and stays consistent with the offline-friendly build.
  Both are downloaded once from crates.io; after that the workspace vendors
  them in `Cargo.lock` and builds offline again.
- No CPE/version-parsing crate: a small hand-rolled parser (avoids another
  dependency; §10).

## 10. Left to the builder

- Exact NVD API 2.0 paging, rate handling and the incremental
  `lastModStartDate` bookkeeping.
- The CPE normalisation table (product/vendor aliases) and version-compare
  rules; start small and precise over broad and noisy.
- The curated known-default-shipping product list for cred.exposure detection.
- The exact HTML/CSS of the branded report, within BACKLOG style, and the
  SVG-logo slot.
- Report delivery over IPC: chunked on the `assess` topic vs. a fixed
  app-readable temp file under `VAR_DIR` (§7.7). The daemon never takes a
  destination path.
- Frame-size split between summary and detail for findings.
