# Phase 5 — TLS inspection (watch-only, opt-in per app)

Status: design, awaiting approval (builder check done). Date: 2026-12-17.

## 1. Intent

netsec already shows **who** an encrypted connection talks to (SNI, ALPN,
TLS version, JA4 — Phases 1–2). Phase 5 lets the owner of this Mac see
**what** a chosen app sends and receives over HTTPS: tracking, telemetry,
data leaving the Mac. It is a local, opt-in inspection tool for the Mac it
runs on, in the same family as Proxyman or Charles, integrated with
netsec's flow view.

It decrypts traffic, so it is the most sensitive part of netsec. The design
is shaped by keeping that power small: off by default, one app at a time if
the user wants, never on other machines' traffic, nothing decrypted written
to disk, nothing modified.

## 2. Goals

1. **Opt-in per app.** The user picks which apps are inspected (by bundle id,
   or executable path for non-bundled tools). Nothing is decrypted for any
   other app. With no app selected, Phase 5 is fully inactive (no proxy
   setting, no listener).
2. **Local CA the user trusts themself.** netsec generates a CA on this Mac.
   The private key is root-only. netsec never adds it to the trust store; the
   app exports the public certificate and walks the user through trusting it
   in Keychain Access, then shows whether it is trusted. One action removes
   the CA (key, cert, inspection off) and the README lists manual removal
   steps with a verify command for each.
3. **Watch-only.** Requests and responses are passed through unchanged. No
   blocking, rewriting, injection or replay. Blocking stays with the Phase 2
   rules engine.
4. **See the exchanges.** For each inspected connection: method, URL, status,
   request/response headers, sizes, timing, and a bounded body preview. Shown
   on a new TLS Inspection page and linked from the existing Flow inspector.
5. **Never break what can't be inspected.** Pinned apps, non-HTTP protocols
   and bypassed domains are tunnelled byte-for-byte, with the original
   certificate.

## 3. Non-goals and anti-goals

- **Not a network-wide interceptor.** The proxy listens on loopback only. It
  never inspects traffic of other devices, and Phase 6's client-network work
  never uses it. Anti-goal: anything that turns netsec into a tool for
  intercepting other people's traffic.
- **No modification of traffic** (see goal 3).
- **No persistence of decrypted content.** Exchanges live in daemon memory,
  bounded. The app may export a selection on the user's explicit action;
  the daemon never writes decrypted content to disk or logs.
- **No QUIC/HTTP-3 decryption.** Apps going through an HTTP proxy use TCP;
  QUIC that bypasses the proxy is out of scope.
- **No silent trust.** netsec never runs `security add-trusted-cert` or edits
  the trust store itself.
- **No weakening of upstream security.** The proxy verifies the real server's
  certificate exactly as strictly as the app would. A failure is surfaced to
  the app as a failure, never papered over.

## 4. Constraints

- Rust daemon (root) + SwiftUI app, protocol v1 additive-only, the app never
  touches traffic itself (README).
- `#![deny(unsafe_code)]` in new crates; FFI only where the project already
  isolates it (the SystemConfiguration FFI in `crates/dns/src/sysdns/ffi.rs`).
- Fail-open: if the daemon stops or crashes, apps must regain direct network
  access without user action.
- Existing per-app attribution in Live Flows must keep working for apps whose
  traffic goes through the proxy.
- Dependencies: reuse the workspace's `rustls`/`tokio-rustls` (ring),
  `x509-parser`, `tokio`; new crates need the user's approval before download
  (organisation rule).

## 5. Approaches considered

**A. System HTTP/HTTPS proxy + per-app decision inside the proxy (chosen).**
netsec sets the system proxy to a loopback listener while at least one app is
selected. Every app that honours the system proxy then connects via
`CONNECT host:443`. The proxy identifies the connecting process from the
loopback socket (the existing `procmap` socket table: local port → pid →
`app_info`) and decides: selected app and not bypassed → terminate TLS with a
leaf certificate minted for the host and open its own verified TLS to the
server; otherwise → plain tunnel, untouched.
- + No kernel/system extension, no Apple entitlement; fits the daemon.
- + Fail-open is possible if the setting is a temporary dynamic-store entry
  (the Phase 4 pattern) — **to be proven by a spike** (§10).
- − While active, *all* proxy-aware apps' HTTPS passes through netsecd (most
  just tunnelled). Attribution must be carried across (§6.4).
- − Apps that ignore the system proxy are not inspected (documented limit).

**B. pf `rdr` of TCP 443 to the proxy (transparent).** Catches apps that
ignore the proxy, but pf cannot select by app (only by uid), so all HTTPS is
redirected; the original destination needs `DIOCNATLOOK`; a daemon failure
can blackhole HTTPS until the anchor is flushed. Rejected for v1: larger
blast radius, weaker fail-open.

**C. NetworkExtension transparent proxy (`NETransparentProxyProvider`).**
True per-app routing, but needs a signed system extension, Apple-granted
entitlements and a different process model (Swift extension). Rejected: not
compatible with this project's distribution and architecture.

## 6. Design

### 6.1 Components

- **`crates/tlsi`** (new, `#![deny(unsafe_code)]`): CA management, leaf
  minting + cache, the proxy (CONNECT handling, tunnel vs intercept), HTTP/1.1
  exchange parsing, the bounded exchange store. Pure enough to test against
  local fixtures (a test server with its own test CA).
- **Daemon `tlsi` actor** (`crates/daemon/src/tlsi.rs`): owns config and
  state, the proxy task, the system-proxy setting, and the IPC handlers;
  publishes on a new topic.
- **System proxy setting:** written through the existing SystemConfiguration
  session code (extend `crates/dns/src/sysdns`, or move the shared session to
  a small shared module) as a temporary entry that vanishes with the
  process. Written only while ≥1 app is selected and the CA exists.
- **App:** a TLS Inspection page (CA setup and trust state, app selection,
  bypass list, exchanges list), and an "Exchanges" section in the Flow
  inspector when a flow has any.

### 6.2 CA and leaf certificates

- CA: generated on first enable (ECDSA P-256), subject
  `netsec local inspection CA (<hostname>)`, validity 2 years, basicConstraints
  CA:true pathlen 0. Key and cert stored under `CONF_DIR` (root:wheel, 0600
  for the key). Never leaves the Mac; the app receives only the public cert
  (DER/PEM) for the user to trust.
- Trust state: the daemon checks whether the CA is trusted for SSL
  (`security verify-cert` / trust settings query) and reports
  `not_trusted | trusted | missing`. Inspection only starts when trusted;
  otherwise intercepted apps would just fail.
- Leaves: minted per host on demand (SAN = the CONNECT host / SNI), validity
  ≤ 7 days, cached in memory (LRU, bounded), signed by the CA.
- Remove: deletes key + cert, clears leaf cache, deselects all apps, removes
  the proxy setting. The app then tells the user to remove the cert from
  Keychain (and the README gives the command).

### 6.3 Proxy behaviour

- Listens on `127.0.0.1` and `::1` only, on a fixed configurable port.
- Accepts `CONNECT host:port` (and plain-HTTP absolute-URI requests, which it
  forwards without inspection — v1 inspects HTTPS only).
- Decision per connection, in order:
  1. Client process not selected → **tunnel**.
  2. Host on the bypass list (default: Apple/iCloud domains; user-editable) →
     **tunnel**.
  3. Host previously marked pinned for this app (client aborted our
     handshake) → **tunnel**.
  4. Client ClientHello ALPN does not offer `http/1.1` → **tunnel**
     (v1 parses HTTP/1.1 only; we answer ALPN `http/1.1` on both legs).
  5. Otherwise → **intercept**.
- Intercept: terminate client TLS with the minted leaf; open upstream TLS
  with full verification against the system trust store (Keychain roots, not
  a bundled list, so it matches what the app would see — exact source is a
  builder/dependency question, §10). Upstream verification failure → close the
  client connection (the app sees a failure); record a "upstream cert invalid"
  event. Never fall back to an unverified connection.
- Pin detection: if the client aborts the handshake with an alert after our
  ServerHello, mark `(app, host)` pinned for the session and tunnel next time;
  show it in the UI.
- Bytes are relayed unchanged; the parser observes copies.
- Limits: concurrency cap, idle timeouts, per-connection memory bounds; a
  parse failure never affects the relay (the exchange is marked
  "unparsed").

### 6.4 Attribution

The proxy knows, per connection, the client pid/app and the host. The daemon
uses this so Live Flows keeps showing the real app: the upstream socket that
netsecd opens for a client connection is tagged with the client's app info,
and loopback legs to the proxy are hidden from the flow list (or folded into
the app's flow). Tunnelled connections are attributed the same way. Exact
mechanism is left to the builder; the requirement is that turning inspection
on does not change which app Live Flows shows for any connection.

### 6.5 Exchanges, privacy in the UI

- Record per exchange: time, app, host, method, path+query, status, request
  and response headers, sizes, duration, and body previews capped at 16 KiB
  each (decompressed when gzip, deflate or br; text types shown as text; binary as size + type).
- Credential-bearing headers (`Authorization`, `Proxy-Authorization`,
  `Cookie`, `Set-Cookie`) are **masked by default** in what the daemon sends
  to the app; the user can reveal them per exchange (the daemon sends the
  value only on that explicit request). Bodies are shown as captured.
- Store: in-memory ring, bounded by count and bytes (defaults 5,000 exchanges /
  64 MiB); oldest dropped first. Cleared when inspection stops, on daemon
  restart, and on a "Clear" action.
- Export: the app can export selected exchanges (HAR) via a save panel on the
  user's action. The daemon never writes them.

### 6.6 Protocol (v1, additive)

New client messages (names indicative; builder fixes them):
`GetTlsiStatus`, `CreateCa`, `RemoveCa`, `ExportCaCert`,
`SetInspectedApps { apps }`, `SetBypassDomains { domains }`,
`GetExchanges { filter }`, `RevealHeader { exchange_id, name }`,
`ClearExchanges`. Server: `TlsiStatus` (ca state, trust state, proxy active,
selected apps, bypass list, pinned list, counters), `Exchanges`,
`HeaderValue`. Topic `tlsi` for status and new exchanges. Capability `tlsi`.

### 6.7 Fail-open and safety

- The proxy setting exists only while the daemon runs and inspection is on;
  it is a temporary dynamic-store entry (spike must confirm apps honour it and
  that it disappears when the daemon dies).
- If the listener cannot start, the setting is not written.
- Stopping inspection (deselecting the last app, removing the CA, `--no-tlsi`,
  daemon shutdown) removes the setting before closing the listener.
- Config `[tlsi] enabled` (default true but inactive until apps are chosen),
  `port`, store limits, default bypass list.

### 6.8 Decisions settled after the builder check (controller's calls)

- **Which processes count as a selected app.** The app key is the one the
  rules engine already uses (signing identifier, else executable path).
  A connecting pid matches if it *or its responsible process* (macOS
  responsibility: e.g. `com.apple.WebKit.Networking` → Safari, Chrome helpers →
  Chrome) is selected. Shared system daemons (`nsurlsessiond`, `trustd`,
  `cloudd` and similar) never match through another app; they are inspected
  only if the user selects them explicitly. The picker shows apps by name with
  their key.
- **Only the configured user's processes.** A connection is intercepted only
  if the client process runs as `allowed_uid`. Other users' and root's
  processes are always tunnelled. This is check 0 in the §6.3 order.
- **Trust lives with the user; the app checks it.** The user trusts the CA in
  their login keychain (no admin password). Because the daemon (root) cannot
  see the user's trust settings, the **app** evaluates trust as the user and
  shows the state; the app does not let an app be selected until the CA is
  trusted. The daemon does not gate on trust.
- **Upstream verification** uses the system trust store as root sees it
  (system roots + System keychain). Roots that exist only in a user's login
  keychain (e.g. a corporate root) are not seen: such hosts fail when
  intercepted, are reported in the UI, and can be bypassed. Upstream chains
  that end at netsec's own CA are always rejected.
- **Existing proxy / PAC / VPN proxy.** If the effective system proxy
  configuration (`scutil --proxy`) already has an HTTP/HTTPS proxy or
  automatic proxy configuration when inspection would start (or when the
  network changes), netsec **does not activate** and the page says why.
  No chaining in v1.
- **Rules, alerts and flow metadata for proxied connections** must still see
  the real app and the app's own ClientHello: the proxy passes the client's
  app identity and its parsed ClientHello (SNI, ALPN, version, JA4) into the
  flow/rules pipeline for the connection, so JA4, rules and alerts behave as
  they would without the proxy. netsecd's upstream ClientHello is never
  presented as the app's.

## 7. What the user sees

- **TLS Inspection page** (new, under Protect):
  - CA card: missing → "Create CA"; not trusted → "Export certificate" +
    step-by-step trust instructions + live trust state; trusted → green, with
    "Remove CA".
  - Apps: a picker of apps seen in Live Flows / Apps; selected apps listed
    with on/off.
  - Bypass domains list; pinned hosts detected (per app).
  - Exchanges table: time, app, method, host+path, status, size; detail pane
    with headers (masked credential headers with Reveal) and body preview;
    Clear and Export.
- **Flow inspector:** an "Exchanges" section for flows that carried
  inspected traffic.
- A persistent indicator in the app while inspection is active.

## 8. Testing

- Unit: leaf minting (SAN, validity, chain to CA); decision order; ALPN and
  pin rules; HTTP/1.1 parser (chunked, keep-alive, pipelined, malformed);
  store bounds; header masking.
- Integration (loopback only): test CA + local TLS server; client through the
  proxy for intercept, tunnel (not selected / bypassed / no http/1.1), upstream
  cert invalid → client failure, pinned-client abort → tunnel next time.
- No live network, no trust-store changes in tests.
- Spike (manual, by the user): system proxy temporary entry honoured by
  Safari/curl and removed on daemon kill.

## 9. Removal (README)

Full-removal checklist gains: delete the CA files, remove the cert from the
System/login keychain, confirm no proxy setting remains (`scutil --proxy`).

## 10. Left to the builder / open items

- **Spike first:** does a temporary `State:` proxy entry get merged into the
  effective system proxies (`scutil --proxy`) and disappear on daemon exit?
  If not, fall back to writing the user's service proxy settings with
  guaranteed restoration, and say so before building on it.
- **Dependencies (approved by the user 2026-12-17):** `rcgen` (CA and leaf
  certificates), `rustls-platform-verifier` (upstream verification against
  the macOS trust store, ring provider), `flate2` and `brotli` (body
  decompression for the preview: gzip, deflate, br; decompressed output is
  capped at the preview size so a decompression bomb cannot exhaust memory;
  zstd and unknown encodings show as "compressed, N bytes"). No others
  without asking.
- How attribution of netsecd's upstream sockets is fed into the flow table.
- Exact message names, store defaults, UI layout details.
