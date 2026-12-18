# Assessment: Nuclei templates (safe subset) — design

Date: 2026-12-18. Status: approved 2026-12-18, built.

## 1. Intent

Assessment finds problems in two ways today: it matches reported versions
against the CVE database, and it reads default-credential exposure from
stored probe data. It cannot see what a web interface exposes: an open admin
panel, a readable `/.git/config`, a directory listing, a debug page.

The ProjectDiscovery Nuclei templates (MIT) describe thousands of such
checks. This change lets netsec run the ones that are safe to send at a
client's devices, inside the engagement gate, the rate limit and the audit
log that every other active check uses.

## 2. Goals

1. One new opt-in check, `nuclei.http`, switched on per engagement.
2. A pinned, bundled set of templates, refreshed only by hand.
3. "Safe" is enforced by netsec, twice: when templates are imported, and by
   a bundled format that cannot express anything else.
4. Each match is a normal finding in the app and the report, naming the
   template so a reviewer can check it.
5. Works offline at a client site.

## 3. Non-goals

- Running the `nuclei` binary, or supporting the whole template language.
- Templates from the `cves` and `default-logins` folders. A `GET` path can
  itself be an exploit string, and logins are never tried.
- Protocols other than HTTP(S): no `dns`, `network`, `ssl`, `file`,
  `headless`, `code`, `javascript` templates.
- Following redirects. A template that asks for redirects is skipped.
- Extractors. Nothing is pulled out of a reply.
- User-supplied templates at run time.
- A dedicated view in the app. Findings use the existing finding list.

## 4. Anti-goals

- **No payload, no login, no exploit.** The README's promise stays true with
  this check switched on.
- **Nothing read from a device is stored.** A matched `/.env` may contain
  secrets. A finding records the template, the path and the status code,
  never any part of the reply.
- **No request outside the gate.** Every request goes through the existing
  connector (paced, bounded) and is written to the audit log first.
- **No download at build time or run time.**
- **The YAML parser never runs in the daemon.** The daemon runs as root; it
  reads only the bundled JSON.

## 5. Approaches

1. **Built-in reader of a bundled, pinned copy (chosen).** netsec converts
   the safe templates to its own small format at import time and runs them
   itself. Every request stays inside the gate, the rate limit and the audit
   log. Cost: only a subset of the template language works.
2. **Call the `nuclei` binary.** Full template support, but a third-party
   program runs as root, does its own networking outside the gate, rate
   limit and audit log, and must be installed separately. Rejected: it
   breaks the guarantees Assessment is built on.
3. **Embed the upstream YAML and parse it in the daemon.** Same reach as 1,
   but a YAML parser and the filter then run as root on every start, and the
   safe subset is a run-time decision instead of a reviewed file in git.
   Rejected for 1.

Apostolos picked 1 ("Yes, built-in", 2026-12-18).

## 6. Design

### 6.1 The bundle

`crates/assess/nuclei/` holds:

- `COMMIT`: the 40-character commit of
  `github.com/projectdiscovery/nuclei-templates` the bundle was made from.
- `LICENSE`: the upstream MIT licence.
- `templates.json`: the accepted templates in netsec's format, sorted by id,
  one per line, so a refresh gives a readable diff.
- `SKIPPED`: totals, then one line per reason with a count (for example
  `uses redirects: 579`), so a refresh shows what was left out.

`templates.json` is compiled in with `include_str!`, as Recog's XML is.

Format of one template:

```json
{"id":"git-config","name":"Git Configuration - Detect","severity":"medium",
 "remediation":"...", "paths":["/.git/config"], "any":false,
 "matchers":[{"kind":"word","part":"body","values":["[core]"],"all":true,
              "negative":false,"nocase":false},
             {"kind":"status","values":[200]}]}
```

`any` is the template's `matchers-condition` (`or`, which is also Nuclei's
default, = true; `and` = false).
`part` is `body`, `header` or `all`. `kind` is `word`, `regex` or `status`.
There is no field for a method, a header, a body or a variable, so the
format cannot carry one.

### 6.2 Import (developer machine, by hand)

`scripts/update-nuclei.sh <commit>` follows `scripts/update-recog.sh`: https
only, staged next to the destination, `COMMIT` swapped last. It downloads
the repository archive for that commit, unpacks it into a temporary
directory and runs the importer on it.

The importer is a binary in `crates/assess`, `nuclei-import`, built only with
the cargo feature `nuclei-import`, which is the only thing that pulls in the
YAML crate. The daemon never enables that feature.

It reads `http/exposures`, `http/misconfiguration` and `http/exposed-panels`
and accepts a template only when all of this holds:

- one `http` block and nothing else (`flow`, `variables`, `dns`, ... absent);
- `method` is `GET` or absent; no `raw`, `body`, `headers`, `payloads`,
  `fuzzing`, `attack`, `redirects`, `host-redirects`, `cookie-reuse`,
  `req-condition`, `unsafe`, `pipeline`, `race` or `threads` keys set;
- every path is `{{BaseURL}}` or `{{RootURL}}` followed by nothing or by a
  path made only of letters, digits and `/ . - _ ~`, at most 200 characters,
  with no `..` and no `//`. So no query string, no `%`, no other variable;
- at most 8 paths;
- every matcher is `word`, `regex` or `status`, with `part` absent, `body`,
  `header` or `all`; no `dsl`, `binary`, `xpath`, `size`, no `encoding`;
- every `regex` compiles with the `regex` crate (size limit set);
- text from the reply is required: with `and`, at least one matcher is a
  non-negative `word` or `regex`; with `or`, every matcher is. A template
  that can match on a status code alone would fire on every device;
- no tag among `intrusive`, `dos`, `fuzz`, `brute-force`, `bruteforce`,
  `default-login`, `rce`, `lfi`, `sqli`, `xss`, `ssrf`, `ssti`, `xxe`,
  `injection`, `traversal`, `oast`, `cve`;
- `severity` is `info`, `low`, `medium`, `high` or `critical`.

Extractors are dropped. Everything refused is counted in `SKIPPED`.

### 6.3 The check

`nuclei.http` in `crates/assess/src/nuclei/`, registered in
`builtin_checks()`:

- `intrusive()` is true: off until switched on for the engagement.
- `sends()`: "plain HTTP GET requests to fixed paths from the bundled Nuclei
  templates (no body, no credentials)".
- `applies()`: the port has stored HTTP data (`port.http`) and is not a
  raw-print or LPD port.

A run on one port:

1. Collect the distinct paths of all templates. Many templates share `/`,
   so each distinct path is requested once.
2. At most `nuclei_max_requests_per_port` paths (new `[assess]` setting,
   default 200, range 1 to 2000): `/` first, then in order of the highest
   severity that needs them, then of how many templates share them. When the bundle has more, the rest is not requested and
   the daemon logs how many were left out.
3. For each path: write the audit entry (`GET <path>`); if that fails, stop.
   Then send the request through the connector. The run's cancel token is
   checked between requests (it is added to `CheckCtx`).
4. Parse the reply: status, headers, body. Chunked bodies are decoded. Only
   the first 64 KB is read, as in Devices. An empty or unparsable reply
   matches nothing.
5. A template matches when one of its paths gives a reply that satisfies its
   matchers.

HTTPS ports (the port has stored TLS data) are requested over TLS. The
connector gains `get_tls`, built on the scan crate's existing TLS probe:
certificate not validated, no SNI, same deadline, as in Devices.

Compiled regexes are built on first use in a run and released when the run
ends, with the Recog patterns.

### 6.4 Findings

One finding per matched template and port:

- `check_id`: `nuclei.http/<template id>`. This keeps the existing key
  (`<ip>|<port>|check|<check_id>`) unique per template with no protocol
  change. For "did the check run here", `nuclei.http/...` counts as
  `nuclei.http`, so a finding that no longer matches is resolved by the next
  run of the check on that port.
- `severity`: the template's.
- `title`: the template's name.
- `evidence`: "Nuclei template <id> matched: GET <path> answered <status>."
  Nothing from the reply.
- `remediation`: the template's `remediation` text when it has one, else
  "Remove this resource or restrict access to it, then run the assessment
  again."
- `confidence`: `likely`. The reply was seen live, but a template can match
  a page that only looks like the product.
- `sources`: `nuclei`.

### 6.5 App, report, docs

- The engagement editor gets one more toggle: "Check web interfaces with
  Nuclei templates", with the `sends` text.
- The daemon accepts `nuclei.http` and the family `nuclei` as opt-in ids
  through the existing rule; no protocol or schema change.
- The report shows these findings like any other.
- README: a "Nuclei templates" paragraph under Assessment (what is bundled,
  what is left out, the licence line), the new setting, and the "No
  exploits, no logins" paragraph stays true and says so for this check.

## 7. Testing

- Importer: one fixture template per acceptance rule, accepted or refused
  for the stated reason.
- Matcher: word / regex / status, `and` / `or`, negative, case-insensitive,
  header / body / all, chunked body.
- Check: with the fake connector, a bundle given in the test; requests are
  deduplicated, capped, audited before sending; nothing is sent when the
  audit write fails; evidence never contains reply text; cancel stops it.
- Run: not opted in → skipped; opted in → finding; gone on the next run →
  resolved.
- The bundled `templates.json` parses and every regex in it compiles.
- Swift: the toggle list contains the new check.

## 8. Left to the builder

- Which YAML crate the importer uses (it is import-only).
- The exact wording of `SKIPPED` reasons and log lines.
- Module layout inside `crates/assess/src/nuclei/`.
