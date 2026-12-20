# NIS2 readiness — design

Date: 2026-12-20. Status: approved (approach and design agreed in conversation).
Roadmap: `docs/PROPOSAL.md` section 15 (Phase 7).

## Intent

BACKLOG consultants run NIS2 readiness work for clients. netsec already produces
much of the technical evidence (Devices inventory, Assessment findings, External
posture findings, imported Nmap and Nessus results). This phase lets the
consultant, inside one engagement, see the NIS2 Article 21(2) measures broken
into controls, have the technical controls filled in automatically from that
evidence, answer the organisational controls with the client in a workshop,
track the gaps, and export a BACKLOG-branded readiness report the client acts on.

## Goals

- A NIS2 page in the app, per engagement: controls grouped by the ten
  Article 21(2) measures, each with a status.
- Automatic controls computed from data netsec already holds, each showing its
  source and when that source last ran. The consultant can override one, with a
  reason.
- Manual answers: status (met, partly met, not met, not applicable), evidence
  note, owner, priority, target date.
- A gap register: every control not met or partly met, by priority.
- An exported NIS2 readiness report (HTML, saved or printed to PDF like the
  Phase 6 report).
- *(Decided by the user.)* Everything lives in netsec for this version; nothing
  is sent to CLIENTLOG or another product.

## Non-goals

- The Article 23 incident-reporting aid (later).
- Any new traffic to client hosts. NIS2 only reads stored results.
- Integration with CLIENTLOG or other BACKLOG products.
- Legal accuracy guarantees. The catalogue is a draft until legal review.
- Translating the report into Greek (English, like the existing report, for now).

## Anti-goals

- The page or report saying or implying the client "is NIS2 compliant" or
  "certified". The report states it is a readiness assessment, that most
  obligations are organisational, and that the client's management body is
  accountable (Article 20).
- An automatic control marked **met** from absent data. No data means
  **not assessed**, never met.
- Client answers reaching logs, the audit log, or any place outside the
  root-only state file and the exported report.

## Approaches

1. **Everything in netsec (chosen).** Catalogue, evidence rules, answers and
   report in netsec, stored per engagement. One tool, one report pipeline, works
   offline at the client. Costs a new store, protocol messages and an app page.
2. **netsec exports evidence only; another product holds answers and gaps.**
   Less to build here, but the consultant needs two tools during a workshop and
   the report has to be stitched together elsewhere.
3. **Static checklist in the existing report.** Cheapest, but no answers, no
   gap tracking, no progress between visits.

The user picked approach 1.

## Design

### Catalogue (`crates/assess/src/nis2/catalogue.json`)

Shipped data, compiled in with `include_str!`, parsed once. Not code, so wording
changes need no logic change.

```json
{ "version": "2026.1", "status": "draft",
  "measures": [ { "id": "a", "article": "21(2)(a)",
                  "title": "Risk analysis and information system security policies" } ],
  "controls": [ { "id": "a.policy", "measure": "a", "kind": "manual",
                  "title": "...", "question": "...", "guidance": "..." },
                { "id": "i.assets", "measure": "i", "kind": "auto",
                  "rule": "assets.inventory", "title": "...", "question": "..." } ] }
```

- Ten measures, (a) to (j), as listed in Article 21(2).
- Roughly 3 to 6 controls per measure, about 40 in all. Each control has a
  stable `id` (`<measure>.<slug>`), a short title, the question asked in the
  workshop and optional guidance.
- `status: "draft"` is shown on the page and printed on the report until the
  catalogue has had legal review.
- Tests: the file parses, ids are unique, every control's measure exists, every
  `auto` control names a known rule.

### Evidence rules (`crates/assess/src/nis2/evidence.rs`)

Pure functions over a snapshot: the engagement, the inventory networks inside
its scope (scan times, devices, device risks), the assessment findings and last
run time, the external run, and the imports. Each rule returns
`AutoResult { status, evidence: Vec<String>, as_of_ms: Option<i64> }` where
status is `met`, `partly_met`, `not_met` or `not_assessed`.

| Rule | Control area | Result |
|------|--------------|--------|
| `assets.inventory` | (i) asset management | Devices scan of an in-scope network in the last 90 days: met; older: partly met; none: not assessed |
| `vuln.kev` | (e) vulnerability handling | open KEV finding: not met; assessment run in the last 30 days with none open: met; no run: not assessed |
| `vuln.high` | (e) | open critical or high finding: not met; only medium or low open: partly met; recent run, none open: met |
| `access.default_creds` | (i) access control | open `cred.exposure` finding: not met; recent run, none: met |
| `comms.insecure` | (j) secured communications | open device risk `telnet.open`, `smb.v1`, `smb.signing_not_required`, `rdp.no_nla`, `redis.no_auth` (and other no-auth risks): not met; scan with none: met |
| `email.spoofing` | (j) / (h) | external run with open `ext.spf`, `ext.dmarc` or `ext.dkim` findings: high severity not met, else partly met; run with none: met; no domains or no run: not assessed |
| `crypto.certs` | (h) cryptography | open `ext.ct` findings: partly met; external run with none: met; no run: not assessed |
| `exposure.public` | (e) / (j) | open `ext.exposure` findings: not met or partly met by severity; run with none: met; no public addresses or no run: not assessed |

Thresholds (90 and 30 days, severity cut-offs) are constants in the module, the
builder's call within the table above. Imported findings count as open findings
of the engagement, marked "imported, not verified by netsec" in the evidence
lines. Each evidence line names the source and the time it ran, with counts
(for example "Devices scan of 192.168.1.0/24 on 2026-12-18: 23 devices").

### Answers store (`nis2.json`)

`/usr/local/etc/netsec/nis2.json`, root, 0600, atomic writes, like
`external.json`. Keyed by engagement id, then control id:

```
Answer { status: met|partly_met|not_met|not_applicable,
         note: String (≤ 2000 chars), owner: String (≤ 120),
         priority: high|medium|low, target_date: Option<"YYYY-MM-DD">,
         override_reason: Option<String> (≤ 500), updated_ms }
```

- On a manual control, the answer is the control's status.
- On an auto control, an answer is an override and needs `override_reason`;
  the page and report show both the computed result and the override.
- Unanswered manual controls are **not answered** (shown as a gap, priority
  unset).
- Deleting an engagement drops its answers. Unknown control ids (after a
  catalogue change) are kept in the file but not shown, so a catalogue fix does
  not lose answers.
- A damaged file refuses NIS2 requests with a message saying so, and is never
  overwritten, as with `external.json`.
- Answers are not written to the audit log (they are not activity against
  client hosts) and never logged.

### Daemon

A `nis2` module inside the assess actor (`crates/daemon/src/assess/nis2.rs`),
because that actor already owns engagements, findings, the external run and
imports. Config `[nis2] enabled, path`; `--no-assess` and replay mode turn it
off. Requests work on an engagement in any state (nothing is sent anywhere).

### Protocol (still protocol 1, additions only)

- Capability `nis2`.
- `get_nis2 { engagement_id }` → `nis2 { engagement_id, catalogue: { version,
  status, measures }, controls: [ { id, measure, kind, title, question,
  guidance?, auto?: AutoResult, answer?: Answer, effective } ] }`, where
  `effective` is the status the page and report use.
- `set_nis2_answer { engagement_id, control_id, answer: Answer | null }` →
  the updated `nis2` message. Validation errors use the existing
  `invalid` error code with a message.
- `get_nis2_report { engagement_id }` → `nis2_report { html }` (one frame,
  1 MiB, as the Phase 6 report).
- Documented in `docs/PROTOCOL.md`, with fixtures in `crates/proto`.

### Report (`crates/assess/src/nis2/report.rs`)

`render_nis2_report(engagement, view, generated_ms) -> String`, pure, reusing
`report::esc` and the existing BACKLOG CSS. Sections:

1. Title: "NIS2 readiness assessment", client, date, catalogue version, and
   "Draft catalogue" when the catalogue is a draft.
2. What this is: a readiness assessment against Article 21(2); not a
   certification; organisational obligations rest with the client; management
   body accountability (Article 20).
3. Summary: counts per status, and a table of the ten measures with their
   controls' statuses.
4. Gap register: not met, partly met and not answered controls, sorted by
   priority, then target date; owner and target date shown.
5. Per measure: every control, its status, note or evidence lines, override
   reason where there is one.
6. Evidence sources: which netsec runs and imports the automatic results came
   from, with dates.

Every dynamic value is escaped.

### App

- Sidebar item **NIS2** (symbol `checkmark.seal`) under Protect, shown when the
  daemon reports the `nis2` capability.
- Engagement picker at the top (same list as the Assessment page), a draft
  catalogue banner when applicable, a summary bar (counts per status).
- A list grouped by measure; each row shows the control title, a status badge,
  and "auto" or "override" marks.
- An inspector for the selected control: the question and guidance, the
  computed result with evidence lines for auto controls, and the answer form
  (status, note, owner, priority, target date, override reason when needed).
  Saves on an explicit Save button.
- **Export NIS2 Report…** reuses `ReportExport` (save HTML or print to PDF).

## Testing

- Catalogue integrity tests.
- Each evidence rule against hand-built snapshots, including "no data" giving
  not assessed.
- Answer validation and store round trip, damaged-file refusal.
- Protocol fixtures for every new message, decoded by the Swift tests.
- Report: escaping, gap ordering, the not-a-certification statement present,
  draft marker present when the catalogue is a draft.

## Left to the builder

- Exact control list and wording within each measure (draft, flagged for legal
  review), and the rule thresholds within the table above.
- Layout details of the page and report within the structure above.
- How the snapshot is assembled inside the assess actor.
