# Importing Nmap and Nessus results — design

Date: 2026-12-19. Status: awaiting approval.

## Intent

netsec assesses only what it can reach and read itself: IPv4 devices on the
network this Mac is attached to, over TCP, without logging in. A consultant
often also has results from other scanners for the same client: an Nmap scan
of a subnet behind another router, or a Nessus scan with credentials.

This adds an **import** to an engagement. The user picks an Nmap XML file or a
`.nessus` file; what it says about hosts inside the engagement's scope is
stored with the engagement, shown next to netsec's own findings and printed in
the same client report, marked with where it came from.

It is the first step of integrating third-party scanners. The stored record
format is tool-neutral, so a later format (OpenVAS, Qualys, Burp) is a new
parser and a new tool id, not a new pipeline.

## Goals

- One report per engagement, whatever tool produced a finding.
- Hosts and services from an Nmap file go through netsec's own CVE matching
  (KEV, EPSS, remediation steps), as devices from a Devices scan do.
  *(Decided by the user.)*
- Findings from a `.nessus` file become findings of the engagement.
- Nothing about a host outside the engagement's scope is stored.
- Every imported finding says which tool and which file reported it, and that
  netsec did not verify it.
- An import sends nothing on the network.

## Non-goals

- Running Nmap or Nessus, or talking to a scanner's API. The daemon still
  never runs an external program.
- Other formats in this version (OpenVAS, Qualys, InsightVM, Burp, Masscan).
- IPv6 hosts. They are skipped and counted.
- Nessus compliance (audit) results and informational plugins (severity 0).
- The output of Nmap's `vulners` script: netsec does that matching itself.
- Adding imported hosts to the Devices inventory, or raising Devices alerts
  for them. The inventory still grows only when the user scans.

## Anti-goals

- **A client secret in netsec's files or in the report.** Nessus
  `plugin_output` and free-form Nmap script output can hold passwords, hashes
  and configuration. Neither is imported.
- An active check against an imported host. Imported hosts are only ever
  matched passively; `verify.*`, `nuclei.http` and `cred.exposure` never see
  them.
- An imported finding that reads as if netsec confirmed it.
- A finding marked resolved because a different tool, or a file that did not
  cover the host, failed to repeat it.

## Constraints

- IPC frames are at most 1 MiB and a session gets 20 requests per second. A
  `.nessus` file is often tens of megabytes.
- The daemon runs as root. It must not parse a large, untrusted XML file.
- No new third-party package in the daemon or the app.
- Old app with new daemon and new app with old daemon keep working: new
  messages sit behind a capability, new stored fields are optional.
- `assessments.json` written by the current build must still load.
- No invented facts about Nmap or Nessus; what is unverified is listed below
  and in the README.

## Approaches considered

**A. The app parses the file; the daemon validates records (chosen).** The
app, which runs as the user without privileges, reads the file with
Foundation's streaming `XMLParser` and sends plain, bounded records in
batches. The daemon checks every field, applies the scope, stores, matches and
audits. Cost: the two parsers are Swift, so another client would need its own;
and the daemon takes the app's word for what the file said, which is the same
trust it already places in the app for engagements (the socket is limited to
the configured user).

**B. The app sends the raw file in chunks; the daemon parses it.** Rejected:
root would parse hostile XML of arbitrary size, and `roxmltree` (the only XML
parser in the workspace) builds the whole document in memory.

**C. The app sends a path; the daemon opens the file.** Rejected: root opening
a path chosen by a client, plus everything wrong with B.

**D. A separate converter tool that writes JSON for a later import.**
Rejected: an extra manual step for the user and a second artifact holding
client data on disk.

## Design

### What is read from each file

The app recognises the format by the root element (`nmaprun` or
`NessusClientData_v2`) and refuses anything else. External entities are not
resolved. Files over 512 MiB are refused.

**Nmap XML** (`-oX`). Per `host` with `status state="up"` and an IPv4
`address`:

- the MAC `address` when present, up to 8 `hostname` names;
- per `port` with `state="open"`: the number, `protocol` (`tcp` or `udp`),
  and from `service`: `name`, `tunnel`, `product`, `version` and up to 8 `cpe`
  values;
- from three scripts, single values that feed product recognition: `banner`
  (the text), `http-server-header` (the header), `http-title` (the title);
- from scripts that report in Nmap's structured vulnerability form (a table
  with a `state` element): the script id, the title, the state and the CVE
  ids. A state of `VULNERABLE` or `VULNERABLE (Exploitable)` is imported as
  confidence "likely", `LIKELY VULNERABLE` as "potential"; other states are
  not imported. Their severity is Medium, or High when one of the CVEs is
  known exploited in the local CVE database. *(Author's call.)*

No other script output is read. From the header: the Nmap version, the start
time and the command line's scan type only (not the full `args`, which names
targets).

**Nessus** (`.nessus` v2). Per `ReportHost` whose `host-ip` tag is IPv4:

- `mac-address` (first one), `host-fqdn` and `netbios-name` as names;
- per `ReportItem` with severity 1 to 4 and no compliance marker: `pluginID`,
  `pluginName`, `port`, `protocol`, `severity`, the base score (`cvss3_base_score`,
  else `cvss_base_score`), every `cve`, and the `synopsis` and `solution`
  texts.

`plugin_output`, `description`, `see_also` and every other element are not
read. From the file: the report name, the policy's scanner version when
present, and `HOST_START`/`HOST_END` as the scan time.

Severity maps 1→Low, 2→Medium, 3→High, 4→Critical.

### Records sent to the daemon

One tool-neutral shape, bounded by the protocol's validation:

```
ImportHost   { ip, mac?, names[≤8], ports[≤1024], findings[≤2000] }
ImportPort   { port, proto, service, product?, version?, cpes[≤8],
               banner?, http_server?, http_title? }
ImportFinding{ port?, proto?, ref, title, severity, confidence,
               cvss?, cves[≤100], synopsis?, solution? }
```

`ref` is the Nessus plugin id (digits) or the Nmap script id (`a-z 0-9 -`).
All text is reduced to printable ASCII by the daemon and capped: title 256
bytes, synopsis and solution 1 KiB each, banner 1 KiB, header and title 256,
names as in Devices. CVE ids must have the `CVE-YYYY-N` shape. A record that
fails validation is an invalid request, as today.

### The import session

Four requests, behind the capability `import`:

1. `import_begin {engagement_id, tool, file_name, file_sha256, min_severity,
   scanner?, scan_started_ms?, scan_ended_ms?}` → `import_session
   {import_id}`. Refused unless assessment is allowed (not replay, not
   `--no-assess`, `assess.enabled`), `import.enabled` is true, the engagement
   is active, and no other import session is open. The engagement's time
   window is not checked, because nothing is sent (as for passive checks
   today). `file_sha256` is computed by the app and stored as a label; the
   daemon cannot check it.
2. `import_batch {import_id, hosts[]}`, repeated. The daemon keeps in memory
   only hosts in scope (below) and findings at or above `min_severity`, and
   counts the rest. Staging is capped at 4096 hosts and 5,000 findings; past
   either the session fails with a message that suggests a higher minimum
   severity or a narrower file. For hosts it keeps, the daemon knows that
   findings below the minimum were left out, so it never treats them as fixed
   (see Resolution).
3. `import_finish {import_id}` → `import_preview`: hosts kept, hosts dropped
   as out of scope (the count, and up to 20 addresses for the screen only),
   IPv6 hosts skipped, ports, findings kept by severity, findings below the
   minimum, and warnings (scan time outside the engagement's window; the same
   file was imported before; the CVE database is empty so Nmap hosts will not
   be matched yet).
4. `import_commit {import_id}` → `import_result`, or `import_cancel`.

A session that sees no request for 10 minutes, or whose connection closes, is
dropped. (The assess actor gets no connection identity today, so the IPC layer
has to tell it when a connection that owns a session ends.) Nothing is written before commit.

**Scope.** A host is in scope when its address is inside one of the
engagement's private ranges or is exactly one of its public addresses.
*(Author's call: public addresses are included so a scan of the client's
listed public hosts can be imported.)* The scope is read again at commit; a
host that left the scope in between is dropped.

**Commit** takes the daemon's single job slot (shared with device runs, CVE
updates and external runs; `busy` when taken). In order: write the audit
entry, store the hosts and findings, match Nmap hosts against the CVE
database, merge into the engagement's assessment, save, push the existing
`assessment_status` on the `assess` topic. If the audit entry cannot be
written, nothing is stored.

The audit entry: check id `import.nmap` or `import.nessus`, target the file
name and the first 16 hex digits of its hash, `intrusive = false`, `sent`
"nothing (imported N hosts and M findings from a file; K hosts outside the
scope were dropped)".

### Stored data

`imports.json` next to `assessments.json` (path in config, atomic write, mode
0600; a damaged file is reported and never overwritten). Per engagement:

- the last 20 import records: tool, scanner version, file name, hash, scan
  time, import time, the preview's counts;
- per tool, the imported hosts with their ports (Nmap only keeps ports;
  Nessus hosts keep address, MAC and names).

Importing a file from a tool **replaces what that tool said about each host
that is in the file**. Hosts of that tool that are not in the file stay as
they are.

A host's MAC is the one in the file; otherwise the MAC that existing findings
of this engagement carry for that address; otherwise empty, which the report
already handles.

### Findings

Imported findings are assessment findings in `assessments.json`, with the same
key, states and acknowledging as today. Three things change around them: how a
finding is stored (below), the findings list (see Protocol) and where the
report prints them (see Report).

**One finding, several reporters.** Today a finding is one merged record:
evidence is appended and severity, confidence and sources only ever grow
(`fold` in `crates/assess/src/run.rs`). That cannot take a tool's part back
out. So a stored finding now keeps **one contribution per party** (`netsec`,
`import.nmap`, `import.nessus`): that party's title, evidence, remediation,
severity, confidence, score and the file it came from. What the app and the
report see is derived from the contributions that are present: highest
severity and confidence, evidence of each party in a fixed order, sources as
the union. A newer import replaces its tool's contribution instead of adding a
line; removing an import removes it, with the file name. A finding stored by
the current build loads as a single `netsec` contribution. *(Author's call,
after the reviewer showed that the merged record cannot support removal.)*

| From | `check_id` | CVE field | Confidence | Remediation |
|---|---|---|---|---|
| Nessus item | `import.nessus/<plugin id>` | empty; the CVE ids (up to 30) are named in the evidence | likely | the plugin's `solution` |
| Nmap vulnerability script | `import.nmap/<script id>` | empty; CVE ids in the evidence | from the state | a fixed line: confirm on the device, then update or restrict the service |
| Nmap service matched by netsec | `cve.match` | the CVE | potential | the existing CVE steps |

One finding per Nessus plugin and port, not per CVE: a credentialed scan
reports plugins with dozens of CVEs each, and one row per CVE would bury the
report. *(Author's call.)* For such a finding, "known exploited" is true when
any of its CVEs is in the local known-exploited list, and its EPSS is the
highest among them; both are read from the CVE database when it has data, and
left empty otherwise. The evidence starts "Reported by Nessus plugin <id>
(<file name>, scanned <date>); not verified by netsec." followed by the
synopsis. `sources` holds the tool id, `import.nessus` or `import.nmap`, and
not the per-plugin `check_id` (today's merge adds the check id to `sources`,
and the report prints sources as "Checks"; imported findings must not go
through that step).

The CVE ids of a Nessus or Nmap-script finding are also stored on the finding
as a list (a new optional field, up to 100), not only in the evidence, so
known-exploited, EPSS and the script findings' severity can be worked out
again later.

**Matching Nmap hosts.** For each imported open port: when it has an
application CPE (`cpe:/a:vendor:product:version`), that vendor, product and
version are looked up directly; otherwise the port is turned into the same
port record a Devices scan stores (`product version` as the version text, the
banner, the `Server` header, the title; `tunnel="ssl"` on `http` becomes
`https`) and goes through the existing recognition. The evidence says the
version came from an imported Nmap file and names it. Findings from two
paths for one CVE on one port are one finding, as today.

Matching runs at commit and again on `rematch_imports {engagement_id}`, a new
request behind a "Match Again" button, for use after a CVE database update.
Besides matching the Nmap hosts again, it refreshes known-exploited and EPSS
on every imported finding from its stored CVE ids, and the severity of Nmap
script findings. It
needs an active engagement and a CVE database with data, takes the job slot,
and needs no network. A device run does not touch imported hosts.

UDP ports are imported and matched; the evidence says UDP. The finding key has
no protocol, so the same check on TCP and UDP of one port number is one
finding. This is a known limit.

**Resolution.** Today a finding becomes resolved when its check ran on that
device and port again without reproducing it. With imports, one finding can be
reported by more than one party (netsec's device run, imported Nmap hosts,
Nessus). The rule becomes:

- A finding's reporters are the parties whose contribution it holds (above).
- A device run that ran the finding's check on that device and port without
  reproducing it removes the `netsec` contribution.
- An import, or a rematch, removes its tool's contribution from the findings
  of every host that the tool's file covered and that it no longer reports.
- A finding with no contribution left is resolved; it keeps its last derived
  text for the list, and reopens when any party reports it again.
- **Findings left out by the minimum severity are not "no longer reported".**
  When a newer file covers a host with a higher minimum than before, that
  tool's earlier findings below the new minimum are deleted for that host
  (their contribution is removed, and the finding with it when no other party
  reports it). They are never shown as resolved, because nothing was fixed.
  *(Author's call.)*

So a newer Nessus file resolves Nessus findings only on hosts it contains, and
never resolves what netsec or Nmap reported.

### Removing an import

`remove_import {engagement_id, tool}` deletes that tool's hosts and import
records for the engagement and removes the tool from its findings; a finding
no other party reports is deleted, not resolved. It writes an audit entry and
takes the job slot. This is the way out after importing into the wrong
engagement.

### Protocol

Capability `import`. Client messages: `import_begin`, `import_batch`,
`import_finish`, `import_commit`, `import_cancel`, `rematch_imports`,
`remove_import`, `get_imports {engagement_id}`. Server messages:
`import_session`, `import_preview`, `import_result` (the committed counts plus
how many findings were added, updated and resolved), `imports` (the import
records and host counts per tool). Errors use the existing codes. The finding
sent to the app gains one optional field, the list of CVE ids; provenance is
in `sources` and `check_id`.

**The findings list is paged.** Today the whole list travels in one frame, and
when it does not fit the daemon shortens evidence and then silently drops the
lowest-severity findings (`fit_findings` in `crates/daemon/src/assess.rs`). A
Nessus import makes that the normal case. `get_findings` gains optional
`offset` and `limit`, and its reply the total count; an app that sends neither
gets today's behaviour. The new app pages. *(Author's call: this widens the
work, but without it imported findings would vanish from the list without a
word.)*

Schema and fixtures are regenerated.

### Config

```toml
[import]
enabled = true
path = "/usr/local/etc/netsec/imports.json"
```

Unknown keys are rejected. The staging caps are constants, not config.

### App

- Assessment page, in the engagement's detail: an "Imported results" card
  with an Import… button (file picker for `.xml` and `.nessus`), one row per
  tool (hosts, findings, last file and date), Match Again, and Remove.
- After picking a file: a sheet with a progress bar while the file is read
  and sent, then the preview from the daemon, a minimum-severity picker
  (default Low; changing it sends the file again), and Import / Cancel.
- Findings list and detail: an imported finding shows a small source label
  ("Nessus", "Nmap") from `sources`.
- Parsing lives in `NetsecKit` so it is unit-tested; it runs off the main
  thread and streams, so memory does not grow with the file.
- The card is hidden when the daemon lacks the `import` capability.

### Report

- **Imported findings get their own section, "Reported by other tools".**
  Today every finding that is not "potential" is printed under "Confirmed and
  likely findings — verified directly or strongly indicated by the evidence"
  and counted as "Likely" in the executive summary. A finding whose only
  reporters are imports goes into the new section instead, grouped by tool,
  with the sentence that netsec did not verify it, and the summary counts
  these separately. A finding that netsec also reports stays where it is and
  names the tool as a further source.
- The "Affected devices" table is built from open findings, so a host that
  exists only through an import appears there when it has a finding, and not
  otherwise.
- **The methodology line tells what happened.** It now says the inventory was
  scanned and checks were run by netsec. An import must not change a device
  run's start and finish times, and an assessment that exists only because of
  an import has no device run: the report then says that netsec ran no device
  assessment for this engagement and that the findings come from the imported
  files listed. The stored assessment needs a way to say "no device run yet"
  (an optional field; its shape is the builder's).
- The authorisation section gains "Imported results": per import record the
  tool and version, file name, hash, scan date, import date, hosts kept and
  hosts dropped as out of scope.

### Docs

README: a section "Imported results" under Assessment (what is read from each
format, what is never read and why, scope, the replace rule and its limit, the
resolution rule), config reference, known limitations, and `imports.json` in
the install, uninstall and `verify-removed` lists. PROTOCOL.md: the new
messages.

## Known limits (go into the README)

- Importing a narrower scan of a host (fewer ports, fewer plugins) resolves
  what the earlier file reported outside it, because the file replaces what
  that tool said about the host.
- A file carries no identity of the network it was taken on. Two sites with
  the same private range cannot be told apart; the user picks the engagement.
- The report is still one 1 MiB frame (the findings list is paged, the report
  is not). A large import can exceed it; the daemon's message then also
  suggests importing again with a higher minimum severity.
- TCP and UDP findings of one check on one port number share a key.

## Not verified at design time

- The element and attribute names above are from memory of the two formats,
  not from a file read for this design. The builder checks them against real
  sample output before writing the parsers.
- Whether Tenable's licence terms allow a plugin's name, synopsis and solution
  text to be reproduced in a BACKLOG client report, and whether the Nessus
  Essentials tier may be used for client work. To be checked by BACKLOG before
  the feature is used commercially.
- Nmap's structured vulnerability output differs between scripts; only scripts
  that emit a `state` element are covered, and which those are is not listed
  here.

## Left to the builder

File and type names, the exact shape of the "reported by" field in
`assessments.json`, wording of titles and steps, the mapping of Nmap service
names to netsec's, batch sizing, the sheet's layout, and test structure. Test
files are synthetic and hand-written: no real client scan and no copied
Tenable plugin text goes into the repository.
