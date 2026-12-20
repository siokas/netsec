# Importing Nmap and Nessus results into netsec

A guide for consultants running an assessment. Greek version: [USER-GUIDE-IMPORT.el.md](USER-GUIDE-IMPORT.el.md).

> **Status: not yet tried on real files.** The import was built and tested with hand-written sample files. It has not been run against a real Nmap or Nessus export, and nobody has clicked through the steps below against a running daemon. Treat your first import as a test: compare the preview and the findings with what the scanner itself shows, and report any difference. See [If something looks wrong](#if-something-looks-wrong).

## What the import is for

You often have results from another scanner for the same client: an Nmap scan of a subnet netsec cannot reach, or a Nessus scan run with credentials. The import adds those results to an engagement, next to netsec's own findings, and prints them in the same report.

An import only reads a file on your Mac. It sends nothing on the network and runs no check against the imported hosts.

## Before you start

- **An active engagement.** The import goes into one engagement and keeps only hosts inside that engagement's scope. Create it first with **New Engagement** on the **Assessment** page.
- **The CVE database, for Nmap files.** netsec matches the services in an Nmap file against its own CVE database. In the **CVE database** section, the status should read **Ready**. If it reads **Empty**, press **Update CVE Database** first, or import now and press **Match Again** after the update.
- **The right to use the scanner's text.** Nessus findings carry the plugin's title, synopsis and solution into your report. Whether the vendor's licence allows that in a client deliverable has not been checked; confirm it for your licence.

## Step 1: Export the file from the scanner

### Nmap

Save the scan as XML with `-oX`. Service detection (`-sV`) is what gives netsec something to match:

```bash
nmap -sV -oX client-lan.xml 192.168.10.0/24
```

To also import Nmap's vulnerability scripts, add them to the scan:

```bash
nmap -sV --script vuln -oX client-lan.xml 192.168.10.0/24
```

Run Nmap only against networks you are authorised to scan. netsec does not run Nmap for you.

### Nessus

Export the finished scan in the **Nessus** format, which gives a `.nessus` file. (The exact menu depends on your Nessus version.) Other export formats, such as PDF, HTML or CSV, cannot be imported.

## Step 2: Import the file

1. Open the **Assessment** page and select the engagement.
2. In the **Imported results** card, press **Import…**.
3. Choose the Nmap XML file or the `.nessus` file and press **Choose**.

The card is shown only when the daemon supports imports. **Import…** is disabled on a closed engagement.

While the file is read, the sheet shows **Reading…** and the number of hosts sent so far. Nothing is stored yet.

## Step 3: Check the preview

The preview is the point to stop and look. It shows:

| Line | Meaning |
|---|---|
| **Hosts kept** | Hosts inside the engagement's scope. These will be imported. |
| **Hosts outside the scope** | Hosts in the file that are not in the scope. They are dropped. |
| **Addresses not imported** | Up to 20 of the dropped addresses, so you can see what was left out. |
| **IPv6 hosts skipped** | The import handles IPv4 only. |
| **Findings**, by severity | What the file reports for the kept hosts. |
| **Below the minimum severity** | Findings left out by the **Minimum severity** you chose. |

Things to check:

- **Many hosts outside the scope** usually means the wrong engagement or a scope that is too narrow. Press **Cancel**, fix the scope, and import again. Nothing has been stored.
- **Minimum severity** starts at Low. Raise it to Medium, High or Critical to leave out lower findings; the file is read again and the preview updates.
- **Warnings** in yellow:
  - *The scan was taken outside the engagement's time window.* The import still works; decide whether the scan belongs to this engagement.
  - *This file was imported before.* Importing it again replaces what it reported earlier.
  - *The CVE database is empty.* Nmap hosts will only be matched after you update the database and press **Match Again**.

Two known inaccuracies in the preview for **Nmap** files:

- "Below the minimum severity" is always 0. Nmap script findings are filtered when you press **Import**, once their severity is known.
- The findings count can therefore be higher than what is actually stored.

## Step 4: Import

Press **Import**. When it finishes, the sheet shows a line such as:

> 12 added, 3 updated, 0 resolved, 0 removed

- **added**: new findings.
- **updated**: findings that already existed and now also carry this file's information.
- **resolved**: findings this tool reported before and no longer reports for a host in the file.
- **removed**: findings deleted because they are below the new minimum severity.

A yellow warning that the vulnerability database could not be read means Nmap services were not matched. Press **Match Again** later.

Press **Done**.

## Step 5: Read the results

**In the findings list.** Imported findings appear with netsec's own. Each carries a small **Nmap** or **Nessus** label. Open a finding to see its evidence, which names the file and the scan date.

What each kind of finding means:

| Finding | Where it comes from | How far to trust it |
|---|---|---|
| Nessus plugin finding | The Nessus plugin, as reported | Nessus's result. netsec did not check it. |
| Nmap script finding | An Nmap vulnerability script that reported "vulnerable" or "likely vulnerable" | Nmap's result. netsec did not check it. |
| CVE match on an Nmap service | netsec looked up the product and version Nmap detected | A lead, shown as *Potential*. A version match is not proof: a backported fix gives a false positive. |

Imported findings can be acknowledged like any other.

**In the report.** **View / Save Report** prints:

- findings reported only by an imported file in their own section, **Reported by other tools**, grouped by tool, with a sentence saying netsec did not verify them;
- an **Imported results** table in the authorisation section: tool and version, file name, file fingerprint, scan date, import date, hosts kept, hosts out of scope and the minimum severity.

A report is sent in one piece. With several hundred imported findings it may fail to generate; raise the minimum severity or acknowledge findings if that happens. The exact limit has not been measured.

## After the import

**Importing a newer file.** A new file from the same tool replaces what that tool said about each host *in the file*. Hosts not in the new file are left alone. Be careful with a narrower rescan: if the new file scans fewer ports or uses fewer plugins, the findings it no longer contains for those hosts are marked resolved, although nothing was fixed.

**Match Again.** After you update the CVE database, press **Match Again** in the card. It re-checks the stored Nmap services against the new data and refreshes the "known exploited" flag on imported findings. It sends nothing on the network.

**Remove…** deletes everything one tool imported into the engagement, including its part of every finding. A finding that only that tool reported is deleted. Use it when a file went into the wrong engagement. This cannot be undone, but you can import the file again.

## What is and is not read from the file

Read: hosts, MAC addresses, host names, open ports, service names, products, versions and CPEs; for Nessus, the plugin id, title, severity, score, CVEs, synopsis and solution; for Nmap, the vulnerability scripts' id, title, state and CVEs.

**Never read:** Nessus `plugin_output` and `description`, and Nmap's free-form script output. These can hold passwords, hashes and configuration. They do not reach the daemon, the stored files, the audit log or the report.

Also skipped: Nessus informational items (severity 0) and compliance items, hosts that are down, and IPv6 hosts.

Every import writes an entry to the audit log with the file name, its fingerprint and the counts. Addresses of out-of-scope hosts are not stored anywhere.

## Limits

| Limit | Value |
|---|---|
| File size | 512 MB |
| Hosts per import | 4,096 |
| Findings per import | 5,000 |
| Open ports per import | 65,536 |
| Stored per tool, per engagement | 4,096 hosts and 262,144 open ports |

If a file is over a per-import limit, the import stops with a message. Split the file, or for Nessus raise the minimum severity. (The message also suggests raising the minimum severity for Nmap files; that does not reduce the count for Nmap.)

If the stored limit would be exceeded, the import is refused and kept ready: remove the tool's earlier import, then press **Import** again.

## If something looks wrong

| What you see | What to do |
|---|---|
| "This is not an Nmap XML or a .nessus file." | Check the export format. Nmap needs `-oX`; Nessus needs the `.nessus` format. |
| "The file is not valid XML (line N)." | The file is cut off or damaged. Export it again. |
| "The file is larger than 512 MB." | Split the scan into smaller files. |
| The import stops with a `busy` message | A device run, a CVE update or another import is in progress. Wait and try again. |
| The import stops with another error | Close the sheet and try once more. If it repeats, note the message. |
| The sheet says the import failed, but the card shows the file | The import may have been stored anyway. Reopen the engagement and check the card before importing again. |
| Hosts, ports or findings are missing compared with the scanner | Likely a format difference netsec has not seen. Please report it. |

When you report a problem, include the scanner and its version, the message shown, and what you expected. **Do not send a client's scan file** by email or chat: it contains the client's network details. Agree first how to share a sample safely.

## More detail

The full technical description is in the README under [Imported results](../README.md#imported-results). The protocol is in [PROTOCOL.md](PROTOCOL.md).
