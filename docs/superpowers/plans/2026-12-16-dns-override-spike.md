# DNS override spike Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Prove or disprove, on this Mac (macOS 26), that a temporary `SCDynamicStore` entry can make a loopback resolver the default DNS and that macOS removes it cleanly when the process dies.

**Architecture:** A throwaway binary outside the workspace (`spikes/dns-override/`). It reads the dynamic store, runs a tiny UDP relay on `127.0.0.1:53` that logs each query name and forwards raw bytes to the network's first DNS server, and adds the override with `SCDynamicStoreAddTemporaryValue` in one of two key layouts. The user runs the root steps; results are written into section 11 of the spec.

**Tech Stack:** Rust (stable), `core-foundation` 0.10.1 and `core-foundation-sys` 0.8.7 (already in the local cargo cache; build with `--offline`, no download), `SystemConfiguration.framework` through a small `extern "C"` block.

**Spec:** `docs/superpowers/specs/2026-12-16-dns-resolver-design.md` (section 7.1, pass rule included).

## Global Constraints

- Spike code is throwaway: it is never added to the workspace (`members = ["crates/*"]` stays), never shipped and never imported by `netsecd`. It is deleted after section 11 is written; the plan for the real build reuses only what was learned.
- Every check in spec 7.1 must pass. Check 3 passes only if the **network's own DNS is back in use** after `kill -9`, not merely if our key is gone.
- No new crate downloads: `cargo build --offline`. If the build needs a crate that is not cached, stop and ask the user.
- The spike never changes routing: no writes to any `IPv4`/`IPv6` key, no `OverridePrimary`, no `PrimaryService` change. Only `DNS` keys are written.
- The spike never touches the saved configuration (`Setup:` keys, `networksetup`, `preferences.plist`).
- Root steps are run by the user in their own terminal (`sudo` needs their password). The implementer prepares the exact commands and reads back the output the user pastes or leaves in the terminal.
- The relay binds loopback only.

## Review Focus

1. **The overridden key disappears entirely on kill** (layout `replace-primary`): DNS stays broken until DHCP renews. Expected to be caught by check 3; the procedure in Task 3 measures resolution after the kill, not key presence.
2. **The relay dies but the session lives** (a panic in the relay thread with the main thread still holding the store): the override would point at nothing. The binary must exit the whole process on any relay error (Task 1, `relay_error_exits_process` behaviour is checked by reading the code path: `std::process::exit(1)` on relay failure).
3. **Upstream read after the override** returns `127.0.0.1` (our own address): the relay would forward to itself and loop. `upstream_from_dns_dict` must drop loopback addresses (Task 1 test).
4. **A query with a malformed name** reaching the logger: the name parser must return `None`, never panic or loop on compression pointers (Task 1 test).
5. **A VPN or `/etc/resolver/*` split-DNS domain** stops resolving while the override is on (check 4). Task 3 tests it with a temporary `/etc/resolver/spike.test` file pointing at the relay's upstream, so no VPN is needed.

---

### Task 1: Spike binary

**Files:**
- Create: `spikes/dns-override/Cargo.toml` (package `dns-override-spike`, its own empty `[workspace]` table so cargo does not treat it as a workspace member; deps `core-foundation = "0.10.1"`, `core-foundation-sys = "0.8.7"`)
- Create: `spikes/dns-override/src/main.rs` (CLI and relay)
- Create: `spikes/dns-override/src/store.rs` (all `unsafe`: the `extern "C"` block and the safe wrappers)
- Create: `spikes/dns-override/README.md` (one paragraph: throwaway, what it does, how to remove the override by hand: `sudo killall dns-override-spike`)

**Interfaces:**
- Produces (used in Task 2 and 3 as commands):
  - `dns-override-spike dump` — prints, as plain text, the values of `State:/Network/Global/IPv4` (`PrimaryService`), `State:/Network/Global/DNS`, `State:/Network/Service/<primary>/DNS`, `Setup:/Network/Service/<primary>/DNS`, `State:/Network/Service/<primary>/DHCP` (option 6 bytes decoded as IPv4 addresses), and every key matching `State:/Network/Service/.*/DNS`.
  - `dns-override-spike serve --layout <supplemental|replace-primary> [--upstream <ip>]` — reads the upstream (first non-loopback address from the primary service's `State:` DNS, else DHCP option 6, unless `--upstream` is given) **before** adding the override, binds the relay, adds the override, prints `override added: <key>` and one line per query (`<qtype> <name>`), and runs until killed. On SIGINT/SIGTERM it removes the key and exits.
  - Layout `supplemental`: key `State:/Network/Service/netsec-spike/DNS`, value `{ServerAddresses: ["127.0.0.1"], SupplementalMatchDomains: [""], SupplementalMatchOrders: [0], SearchOrder: 1}`.
  - Layout `replace-primary`: key `State:/Network/Service/<primary>/DNS`, value = the current dict with `ServerAddresses` replaced by `["127.0.0.1"]`.
- `store.rs` safe API: `Store::new(name: &str) -> Store`, `Store::get(&self, key: &str) -> Option<CFPropertyList>`, `Store::keys(&self, pattern: &str) -> Vec<String>`, `Store::add_temporary(&self, key: &str, value: &CFDictionary) -> bool`, `Store::remove(&self, key: &str) -> bool`. FFI: `SCDynamicStoreCreate`, `SCDynamicStoreCopyValue`, `SCDynamicStoreCopyKeyList`, `SCDynamicStoreAddTemporaryValue`, `SCDynamicStoreRemoveValue`, linked with `#[link(name = "SystemConfiguration", kind = "framework")]`.
- Pure helpers in `main.rs`: `fn qname(msg: &[u8]) -> Option<(String, u16)>` and `fn upstream_from_dns_dict(addrs: &[String]) -> Option<Ipv4Addr>`.

- [ ] **Step 1: Write the failing tests** in `main.rs` `#[cfg(test)]`:

```rust
#[test]
fn qname_reads_question() {
    // id, flags, qd=1, an=ns=ar=0, "example.com" A IN
    let q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
    assert_eq!(qname(q), Some(("example.com".into(), 1)));
}
#[test]
fn qname_rejects_bad_input() {
    assert_eq!(qname(b""), None);
    assert_eq!(qname(b"\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x3fabc"), None); // label runs past end
    assert_eq!(qname(b"\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\xc0\x0c\x00\x01\x00\x01"), None); // pointer in question
}
#[test]
fn upstream_skips_loopback() {
    let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    assert_eq!(upstream_from_dns_dict(&a(&["127.0.0.1", "192.168.1.1"])), Some("192.168.1.1".parse().unwrap()));
    assert_eq!(upstream_from_dns_dict(&a(&["::1", "fe80::1"])), None);
    assert_eq!(upstream_from_dns_dict(&a(&[])), None);
}
```

- [ ] **Step 2: Run and see them fail**

Run: `cargo test --offline --manifest-path spikes/dns-override/Cargo.toml`
Expected: compile errors for `qname` and `upstream_from_dns_dict`.

- [ ] **Step 3: Implement** `qname`, `upstream_from_dns_dict`, `store.rs` and the two subcommands as described in Interfaces. The relay is one `std::net::UdpSocket` on `127.0.0.1:53` and one upstream socket; each query is forwarded with a 2 s read timeout and the answer sent back to the original source (one query at a time is enough for a spike). Any relay I/O error other than a timeout prints the error and calls `std::process::exit(1)` (Review Focus 2). For SIGINT/SIGTERM, declare `fn signal(sig: i32, handler: extern "C" fn(i32)) -> usize` in `store.rs`'s `extern "C"` block (it is in libSystem, so no `libc` crate is needed). The handler sets a `static AtomicBool`; the relay loop checks it after each query or 2 s timeout, removes the key and exits.

- [ ] **Step 4: Run tests and build**

Run: `cargo test --offline --manifest-path spikes/dns-override/Cargo.toml && cargo build --offline --manifest-path spikes/dns-override/Cargo.toml`
Expected: 3 tests pass; binary at `spikes/dns-override/target/debug/dns-override-spike`.

- [ ] **Step 5: Non-root smoke check**

Run: `spikes/dns-override/target/debug/dns-override-spike dump`
Expected: a primary service id and at least one DNS server address. (Reading the store does not need root; if it does on macOS 26, note it and continue with `sudo` in Task 2.)

- [ ] **Step 6: Commit**

```bash
git add -- spikes/dns-override
git commit -m "spike: dynamic-store DNS override probe (throwaway)" -- spikes/dns-override
```

Add `spikes/*/target` to `.gitignore` in the same commit.

### Task 2: Run the checks (user runs the root commands)

**Files:** none changed. Output is collected in the session for Task 3.

For each layout, `supplemental` first, then `replace-primary`, the implementer gives the user these commands one at a time and records the result of each. Terminal A runs the spike; terminal B checks.

- [ ] **Step 1: Baseline** (B): `scutil --dns | head -30` and `dig +short example.com` — record the default resolver and that resolution works.
- [ ] **Step 2: Start** (A): `sudo spikes/dns-override/target/debug/dns-override-spike serve --layout <layout>` — expect `override added: …`.
- [ ] **Step 3: Check 1, becomes default** (B): `scutil --dns | head -30` lists `127.0.0.1` for resolver #1 (not scoped); `dscacheutil -q host -a name example.com` returns an address **and** terminal A prints `A example.com` (or `AAAA`). Browse to one site; A prints its name.
- [ ] **Step 4: Check 5, upstream still readable** (B): `spikes/dns-override/target/debug/dns-override-spike dump` — record which key still shows the network's real server (DHCP option 6, `Setup:`, or none).
- [ ] **Step 5: Check 4, split DNS** (B): `sudo sh -c 'echo "nameserver <real upstream>" > /etc/resolver/spike.test'`, then `scutil --dns | grep -A3 spike.test` shows the resolver for `spike.test`, and `dscacheutil -q host -a name router.spike.test` does **not** appear in A's log (it went to the supplemental resolver). Then `sudo rm /etc/resolver/spike.test`.
- [ ] **Step 6: Check 3, kill** (B): `sudo pkill -9 dns-override-spike`, then within 2 s `scutil --dns | head -30` shows the network's own server as resolver #1 again and `dig +short example.com` and `dscacheutil -q host -a name example.org` both resolve. Record the time it took. Run `spikes/dns-override/target/debug/dns-override-spike dump` and record whether the primary service's `State:` DNS key still exists.
- [ ] **Step 7: Clean stop** (A then B): start again, press Ctrl-C in A, check as in Step 6.
- [ ] **Step 8: If anything is left broken**, recovery for the user: `sudo killall -9 dns-override-spike; sudo ipconfig set en0 DHCP` (renews DHCP and rewrites the service's state). Record that recovery was needed: it means the layout failed check 3.

### Task 3: Record the outcome and remove the spike

**Files:**
- Modify: `docs/superpowers/specs/2026-12-16-dns-resolver-design.md` (section 11)
- Delete: `spikes/dns-override/` and its `.gitignore` line

- [ ] **Step 1: Write section 11** with, per layout: the result of checks 1, 3, 4, 5 (pass/fail and the observed output in one line each), the time to recover after `kill -9`, and which key holds the network's real DNS servers while the override is on. End with the verdict under the pass rule: which layout the real build uses, or "no layout passed — fall back to approach A (`networksetup`)".
- [ ] **Step 2: Bring the verdict to the user** before anything else. If no layout passed, stop here: the full plan waits for their call on approach A.
- [ ] **Step 3: Delete the spike and commit**

```bash
git rm -r -q -- spikes/dns-override
git add -- docs/superpowers/specs/2026-12-16-dns-resolver-design.md .gitignore
git commit -m "docs: DNS override spike results; remove spike" -- spikes/dns-override docs/superpowers/specs/2026-12-16-dns-resolver-design.md .gitignore
```
