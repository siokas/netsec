# Device scanner: decisions and deferred items

Decisions taken during implementation of [the plan](2026-12-16-device-scanner.md), each with what it costs if wrong, and the minor review findings left for later. Superseded process notes (shadow repo, commit trailers) are omitted.

## Decisions

- Ruling
- Ruling: Task 1 adds tokio-util and futures to netsec-scan — needed downstream — cost: none
- Ruling: Task 5 creates probe/tls.rs with the TlsInfo struct only (fields per Task 6) and inspect_port skips TLS; Task 6 implements the probe and wires TLS ports + HTTPS into inspect_port — keeps task order — cost: small rework
- Ruling: job tests target 127.0.0.1/32 inside an attached 127.0.0.0/8; loopback_for_tests skips only the private/interface checks, never the size check — cost: none
- Ruling: Task 9 adds netsec-scan to daemon deps and maps scan Severity→proto Severity
- Ruling: a "Rename Network…" item in the network picker menu opens a name sheet — cost: none
- Ruling: add #![deny(unsafe_code)] to netsec-scan lib.rs; Task 2 puts #[allow(unsafe_code)] on the route module only — matches the constraint "unsafe only in route.rs" — cost: none.
- Ruling: unused-dependency manifest warnings in netsec-scan are expected scaffolding until Tasks 3–10 use those crates — they don't fail -D warnings — cost: none; final review checks they are gone.
- Ruling: ScanError lives in crates/scan/src/error.rs (re-exported), since connect/job also use it — cost: none.
- Ruling: for Profile::Full (one host, 65,535 ports) Task 8 sets per_host = max_in_flight, otherwise 16 per host makes a filtered full scan take ~100 min vs spec "a few minutes" — cost: a single host gets up to 256 concurrent connects (still ≤500/s).
- Ruling: skip the 2 s banner read on client-first ports 445/3389/6379 (the brief's "every open port" was about server-first discovery; those protocols never speak first) — cost: none. Ruling: Redis -DENIED (protected mode) → None (not exposed, no auth risk) and RDP failure codes 3/4 → None are acceptable — cost: none. Ruling: 500 ms idle stop after first bytes is accepted (keeps the 3 s probe deadline meaningful).
- Ruling: sanitize replaces non-printable bytes with '.' (ASCII) — spec/constraint says printable ASCII; plan's `·` contradicts it; spec wins — cost: none.
- Ruling: "3 s per probe" = 3 s per connection, covering connect and every exchange on it (RDP X.224+TLS; TLS connect+handshake+GET). Separate connections on one port (banner, GET, TLS fallback) each get their own 3 s — per-port worst case ~9 s, bounded and cancellable at job level (Task 8) — cost: slower inspection of odd ports.
- Ruling: Risk.check_id stays &'static str — daemon stores risks in its own String-based DeviceRisk (Task 9), never deserializes scan::Risk — cost: none.
- Ruling (pending fix round): discovery always also ARPs the default gateway (ARP only, never port-scanned or reported as a host unless inside the target) so gateway_mac is known for /32 and sub-range scans — network key needs it — cost: one extra ARP request.
- Ruling: device id `ip:<addr>` for MAC-less devices (this Mac) accepted, validated as ip:<IPv4> — cost: none.
- Ruling: network key needs gateway MAC before begin_scan → Task 10 adds `JobEvent::Discovered { gateway_mac }` to netsec-scan job.rs, emitted once after discovery and before any Host event; the daemon calls begin_scan then. Until then active_scan is reported without a network key — cost: small change to a reviewed module (re-reviewed in Task 10).
- Ruling: change.* alerts are one-shot events, not stored risks; ports stored as open set + two checked timestamps — both accepted, consistent with §7.5.
- Ruling (1): a risk is "checked" only if its port is now closed, or the port's PortInfo carries the detail that check needs (smb/rdp/redis/http/tls/service). Uninspected open ports keep risk state — cost: a truly fixed issue on a flaky probe stays open until a clean probe.
- Ruling (2): suppress new_port and set answers_all_ports when a Top100 scan finds ≥90 of TOP_100 open — cost: a host that really opens 90+ common ports at once gets no per-port alerts (it's flagged as answers-all instead).
- Ruling: AlertStore additions (has_key, keys_with_prefix, remove_keys) accepted — required by rulings 3/4; §7.5 "unchanged" read as "no behaviour change for existing alerts" — cost: none.
- Ruling: unknown severity decodes to `.unknown`, ranked above .high for sorting/top_risk display ("Unknown risk") — fail visible, not fail clean — cost: a future benign level shows prominently until the app updates.
- Ruling: RuleEditor clamps .unknown to .medium on init, and RuleSpec.jsonObject never emits "unknown" (maps to "medium") — cost: an unknown rule severity becomes medium if the user re-saves it.
- Ruling (pending fix round): add `answers_all_ports: bool` (serde default) to proto DeviceSummary, set from inventory; Swift reads it; drop the 256 inference (wrong for the ≥90-of-top-100 quick-scan rule) — cost: one additive proto field.
- Ruling: visual review is done by the controller via the in-app check at handoff / user's manual test, not by adding a snapshot mode (out of scope).
- Ruling: item 9 dropped — every stored device was port-checked; 'None found' stays — cost: a device whose probes all timed out reads 'None found' (deferred minor).
- Ruling: printer ports 9100-9107 and 515 are connect-only (no bytes sent, no banner-triggered HTTP) — cost: no service detail for printers.
- Ruling: rDNS only to an IPv4 resolver inside att.net (else skipped) — cost: no rDNS names when the Mac uses a public/VPN resolver.
- Ruling: network identity — job re-checks att.addr+gateway IP every ~1 s during all phases; connect sockets bound to att.addr; start_scan gains optional `expected_network` (additive proto) and the job stops with Failed("different network") right after Discovered if the key differs (ARP-only touched) — the app sends the selected remembered key — cost: one discovery round on the wrong network before stopping.
- Ruling: MAC seen at >1 IP in one scan → those hosts keyed `ip:<addr>` for that scan — cost: extender clients appear by IP, not MAC.
- Ruling: answers_all computed once in job.rs (>256 open, or quick ≥90 of top-100); port-only risks (telnet.open, db.exposed) skipped when set unless a banner/service confirms — cost: a real telnet on a tarpit host needs a banner to be reported.
- Ruling: network cap — evict the least recently scanned network (and its alerts) when a 9th is added; message rewritten — cost: oldest network's history lost silently (logged).
- Ruling: folded cheap minors — README wording, self device merged by is_self, NetBIOS→"Windows or Samba", distro tag on word boundary, AlertsView devices.scan mapping, delete of device: alert treated as ack, networks_snapshot after Discovered, drop unused tempfile.

## Deferred minor findings

- Task 1: minor (deferred): add tests for /0,/30,/31 len+hosts, prefix>32 and malformed parse, FromStr normalisation/Display (folded into fix round 1 as cheap).
- Task 1: minor (deferred): TargetError::Empty unreachable; redundant DENIED loop and second iface_allowed call; name dropped nmap ports (5800, 49156, 49157) in ports.rs doc.
- Task 2: minor (deferred): route.rs:165 — record truncated before netmask leaves mask_zero=true (not reachable from real kernel dump).
- Task 3: minor (deferred): sdl_type not checked against IFT_ETHER (name + alen==6 suffices).
- Task 3: minor (deferred): pacing anchored to actual send time → real rate ~140–190/s (safe); retry RTT includes 20 ms; errno/IoError arms of send_step untested.
- Task 4: minor (deferred): global-cap test sleeps 50 ms — could flake on loaded CI (use ≥200 ms); collect closure takes &mut Vec params.
- Task 5: minor (deferred): chunked HTTP bodies not de-chunked; SMB2 3.1.1 fixture lacks preauth context; non-vsFTPd version = whole greeting.
- Task 5: minor (deferred): no end-to-end inspect_port(…,6379) test (pinned by plan test + probe_redis test); 465 SMTP mapping unreachable (TLS-only plan).
- Task 6: minor (deferred): verifier copies whole chain; nginx 400 "plain HTTP to HTTPS port" classified as Http.
- Task 6: minor (deferred): cert_info-fallback path untested; AKI with issuer+serial only counts as missing; corrupt-signature same-DN cert without AKI reported self-signed (cosmetic).
- Task 7: minor (deferred): 64 KB zeroed buffer per UDP exchange; dns_servers read per host; distro substring match ("Arch" in "search"); NetBIOS→Windows mislabels Samba (spec); A-record owner not checked vs target; no end-to-end resolve_names test.
- Task 8: minor (deferred): no throttle test; final events can exceed 4/s (allowed). etherparse removed — no later task needs it (ARP frames hand-built).
- Task 8: minor (deferred): no tests for scan_ports error mapping or max_hosts clamp.
- Task 9: minor (deferred): self device keyed ip: duplicates on DHCP change; begin_scan relies on actor for single scan; no dir fsync (same as rules.rs).
- Task 9: minor (deferred): last_seen assertion vacuous in failed_probe test; smb.signing_not_required resolved on SMB1-only answer; begin_scan finished_ms path untested.
- Task 10: minor (deferred): ack drop when 64 batches queued (logged); inline saves; placeholder key on failed discovery; attached matched by cidr+iface; --no-scan flag untested.
- Task 11: minor (deferred): scan_started not broadcast to other clients (daemon); lenient try? hides type mismatches.
- Task 11: minor (deferred): rename/forget/cancel daemon-error paths untested (need connected client); RuleEditor init clamp not unit-testable.
- Task 12: minor (deferred): search-empty + reload error shows error empty state; RootView failure alert hidden behind open sheet; no visual snapshots (handoff check).
- Task 13: minor (deferred): README "answers all ports" trigger wording (>256 open, or ≥90 of top-100 on quick scan); README limits are defaults not fixed; PROTOCOL optional markers on ScanNetwork/DeviceNames; PROPOSAL "Phase 2/3 placeholders" wording; rename trims name undocumented.
- Final: minor (deferred): EADDRINUSE on bind reads as "network changed" (full scan of answer-all host at high rate); port_confirmed accepts any service, not check-specific; inspection/name sockets not bound to att.addr (~1 s window); missed gateway ARP → "different network" for remembered network; eviction happens at Discovered even if scan then fails; This Mac id collision with shared-MAC host at old address; "different network" message only on starting page.
