# netsec: build, sign, install and remove.
#
# Everyday targets:   make build / make test / make demo
# System (sudo):      sudo make install / sudo make uninstall
# Diagnostics:        make status / make logs

SHELL := /bin/bash
.DEFAULT_GOAL := help

LABEL      := com.netsec.daemon
DAEMON_DST := /usr/local/libexec/netsecd
CONF_DIR   := /usr/local/etc/netsec
CONF       := $(CONF_DIR)/netsecd.toml
INVENTORY  := $(CONF_DIR)/inventory.json
RESOLVER   := $(CONF_DIR)/resolver.json
CVE_DB     := $(CONF_DIR)/cve.db
ENGAGEMENTS := $(CONF_DIR)/engagements.json
TLSI_CA_KEY := $(CONF_DIR)/tlsi-ca.key
TLSI_CA_PEM := $(CONF_DIR)/tlsi-ca.pem
TLSI_STATE := $(CONF_DIR)/tlsi.json
TLSI_PORT  := 39443
# Shell: sets $$p to the proxy port, `port` from the [tlsi] section of $(CONF)
# when readable, else $(TLSI_PORT).
TLSI_PORT_SH = p=$$( [ -r $(CONF) ] && awk '/^[[:space:]]*\[/ { s = ($$0 ~ /^[[:space:]]*\[tlsi\][[:space:]]*(\#.*)?$$/) } s && /^[[:space:]]*port[[:space:]]*=/ { sub(/^[^=]*=[[:space:]]*/, ""); sub(/[[:space:]]*(\#.*)?$$/, ""); print; exit }' $(CONF) 2>/dev/null ); case "$$p" in ''|*[!0-9]*) p=$(TLSI_PORT);; esac
# Shell: true when $$proxy (scutil --proxy output) has a loopback HTTP(S)
# proxy (127.0.0.1 or ::1) on port $$p.
TLSI_ENTRY_SH = grep -Eq '^[[:space:]]*(HTTP|HTTPS)Proxy[[:space:]]*:[[:space:]]*(127\.0\.0\.1|::1)[[:space:]]*$$' <<<"$$proxy" && grep -Eq '^[[:space:]]*(HTTP|HTTPS)Port[[:space:]]*:[[:space:]]*'"$$p"'[[:space:]]*$$' <<<"$$proxy"
ASSESSMENTS := $(CONF_DIR)/assessments.json
INTEL      := $(CONF_DIR)/intel.json
EXTERNAL   := $(CONF_DIR)/external.json
IMPORTS    := $(CONF_DIR)/imports.json
NIS2       := $(CONF_DIR)/nis2.json
AI_USAGE   := $(CONF_DIR)/ai-usage.json
VAR_DIR    := /usr/local/var/netsec
ASSESS_AUDIT := $(VAR_DIR)/assess-audit.log
PLIST      := /Library/LaunchDaemons/$(LABEL).plist
LOG_DIR    := /var/log/netsec
SOCKET     := /var/run/netsecd.sock
APP_DST    := /Applications/Netsec.app
PF_ANCHOR  := com.apple/netsec
PF_TOKEN   := /var/run/netsecd.pftoken
DNS_KEY    := State:/Network/Service/netsec/DNS

BUILD      := build
CARGO      := cargo
ARM        := aarch64-apple-darwin
X86        := x86_64-apple-darwin
DEMO_SOCK  := $(BUILD)/netsecd-demo.sock

.PHONY: help
help: ## Show this help
	@grep -hE '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  \033[1m%-15s\033[0m %s\n", $$1, $$2}'

# ---------------------------------------------------------------- build

.PHONY: build
build: check-targets ## Universal (arm64 + x86_64) release build of daemon and app
	$(CARGO) build --release --locked -p netsecd --target $(ARM)
	$(CARGO) build --release --locked -p netsecd --target $(X86)
	mkdir -p $(BUILD)
	lipo -create -output $(BUILD)/netsecd target/$(ARM)/release/netsecd target/$(X86)/release/netsecd
	lipo -info $(BUILD)/netsecd
	scripts/bundle-app.sh universal $(BUILD)
	$(MAKE) sign

.PHONY: build-native
build-native: ## Release build for this Mac's architecture only (faster)
	$(CARGO) build --release --locked -p netsecd
	mkdir -p $(BUILD)
	cp target/release/netsecd $(BUILD)/netsecd
	scripts/bundle-app.sh native $(BUILD)
	$(MAKE) sign

.PHONY: check-targets
check-targets:
	@rustup target list --installed | grep -q $(X86) || { \
		echo "Missing Rust target $(X86). Install it with: rustup target add $(X86)"; exit 1; }

.PHONY: sign
sign: ## Ad-hoc sign the daemon and the app
	codesign --force --sign - --timestamp=none --identifier $(LABEL) $(BUILD)/netsecd
	codesign --force --sign - --timestamp=none $(BUILD)/Netsec.app
	codesign --verify --verbose=1 $(BUILD)/netsecd $(BUILD)/Netsec.app

# ---------------------------------------------------------------- test

.PHONY: test
test: ## Rust and Swift tests
	$(CARGO) test --workspace
	cd app && swift test

.PHONY: test-fixtures
test-fixtures: ## Parser tests against recorded pcaps (fails if missing)
	NETSEC_REQUIRE_FIXTURES=1 $(CARGO) test -p netsec-core --test pcap_fixtures

.PHONY: fixtures
fixtures: ## Record the parser test pcaps on this Mac (asks for sudo)
	$(CARGO) build -q -p netsec-core --example scrub_pcap
	sudo scripts/capture-fixtures.sh

.PHONY: lint
lint: ## rustfmt check and clippy
	$(CARGO) fmt --all --check
	$(CARGO) clippy --workspace --all-targets -- -D warnings

.PHONY: schema
schema: ## Regenerate schema/v1.json and the golden fixtures
	$(CARGO) run -q -p netsec-proto --bin export-schema

.PHONY: spike
spike: ## Check pktap capture on this Mac (asks for sudo)
	$(CARGO) build -q -p netsec-capture-bpf --example pktap_spike
	sudo target/debug/examples/pktap_spike 40

# ---------------------------------------------------------------- development

.PHONY: demo
demo: ## Run the daemon on demo traffic (no root) and open the app against it
	$(CARGO) build -q -p netsecd
	$(CARGO) run -q -p netsecd --example demo_pcap -- $(BUILD)/demo.pcap
	cd app && swift build -q
	@echo "Daemon socket: $(DEMO_SOCK). Ctrl-C stops both."
	target/debug/netsecd --config packaging/netsecd.toml.example --no-file-log --foreground \
		--socket $(abspath $(DEMO_SOCK)) --rules $(abspath $(BUILD))/demo-rules.json \
		--replay $(BUILD)/demo.pcap --replay-loop & \
	DPID=$$!; trap "kill $$DPID" EXIT; sleep 1; \
	NETSEC_SOCKET=$(abspath $(DEMO_SOCK)) $$(cd app && swift build --show-bin-path)/NetsecApp

# ---------------------------------------------------------------- install (sudo)

.PHONY: require-root
require-root:
	@[ "$$(id -u)" = 0 ] || { echo "Run with sudo: sudo make $(MAKECMDGOALS)"; exit 1; }
	@[ -n "$$SUDO_UID" ] || { echo "Run via sudo from your own account (SUDO_UID is needed)."; exit 1; }

.PHONY: install
install: require-root ## Install daemon, LaunchDaemon, config and app; start the daemon
	@[ -x $(BUILD)/netsecd ] && [ -d $(BUILD)/Netsec.app ] || { echo "Build first: make build (or make build-native)"; exit 1; }
	install -d -m 755 -o root -g wheel /usr/local/libexec $(CONF_DIR)
	install -d -m 750 -o root -g wheel $(LOG_DIR)
	install -d -m 755 -o root -g wheel $(VAR_DIR)
	install -m 755 -o root -g wheel $(BUILD)/netsecd $(DAEMON_DST)
	@if [ -f $(CONF) ]; then echo "keeping existing $(CONF)"; else \
		sed "s/^allowed_uid = .*/allowed_uid = $$SUDO_UID/" packaging/netsecd.toml.example > $(CONF); \
		chown root:wheel $(CONF); chmod 600 $(CONF); echo "wrote $(CONF) (allowed_uid = $$SUDO_UID)"; fi
	$(DAEMON_DST) --config $(CONF) --check-config
	sed -e "s|@DAEMON@|$(DAEMON_DST)|" -e "s|@CONFIG@|$(CONF)|" packaging/$(LABEL).plist.in > $(PLIST)
	chown root:wheel $(PLIST); chmod 644 $(PLIST)
	plutil -lint $(PLIST)
	-launchctl bootout system/$(LABEL) 2>/dev/null
	@# bootout returns before the old job is gone; bootstrapping too early fails with error 5.
	@for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do \
		launchctl print system/$(LABEL) >/dev/null 2>&1 || break; sleep 0.5; done
	launchctl bootstrap system $(PLIST)
	rm -rf $(APP_DST)
	ditto $(BUILD)/Netsec.app $(APP_DST)
	chown -R $$SUDO_UID $(APP_DST)
	@echo "Installed. macOS may show a 'Background Items Added' notice for netsecd: allow it in"
	@echo "System Settings > General > Login Items & Extensions. Check with: make status"

.PHONY: uninstall
uninstall: require-root ## Stop the daemon and remove every file and system change
	-launchctl bootout system/$(LABEL) 2>/dev/null
	-pfctl -a $(PF_ANCHOR) -F all 2>/dev/null
	@# Release the pf enable reference of a daemon that did not stop cleanly
	@# (a daemon that stopped normally already released it and removed the file).
	-@t=$$(cat $(PF_TOKEN) 2>/dev/null); \
	if printf '%s' "$$t" | grep -Eq '^[0-9]+$$'; then pfctl -X "$$t" 2>/dev/null; fi
	rm -f $(PF_TOKEN)
	rm -f $(PLIST) $(DAEMON_DST)
	rm -f $(SOCKET)
	rm -rf $(CONF_DIR) $(LOG_DIR) $(VAR_DIR) $(APP_DST)
	@echo "Removed. Verify with: make verify-removed"

.PHONY: verify-removed
verify-removed: ## Check that nothing netsec installed is left behind
	@ok=1; \
	for p in $(DAEMON_DST) $(PLIST) $(CONF_DIR) $(LOG_DIR) $(VAR_DIR) $(SOCKET) $(PF_TOKEN) $(APP_DST) \
		$(CVE_DB) $(CVE_DB)-wal $(CVE_DB)-shm $(ENGAGEMENTS) $(ASSESSMENTS) $(ASSESS_AUDIT) \
		$(TLSI_CA_KEY) $(TLSI_CA_PEM) $(TLSI_STATE) $(INTEL) $(EXTERNAL) $(IMPORTS) $(NIS2) $(AI_USAGE); do \
		if [ -e $$p ]; then echo "still present: $$p"; ok=0; fi; done; \
	if launchctl print system/$(LABEL) >/dev/null 2>&1; then echo "still loaded: $(LABEL)"; ok=0; fi; \
	if pgrep -x netsecd >/dev/null; then echo "still running: netsecd"; ok=0; fi; \
	dnskey=$$(echo "show $(DNS_KEY)" | scutil 2>&1); rc=$$?; \
	if [ $$rc -ne 0 ] || [ -z "$$dnskey" ]; then echo "cannot read $(DNS_KEY): scutil failed"; ok=0; \
	elif ! grep -q 'No such key' <<<"$$dnskey"; then echo "netsec's DNS override is still present: $(DNS_KEY)"; ok=0; fi; \
	$(TLSI_PORT_SH); \
	proxy=$$(scutil --proxy 2>&1); rc=$$?; \
	if [ $$rc -ne 0 ] || [ -z "$$proxy" ]; then echo "cannot read proxy settings: scutil failed"; ok=0; \
	elif $(TLSI_ENTRY_SH); then \
		echo "a netsec proxy entry (127.0.0.1 or ::1, port $$p) is still set (scutil --proxy)"; ok=0; fi; \
	rules=$$(sudo -n pfctl -a $(PF_ANCHOR) -s rules 2>/dev/null); \
	if [ -n "$$rules" ]; then echo "pf anchor $(PF_ANCHOR) still has rules"; ok=0; fi; \
	[ $$ok = 1 ] && echo "netsec is fully removed." || exit 1

# ---------------------------------------------------------------- diagnostics

.PHONY: status
status: ## Show whether the daemon is loaded and running
	@launchctl print system/$(LABEL) 2>/dev/null | grep -E '^\s*(state|pid|last exit code|program)\b' || echo "$(LABEL) is not loaded"
	@ls -l $(SOCKET) 2>/dev/null || echo "no socket at $(SOCKET)"
	@if [ -f $(INVENTORY) ]; then echo "devices: inventory present ($(INVENTORY))"; \
	else echo "devices: no inventory yet ($(INVENTORY))"; fi
	@if [ ! -f $(CVE_DB) ]; then echo "assess: no CVE database yet ($(CVE_DB))"; \
	elif [ ! -r $(CVE_DB) ]; then echo "assess: CVE database present, root-only (needs sudo to count CVEs)"; \
	elif command -v sqlite3 >/dev/null 2>&1; then echo "assess: CVE database present, $$(sqlite3 $(CVE_DB) 'select count(*) from cve' 2>/dev/null || echo '?') CVEs ($(CVE_DB))"; \
	else echo "assess: CVE database present ($(CVE_DB))"; fi
	@if [ ! -f $(RESOLVER) ]; then echo "dns: resolver is off (no $(RESOLVER) yet)"; \
	elif [ ! -r $(RESOLVER) ]; then echo "dns: saved choice is root-only (needs sudo: sudo cat $(RESOLVER))"; \
	elif grep -Eq '"enabled"[[:space:]]*:[[:space:]]*true' $(RESOLVER); then echo "dns: resolver is enabled ($(RESOLVER))"; \
	else echo "dns: resolver is off ($(RESOLVER))"; fi
	@if [ -f $(INTEL) ]; then echo "intel: threat-intel lists present ($(INTEL))"; \
	elif [ -d $(CONF_DIR) ] && [ ! -r $(CONF_DIR) ]; then echo "intel: cannot tell (config dir is root-only)"; \
	else echo "intel: no threat-intel lists yet ($(INTEL))"; fi
	@if [ -f $(EXTERNAL) ]; then echo "external: posture results present ($(EXTERNAL))"; \
	elif [ -d $(CONF_DIR) ] && [ ! -r $(CONF_DIR) ]; then echo "external: cannot tell (config dir is root-only)"; \
	else echo "external: no external run yet ($(EXTERNAL))"; fi
	@if [ -f $(NIS2) ]; then echo "nis2: answers present ($(NIS2))"; \
	elif [ -d $(CONF_DIR) ] && [ ! -r $(CONF_DIR) ]; then echo "nis2: cannot tell (config dir is root-only)"; \
	else echo "nis2: no answers yet ($(NIS2))"; fi
	@if [ -f $(AI_USAGE) ]; then echo "ai usage: samples or approvals present ($(AI_USAGE))"; \
	elif [ -d $(CONF_DIR) ] && [ ! -r $(CONF_DIR) ]; then echo "ai usage: cannot tell (config dir is root-only)"; \
	else echo "ai usage: no samples yet ($(AI_USAGE))"; fi
	@if [ -f $(TLSI_CA_PEM) ] || [ -f $(TLSI_CA_KEY) ]; then echo "tlsi: CA present ($(TLSI_CA_PEM))"; \
	elif [ -d $(CONF_DIR) ] && [ ! -r $(CONF_DIR) ]; then echo "tlsi: cannot tell (config dir is root-only)"; \
	else echo "tlsi: no CA ($(TLSI_CA_PEM))"; fi
	@$(TLSI_PORT_SH); \
	proxy=$$(scutil --proxy 2>/dev/null); \
	if $(TLSI_ENTRY_SH); then \
		echo "tlsi: a loopback proxy entry on port $$p is set (inspection is on)"; \
	else echo "tlsi: no netsec proxy entry is set (port $$p)"; fi
	@if [ -f $(PF_TOKEN) ]; then echo "pf: netsec holds an enable reference (block rules installed)"; \
	else echo "pf: netsec holds no enable reference"; fi
	@echo "pf rules in $(PF_ANCHOR):"; sudo -n pfctl -a $(PF_ANCHOR) -s rules 2>/dev/null || echo "  (needs sudo: sudo pfctl -a $(PF_ANCHOR) -s rules)"

.PHONY: logs
logs: ## Follow the daemon log (JSON lines)
	@f=$$(ls -t $(LOG_DIR)/netsecd.*.log 2>/dev/null | head -1); \
	if [ -z "$$f" ]; then echo "No log yet in $(LOG_DIR) (try: sudo make logs)"; exit 1; fi; \
	echo "== $$f"; tail -n 50 -F "$$f" $(LOG_DIR)/netsecd.stderr.log

.PHONY: clean
clean: ## Remove build outputs
	$(CARGO) clean
	rm -rf $(BUILD) app/.build
