#!/bin/bash
# Records the parser test captures (crates/core/tests/fixtures/*.pcap) on
# this Mac, then replaces this Mac's IP and MAC addresses with documentation
# addresses so the files can be committed.
#
# Run with sudo from the repository root:  sudo scripts/capture-fixtures.sh
# Traffic generated: HTTPS to example.com (HTTP/2) and www.wikipedia.org
# (HTTP/1.1), and DNS lookups for example.com and www.github.com. Only that
# traffic is captured (tcpdump filters on the resolved addresses / port 53).
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 1; }
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/crates/core/tests/fixtures"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
IFACE="$(route -n get default | awk '/interface:/{print $2}')"
echo "capturing on $IFACE"

ip4s() { dig +short A "$1" | grep -E '^[0-9.]+$' || true; }
HOSTS_FILTER=""
for h in example.com www.wikipedia.org; do
    for a in $(ip4s "$h"); do HOSTS_FILTER="$HOSTS_FILTER${HOSTS_FILTER:+ or }host $a"; done
done
[ -n "$HOSTS_FILTER" ] || { echo "could not resolve test hosts" >&2; exit 1; }

# TLS: force IPv4 so the filter matches.
tcpdump -i "$IFACE" -s 0 -U -w "$TMP/tls.pcap" "tcp port 443 and ($HOSTS_FILTER)" 2>/dev/null &
PID=$!; sleep 1
sudo -u "${SUDO_USER:-nobody}" curl -4 -s -o /dev/null --http2 https://example.com/
sudo -u "${SUDO_USER:-nobody}" curl -4 -s -o /dev/null --http1.1 https://www.wikipedia.org/
sleep 1; kill $PID; wait $PID 2>/dev/null || true

# DNS: plain UDP/53 to the system's first resolver.
NS="$(scutil --dns | awk '/nameserver\[0\]/{print $3; exit}')"
tcpdump -i "$IFACE" -s 0 -U -w "$TMP/dns.pcap" "udp port 53 and host $NS" 2>/dev/null &
PID=$!; sleep 1
dig @"$NS" example.com A +short >/dev/null
dig @"$NS" example.com AAAA +short >/dev/null
dig @"$NS" www.github.com A +short >/dev/null
sleep 1; kill $PID; wait $PID 2>/dev/null || true

# Scrub this Mac's addresses.
ARGS=(--mac "$(ifconfig "$IFACE" | awk '/ether/{print $2}')")
for a in $(ifconfig "$IFACE" | awk '/inet /{print $2}'); do ARGS+=(--ip "$a"); done
for a in $(ifconfig "$IFACE" | awk '/inet6 /{print $2}' | cut -d% -f1); do ARGS+=(--ip "$a"); done
SCRUB="$ROOT/target/debug/examples/scrub_pcap"
[ -x "$SCRUB" ] || sudo -u "${SUDO_USER:-nobody}" bash -lc "cd '$ROOT' && cargo build -q -p netsec-core --example scrub_pcap"
mkdir -p "$OUT"
for f in tls dns; do "$SCRUB" "$TMP/$f.pcap" "$OUT/$f.pcap" "${ARGS[@]}"; done
chown "${SUDO_USER:-root}" "$OUT"/*.pcap
echo "fixtures written to $OUT"
