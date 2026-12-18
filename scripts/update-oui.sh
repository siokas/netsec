#!/bin/bash
# Refreshes the bundled IEEE MAC address table (crates/fingerprint/data/oui.tsv)
# from the IEEE Registration Authority. Run by hand from anywhere:
#   scripts/update-oui.sh
# The table is never fetched at build or run time. Rebuild netsecd afterwards.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEST="$ROOT/crates/fingerprint/data"
# Staged next to the destination, on the same filesystem, so the last move is a rename.
TMP="$(mktemp -d "$DEST/.tmp.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT
# MA-L (24 bits), MA-M (28 bits), MA-S (36 bits).
for pair in oui/oui.csv oui28/mam.csv oui36/oui36.csv; do
    name="$(basename "$pair")"
    curl -fsSL --proto '=https' --proto-redir '=https' \
        "https://standards-oui.ieee.org/$pair" -o "$TMP/$name"
    [ -s "$TMP/$name" ] || { echo "empty download: $name" >&2; exit 1; }
done
(cd "$ROOT" && cargo run -q -p netsec-fingerprint --bin oui-import -- \
    "$TMP/oui.csv" "$TMP/mam.csv" "$TMP/oui36.csv") > "$TMP/oui.tsv"
LINES="$(grep -vc '^#' "$TMP/oui.tsv")"
# The registry has tens of thousands of assignments; far fewer means a bad download.
[ "$LINES" -ge 20000 ] || { echo "only $LINES assignments; keeping the old table" >&2; exit 1; }
mv "$TMP/oui.tsv" "$DEST/oui.tsv"
echo "bundled $LINES IEEE assignments"
