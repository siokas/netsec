#!/bin/bash
# Refreshes the bundled Recog fingerprint copy (crates/assess/recog/) to a given
# commit of https://github.com/rapid7/recog. Run by hand from anywhere:
#   scripts/update-recog.sh <40-character commit id>
# Fingerprints are never fetched at build or run time.
set -euo pipefail
COMMIT="${1:-}"
[[ "$COMMIT" =~ ^[0-9a-f]{40}$ ]] || { echo "usage: $0 <40-character hex commit id>" >&2; exit 1; }
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEST="$ROOT/crates/assess/recog"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
NAMES="ssh_banners http_servers html_title ftp_banners smtp_banners pop_banners imap_banners mysql_banners"
mkdir "$TMP/xml"
for n in $NAMES; do
    curl -fsSL "https://raw.githubusercontent.com/rapid7/recog/$COMMIT/xml/$n.xml" -o "$TMP/xml/$n.xml"
    [ -s "$TMP/xml/$n.xml" ] || { echo "empty download: $n" >&2; exit 1; }
done
mkdir -p "$DEST"
rm -rf "$DEST/xml"
mv "$TMP/xml" "$DEST/xml"
echo "$COMMIT" > "$DEST/COMMIT"
echo "bundled Recog $COMMIT"
