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
mkdir -p "$DEST"
# Staged next to the destination, on the same filesystem, so every move below is a rename.
TMP="$(mktemp -d "$DEST/.tmp.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT
NAMES="ssh_banners http_servers html_title ftp_banners smtp_banners pop_banners imap_banners mysql_banners"
mkdir "$TMP/xml"
for n in $NAMES; do
    curl -fsSL --proto '=https' --proto-redir '=https' \
        "https://raw.githubusercontent.com/rapid7/recog/$COMMIT/xml/$n.xml" -o "$TMP/xml/$n.xml"
    [ -s "$TMP/xml/$n.xml" ] || { echo "empty download: $n" >&2; exit 1; }
done
echo "$COMMIT" > "$TMP/COMMIT"
# Swap: COMMIT goes first and comes back last, so an interruption leaves either a COMMIT that
# names the XML beside it or no COMMIT at all, never a COMMIT for other XML.
rm -f "$DEST/COMMIT"
if [ -e "$DEST/xml" ]; then mv "$DEST/xml" "$TMP/old-xml"; fi
mv "$TMP/xml" "$DEST/xml"
mv "$TMP/COMMIT" "$DEST/COMMIT"
echo "bundled Recog $COMMIT"
