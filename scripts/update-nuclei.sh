#!/bin/bash
# Refreshes the bundled Nuclei template subset (crates/assess/nuclei/) from a given commit of
# https://github.com/projectdiscovery/nuclei-templates. Run by hand from anywhere:
#   scripts/update-nuclei.sh <40-character commit id>
# It downloads that commit's archive, unpacks only the folders that are read, and runs the
# importer (crates/assess/src/bin/nuclei-import.rs), which keeps the templates that are plain
# GET requests to fixed paths and writes the rest, by reason, to SKIPPED.
# Templates are never fetched at build or run time.
set -euo pipefail
COMMIT="${1:-}"
[[ "$COMMIT" =~ ^[0-9a-f]{40}$ ]] || { echo "usage: $0 <40-character hex commit id>" >&2; exit 1; }
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEST="$ROOT/crates/assess/nuclei"
CARGO="${CARGO:-cargo}"
mkdir -p "$DEST"
# Staged next to the destination, on the same filesystem, so every move below is a rename.
TMP="$(mktemp -d "$DEST/.tmp.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT
TOP="nuclei-templates-$COMMIT"
curl -fsSL --proto '=https' --proto-redir '=https' \
    "https://codeload.github.com/projectdiscovery/nuclei-templates/tar.gz/$COMMIT" -o "$TMP/src.tar.gz"
mkdir "$TMP/src" "$TMP/out"
tar -xzf "$TMP/src.tar.gz" -C "$TMP/src" \
    "$TOP/LICENSE.md" "$TOP/http/exposures" "$TOP/http/misconfiguration" "$TOP/http/exposed-panels"
[ -s "$TMP/src/$TOP/LICENSE.md" ] || { echo "no licence file in the archive" >&2; exit 1; }
(cd "$ROOT" && "$CARGO" run -q -p netsec-assess --features nuclei-import --bin nuclei-import -- \
    "$TMP/src/$TOP" "$TMP/out")
[ -s "$TMP/out/templates.json" ] || { echo "no template was accepted" >&2; exit 1; }
cp "$TMP/src/$TOP/LICENSE.md" "$TMP/out/LICENSE"
echo "$COMMIT" > "$TMP/out/COMMIT"
# Swap: COMMIT goes first and comes back last, so an interruption leaves either a COMMIT that
# names the templates beside it or no COMMIT at all, never a COMMIT for other templates.
rm -f "$DEST/COMMIT"
mv "$TMP/out/templates.json" "$DEST/templates.json"
mv "$TMP/out/SKIPPED" "$DEST/SKIPPED"
mv "$TMP/out/LICENSE" "$DEST/LICENSE"
mv "$TMP/out/COMMIT" "$DEST/COMMIT"
echo "bundled Nuclei templates $COMMIT"
