#!/bin/bash
# Builds Netsec.app from the SwiftPM package and signs it ad hoc.
# Usage: scripts/bundle-app.sh [universal|native] OUT_DIR
set -euo pipefail
MODE="${1:-native}"
OUT="${2:-build}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT/app"

if [ "$MODE" = universal ]; then
    swift build -c release --arch arm64 --arch x86_64
    BIN="$(swift build -c release --arch arm64 --arch x86_64 --show-bin-path)/NetsecApp"
else
    swift build -c release
    BIN="$(swift build -c release --show-bin-path)/NetsecApp"
fi

APP="$ROOT/$OUT/Netsec.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BIN" "$APP/Contents/MacOS/Netsec"
VERSION="$(grep -m1 '^version' "$ROOT/Cargo.toml" | cut -d'"' -f2)"
sed "s/@VERSION@/$VERSION/g" "$ROOT/app/Resources/Info.plist" > "$APP/Contents/Info.plist"
codesign --force --sign - --timestamp=none "$APP"
echo "built $APP"
