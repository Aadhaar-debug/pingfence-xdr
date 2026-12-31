#!/bin/bash
# Packages dist/Pingfence XDR.app into dist/Pingfence-XDR-<version>-macOS-arm64.dmg (drag-to-Applications layout).
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION="${VERSION:-4.14.10}"
DMG="dist/Pingfence-XDR-${VERSION}-macOS-arm64.dmg"
STAGE="$(mktemp -d)/Pingfence XDR"
mkdir -p "$STAGE"
cp -R "dist/Pingfence XDR.app" "$STAGE/"
ln -s /Applications "$STAGE/Applications"
rm -f "$DMG"
hdiutil create -volname "Pingfence XDR ${VERSION}" -srcfolder "$STAGE" -ov -format UDZO "$DMG"
(cd dist && shasum -a 256 "$(basename "$DMG")" | tee "$(basename "$DMG").sha256")
