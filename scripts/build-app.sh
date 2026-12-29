#!/bin/bash
# Builds dist/NetGuard.app for Intel Macs, with the DNS service and the browser extension inside.
#
#   SIGN_IDENTITY  code signing identity. The default "-" makes a local, ad-hoc signature.
#   ARCH           x86_64 (default) or arm64
set -euo pipefail
cd "$(dirname "$0")/.."

ARCH="${ARCH:-x86_64}"
SIGN_IDENTITY="${SIGN_IDENTITY:--}"
APP="dist/NetGuard.app"

swift build -c release --arch "$ARCH"
BIN="$(swift build -c release --arch "$ARCH" --show-bin-path)"

rm -rf dist
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BIN/NetGuard" "$BIN/netguardd" "$APP/Contents/MacOS/"
cp Resources/App-Info.plist "$APP/Contents/Info.plist"
cp Resources/service.sh "$APP/Contents/Resources/"
cp -R Extension "$APP/Contents/Resources/Extension"
rm "$APP/Contents/Resources/Extension/README.md"

# STRIP=no keeps function names for crash reports.
[ "${STRIP:-yes}" = no ] || strip -x "$APP/Contents/MacOS/NetGuard" "$APP/Contents/MacOS/netguardd"

# Inside out: the signature of the app covers the signatures of its parts.
sign() { codesign --force --options runtime --sign "$SIGN_IDENTITY" "$@"; }
sign "$APP/Contents/MacOS/netguardd"
sign "$APP"
codesign --verify --deep --strict "$APP"

ditto -c -k --keepParent "$APP" "dist/NetGuard-$(plutil -extract CFBundleShortVersionString raw "$APP/Contents/Info.plist")-$ARCH.zip"
du -sh "$APP"
