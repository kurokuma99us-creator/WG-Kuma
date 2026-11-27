#!/bin/bash
# Builds and packages WG-Kuma.app (Universal arm64 + x86_64) and dist/WG-Kuma.dmg.
set -euo pipefail
PATH=/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin:/usr/local/go/bin
export PATH

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
APP_PKG="$REPO_ROOT/app"
ENGINE_DIR="$REPO_ROOT/engine"
DIST_DIR="$REPO_ROOT/dist"
APP_BUNDLE="$DIST_DIR/WG-Kuma.app"
DMG_PATH="$DIST_DIR/WG-Kuma.dmg"

# Use Xcode developer dir only if installed AND license already accepted; otherwise CLT works cleanly.
if [ -z "${DEVELOPER_DIR:-}" ] && [ -d "/Applications/Xcode.app/Contents/Developer" ]; then
    if DEVELOPER_DIR="/Applications/Xcode.app/Contents/Developer" /usr/bin/xcrun --find swift >/dev/null 2>&1; then
        export DEVELOPER_DIR="/Applications/Xcode.app/Contents/Developer"
    fi
fi

echo "=== 1/5 Building privileged engine ==="
"$REPO_ROOT/scripts/build-engine.sh" "${1:-}"

echo "=== 2/5 Running Swift unit tests ==="
TEST_FLAGS=(--enable-swift-testing --disable-xctest)
if [ -d "/Library/Developer/CommandLineTools/usr/lib/swift/host/plugins/testing" ]; then
    TEST_FLAGS+=(-Xswiftc -plugin-path -Xswiftc /Library/Developer/CommandLineTools/usr/lib/swift/host/plugins/testing)
fi
(cd "$APP_PKG" && swift test "${TEST_FLAGS[@]}")

echo "=== 3/5 Building SwiftUI app ==="
UNIVERSAL_BIN=""
(
    cd "$APP_PKG"
    if swift build -c release --arch arm64 --arch x86_64; then
        exit 0
    else
        echo "note: x86_64 Swift cross-compile unavailable on this SDK; falling back to native $(uname -m) release build" >&2
        swift build -c release
    fi
)

for cand in \
    "$APP_PKG/.build/apple/Products/Release/WG-Kuma" \
    "$APP_PKG/.build/release/WG-Kuma" \
    "$APP_PKG/.build/arm64-apple-macosx/release/WG-Kuma" \
    "$APP_PKG/.build/x86_64-apple-macosx/release/WG-Kuma"; do
    if [ -x "$cand" ]; then
        UNIVERSAL_BIN="$cand"
        break
    fi
done
if [ -z "$UNIVERSAL_BIN" ]; then
    UNIVERSAL_BIN=$(/usr/bin/find "$APP_PKG/.build" -type f -name "WG-Kuma" \( -path "*/Release/*" -o -path "*/release/*" \) | /usr/bin/head -n 1)
fi
[ -x "$UNIVERSAL_BIN" ] || { echo "could not locate built WG-Kuma binary" >&2; exit 1; }

echo "=== 4/5 Assembling WG-Kuma.app bundle ==="
/bin/rm -rf "$APP_BUNDLE"
/bin/mkdir -p "$APP_BUNDLE/Contents/MacOS" \
              "$APP_BUNDLE/Contents/Resources/engine/bin"

/bin/cp "$UNIVERSAL_BIN" "$APP_BUNDLE/Contents/MacOS/WG-Kuma"
/bin/chmod 755 "$APP_BUNDLE/Contents/MacOS/WG-Kuma"
/bin/cp "$APP_PKG/Resources/Info.plist" "$APP_BUNDLE/Contents/Info.plist"

# Generate AppIcon.icns natively via CoreGraphics + iconutil
ICON_TMP=$(/usr/bin/mktemp -d /tmp/wgkuma-icon.XXXXXX)
trap '/bin/rm -rf "$ICON_TMP"' EXIT
/usr/bin/swift "$REPO_ROOT/scripts/generate-icon.swift" "$ICON_TMP/AppIcon.iconset"
/usr/bin/iconutil -c icns "$ICON_TMP/AppIcon.iconset" -o "$APP_BUNDLE/Contents/Resources/AppIcon.icns"

# Embed privileged engine inside Contents/Resources/engine/
for f in VERSION lib-common.sh up.sh down.sh update-endpoint.sh set-mode.sh route.sh group.sh run.sh status.sh sleep-policy.sh install.sh uninstall.sh wgk-run; do
    /bin/cp "$ENGINE_DIR/$f" "$APP_BUNDLE/Contents/Resources/engine/$f"
done
/bin/cp "$REPO_ROOT/LICENSE" "$APP_BUNDLE/Contents/Resources/LICENSE"
/bin/cp "$REPO_ROOT/THIRD-PARTY-NOTICES.txt" "$APP_BUNDLE/Contents/Resources/THIRD-PARTY-NOTICES.txt"
/bin/mkdir -p "$APP_BUNDLE/Contents/Resources/LICENSES"
/bin/cp "$REPO_ROOT/LICENSES/GPL-2.0-only.txt" "$APP_BUNDLE/Contents/Resources/LICENSES/GPL-2.0-only.txt"
/bin/cp "$REPO_ROOT/THIRD-PARTY-NOTICES.txt" "$APP_BUNDLE/Contents/Resources/engine/THIRD-PARTY-NOTICES.txt"
/bin/cp "$ENGINE_DIR/bin/wg" "$ENGINE_DIR/bin/wireguard-go" "$ENGINE_DIR/bin/wgkparse" "$ENGINE_DIR/bin/wgkuma-dnsd" \
    "$APP_BUNDLE/Contents/Resources/engine/bin/"
/bin/chmod 755 "$APP_BUNDLE/Contents/Resources/engine"/*.sh \
               "$APP_BUNDLE/Contents/Resources/engine/wgk-run" \
               "$APP_BUNDLE/Contents/Resources/engine/bin/"*

# Ad-hoc sign bundle so macOS TCC / Location Services tracks its identity consistently
/usr/bin/codesign --force --deep --sign - "$APP_BUNDLE"

echo "=== 5/5 Creating WG-Kuma.dmg ==="
/bin/rm -f "$DMG_PATH"
DMG_STAGE="$ICON_TMP/dmg-stage"
/bin/mkdir -p "$DMG_STAGE"
/bin/cp -R "$APP_BUNDLE" "$DMG_STAGE/WG-Kuma.app"
/bin/ln -s /Applications "$DMG_STAGE/Applications"
/usr/bin/hdiutil create -volname "WG-Kuma" -srcfolder "$DMG_STAGE" -ov -format UDZO "$DMG_PATH" >/dev/null

echo "=== Build Complete ==="
/usr/bin/file "$APP_BUNDLE/Contents/MacOS/WG-Kuma"
/bin/ls -lh "$DMG_PATH"
