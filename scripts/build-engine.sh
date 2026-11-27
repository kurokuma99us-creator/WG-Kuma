#!/bin/bash
# Compiles all WG-Kuma privileged engine binaries (Universal arm64 + x86_64).
set -euo pipefail
PATH=/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin:/usr/local/go/bin
export PATH

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ENGINE_DIR="$REPO_ROOT/engine"
FORCE=0
[ "${1:-}" = "--force" ] && FORCE=1

# Use Xcode developer dir only if installed AND license already accepted; otherwise CLT works cleanly.
if [ -z "${DEVELOPER_DIR:-}" ] && [ -d "/Applications/Xcode.app/Contents/Developer" ]; then
    if DEVELOPER_DIR="/Applications/Xcode.app/Contents/Developer" /usr/bin/xcrun --find clang >/dev/null 2>&1; then
        export DEVELOPER_DIR="/Applications/Xcode.app/Contents/Developer"
    fi
fi

/bin/mkdir -p "$ENGINE_DIR/bin"

if [ "$FORCE" -eq 1 ] || [ ! -x "$ENGINE_DIR/bin/wireguard-go" ]; then
    "$REPO_ROOT/scripts/build-wireguard-go.sh"
else
    echo "Skipping wireguard-go (already built; pass --force to rebuild)"
fi

if [ "$FORCE" -eq 1 ] || [ ! -x "$ENGINE_DIR/bin/wg" ]; then
    "$REPO_ROOT/scripts/build-wg.sh"
else
    echo "Skipping wg (already built; pass --force to rebuild)"
fi

echo "Building universal wgk-run..."
/usr/bin/clang -O2 -Wall -Wextra \
    -arch arm64 -arch x86_64 -mmacosx-version-min=13.0 \
    "$ENGINE_DIR/wgk-run.c" -o "$ENGINE_DIR/wgk-run"
/bin/chmod 755 "$ENGINE_DIR/wgk-run"

echo "Building universal wgkparse..."
TMP_PARSE=$(/usr/bin/mktemp -d /tmp/wgkuma-parse.XXXXXX)
trap '/bin/rm -rf "$TMP_PARSE"' EXIT
/usr/bin/swiftc -O -target arm64-apple-macosx13.0 "$ENGINE_DIR/wgkparse.swift" -o "$TMP_PARSE/wgkparse-arm64"
/usr/bin/swiftc -O -target x86_64-apple-macosx13.0 "$ENGINE_DIR/wgkparse.swift" -o "$TMP_PARSE/wgkparse-x86_64"
/usr/bin/lipo -create "$TMP_PARSE/wgkparse-arm64" "$TMP_PARSE/wgkparse-x86_64" -output "$ENGINE_DIR/bin/wgkparse"
/bin/chmod 755 "$ENGINE_DIR/bin/wgkparse"

echo "Testing & building universal wgkuma-dnsd..."
(
    cd "$ENGINE_DIR/dnsd"
    go test -v ./...
    env GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 GOTOOLCHAIN=local \
        go build -trimpath -ldflags='-s -w' -o "$TMP_PARSE/dnsd-arm64" .
    env GOOS=darwin GOARCH=amd64 CGO_ENABLED=0 GOTOOLCHAIN=local \
        go build -trimpath -ldflags='-s -w' -o "$TMP_PARSE/dnsd-amd64" .
    /usr/bin/lipo -create "$TMP_PARSE/dnsd-arm64" "$TMP_PARSE/dnsd-amd64" -output "$ENGINE_DIR/bin/wgkuma-dnsd"
    /bin/chmod 755 "$ENGINE_DIR/bin/wgkuma-dnsd"
)

/bin/chmod 755 "$ENGINE_DIR"/*.sh
echo "All WG-Kuma engine binaries built successfully:"
/usr/bin/file "$ENGINE_DIR/wgk-run" "$ENGINE_DIR/bin/wg" "$ENGINE_DIR/bin/wireguard-go" "$ENGINE_DIR/bin/wgkparse" "$ENGINE_DIR/bin/wgkuma-dnsd"
