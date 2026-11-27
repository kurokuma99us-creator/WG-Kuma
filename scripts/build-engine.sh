#!/bin/bash
# Compiles all WG-Kuma privileged engine binaries (Universal arm64 + x86_64).
# Uses deterministic SHA-256 source stamps so warm builds NEVER silently skip
# rebuilding wireguard-go or wg when patches/overlays/scripts change.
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

compute_wireguard_go_stamp() {
    (
        cd "$REPO_ROOT"
        {
            /usr/bin/shasum -a 256 "scripts/build-wireguard-go.sh"
            /usr/bin/shasum -a 256 "engine/patches/wireguard-go-main.patch"
            /usr/bin/find "engine/wireguard-overlay" -type f -name '*.go' | LC_ALL=C /usr/bin/sort | while IFS= read -r f; do
                /usr/bin/shasum -a 256 "$f"
            done
        } | /usr/bin/shasum -a 256 | /usr/bin/awk '{print $1}'
    )
}

compute_wg_stamp() {
    /usr/bin/shasum -a 256 "$REPO_ROOT/scripts/build-wg.sh" | /usr/bin/awk '{print $1}'
}

WG_GO_STAMP=$(compute_wireguard_go_stamp)
WG_GO_STAMP_FILE="$ENGINE_DIR/bin/.wireguard-go.stamp"
PREV_WG_GO_STAMP=""
[ -f "$WG_GO_STAMP_FILE" ] && PREV_WG_GO_STAMP=$(/bin/cat "$WG_GO_STAMP_FILE" 2>/dev/null || true)

if [ "$FORCE" -eq 1 ] || [ ! -x "$ENGINE_DIR/bin/wireguard-go" ] || [ "$WG_GO_STAMP" != "$PREV_WG_GO_STAMP" ]; then
    "$REPO_ROOT/scripts/build-wireguard-go.sh"
    printf '%s\n' "$WG_GO_STAMP" > "$WG_GO_STAMP_FILE"
else
    echo "Skipping wireguard-go (source stamp unchanged: ${WG_GO_STAMP:0:12}; pass --force to rebuild)"
fi

WG_STAMP=$(compute_wg_stamp)
WG_STAMP_FILE="$ENGINE_DIR/bin/.wg.stamp"
PREV_WG_STAMP=""
[ -f "$WG_STAMP_FILE" ] && PREV_WG_STAMP=$(/bin/cat "$WG_STAMP_FILE" 2>/dev/null || true)

if [ "$FORCE" -eq 1 ] || [ ! -x "$ENGINE_DIR/bin/wg" ] || [ "$WG_STAMP" != "$PREV_WG_STAMP" ]; then
    "$REPO_ROOT/scripts/build-wg.sh"
    printf '%s\n' "$WG_STAMP" > "$WG_STAMP_FILE"
else
    echo "Skipping wg (source stamp unchanged: ${WG_STAMP:0:12}; pass --force to rebuild)"
fi

echo "Building universal wgk-run..."
/usr/bin/clang -O2 -Wall -Wextra \
    -arch arm64 -arch x86_64 -mmacosx-version-min=13.0 \
    "$ENGINE_DIR/wgk-run.c" -o "$ENGINE_DIR/wgk-run"
/bin/chmod 755 "$ENGINE_DIR/wgk-run"

TMP_BUILD=$(/usr/bin/mktemp -d /tmp/wgkuma-engine-build.XXXXXX)
trap '/bin/rm -rf "$TMP_BUILD"' EXIT

if [ -f "$ENGINE_DIR/wgkparse.swift" ]; then
    echo "Building universal wgkparse..."
    /usr/bin/swiftc -O -target arm64-apple-macosx13.0 "$ENGINE_DIR/wgkparse.swift" -o "$TMP_BUILD/wgkparse-arm64"
    /usr/bin/swiftc -O -target x86_64-apple-macosx13.0 "$ENGINE_DIR/wgkparse.swift" -o "$TMP_BUILD/wgkparse-x86_64"
    /usr/bin/lipo -create "$TMP_BUILD/wgkparse-arm64" "$TMP_BUILD/wgkparse-x86_64" -output "$ENGINE_DIR/bin/wgkparse"
    /bin/chmod 755 "$ENGINE_DIR/bin/wgkparse"
fi

echo "Testing & building universal wgkuma-dnsd..."
(
    cd "$ENGINE_DIR/dnsd"
    go test -race -v ./...
    env GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 GOTOOLCHAIN=local \
        go build -trimpath -ldflags='-s -w' -o "$TMP_BUILD/dnsd-arm64" .
    env GOOS=darwin GOARCH=amd64 CGO_ENABLED=0 GOTOOLCHAIN=local \
        go build -trimpath -ldflags='-s -w' -o "$TMP_BUILD/dnsd-amd64" .
    /usr/bin/lipo -create "$TMP_BUILD/dnsd-arm64" "$TMP_BUILD/dnsd-amd64" -output "$ENGINE_DIR/bin/wgkuma-dnsd"
    /bin/chmod 755 "$ENGINE_DIR/bin/wgkuma-dnsd"
)

if /usr/bin/find "$ENGINE_DIR" -maxdepth 1 -name '*.sh' -print -quit | /usr/bin/grep -q .; then
    /bin/chmod 755 "$ENGINE_DIR"/*.sh
fi

echo "All WG-Kuma engine binaries built successfully:"
/usr/bin/file "$ENGINE_DIR/wgk-run" "$ENGINE_DIR/bin/wg" "$ENGINE_DIR/bin/wireguard-go" "$ENGINE_DIR/bin/wgkuma-dnsd"
