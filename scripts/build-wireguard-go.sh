#!/bin/bash
# Builds WG-Kuma's patched wireguard-go from pinned, checksum-verified upstream source
# as a macOS Universal Binary (arm64 + x86_64) and runs all NAT + DNS DNAT + no-wake tests.
set -euo pipefail
umask 077
PATH=/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin:/usr/local/go/bin
export PATH

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ENGINE_DIR="$REPO_ROOT/engine"
PATCH_FILE="$ENGINE_DIR/patches/wireguard-go-main.patch"
OVERLAY_DIR="$ENGINE_DIR/wireguard-overlay"

VERSION=0.0.20250522
SHA256=c7eeffb13e5eb43b93e54a21d78dd71414771af9e07112da5275690493695c9c
TREE_SHA256=d02a8fa9fd9e2b06dcdc3757e876e60235a0ebb2990bcc593a6e1f8398eb4853

BUILD_DIR=$(/usr/bin/mktemp -d /tmp/wgkuma-wireguard-go-build.XXXXXX)
ARCHIVE="$BUILD_DIR/wireguard-go.tar.xz"

cleanup() {
    case "$BUILD_DIR" in /tmp/wgkuma-wireguard-go-build.*)
        /bin/chmod -R u+w "$BUILD_DIR" 2>/dev/null || true
        /bin/rm -rf "$BUILD_DIR"
        ;;
    esac
}
trap cleanup EXIT

GO_BIN=$(command -v go 2>/dev/null || true)
[ -x "$GO_BIN" ] || { echo "Go is required to build wireguard-go (brew install go)" >&2; exit 1; }
[ -f "$PATCH_FILE" ] || { echo "missing patch file: $PATCH_FILE" >&2; exit 1; }
[ -d "$OVERLAY_DIR" ] || { echo "missing overlay directory: $OVERLAY_DIR" >&2; exit 1; }

treehash() {
    (cd "$1" && /usr/bin/find . -type f -print0 | LC_ALL=C /usr/bin/sort -z |
        /usr/bin/xargs -0 /usr/bin/shasum -a 256 | /usr/bin/shasum -a 256 |
        /usr/bin/awk '{print $1}')
}

SOURCE="$BUILD_DIR/wireguard-go-$VERSION"
if [ -n "${WIREGUARD_GO_ARCHIVE:-}" ]; then
    /bin/cp "$WIREGUARD_GO_ARCHIVE" "$ARCHIVE"
elif /usr/bin/curl -fsSL --retry 2 "https://git.zx2c4.com/wireguard-go/snapshot/wireguard-go-$VERSION.tar.xz" -o "$ARCHIVE"; then
    actual=$(/usr/bin/shasum -a 256 "$ARCHIVE" | /usr/bin/awk '{print $1}')
    [ "$actual" = "$SHA256" ] || echo "note: upstream repackaged archive; verifying tree content hash" >&2
else
    echo "note: primary source unreachable, using GitHub mirror" >&2
    /usr/bin/curl -fsSL --retry 2 "https://github.com/WireGuard/wireguard-go/archive/refs/tags/$VERSION.tar.gz" -o "$ARCHIVE"
fi

/usr/bin/tar -xf "$ARCHIVE" -C "$BUILD_DIR"
got=$(treehash "$SOURCE")
[ "$got" = "$TREE_SHA256" ] || { echo "wireguard-go source content hash mismatch: $got" >&2; exit 1; }

echo "Applying wireguard-go-main.patch and copying wireguard-overlay Go files..."
/usr/bin/patch -d "$SOURCE" -p1 --forward -s < "$PATCH_FILE"
(cd "$OVERLAY_DIR" && /usr/bin/find . -type f -name '*.go' -print0 | while IFS= read -r -d '' rel; do
    rel="${rel#./}"
    /bin/mkdir -p "$SOURCE/$(dirname "$rel")"
    /bin/cp "$OVERLAY_DIR/$rel" "$SOURCE/$rel"
done)

/bin/mkdir -p "$BUILD_DIR/gocache" "$BUILD_DIR/gomodcache" "$ENGINE_DIR/bin"
HOST_ARCH=$(/usr/bin/uname -m)
GO_HOST_ARCH="arm64"
[ "$HOST_ARCH" = "x86_64" ] && GO_HOST_ARCH="amd64"

echo "Running wireguard-go NAT & DNS DNAT unit tests..."
env GOOS=darwin GOARCH="$GO_HOST_ARCH" CGO_ENABLED=0 GOTOOLCHAIN=local \
    GOCACHE="$BUILD_DIR/gocache" GOMODCACHE="$BUILD_DIR/gomodcache" \
    "$GO_BIN" -C "$SOURCE" test -v .

echo "Running wireguard-go no-wake test..."
env GOOS=darwin GOARCH="$GO_HOST_ARCH" CGO_ENABLED=0 GOTOOLCHAIN=local \
    GOCACHE="$BUILD_DIR/gocache" GOMODCACHE="$BUILD_DIR/gomodcache" \
    "$GO_BIN" -C "$SOURCE" test -v -run TestBindDoesNotWakeFromSleep ./conn

echo "Building universal wireguard-go (arm64 + x86_64)..."
env GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 GOTOOLCHAIN=local \
    GOCACHE="$BUILD_DIR/gocache" GOMODCACHE="$BUILD_DIR/gomodcache" \
    "$GO_BIN" -C "$SOURCE" build -buildvcs=false -trimpath \
    -ldflags='-s -w -buildid=' -o "$BUILD_DIR/wireguard-go-arm64" .

env GOOS=darwin GOARCH=amd64 CGO_ENABLED=0 GOTOOLCHAIN=local \
    GOCACHE="$BUILD_DIR/gocache" GOMODCACHE="$BUILD_DIR/gomodcache" \
    "$GO_BIN" -C "$SOURCE" build -buildvcs=false -trimpath \
    -ldflags='-s -w -buildid=' -o "$BUILD_DIR/wireguard-go-amd64" .

/usr/bin/lipo -create "$BUILD_DIR/wireguard-go-arm64" "$BUILD_DIR/wireguard-go-amd64" \
    -output "$BUILD_DIR/wireguard-go"

"$BUILD_DIR/wireguard-go" --version 2>&1 | /usr/bin/grep -Fq "wireguard-go v$VERSION"
/usr/bin/install -m 0755 "$BUILD_DIR/wireguard-go" "$ENGINE_DIR/bin/wireguard-go"
echo "Built universal wireguard-go $VERSION -> $ENGINE_DIR/bin/wireguard-go"
