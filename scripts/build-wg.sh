#!/bin/bash
# Builds unmodified `wg` from pinned, checksum-verified wireguard-tools upstream source
# as a macOS Universal Binary (arm64 + x86_64, macOS 13+).
set -euo pipefail
umask 077
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ENGINE_DIR="$REPO_ROOT/engine"

VERSION=1.0.20260223
SHA256=af459827b80bfd31b83b08077f4b5843acb7d18ad9a33a2ef532d3090f291fbf
TREE_SHA256=cb77b0f08753fe7bd5c321b73bce221bef8466b666ed55cd0c63b12f95bfed8b

BUILD_DIR=$(/usr/bin/mktemp -d /tmp/wgkuma-wg-build.XXXXXX)
ARCHIVE="$BUILD_DIR/wireguard-tools.tar.xz"
trap '/bin/rm -rf "$BUILD_DIR"' EXIT

treehash() {
    (cd "$1" && /usr/bin/find . -type f -print0 | LC_ALL=C /usr/bin/sort -z |
        /usr/bin/xargs -0 /usr/bin/shasum -a 256 | /usr/bin/shasum -a 256 |
        /usr/bin/awk '{print $1}')
}

SOURCE="$BUILD_DIR/wireguard-tools-$VERSION"
if [ -n "${WIREGUARD_TOOLS_ARCHIVE:-}" ]; then
    /bin/cp "$WIREGUARD_TOOLS_ARCHIVE" "$ARCHIVE"
elif /usr/bin/curl -fsSL --retry 2 "https://git.zx2c4.com/wireguard-tools/snapshot/wireguard-tools-$VERSION.tar.xz" -o "$ARCHIVE"; then
    actual=$(/usr/bin/shasum -a 256 "$ARCHIVE" | /usr/bin/awk '{print $1}')
    [ "$actual" = "$SHA256" ] || echo "note: upstream repackaged archive; verifying tree content hash" >&2
else
    echo "note: primary source unreachable, using GitHub mirror" >&2
    /usr/bin/curl -fsSL --retry 2 "https://github.com/WireGuard/wireguard-tools/archive/refs/tags/v$VERSION.tar.gz" -o "$ARCHIVE"
fi

/usr/bin/tar -xf "$ARCHIVE" -C "$BUILD_DIR"
got=$(treehash "$SOURCE")
[ "$got" = "$TREE_SHA256" ] || { echo "wireguard-tools source content hash mismatch: $got" >&2; exit 1; }

/bin/mkdir -p "$ENGINE_DIR/bin"
echo "Building universal wg (arm64 + x86_64)..."
env MACOSX_DEPLOYMENT_TARGET=13.0 \
    CFLAGS="-O2 -arch arm64 -arch x86_64 -mmacosx-version-min=13.0" \
    LDFLAGS="-arch arm64 -arch x86_64 -mmacosx-version-min=13.0" \
    /usr/bin/make -C "$SOURCE/src" wg

/usr/bin/install -m 0755 "$SOURCE/src/wg" "$ENGINE_DIR/bin/wg"
echo "Built universal wg $VERSION -> $ENGINE_DIR/bin/wg"
