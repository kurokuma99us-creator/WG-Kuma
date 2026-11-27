#!/bin/bash
# One-time privileged install for WG-Kuma:
# Copies the engine to root-owned /Library/Application Support/WG-Kuma/engine
# and installs a narrowly-scoped /etc/sudoers.d/wg-kuma entry for one user.
set -euo pipefail
umask 077
PATH=/usr/bin:/bin:/usr/sbin:/sbin
LC_ALL=C
export PATH LC_ALL

[ "$(/usr/bin/id -u)" = "0" ] || { echo "install.sh must run as root" >&2; exit 1; }

SRC="$(cd "$(dirname "$0")" && pwd)"
INSTALL_ROOT="/Library/Application Support/WG-Kuma"
DEST="$INSTALL_ROOT/engine"
SUDOERS_FILE="/etc/sudoers.d/wg-kuma"

INSTALL_USER="${1:-${SUDO_USER:-}}"
[ -n "$INSTALL_USER" ] || { echo "usage: install.sh <username>" >&2; exit 1; }
case "$INSTALL_USER" in *[!A-Za-z0-9._-]*) echo "refusing odd username: $INSTALL_USER" >&2; exit 1 ;; esac
[ "$INSTALL_USER" != "root" ] || { echo "refusing to install for root" >&2; exit 1; }
/usr/bin/id "$INSTALL_USER" >/dev/null 2>&1 || { echo "no such user: $INSTALL_USER" >&2; exit 1; }

BUNDLED_VERSION=$(/bin/cat "$SRC/VERSION") || { echo "missing engine VERSION" >&2; exit 1; }
case "$BUNDLED_VERSION" in ""|0|*[!0-9]*) echo "invalid engine VERSION" >&2; exit 1 ;; esac

for req in lib-common.sh up.sh down.sh update-endpoint.sh set-mode.sh route.sh group.sh run.sh status.sh sleep-policy.sh uninstall.sh wgk-run bin/wg bin/wireguard-go bin/wgkparse bin/wgkuma-dnsd; do
    [ -e "$SRC/$req" ] || { echo "missing bundled engine component: $req" >&2; exit 1; }
done

/bin/mkdir -p "$DEST/bin" "$INSTALL_ROOT/state"
/usr/sbin/chown -R root:wheel "$INSTALL_ROOT"
/bin/chmod 755 "$INSTALL_ROOT" "$DEST" "$DEST/bin"
/bin/chmod 700 "$INSTALL_ROOT/state"

printf '%s\n' "$INSTALL_USER" > "$DEST/OWNER"
/usr/sbin/chown root:wheel "$DEST/OWNER"
/bin/chmod 0644 "$DEST/OWNER"

/bin/cp "$SRC/lib-common.sh" "$SRC/up.sh" "$SRC/down.sh" "$SRC/update-endpoint.sh" \
    "$SRC/set-mode.sh" "$SRC/route.sh" "$SRC/group.sh" "$SRC/run.sh" \
    "$SRC/status.sh" "$SRC/sleep-policy.sh" "$SRC/uninstall.sh" "$DEST/"
/bin/cp "$SRC/wgk-run" "$DEST/wgk-run"
/bin/cp "$SRC/bin/wg" "$SRC/bin/wireguard-go" "$SRC/bin/wgkparse" "$SRC/bin/wgkuma-dnsd" "$DEST/bin/"
[ -f "$SRC/THIRD-PARTY-NOTICES.txt" ] && /bin/cp "$SRC/THIRD-PARTY-NOTICES.txt" "$DEST/" || true

/usr/sbin/chown -R root:wheel "$INSTALL_ROOT"
/bin/chmod 755 "$INSTALL_ROOT" "$DEST" "$DEST/bin" "$DEST"/*.sh "$DEST/wgk-run" "$DEST/bin/"*
/bin/chmod 700 "$INSTALL_ROOT/state"

TMP=$(/usr/bin/mktemp)
trap '/bin/rm -f "$TMP"' EXIT
/bin/cat > "$TMP" <<EOF
Cmnd_Alias WGKUMACMD = /Library/Application\\ Support/WG-Kuma/engine/up.sh *, /Library/Application\\ Support/WG-Kuma/engine/down.sh, /Library/Application\\ Support/WG-Kuma/engine/down.sh *, /Library/Application\\ Support/WG-Kuma/engine/update-endpoint.sh, /Library/Application\\ Support/WG-Kuma/engine/update-endpoint.sh *, /Library/Application\\ Support/WG-Kuma/engine/set-mode.sh *, /Library/Application\\ Support/WG-Kuma/engine/route.sh *, /Library/Application\\ Support/WG-Kuma/engine/group.sh *, /Library/Application\\ Support/WG-Kuma/engine/run.sh *, /Library/Application\\ Support/WG-Kuma/engine/status.sh, /Library/Application\\ Support/WG-Kuma/engine/status.sh *, /Library/Application\\ Support/WG-Kuma/engine/sleep-policy.sh *
$INSTALL_USER ALL=(root) NOPASSWD: WGKUMACMD
EOF

/usr/sbin/visudo -cf "$TMP" >/dev/null
/usr/bin/install -m 0440 -o root -g wheel "$TMP" "$SUDOERS_FILE"
/usr/bin/install -m 0644 -o root -g wheel "$SRC/VERSION" "$DEST/VERSION"

echo "INSTALLED version=$BUNDLED_VERSION user=$INSTALL_USER"
