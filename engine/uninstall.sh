#!/bin/bash
# Thoroughly removes WG-Kuma's privileged engine, PF anchor, PF enable token,
# DNS overrides, per-app Unix groups (wgk_*), and sudoers rule.
# User WireGuard profiles in ~/.config/wg-kuma are preserved.
set -uo pipefail
umask 077
PATH=/usr/bin:/bin:/usr/sbin:/sbin
LC_ALL=C
export PATH LC_ALL

DIR0="$(cd "$(dirname "$0")" && pwd)"
WGK_ENGINE_DIR="$DIR0"
# shellcheck source=lib-common.sh
source "$DIR0/lib-common.sh"

RUSER="${1:-${SUDO_USER:-}}"
validate_invoking_user "$RUSER"

PF_STATE="$WGK_STATE_ROOT/.pf-$RUSER"

echo "Restoring macOS sleep policy if managed by WG-Kuma..."
if [ -x "$DIR0/sleep-policy.sh" ]; then
    "$DIR0/sleep-policy.sh" "$RUSER" disable || true
fi

echo "Stopping WG-Kuma tunnel and restoring DNS/routes..."
if [ -x "$DIR0/down.sh" ]; then
    "$DIR0/down.sh" "$RUSER" || true
fi

echo "Clearing WG-Kuma PF anchor ($WGK_ANCHOR)..."
if [ -x "$DIR0/route.sh" ]; then
    "$DIR0/route.sh" "$RUSER" || true
fi
/sbin/pfctl -o none -q -a "$WGK_ANCHOR" -F all >/dev/null 2>&1 || true

# Release WG-Kuma's PF enable reference token if present
if [ -f "$PF_STATE/pf-token" ] && [ ! -L "$PF_STATE/pf-token" ]; then
    TOK=$(/bin/cat "$PF_STATE/pf-token" 2>/dev/null || true)
    case "$TOK" in
        ''|*[!0-9]*) ;;
        *) /sbin/pfctl -X "$TOK" >/dev/null 2>&1 || true ;;
    esac
    /bin/rm -f "$PF_STATE/pf-token"
fi
/bin/rm -rf "$PF_STATE" "$WGK_STATE_ROOT/$RUSER" "$WGK_STATE_ROOT/.lock-$RUSER" "$WGK_STATE_ROOT/.group-lock" "$WGK_STATE_ROOT/.sleep-$RUSER" "$WGK_STATE_ROOT/.sleep-lock-$RUSER" 2>/dev/null || true
/bin/rmdir "$WGK_STATE_ROOT" 2>/dev/null || true

echo "Removing WG-Kuma per-app groups (wgk_*, GID 7900-8699)..."
WGK_GROUPS=$(/usr/bin/dscl . -list /Groups PrimaryGroupID 2>/dev/null |
    /usr/bin/awk '$1 ~ /^wgk_[0-9a-f]{12}$/ && $2 >= 7900 && $2 < 8700 { print $1 }' || true)
for g in $WGK_GROUPS; do
    /usr/sbin/dseditgroup -o delete "$g" >/dev/null 2>&1 || true
    echo "  removed $g"
done

echo "Removing sudoers entry..."
/bin/rm -f /etc/sudoers.d/wg-kuma

echo "Removing engine directory..."
/bin/rm -rf "/Library/Application Support/WG-Kuma"

echo "UNINSTALLED"
