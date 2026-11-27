#!/bin/bash
# usage: down.sh <user>
# Safely tears down only the WG-Kuma-owned tunnel, DNS overrides, and routes.
# PF policy is managed separately by route.sh so Kill Switch can stay asserted
# across reconnects or be released seamlessly on Trusted Wi-Fi.
set -euo pipefail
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
[ -x "$WGK_WG" ] && [ -x "$WGK_WG_GO" ] || { echo "bundled WireGuard binaries missing" >&2; exit 1; }

STATE_DIR="$WGK_STATE_ROOT/$RUSER"
LOCK_DIR="$WGK_STATE_ROOT/.lock-$RUSER"
WGK_LOCK_HELD=0
WGK_LOCK_PID_TMP=""

trap 'set +e; release_op_lock "$LOCK_DIR"' EXIT
acquire_op_lock "$LOCK_DIR" || exit $?

if [ ! -e "$STATE_DIR" ] && [ ! -L "$STATE_DIR" ]; then
    echo "DISCONNECTED"
    exit 0
fi
safe_root_dir "$STATE_DIR" || { echo "unsafe WG-Kuma runtime state" >&2; exit 1; }

# Always restore DNS & routes before killing wireguard-go so the Mac immediately
# returns to normal physical routing and DNS cleanly.
clear_strict_dns "$STATE_DIR"
clear_split_dns "$STATE_DIR"
clear_global_routes "$STATE_DIR"
clear_tunnel_subnets "$STATE_DIR"
clear_dns_routes "$STATE_DIR"

IF=""
PID=""
if safe_state_file "$STATE_DIR/interface" && safe_state_file "$STATE_DIR/pid"; then
    IF=$(/bin/cat "$STATE_DIR/interface" 2>/dev/null || true)
    PID=$(/bin/cat "$STATE_DIR/pid" 2>/dev/null || true)
elif safe_state_file "$STATE_DIR/.setup-pid"; then
    PID=$(/bin/cat "$STATE_DIR/.setup-pid" 2>/dev/null || true)
    if safe_state_file "$STATE_DIR/.setup-interface"; then
        IF=$(/bin/cat "$STATE_DIR/.setup-interface" 2>/dev/null || true)
    fi
fi

if valid_pid "${PID:-}" && process_is_wg "$PID"; then
    stop_verified_process "$PID" process_is_wg || {
        echo "WG-Kuma tunnel process did not stop" >&2
        exit 1
    }
fi

if valid_interface "${IF:-}"; then
    i=0
    while /sbin/ifconfig "$IF" >/dev/null 2>&1 && [ "$i" -lt 25 ]; do
        /bin/sleep 0.1
        i=$((i + 1))
    done
    sock="/var/run/wireguard/$IF.sock"
    if ! /sbin/ifconfig "$IF" >/dev/null 2>&1 && [ -e "$sock" ] && safe_root_socket "$sock"; then
        /bin/rm -f "$sock" || true
    fi
fi

/bin/rm -f "$STATE_DIR/interface" "$STATE_DIR/pid" "$STATE_DIR/client-ip" \
    "$STATE_DIR/profile-id" "$STATE_DIR/mode" "$STATE_DIR/dns-mode" \
    "$STATE_DIR/endpoint-host" "$STATE_DIR/endpoint-port" "$STATE_DIR/endpoint-ip" \
    "$STATE_DIR/peer-pubkey" "$STATE_DIR/mtu" "$STATE_DIR/keepalive" \
    "$STATE_DIR/dns-ips" "$STATE_DIR/split-domains" "$STATE_DIR/bypass-domains" \
    "$STATE_DIR/phys-if" "$STATE_DIR/phys-gw" "$STATE_DIR/phys-service" "$STATE_DIR/phys-dns" \
    "$STATE_DIR/dns-routes" "$STATE_DIR/subnet-routes" "$STATE_DIR/tunnel-subnets" "$STATE_DIR/client-cidr" "$STATE_DIR/allowed-ips" \
    "$STATE_DIR/global-routes" "$STATE_DIR/global-endpoint-route" \
    "$STATE_DIR/resolvers" "$STATE_DIR/dnsd-pid" "$STATE_DIR/dnsd.json" \
    "$STATE_DIR/dns-alias-set" "$STATE_DIR/orig-dns-service" "$STATE_DIR/orig-dns-servers" \
    "$STATE_DIR/.setup-pid" "$STATE_DIR/.setup-interface" \
    "$STATE_DIR"/.setup-pid.* "$STATE_DIR"/.setup-interface.* "$STATE_DIR"/.interface-name.* 2>/dev/null || true
/bin/rmdir "$STATE_DIR" 2>/dev/null || true

echo "DISCONNECTED"
