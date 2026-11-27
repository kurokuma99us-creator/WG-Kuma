#!/bin/bash
# usage: update-endpoint.sh <user>
# Re-resolves the active WireGuard peer's Endpoint hostname strictly through the
# underlying physical interface's system DNS. If the IP changed (DDNS update),
# hot-updates the live WireGuard peer and global host route without tearing down
# the tunnel or interrupting running apps.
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
[ -x "$WGK_WG" ] && [ -x "$WGK_DNSD" ] || { echo "bundled binaries missing" >&2; exit 1; }

STATE_DIR="$WGK_STATE_ROOT/$RUSER"
LOCK_DIR="$WGK_STATE_ROOT/.lock-$RUSER"
WGK_LOCK_HELD=0
WGK_LOCK_PID_TMP=""

trap 'set +e; release_op_lock "$LOCK_DIR"' EXIT
acquire_op_lock "$LOCK_DIR" || exit $?

if [ ! -d "$STATE_DIR" ] || ! safe_root_dir "$STATE_DIR" ||
   ! safe_state_file "$STATE_DIR/interface" ||
   ! safe_state_file "$STATE_DIR/pid" ||
   ! safe_state_file "$STATE_DIR/endpoint-host" ||
   ! safe_state_file "$STATE_DIR/endpoint-port" ||
   ! safe_state_file "$STATE_DIR/endpoint-ip" ||
   ! safe_state_file "$STATE_DIR/peer-pubkey"; then
    echo "NOT_RUNNING"
    exit 0
fi

IFACE=$(/bin/cat "$STATE_DIR/interface")
PID=$(/bin/cat "$STATE_DIR/pid")
EP_HOST=$(/bin/cat "$STATE_DIR/endpoint-host")
EP_PORT=$(/bin/cat "$STATE_DIR/endpoint-port")
OLD_IP=$(/bin/cat "$STATE_DIR/endpoint-ip")
PUBKEY=$(/bin/cat "$STATE_DIR/peer-pubkey")
MODE=$(/bin/cat "$STATE_DIR/mode" 2>/dev/null || echo "per-app")
OLD_PHYS_IF=$(/bin/cat "$STATE_DIR/phys-if" 2>/dev/null || echo "")
OLD_PHYS_DNS=$(/bin/cat "$STATE_DIR/phys-dns" 2>/dev/null || echo "")

if ! valid_interface "$IFACE" || ! process_is_wg "$PID" || ! /sbin/ifconfig "$IFACE" >/dev/null 2>&1; then
    echo "NOT_RUNNING"
    exit 0
fi

# Re-detect current physical interface & underlying system DNS (supports network switches).
detect_phys_network
[ -n "$PHYS_IF" ] || PHYS_IF="$OLD_PHYS_IF"
[ -n "$PHYS_DNS" ] || PHYS_DNS="$OLD_PHYS_DNS"

# If physical interface or physical DNS changed and dnsd proxy is active, hot-reload it.
if [ "$PHYS_IF" != "$OLD_PHYS_IF" ] || [ "$PHYS_DNS" != "$OLD_PHYS_DNS" ]; then
    atomic_state_write "$STATE_DIR" "phys-if" "$PHYS_IF" || true
    atomic_state_write "$STATE_DIR" "phys-gw" "$PHYS_GW" || true
    atomic_state_write "$STATE_DIR" "phys-dns" "$PHYS_DNS" || true
    if safe_state_file "$STATE_DIR/dnsd-pid"; then
        DPID=$(/bin/cat "$STATE_DIR/dnsd-pid" 2>/dev/null || true)
        if process_is_dnsd "$DPID"; then
            CLIENT_IP=$(/bin/cat "$STATE_DIR/client-ip" 2>/dev/null || echo "")
            DNS_IPS=$(/bin/cat "$STATE_DIR/dns-ips" 2>/dev/null || echo "")
            BYPASS=$(/bin/cat "$STATE_DIR/bypass-domains" 2>/dev/null || echo "")
            write_dnsd_config "$STATE_DIR/dnsd.json" "$IFACE" "$CLIENT_IP" "$DNS_IPS" "$PHYS_IF" "$PHYS_DNS" "$BYPASS"
            kill -HUP "$DPID" 2>/dev/null || true
        fi
    fi
fi

# IP literals never change via DDNS; still return handshake info cleanly.
if valid_ipv4 "$EP_HOST"; then
    LATEST=$("$WGK_WG" show "$IFACE" latest-handshakes 2>/dev/null |
        /usr/bin/awk 'NF == 2 && $2 ~ /^[0-9]+$/ && $2 > l {l=$2} END {print l+0}' || echo 0)
    echo "UNCHANGED host=$EP_HOST ip=$OLD_IP handshake=$LATEST reason=literal"
    exit 0
fi

RESOLVE_ARGS=(resolve --host "$EP_HOST" --timeout 5)
[ -n "$PHYS_IF" ] && RESOLVE_ARGS+=(--iface "$PHYS_IF")
[ -n "$PHYS_DNS" ] && RESOLVE_ARGS+=(--dns "$PHYS_DNS")

RESOLVE_OUT=$("$WGK_DNSD" "${RESOLVE_ARGS[@]}" 2>&1) || {
    echo "DNSFAIL host=$EP_HOST error=$RESOLVE_OUT" >&2
    exit 10
}
NEW_IP=$(printf '%s\n' "$RESOLVE_OUT" | /usr/bin/awk '{for(i=1;i<=NF;i++) if($i ~ /^IP=/) {sub(/^IP=/,"",$i); print $i; exit}}')
TTL=$(printf '%s\n' "$RESOLVE_OUT" | /usr/bin/awk '{for(i=1;i<=NF;i++) if($i ~ /^TTL=/) {sub(/^TTL=/,"",$i); print $i; exit}}')
SERVER=$(printf '%s\n' "$RESOLVE_OUT" | /usr/bin/awk '{for(i=1;i<=NF;i++) if($i ~ /^SERVER=/) {sub(/^SERVER=/,"",$i); print $i; exit}}')

valid_ipv4 "$NEW_IP" || {
    echo "DNSFAIL host=$EP_HOST error=non_ipv4:$NEW_IP" >&2
    exit 10
}

if [ "$NEW_IP" = "$OLD_IP" ]; then
    # Even if IP is unchanged, if Global mode is active and the gateway changed, refresh host route.
    if [ "$MODE" = "global" ] && valid_ipv4 "${PHYS_GW:-}"; then
        /sbin/route -n change -host "$OLD_IP" "$PHYS_GW" >/dev/null 2>&1 ||
            /sbin/route -n add -host "$OLD_IP" "$PHYS_GW" >/dev/null 2>&1 || true
    fi
    LATEST=$("$WGK_WG" show "$IFACE" latest-handshakes 2>/dev/null |
        /usr/bin/awk 'NF == 2 && $2 ~ /^[0-9]+$/ && $2 > l {l=$2} END {print l+0}' || echo 0)
    echo "UNCHANGED host=$EP_HOST ip=$NEW_IP ttl=${TTL:-0} server=${SERVER:-sys} handshake=$LATEST"
    exit 0
fi

# Endpoint IP changed! Update global host route first (add new before deleting old),
# then hot-swap the WireGuard peer endpoint without tearing down the interface.
if [ "$MODE" = "global" ] && valid_ipv4 "${PHYS_GW:-}"; then
    /sbin/route -n delete -host "$NEW_IP" >/dev/null 2>&1 || true
    /sbin/route -n add -host "$NEW_IP" "$PHYS_GW" >/dev/null 2>&1 || true
fi

"$WGK_WG" set "$IFACE" peer "$PUBKEY" endpoint "${NEW_IP}:${EP_PORT}"
atomic_state_write "$STATE_DIR" "endpoint-ip" "$NEW_IP"

if [ "$MODE" = "global" ]; then
    atomic_state_write "$STATE_DIR" "global-endpoint-route" "$NEW_IP" || true
    if valid_ipv4 "$OLD_IP"; then
        /sbin/route -n delete -host "$OLD_IP" >/dev/null 2>&1 || true
    fi
fi

# Trigger quick handshake refresh on the new endpoint
KEEPALIVE=$(/bin/cat "$STATE_DIR/keepalive" 2>/dev/null || echo 25)
"$WGK_WG" set "$IFACE" peer "$PUBKEY" persistent-keepalive 1 2>/dev/null || true
/bin/sleep 1
"$WGK_WG" set "$IFACE" peer "$PUBKEY" persistent-keepalive "$KEEPALIVE" 2>/dev/null || true

LATEST=$("$WGK_WG" show "$IFACE" latest-handshakes 2>/dev/null |
    /usr/bin/awk 'NF == 2 && $2 ~ /^[0-9]+$/ && $2 > l {l=$2} END {print l+0}' || echo 0)
echo "UPDATED host=$EP_HOST old_ip=$OLD_IP new_ip=$NEW_IP ttl=${TTL:-0} server=${SERVER:-sys} handshake=$LATEST"
