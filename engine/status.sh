#!/bin/bash
# usage: status.sh [user]
# Reports verified WG-Kuma tunnel state, WireGuard handshake/transfer counters,
# Endpoint DDNS state, active mode/DNS mode, and PF anchor health.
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
STATE_DIR="$WGK_STATE_ROOT/$RUSER"

pf_state() {
    local info
    info=$(/sbin/pfctl -s info 2>/dev/null) || { echo unknown; return; }
    if printf '%s\n' "$info" | /usr/bin/grep -Eq '^Status:[[:space:]]+Enabled'; then
        echo enabled
    elif printf '%s\n' "$info" | /usr/bin/grep -Eq '^Status:[[:space:]]+Disabled'; then
        echo disabled
    else
        echo unknown
    fi
}

anchor_groups() {
    local rules ids
    rules=$(/sbin/pfctl -a "$WGK_ANCHOR" -s rules 2>/dev/null) || { echo unknown; return; }
    ids=$(printf '%s\n' "$rules" | /usr/bin/awk '
        { for (i = 1; i + 2 <= NF; i++)
              if ($i == "group" && $(i + 1) == "=" && $(i + 2) ~ /^[0-9]+$/) print $(i + 2) }
    ' | /usr/bin/sort -un | /usr/bin/paste -sd, -)
    echo "${ids:-none}"
}

FILTER="pf=$(pf_state) anchor=$(anchor_groups)"

emit_down() {
    echo "STATUS tunnel=0 interface=none profile=none mode=per-app dns_mode=split endpoint_host=none endpoint_ip=none latest_handshake=0 rx_bytes=0 tx_bytes=0 $FILTER"
    exit 0
}

[ -d "$WGK_STATE_ROOT" ] && safe_root_dir "$WGK_STATE_ROOT" || emit_down
[ -d "$STATE_DIR" ] && safe_root_dir "$STATE_DIR" || emit_down

for f in interface pid client-ip endpoint-ip; do
    safe_state_file "$STATE_DIR/$f" || emit_down
done

IF=$(/bin/cat "$STATE_DIR/interface")
PID=$(/bin/cat "$STATE_DIR/pid")
EP_IP=$(/bin/cat "$STATE_DIR/endpoint-ip")
EP_HOST=$(/bin/cat "$STATE_DIR/endpoint-host" 2>/dev/null || echo "$EP_IP")
PROFILE=$(/bin/cat "$STATE_DIR/profile-id" 2>/dev/null || echo "unknown")
MODE=$(/bin/cat "$STATE_DIR/mode" 2>/dev/null || echo "per-app")
DNS_MODE=$(/bin/cat "$STATE_DIR/dns-mode" 2>/dev/null || echo "split")

if ! valid_interface "$IF" || ! /sbin/ifconfig "$IF" >/dev/null 2>&1 ||
   ! process_is_wg "$PID" || ! safe_root_socket "/var/run/wireguard/$IF.sock" ||
   ! "$WGK_WG" show "$IF" >/dev/null 2>&1; then
    emit_down
fi

LATEST=$("$WGK_WG" show "$IF" latest-handshakes 2>/dev/null |
    /usr/bin/awk 'NF == 2 && $2 ~ /^[0-9]+$/ && $2 > l {l=$2} END {print l+0}' || echo 0)

TRANSFER=$("$WGK_WG" show "$IF" transfer 2>/dev/null |
    /usr/bin/awk 'NF == 3 && $2 ~ /^[0-9]+$/ && $3 ~ /^[0-9]+$/ {rx+=$2; tx+=$3} END {printf "%d %d", rx+0, tx+0}' || echo "0 0")
read -r RX_BYTES TX_BYTES <<< "$TRANSFER"

echo "STATUS tunnel=1 interface=$IF profile=$PROFILE mode=$MODE dns_mode=$DNS_MODE endpoint_host=$EP_HOST endpoint_ip=$EP_IP latest_handshake=${LATEST:-0} rx_bytes=${RX_BYTES:-0} tx_bytes=${TX_BYTES:-0} $FILTER"
