#!/bin/bash
# usage: set-mode.sh <user> [--mode per-app|global] [--dns-mode split|strict] [--split-domains d1,d2] [--bypass-domains d1,d2]
# Live-switches routing mode (per-app vs global) and DNS mode (split vs strict)
# on an already connected WG-Kuma tunnel without restarting wireguard-go.
set -euo pipefail
umask 077
PATH=/usr/bin:/bin:/usr/sbin:/sbin
LC_ALL=C
export PATH LC_ALL

DIR0="$(cd "$(dirname "$0")" && pwd)"
WGK_ENGINE_DIR="$DIR0"
# shellcheck source=lib-common.sh
source "$DIR0/lib-common.sh"

RUSER="${1:?usage: set-mode.sh <user> [options]}"; shift
validate_invoking_user "$RUSER"

NEW_MODE=""
NEW_DNS_MODE=""
NEW_SPLIT_DOMAINS=""
SET_SPLIT=0
NEW_BYPASS_DOMAINS=""
SET_BYPASS=0
NEW_TUNNEL_SUBNETS=""
SET_SUBNETS=0

while [ $# -gt 0 ]; do
    case "$1" in
        --mode) NEW_MODE="${2:-}"; shift 2 ;;
        --dns-mode) NEW_DNS_MODE="${2:-}"; shift 2 ;;
        --split-domains) NEW_SPLIT_DOMAINS="${2:-}"; SET_SPLIT=1; shift 2 ;;
        --bypass-domains) NEW_BYPASS_DOMAINS="${2:-}"; SET_BYPASS=1; shift 2 ;;
        --tunnel-subnets) NEW_TUNNEL_SUBNETS="${2:-}"; SET_SUBNETS=1; shift 2 ;;
        *) echo "unknown option: $1" >&2; exit 1 ;;
    esac
done

STATE_DIR="$WGK_STATE_ROOT/$RUSER"
LOCK_DIR="$WGK_STATE_ROOT/.lock-$RUSER"
WGK_LOCK_HELD=0
WGK_LOCK_PID_TMP=""

trap 'set +e; release_op_lock "$LOCK_DIR"' EXIT
acquire_op_lock "$LOCK_DIR" || exit $?

if [ ! -d "$STATE_DIR" ] || ! safe_root_dir "$STATE_DIR" ||
   ! safe_state_file "$STATE_DIR/interface" || ! safe_state_file "$STATE_DIR/pid"; then
    echo "NOT_RUNNING"
    exit 0
fi

IFACE=$(/bin/cat "$STATE_DIR/interface")
PID=$(/bin/cat "$STATE_DIR/pid")
if ! valid_interface "$IFACE" || ! process_is_wg "$PID"; then
    echo "NOT_RUNNING"
    exit 0
fi

CUR_MODE=$(/bin/cat "$STATE_DIR/mode" 2>/dev/null || echo "per-app")
CUR_DNS_MODE=$(/bin/cat "$STATE_DIR/dns-mode" 2>/dev/null || echo "split")
CLIENT_IP=$(/bin/cat "$STATE_DIR/client-ip")
ENDPOINT_IP=$(/bin/cat "$STATE_DIR/endpoint-ip")
ENDPOINT_HOST=$(/bin/cat "$STATE_DIR/endpoint-host" 2>/dev/null || echo "")
DNS_IPS=$(/bin/cat "$STATE_DIR/dns-ips" 2>/dev/null || echo "")
SPLIT_DOMAINS=$(/bin/cat "$STATE_DIR/split-domains" 2>/dev/null || echo "")
BYPASS_DOMAINS=$(/bin/cat "$STATE_DIR/bypass-domains" 2>/dev/null || echo "")
TUNNEL_SUBNETS=$(/bin/cat "$STATE_DIR/tunnel-subnets" 2>/dev/null || echo "")
CLIENT_CIDR=$(/bin/cat "$STATE_DIR/client-cidr" 2>/dev/null || echo "")
ALLOWED_IPS=$(/bin/cat "$STATE_DIR/allowed-ips" 2>/dev/null || echo "")

[ -n "$NEW_MODE" ] || NEW_MODE="$CUR_MODE"
[ -n "$NEW_DNS_MODE" ] || NEW_DNS_MODE="$CUR_DNS_MODE"
[ "$SET_SPLIT" -eq 1 ] && SPLIT_DOMAINS="$NEW_SPLIT_DOMAINS"
[ "$SET_SUBNETS" -eq 1 ] && TUNNEL_SUBNETS="$NEW_TUNNEL_SUBNETS"
if [ "$SET_BYPASS" -eq 1 ]; then
    BYPASS_DOMAINS="$NEW_BYPASS_DOMAINS"
    if ! valid_ipv4 "$ENDPOINT_HOST" && [ -n "$ENDPOINT_HOST" ]; then
        case ",$BYPASS_DOMAINS," in
            *",$ENDPOINT_HOST,"*) ;;
            *) BYPASS_DOMAINS="${BYPASS_DOMAINS:+$BYPASS_DOMAINS,}$ENDPOINT_HOST" ;;
        esac
    fi
fi

case "$NEW_MODE" in per-app|global) ;; *) echo "invalid mode: $NEW_MODE" >&2; exit 1 ;; esac
case "$NEW_DNS_MODE" in split|strict) ;; *) echo "invalid dns-mode: $NEW_DNS_MODE" >&2; exit 1 ;; esac

detect_phys_network
[ -n "$PHYS_IF" ] || PHYS_IF=$(/bin/cat "$STATE_DIR/phys-if" 2>/dev/null || echo "")
[ -n "$PHYS_GW" ] || PHYS_GW=$(/bin/cat "$STATE_DIR/phys-gw" 2>/dev/null || echo "")
[ -n "$PHYS_SERVICE" ] || PHYS_SERVICE=$(/bin/cat "$STATE_DIR/phys-service" 2>/dev/null || echo "")
[ -n "$PHYS_DNS" ] || PHYS_DNS=$(/bin/cat "$STATE_DIR/phys-dns" 2>/dev/null || echo "")

# Apply routing transition
ALL_TUNNEL_SUBNETS="$TUNNEL_SUBNETS"
if [ -n "$CLIENT_CIDR" ] && [ "${CLIENT_CIDR#*/}" != "32" ]; then
    ALL_TUNNEL_SUBNETS="${ALL_TUNNEL_SUBNETS:+$ALL_TUNNEL_SUBNETS,}$CLIENT_CIDR"
fi
if [ -n "$ALLOWED_IPS" ] && [ "$ALLOWED_IPS" != "0.0.0.0/0" ]; then
    ALL_TUNNEL_SUBNETS="${ALL_TUNNEL_SUBNETS:+$ALL_TUNNEL_SUBNETS,}$ALLOWED_IPS"
fi
apply_tunnel_subnets "$STATE_DIR" "$IFACE" "$ALL_TUNNEL_SUBNETS"

if [ "$NEW_MODE" = "global" ]; then
    apply_global_routes "$STATE_DIR" "$IFACE" "$ENDPOINT_IP" "$PHYS_GW"
else
    clear_global_routes "$STATE_DIR"
fi

# Apply DNS transition (global mode always implies strict tunnel DNS when .conf defines DNS)
if [ "$NEW_DNS_MODE" = "strict" ] || [ "$NEW_MODE" = "global" ]; then
    clear_split_dns "$STATE_DIR"
    if [ -n "$DNS_IPS" ]; then
        apply_strict_dns "$STATE_DIR" "$IFACE" "$CLIENT_IP" "$DNS_IPS" "$PHYS_IF" "$PHYS_DNS" "$PHYS_SERVICE" "$BYPASS_DOMAINS"
    fi
else
    clear_strict_dns "$STATE_DIR"
    if [ -n "$DNS_IPS" ] && [ -n "$SPLIT_DOMAINS" ]; then
        apply_split_dns "$STATE_DIR" "$DNS_IPS" "$SPLIT_DOMAINS"
    else
        clear_split_dns "$STATE_DIR"
    fi
fi

atomic_state_write "$STATE_DIR" "mode" "$NEW_MODE"
atomic_state_write "$STATE_DIR" "dns-mode" "$NEW_DNS_MODE"
atomic_state_write "$STATE_DIR" "split-domains" "$SPLIT_DOMAINS"
atomic_state_write "$STATE_DIR" "bypass-domains" "$BYPASS_DOMAINS"
atomic_state_write "$STATE_DIR" "tunnel-subnets" "$TUNNEL_SUBNETS"

echo "MODE_UPDATED mode=$NEW_MODE dns_mode=$NEW_DNS_MODE"
