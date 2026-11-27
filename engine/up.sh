#!/bin/bash
# usage: up.sh <user> <profile_id> [--mode per-app|global] [--dns-mode split|strict] [--split-domains d1,d2] [--bypass-domains d1,d2]
#
# Brings up a WireGuard tunnel for WG-Kuma:
# - Resolves Endpoint hostname strictly using underlying physical system DNS (IP_BOUND_IF)
# - Starts patched wireguard-go with inner-source NAT + MSS clamping + port-53 DNS DNAT
# - Applies per-app (untouched default route) or global routing + split/strict DNS mode
set -eEuo pipefail
umask 077
PATH=/usr/bin:/bin:/usr/sbin:/sbin
LC_ALL=C
export PATH LC_ALL

DIR0="$(cd "$(dirname "$0")" && pwd)"
WGK_ENGINE_DIR="$DIR0"
# shellcheck source=lib-common.sh
source "$DIR0/lib-common.sh"

RUSER="${1:?usage: up.sh <user> <profile_id> [options]}"; shift
PROFILE_ID="${1:?usage: up.sh <user> <profile_id> [options]}"; shift
validate_invoking_user "$RUSER"
case "$PROFILE_ID" in ""|*[!A-Za-z0-9._-]*) echo "BADPROFILE: invalid profile id" >&2; exit 7 ;; esac

MODE="per-app"
DNS_MODE="split"
EXTRA_SPLIT_DOMAINS=""
EXTRA_BYPASS_DOMAINS=""
EXTRA_TUNNEL_SUBNETS=""

while [ $# -gt 0 ]; do
    case "$1" in
        --mode)
            MODE="${2:-}"; shift 2 || { echo "missing value for --mode" >&2; exit 1; }
            ;;
        --dns-mode)
            DNS_MODE="${2:-}"; shift 2 || { echo "missing value for --dns-mode" >&2; exit 1; }
            ;;
        --split-domains)
            EXTRA_SPLIT_DOMAINS="${2:-}"; shift 2 || { echo "missing value for --split-domains" >&2; exit 1; }
            ;;
        --bypass-domains)
            EXTRA_BYPASS_DOMAINS="${2:-}"; shift 2 || { echo "missing value for --bypass-domains" >&2; exit 1; }
            ;;
        --tunnel-subnets)
            EXTRA_TUNNEL_SUBNETS="${2:-}"; shift 2 || { echo "missing value for --tunnel-subnets" >&2; exit 1; }
            ;;
        *)
            echo "unknown option: $1" >&2; exit 1 ;;
    esac
done

case "$MODE" in per-app|global) ;; *) echo "invalid mode: $MODE" >&2; exit 1 ;; esac
case "$DNS_MODE" in split|strict) ;; *) echo "invalid dns-mode: $DNS_MODE" >&2; exit 1 ;; esac

[ -x "$WGK_WG" ] || { echo "bundled wg is missing" >&2; exit 1; }
[ -x "$WGK_WG_GO" ] || { echo "bundled wireguard-go is missing" >&2; exit 1; }
[ -x "$WGK_PARSE" ] || { echo "bundled wgkparse is missing" >&2; exit 1; }
[ -x "$WGK_DNSD" ] || { echo "bundled wgkuma-dnsd is missing" >&2; exit 1; }

RHOME=$(/usr/bin/dscl . -read "/Users/$RUSER" NFSHomeDirectory | /usr/bin/awk '{print $2}')
PCONF="$RHOME/.config/wg-kuma/profiles/$PROFILE_ID.conf"
/usr/bin/sudo -u "$RUSER" /bin/test -f "$PCONF" 2>/dev/null || {
    echo "NOPROFILE: profile '$PROFILE_ID' is not readable" >&2
    exit 7
}

STATE_DIR="$WGK_STATE_ROOT/$RUSER"
LOCK_DIR="$WGK_STATE_ROOT/.lock-$RUSER"
WGK_LOCK_HELD=0
WGK_LOCK_PID_TMP=""

PROFILE_TMP=""
WGSET_RAW=""
WGSET=""
NAME_TMP=""
NEW_PID=""
NEW_IF=""
STATE_CREATED=0
STATE_COMMITTED=0
MANAGING_NEW=0

wait_interface_gone() {
    local iface="$1" i=0
    valid_interface "$iface" || return 0
    while /sbin/ifconfig "$iface" >/dev/null 2>&1 && [ "$i" -lt 20 ]; do
        /bin/sleep 0.1
        i=$((i + 1))
    done
    ! /sbin/ifconfig "$iface" >/dev/null 2>&1
}

remove_known_state() {
    safe_root_dir "$STATE_DIR" || return 0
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
        "$STATE_DIR"/.setup-pid.* "$STATE_DIR"/.setup-interface.* "$STATE_DIR"/.interface-name.* \
        "$STATE_DIR"/.*.XXXXXX 2>/dev/null || true
    /bin/rmdir "$STATE_DIR" 2>/dev/null || true
}

cleanup_managed_new() {
    [ "$MANAGING_NEW" -eq 1 ] && [ "$STATE_COMMITTED" -eq 0 ] || return 0
    if ! valid_interface "$NEW_IF" && [ -n "$NAME_TMP" ] && safe_state_file "$NAME_TMP" && [ -s "$NAME_TMP" ]; then
        local cand
        cand=$(/bin/cat "$NAME_TMP" 2>/dev/null || true)
        valid_interface "$cand" && NEW_IF="$cand"
    fi
    if [ -n "$NEW_PID" ] && valid_pid "$NEW_PID"; then
        if process_is_wg "$NEW_PID"; then
            stop_verified_process "$NEW_PID" process_is_wg || return 1
        fi
    fi
    if valid_interface "$NEW_IF"; then
        wait_interface_gone "$NEW_IF" || true
        local sock="/var/run/wireguard/$NEW_IF.sock"
        if [ -e "$sock" ] && safe_root_socket "$sock"; then
            /bin/rm -f "$sock" || true
        fi
    fi
    return 0
}

cleanup_exit() {
    set +e
    trap - ERR
    [ -n "$PROFILE_TMP" ] && /bin/rm -f "$PROFILE_TMP"
    [ -n "$WGSET_RAW" ] && /bin/rm -f "$WGSET_RAW"
    [ -n "$WGSET" ] && /bin/rm -f "$WGSET"
    if [ "$MANAGING_NEW" -eq 1 ] && [ "$STATE_COMMITTED" -eq 0 ]; then
        clear_strict_dns "$STATE_DIR"
        clear_split_dns "$STATE_DIR"
        clear_global_routes "$STATE_DIR"
        clear_tunnel_subnets "$STATE_DIR"
        clear_dns_routes "$STATE_DIR"
        cleanup_managed_new
        [ "$STATE_CREATED" -eq 1 ] && remove_known_state
    fi
    [ -n "$NAME_TMP" ] && /bin/rm -f "$NAME_TMP"
    release_op_lock "$LOCK_DIR"
}

abort_new_tunnel() {
    local rc="$1"
    trap - ERR
    set +e
    exit "$rc"
}

trap cleanup_exit EXIT
trap 'abort_new_tunnel $?' ERR
trap 'abort_new_tunnel 129' HUP
trap 'abort_new_tunnel 130' INT
trap 'abort_new_tunnel 143' TERM

acquire_op_lock "$LOCK_DIR" || exit $?

# Check if a verified tunnel is already running; if so, report ALREADY_UP.
if [ -e "$STATE_DIR" ] || [ -L "$STATE_DIR" ]; then
    safe_root_dir "$STATE_DIR" || { echo "unsafe WG-Kuma user runtime directory" >&2; exit 1; }
    if safe_state_file "$STATE_DIR/interface" &&
       safe_state_file "$STATE_DIR/pid" &&
       safe_state_file "$STATE_DIR/client-ip" &&
       safe_state_file "$STATE_DIR/endpoint-ip"; then
        OLD_IF=$(/bin/cat "$STATE_DIR/interface")
        OLD_PID=$(/bin/cat "$STATE_DIR/pid")
        OLD_HOST=$(/bin/cat "$STATE_DIR/endpoint-host" 2>/dev/null || echo "")
        OLD_EP_IP=$(/bin/cat "$STATE_DIR/endpoint-ip")
        if valid_interface "$OLD_IF" && process_is_wg "$OLD_PID" &&
           /sbin/ifconfig "$OLD_IF" >/dev/null 2>&1 &&
           [ -S "/var/run/wireguard/$OLD_IF.sock" ] &&
           "$WGK_WG" show "$OLD_IF" >/dev/null 2>&1; then
            echo "ALREADY_UP interface=$OLD_IF endpoint_host=$OLD_HOST endpoint_ip=$OLD_EP_IP"
            exit 0
        fi
        # Clean up stale/dead state before starting anew
        clear_strict_dns "$STATE_DIR"
        clear_split_dns "$STATE_DIR"
        clear_global_routes "$STATE_DIR"
        clear_tunnel_subnets "$STATE_DIR"
        clear_dns_routes "$STATE_DIR"
        if process_is_wg "$OLD_PID"; then
            stop_verified_process "$OLD_PID" process_is_wg || { echo "failed to stop stale tunnel" >&2; exit 1; }
            wait_interface_gone "$OLD_IF" || true
        fi
        if valid_interface "$OLD_IF" && ! /sbin/ifconfig "$OLD_IF" >/dev/null 2>&1 &&
           safe_root_socket "/var/run/wireguard/$OLD_IF.sock"; then
            /bin/rm -f "/var/run/wireguard/$OLD_IF.sock"
        fi
    fi
    remove_known_state
fi

# Read user config safely with the user's own privileges so symlinks cannot read root files.
PROFILE_TMP=$(/usr/bin/mktemp)
WGSET_RAW=$(/usr/bin/mktemp)
WGSET=$(/usr/bin/mktemp)
/bin/chmod 600 "$PROFILE_TMP" "$WGSET_RAW" "$WGSET"
/usr/bin/sudo -u "$RUSER" /bin/cat "$PCONF" > "$PROFILE_TMP" 2>/dev/null || {
    echo "BADCONFIG: profile could not be read safely" >&2
    exit 8
}

# First pass parse to extract Endpoint hostname/port and config metadata.
PARSED_META=$("$WGK_PARSE" wg-config "$PROFILE_TMP" "$WGSET_RAW" 2>&1) || {
    echo "BADCONFIG: $PARSED_META" >&2
    exit 8
}

CLIENT_IP=""; CLIENT_CIDR=""; ENDPOINT_HOST=""; ENDPOINT_PORT=""; PEER_PUBKEY=""
MTU="1420"; KEEPALIVE="25"; DNS_IPS=""; SEARCH_DOMAINS=""; ALLOWED_IPS="0.0.0.0/0"
while IFS= read -r line; do
    [ -n "$line" ] || continue
    k="${line%%=*}"
    v="${line#*=}"
    case "$k" in
        CLIENT_IP) CLIENT_IP="$v" ;;
        CLIENT_CIDR) CLIENT_CIDR="$v" ;;
        ENDPOINT_HOST) ENDPOINT_HOST="$v" ;;
        ENDPOINT_PORT) ENDPOINT_PORT="$v" ;;
        PEER_PUBKEY) PEER_PUBKEY="$v" ;;
        MTU) MTU="$v" ;;
        KEEPALIVE) KEEPALIVE="$v" ;;
        DNS_IPS) DNS_IPS="$v" ;;
        SEARCH_DOMAINS) SEARCH_DOMAINS="$v" ;;
        ALLOWED_IPS) ALLOWED_IPS="$v" ;;
    esac
done <<< "$PARSED_META"

valid_ipv4 "$CLIENT_IP" || { echo "BADCONFIG: invalid tunnel IPv4 address" >&2; exit 8; }
valid_port "$ENDPOINT_PORT" || { echo "BADCONFIG: invalid endpoint port" >&2; exit 8; }
[ "${#PEER_PUBKEY}" -eq 44 ] || { echo "BADCONFIG: parsed peer public key has invalid length (${#PEER_PUBKEY})" >&2; exit 8; }

# Detect underlying physical network and resolve Endpoint strictly via physical system DNS.
detect_phys_network
RESOLVE_ARGS=(resolve --host "$ENDPOINT_HOST" --timeout 5)
[ -n "$PHYS_IF" ] && RESOLVE_ARGS+=(--iface "$PHYS_IF")
[ -n "$PHYS_DNS" ] && RESOLVE_ARGS+=(--dns "$PHYS_DNS")

RESOLVE_OUT=$("$WGK_DNSD" "${RESOLVE_ARGS[@]}" 2>&1) || {
    echo "DNSFAIL: cannot resolve endpoint '$ENDPOINT_HOST' via physical DNS ($PHYS_DNS): $RESOLVE_OUT" >&2
    exit 10
}
ENDPOINT_IP=$(printf '%s\n' "$RESOLVE_OUT" | /usr/bin/awk '{for(i=1;i<=NF;i++) if($i ~ /^IP=/) {sub(/^IP=/,"",$i); print $i; exit}}')
valid_ipv4 "$ENDPOINT_IP" || {
    echo "DNSFAIL: resolved endpoint is not IPv4: $ENDPOINT_IP" >&2
    exit 10
}

# Re-emit wg setconf using the resolved IP so wireguard-go/wg never triggers mDNSResponder.
"$WGK_PARSE" wg-config "$PROFILE_TMP" "$WGSET" --resolved-endpoint "${ENDPOINT_IP}:${ENDPOINT_PORT}" >/dev/null 2>&1 || {
    echo "BADCONFIG: failed to materialize resolved endpoint config" >&2
    exit 8
}

# Refuse to nest WG-Kuma inside another active full-device VPN.
OUTER_IF=$(/sbin/route -n get "$ENDPOINT_IP" 2>/dev/null | /usr/bin/awk '/interface:/ {print $2; exit}' || true)
case "$OUTER_IF" in
    utun*|ppp*|ipsec*)
        echo "CONFLICTVPN: another VPN is currently routing $ENDPOINT_IP via $OUTER_IF" >&2
        exit 11
        ;;
esac

/bin/mkdir -m 700 "$STATE_DIR"
STATE_CREATED=1
/usr/sbin/chown root:wheel "$STATE_DIR"
/bin/chmod 700 "$STATE_DIR"

NAME_TMP=$(/usr/bin/mktemp "$STATE_DIR/.interface-name.XXXXXX")
/bin/chmod 600 "$NAME_TMP"
/usr/sbin/chown root:wheel "$NAME_TMP"
MANAGING_NEW=1

PRIMARY_DNS_IP="${DNS_IPS%%,*}"
WG_ENV=(WG_TUN_NAME_FILE="$NAME_TMP" WG_NAT_SOURCE="$CLIENT_IP")
if valid_ipv4 "${PRIMARY_DNS_IP:-}"; then
    WG_ENV+=(WG_DNS_SERVER="$PRIMARY_DNS_IP")
fi

/usr/bin/env "${WG_ENV[@]}" /usr/bin/nohup "$WGK_WG_GO" -f utun </dev/null >/dev/null 2>&1 &
NEW_PID=$!
atomic_state_write "$STATE_DIR" ".setup-pid" "$NEW_PID"

tries=0
while [ ! -s "$NAME_TMP" ] && [ "$tries" -lt 50 ]; do
    kill -0 "$NEW_PID" 2>/dev/null || { echo "wireguard-go exited before creating interface" >&2; abort_new_tunnel 1; }
    /bin/sleep 0.1
    tries=$((tries + 1))
done
[ -s "$NAME_TMP" ] || { echo "wireguard-go did not report its interface" >&2; abort_new_tunnel 1; }
NEW_IF=$(/bin/cat "$NAME_TMP")
valid_interface "$NEW_IF" || { echo "invalid utun interface: $NEW_IF" >&2; abort_new_tunnel 1; }
process_is_wg "$NEW_PID" || { echo "wireguard-go identity verification failed" >&2; abort_new_tunnel 1; }
atomic_state_write "$STATE_DIR" ".setup-interface" "$NEW_IF"

tries=0
while { [ ! -S "/var/run/wireguard/$NEW_IF.sock" ] ||
        ! /sbin/ifconfig "$NEW_IF" >/dev/null 2>&1 ||
        ! "$WGK_WG" show "$NEW_IF" >/dev/null 2>&1; } && [ "$tries" -lt 50 ]; do
    process_is_wg "$NEW_PID" || { echo "wireguard-go stopped during setup" >&2; abort_new_tunnel 1; }
    /bin/sleep 0.1
    tries=$((tries + 1))
done
[ -S "/var/run/wireguard/$NEW_IF.sock" ] && /sbin/ifconfig "$NEW_IF" >/dev/null 2>&1 || {
    echo "wireguard-go control socket not ready" >&2
    abort_new_tunnel 1
}

"$WGK_WG" setconf "$NEW_IF" "$WGSET"
/sbin/ifconfig "$NEW_IF" inet "$CLIENT_IP" "$CLIENT_IP" netmask 255.255.255.255 mtu "$MTU" up

# Force immediate handshake and wait up to 8s to confirm server reachability.
"$WGK_WG" set "$NEW_IF" peer "$PEER_PUBKEY" persistent-keepalive 1
LATEST=0
tries=0
while [ "$LATEST" -eq 0 ] 2>/dev/null && [ "$tries" -lt 80 ]; do
    LATEST=$("$WGK_WG" show "$NEW_IF" latest-handshakes 2>/dev/null |
        /usr/bin/awk 'NF == 2 && $2 ~ /^[0-9]+$/ && $2 > latest { latest=$2 } END { print latest + 0 }' || echo 0)
    [ "$LATEST" -gt 0 ] 2>/dev/null && break
    process_is_wg "$NEW_PID" || { echo "wireguard-go stopped while handshaking" >&2; abort_new_tunnel 1; }
    /bin/sleep 0.1
    tries=$((tries + 1))
done
if [ "$LATEST" -eq 0 ] 2>/dev/null; then
    echo "NOHANDSHAKE: WireGuard server ${ENDPOINT_HOST} (${ENDPOINT_IP}:${ENDPOINT_PORT}) did not answer" >&2
    abort_new_tunnel 12
fi
"$WGK_WG" set "$NEW_IF" peer "$PEER_PUBKEY" persistent-keepalive "$KEEPALIVE" 2>/dev/null || true

# Merge search domains from .conf and user-specified Split-DNS domains
ALL_SPLIT_DOMAINS="$SEARCH_DOMAINS"
if [ -n "$EXTRA_SPLIT_DOMAINS" ]; then
    ALL_SPLIT_DOMAINS="${ALL_SPLIT_DOMAINS:+$ALL_SPLIT_DOMAINS,}$EXTRA_SPLIT_DOMAINS"
fi

# Merge bypass domains (always includes ENDPOINT_HOST so DDNS resolution stays on physical DNS)
ALL_BYPASS_DOMAINS=""
if ! valid_ipv4 "$ENDPOINT_HOST"; then
    ALL_BYPASS_DOMAINS="$ENDPOINT_HOST"
fi
if [ -n "$EXTRA_BYPASS_DOMAINS" ]; then
    ALL_BYPASS_DOMAINS="${ALL_BYPASS_DOMAINS:+$ALL_BYPASS_DOMAINS,}$EXTRA_BYPASS_DOMAINS"
fi

# Build tunnel subnet routes for per-app mode: interface subnet (when prefix < 32),
# non-default AllowedIPs CIDRs, and user-configured tunnel subnets.
ALL_TUNNEL_SUBNETS="$EXTRA_TUNNEL_SUBNETS"
if [ -n "$CLIENT_CIDR" ] && [ "${CLIENT_CIDR#*/}" != "32" ]; then
    ALL_TUNNEL_SUBNETS="${ALL_TUNNEL_SUBNETS:+$ALL_TUNNEL_SUBNETS,}$CLIENT_CIDR"
fi
if [ -n "$ALLOWED_IPS" ] && [ "$ALLOWED_IPS" != "0.0.0.0/0" ]; then
    ALL_TUNNEL_SUBNETS="${ALL_TUNNEL_SUBNETS:+$ALL_TUNNEL_SUBNETS,}$ALLOWED_IPS"
fi

# Configure routes and DNS
if [ -n "$DNS_IPS" ]; then
    apply_dns_routes "$STATE_DIR" "$NEW_IF" "$DNS_IPS"
fi
if [ -n "$ALL_TUNNEL_SUBNETS" ]; then
    apply_tunnel_subnets "$STATE_DIR" "$NEW_IF" "$ALL_TUNNEL_SUBNETS"
fi
if [ "$MODE" = "global" ]; then
    apply_global_routes "$STATE_DIR" "$NEW_IF" "$ENDPOINT_IP" "$PHYS_GW"
fi

if [ "$DNS_MODE" = "strict" ] || [ "$MODE" = "global" ]; then
    if [ -n "$DNS_IPS" ]; then
        apply_strict_dns "$STATE_DIR" "$NEW_IF" "$CLIENT_IP" "$DNS_IPS" "$PHYS_IF" "$PHYS_DNS" "$PHYS_SERVICE" "$ALL_BYPASS_DOMAINS"
    fi
else
    if [ -n "$DNS_IPS" ] && [ -n "$ALL_SPLIT_DOMAINS" ]; then
        apply_split_dns "$STATE_DIR" "$DNS_IPS" "$ALL_SPLIT_DOMAINS"
    fi
fi

# Commit root-owned state atomically (interface last = commit marker).
atomic_state_write "$STATE_DIR" "pid" "$NEW_PID"
atomic_state_write "$STATE_DIR" "client-ip" "$CLIENT_IP"
atomic_state_write "$STATE_DIR" "profile-id" "$PROFILE_ID"
atomic_state_write "$STATE_DIR" "mode" "$MODE"
atomic_state_write "$STATE_DIR" "dns-mode" "$DNS_MODE"
atomic_state_write "$STATE_DIR" "endpoint-host" "$ENDPOINT_HOST"
atomic_state_write "$STATE_DIR" "endpoint-port" "$ENDPOINT_PORT"
atomic_state_write "$STATE_DIR" "endpoint-ip" "$ENDPOINT_IP"
atomic_state_write "$STATE_DIR" "peer-pubkey" "$PEER_PUBKEY"
atomic_state_write "$STATE_DIR" "mtu" "$MTU"
atomic_state_write "$STATE_DIR" "keepalive" "$KEEPALIVE"
atomic_state_write "$STATE_DIR" "dns-ips" "$DNS_IPS"
atomic_state_write "$STATE_DIR" "client-cidr" "$CLIENT_CIDR"
atomic_state_write "$STATE_DIR" "allowed-ips" "$ALLOWED_IPS"
atomic_state_write "$STATE_DIR" "tunnel-subnets" "$EXTRA_TUNNEL_SUBNETS"
atomic_state_write "$STATE_DIR" "split-domains" "$ALL_SPLIT_DOMAINS"
atomic_state_write "$STATE_DIR" "bypass-domains" "$ALL_BYPASS_DOMAINS"
atomic_state_write "$STATE_DIR" "phys-if" "$PHYS_IF"
atomic_state_write "$STATE_DIR" "phys-gw" "$PHYS_GW"
atomic_state_write "$STATE_DIR" "phys-service" "$PHYS_SERVICE"
atomic_state_write "$STATE_DIR" "phys-dns" "$PHYS_DNS"
atomic_state_write "$STATE_DIR" "interface" "$NEW_IF"
/bin/rm -f "$STATE_DIR/.setup-pid" "$STATE_DIR/.setup-interface"
STATE_COMMITTED=1
MANAGING_NEW=0

echo "CONNECTED interface=$NEW_IF client_ip=$CLIENT_IP endpoint_host=$ENDPOINT_HOST endpoint_ip=$ENDPOINT_IP mode=$MODE dns_mode=$DNS_MODE phys_if=$PHYS_IF"
