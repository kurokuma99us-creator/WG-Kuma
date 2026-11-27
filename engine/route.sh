#!/bin/bash
# usage: route.sh <user> [--blocks-only] [--local-network] [--tunnel-inbound] [wgk_group ...]
#
# Atomically replaces WG-Kuma's private PF anchor (com.apple/wg-kuma).
# Derived from VPNonly's route.sh (MIT License, Copyright (c) 2026 Kanishk Razdan),
# adapted for WG-Kuma's isolated namespace (wgk_* groups, GID 7900-8699).
set -euo pipefail
umask 077
PATH=/usr/bin:/bin:/usr/sbin:/sbin
LC_ALL=C
export PATH LC_ALL

DIR0="$(cd "$(dirname "$0")" && pwd)"
WGK_ENGINE_DIR="$DIR0"
# shellcheck source=lib-common.sh
source "$DIR0/lib-common.sh"

PFCTL=/sbin/pfctl
IFCONFIG=/sbin/ifconfig
IPCONFIG=/usr/sbin/ipconfig
ROUTE=/sbin/route
SCUTIL=/usr/sbin/scutil
GREP=/usr/bin/grep
AWK=/usr/bin/awk
DSCL=/usr/bin/dscl
STAT=/usr/bin/stat

die() { echo "ROUTE_ERROR: $*" >&2; exit 6; }

RUSER="${1:?usage: route.sh <user> [--blocks-only] [--local-network] [group ...]}"; shift || true
validate_invoking_user "$RUSER"

BLOCKS_ONLY=0
LOCAL_NETWORK=0
TUNNEL_INBOUND=0
while [ $# -gt 0 ]; do
    case "$1" in
        --blocks-only) BLOCKS_ONLY=1; shift ;;
        --local-network) LOCAL_NETWORK=1; shift ;;
        --tunnel-inbound) TUNNEL_INBOUND=1; shift ;;
        --*) die "unknown option: $1" ;;
        *) break ;;
    esac
done

ensure_root_dir "$WGK_STATE_ROOT" || die "cannot prepare state root"
STATE="$WGK_STATE_ROOT/$RUSER"
TUNNEL_STATE_PRESENT=0
if [ -e "$STATE" ] || [ -L "$STATE" ]; then
    ensure_root_dir "$STATE" || die "unsafe tunnel state directory"
    TUNNEL_STATE_PRESENT=1
fi
PF_STATE="$WGK_STATE_ROOT/.pf-$RUSER"
ensure_root_dir "$PF_STATE" || die "cannot prepare PF state directory"

ROUTE_GROUPS=()
for group in "$@"; do
    valid_wgk_group "$group" || die "invalid WG-Kuma group: $group"
    gid=$($DSCL . -read "/Groups/$group" PrimaryGroupID 2>/dev/null | $AWK '{print $2}') || die "unknown WG-Kuma group: $group"
    case "$gid" in ""|*[!0-9]*) die "invalid WG-Kuma group id" ;; esac
    [ "$gid" -ge 7900 ] && [ "$gid" -lt 8700 ] || die "WG-Kuma group id outside private range (7900-8699)"
    ROUTE_GROUPS[${#ROUTE_GROUPS[@]}]="$group"
done
NVPNG=${#ROUTE_GROUPS[@]}

LOCK_DIR="$WGK_STATE_ROOT/.lock-$RUSER"
WGK_LOCK_HELD=0
WGK_LOCK_PID_TMP=""
PFCONF=""
PREVIOUS_PFCONF=""
ANCHOR_COMMITTED=0
POLICY_COMPLETE=0
ENABLE_CAPTURE=""

cleanup() {
    set +e
    if [ "$ANCHOR_COMMITTED" -eq 1 ] && [ "$POLICY_COMPLETE" -eq 0 ] &&
       [ -n "$PREVIOUS_PFCONF" ] && [ -f "$PREVIOUS_PFCONF" ] && [ ! -L "$PREVIOUS_PFCONF" ]; then
        if $PFCTL -o none -n -a "$WGK_ANCHOR" -f "$PREVIOUS_PFCONF" >/dev/null 2>&1 &&
           $PFCTL -o none -q -a "$WGK_ANCHOR" -f "$PREVIOUS_PFCONF"; then
            echo "ROUTE_WARNING: restored previous WG-Kuma PF policy after error" >&2
        else
            echo "ROUTE_CRITICAL: failed to restore previous WG-Kuma PF policy" >&2
        fi
    fi
    [ -n "$PFCONF" ] && /bin/rm -f "$PFCONF"
    [ -n "$PREVIOUS_PFCONF" ] && /bin/rm -f "$PREVIOUS_PFCONF"
    [ -n "$ENABLE_CAPTURE" ] && /bin/rm -f "$ENABLE_CAPTURE"
    release_op_lock "$LOCK_DIR"
    /bin/rmdir "$PF_STATE" 2>/dev/null || true
}
trap cleanup EXIT

acquire_op_lock "$LOCK_DIR" || die "another WG-Kuma operation is running"

OWNED_TUNNEL=0
IFACE=""
TUNNEL_PID=""
CLIENT_IP=""
if [ "$TUNNEL_STATE_PRESENT" -eq 1 ] &&
   safe_state_file "$STATE/interface" &&
   safe_state_file "$STATE/pid" &&
   safe_state_file "$STATE/client-ip"; then
    IFACE=$(/bin/cat "$STATE/interface")
    TUNNEL_PID=$(/bin/cat "$STATE/pid")
    CLIENT_IP=$(/bin/cat "$STATE/client-ip")
    if valid_interface "$IFACE" && valid_pid "$TUNNEL_PID" && valid_ipv4 "$CLIENT_IP" &&
       [ -x "$WGK_WG" ] && [ -x "$WGK_WG_GO" ] &&
       $IFCONFIG "$IFACE" >/dev/null 2>&1 &&
       process_is_wg "$TUNNEL_PID" &&
       safe_root_socket "/var/run/wireguard/$IFACE.sock" &&
       "$WGK_WG" show "$IFACE" >/dev/null 2>&1; then
        OWNED_TUNNEL=1
    fi
fi

# Local network access calculation (private /16 or narrower subnets on en*/bridge*,
# locking down router ports to 53/80/443 and blocking UPnP/NAT-PMP 1900/5351).
LOCAL_PAIRS=()
NLOCAL=0
LOCAL_ROUTERS=()
NROUTERS=0
LOCAL_NETS=()
NNETS=0
LOCAL_GWS=()
NGWS=0

if [ "$LOCAL_NETWORK" -eq 1 ]; then
    proxy_conf=$($SCUTIL --proxy 2>/dev/null </dev/null) || proxy_conf=""
    case "$proxy_conf" in
        "<dictionary> {"*) proxy_readable=1 ;;
        *) proxy_readable=0 ;;
    esac
    if [ "$proxy_readable" -eq 0 ] ||
       $GREP -Eq '^[[:space:]]*(HTTPEnable|HTTPSEnable|SOCKSEnable|ProxyAutoConfigEnable|ProxyAutoDiscoveryEnable) : 1$' <<< "$proxy_conf"; then
        LOCAL_NETWORK=0
        echo "ROUTE_WARNING: local network access held back while a system proxy is active" >&2
    fi
fi

if [ "$LOCAL_NETWORK" -eq 1 ]; then
    while read -r ifname addr mask; do
        case "$ifname" in ""|*[!a-z0-9]*) continue ;; esac
        valid_ipv4 "$addr" || continue
        case "$mask" in 0x[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) ;; *) continue ;; esac
        m=$((16#${mask#0x}))
        prefix=0
        while [ "$prefix" -lt 32 ] && [ $(( (m >> (31 - prefix)) & 1 )) -eq 1 ]; do
            prefix=$((prefix + 1))
        done
        [ "$prefix" -ge 16 ] || continue
        [ "$m" -eq $(( (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF )) ] || continue
        IFS=. read -r a b c d <<< "$addr"
        net=$(( ((a << 24) | (b << 16) | (c << 8) | d) & m ))
        n1=$(( (net >> 24) & 255 )); n2=$(( (net >> 16) & 255 ))
        if [ "$n1" -eq 10 ]; then :
        elif [ "$n1" -eq 172 ] && [ "$n2" -ge 16 ] && [ "$n2" -le 31 ]; then :
        elif [ "$n1" -eq 192 ] && [ "$n2" -eq 168 ]; then :
        else continue
        fi
        cidr="$n1.$n2.$(( (net >> 8) & 255 )).$(( net & 255 ))/$prefix"
        pair="$addr $cidr"
        dup=0
        if [ "$NLOCAL" -gt 0 ]; then
            for seen in "${LOCAL_PAIRS[@]}"; do [ "$seen" = "$pair" ] && dup=1; done
        fi
        [ "$dup" -eq 0 ] || continue
        [ "$NLOCAL" -lt 16 ] || break
        LOCAL_PAIRS[$NLOCAL]="$pair"; NLOCAL=$((NLOCAL + 1))
        dup=0
        if [ "$NNETS" -gt 0 ]; then
            for seen in "${LOCAL_NETS[@]}"; do [ "$seen" = "$cidr" ] && dup=1; done
        fi
        if [ "$dup" -eq 0 ]; then LOCAL_NETS[$NNETS]="$cidr"; NNETS=$((NNETS + 1)); fi

        gw_dhcp=$($IPCONFIG getoption "$ifname" router 2>/dev/null </dev/null) || gw_dhcp=""
        gw_table=$($ROUTE -n get -ifscope "$ifname" default 2>/dev/null </dev/null |
            $AWK '$1 == "gateway:" { print $2; exit }') || gw_table=""
        for gw in "$gw_dhcp" "$gw_table"; do
            valid_ipv4 "$gw" || continue
            IFS=. read -r a b c d <<< "$gw"
            [ $(( ((a << 24) | (b << 16) | (c << 8) | d) & m )) -eq "$net" ] || continue
            route_pair="$addr $gw"
            dup=0
            if [ "$NROUTERS" -gt 0 ]; then
                for seen in "${LOCAL_ROUTERS[@]}"; do [ "$seen" = "$route_pair" ] && dup=1; done
            fi
            if [ "$dup" -eq 0 ]; then LOCAL_ROUTERS[$NROUTERS]="$route_pair"; NROUTERS=$((NROUTERS + 1)); fi
            dup=0
            if [ "$NGWS" -gt 0 ]; then
                for seen in "${LOCAL_GWS[@]}"; do [ "$seen" = "$gw" ] && dup=1; done
            fi
            if [ "$dup" -eq 0 ]; then LOCAL_GWS[$NGWS]="$gw"; NGWS=$((NGWS + 1)); fi
        done
    done < <($IFCONFIG -a 2>/dev/null | $AWK '
        /^[^[:space:]]/ { split($1, n, ":"); ifname = n[1] }
        $1 == "inet" && $3 == "netmask" && ifname ~ /^(en|bridge)[0-9]+$/ { print ifname, $2, $4 }')
fi

ROUTE_THROUGH=0
if [ "$BLOCKS_ONLY" -eq 0 ] && [ "$OWNED_TUNNEL" -eq 1 ] && [ "$NVPNG" -gt 0 ]; then
    ROUTE_THROUGH=1
fi

INBOUND_ACTIVE=0
if [ "$TUNNEL_INBOUND" -eq 1 ] && [ "$BLOCKS_ONLY" -eq 0 ] && [ "$OWNED_TUNNEL" -eq 1 ]; then
    INBOUND_ACTIVE=1
fi

NEED_PF=0
if [ "$NVPNG" -gt 0 ] || [ "$INBOUND_ACTIVE" -eq 1 ]; then
    NEED_PF=1
fi

if [ "$NEED_PF" -eq 1 ]; then
    main_filter=$($PFCTL -s rules 2>/dev/null) || die "cannot inspect active PF filter rules"
    printf '%s\n' "$main_filter" |
        $GREP -E '^[[:space:]]*anchor "com\.apple/\*" all[[:space:]]*$' >/dev/null ||
        die "active PF filter hook com.apple/* is missing"
fi

PFCONF=$(/usr/bin/mktemp /var/run/wgkuma-pf.XXXXXX) || die "cannot create PF rules file"

if [ "$INBOUND_ACTIVE" -eq 1 ]; then
    # Steer replies originating from the Mac's own WireGuard tunnel IP (e.g. inbound SSH,
    # Screen Sharing, SMB, ICMP echo replies from any remote WireGuard peer or routed LAN)
    # straight back out the utun interface without touching the Mac's default route.
    # IMPORTANT: Must use `no state` (not `keep state`, which implies `flags S/SA` on TCP
    # and therefore fails to match outbound TCP SYN-ACK replies from local servers like sshd).
    printf 'pass out quick on ! lo0 route-to (%s %s) inet from %s to any no state\n' \
        "$IFACE" "$CLIENT_IP" "$CLIENT_IP" >> "$PFCONF"
fi

if [ "$NVPNG" -gt 0 ]; then
    for group in "${ROUTE_GROUPS[@]}"; do
        if [ "$LOCAL_NETWORK" -eq 1 ]; then
            if [ "$NROUTERS" -gt 0 ]; then
                for pair in "${LOCAL_ROUTERS[@]}"; do
                    read -r p_addr p_gw <<< "$pair"
                    printf 'pass out quick on ! lo0 inet proto { tcp udp } from %s to %s port { 53 80 443 } group %s keep state\n' \
                        "$p_addr" "$p_gw" "$group" >> "$PFCONF"
                done
            fi
            if [ "$NGWS" -gt 0 ]; then
                for g in "${LOCAL_GWS[@]}"; do
                    printf 'block return out quick on ! lo0 inet from any to %s group %s\n' \
                        "$g" "$group" >> "$PFCONF"
                done
            fi
            for n in ${LOCAL_NETS[@]+"${LOCAL_NETS[@]}"} 169.254.0.0/16 224.0.0.0/24; do
                printf 'block return out quick on ! lo0 inet proto { tcp udp } from any to %s port { 1900 5351 } group %s\n' \
                    "$n" "$group" >> "$PFCONF"
            done
            if [ "$NLOCAL" -gt 0 ]; then
                for pair in "${LOCAL_PAIRS[@]}"; do
                    read -r p_addr p_net <<< "$pair"
                    printf 'pass out quick on ! lo0 inet proto { tcp udp } from %s to %s group %s keep state\n' \
                        "$p_addr" "$p_net" "$group" >> "$PFCONF"
                done
            fi
            printf 'pass out quick on ! lo0 inet proto { tcp udp } from 169.254.0.0/16 to 169.254.0.0/16 group %s keep state\n' \
                "$group" >> "$PFCONF"
            printf 'pass out quick on ! lo0 inet proto { tcp udp } from any to 224.0.0.0/24 group %s keep state\n' \
                "$group" >> "$PFCONF"
        fi
        if [ "$ROUTE_THROUGH" -eq 1 ]; then
            printf 'pass out quick on ! lo0 route-to (%s %s) inet proto { tcp udp } from any to any group %s keep state\n' \
                "$IFACE" "$CLIENT_IP" "$group" >> "$PFCONF"
        fi
        printf 'block return out quick on ! lo0 from any to any group %s\n' \
            "$group" >> "$PFCONF"
    done
fi

$PFCTL -o none -n -a "$WGK_ANCHOR" -f "$PFCONF" >/dev/null 2>&1 || die "generated PF rules failed validation"

PREVIOUS_PFCONF=$(/usr/bin/mktemp /var/run/wgkuma-pf-prev.XXXXXX) || die "cannot snapshot existing PF policy"
$PFCTL -a "$WGK_ANCHOR" -s nat > "$PREVIOUS_PFCONF" 2>/dev/null || true
$PFCTL -a "$WGK_ANCHOR" -s rules >> "$PREVIOUS_PFCONF" 2>/dev/null || true

PREV="$PF_STATE/routed-groups"
REMOVED=0
if [ -e "$PREV" ] && safe_state_file "$PREV"; then
    while IFS= read -r was || [ -n "$was" ]; do
        [ -n "$was" ] || continue
        still=0
        if [ "$NVPNG" -gt 0 ]; then
            for group in "${ROUTE_GROUPS[@]}"; do [ "$was" = "$group" ] && still=1; done
        fi
        [ "$still" -eq 1 ] || REMOVED=1
    done < "$PREV"
fi

TOKEN="$PF_STATE/pf-token"
HAS_TOKEN=0
references=$($PFCTL -s References 2>/dev/null) || die "cannot inspect PF enable references"
info=$($PFCTL -s info 2>/dev/null) || die "cannot inspect PF status"

reference_is_active() {
    local wanted="$1"
    printf '%s\n' "$references" | $AWK -v wanted="$wanted" '
        {
            pid=substr($0, 1, 8); value=substr($0, 39, 24)
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", pid)
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", value)
            if (pid ~ /^[0-9]+$/ && value == wanted) found=1
        }
        END { exit(found ? 0 : 1) }'
}

if [ -e "$TOKEN" ] && safe_state_file "$TOKEN"; then
    token_value=$(/bin/cat "$TOKEN")
    if [ -n "$token_value" ] && reference_is_active "$token_value" &&
       printf '%s\n' "$info" | $GREP -Eq '^Status:[[:space:]]+Enabled'; then
        HAS_TOKEN=1
    else
        /bin/rm -f "$TOKEN"
    fi
fi

$PFCTL -o none -q -a "$WGK_ANCHOR" -f "$PFCONF" || die "could not load WG-Kuma PF anchor"
ANCHOR_COMMITTED=1

if [ "$NEED_PF" -eq 1 ] && [ "$HAS_TOKEN" -eq 0 ]; then
    ENABLE_CAPTURE=$(/usr/bin/mktemp /var/run/wgkuma-pf-enable.XXXXXX) || die "cannot capture PF enable token"
    /bin/chmod 600 "$ENABLE_CAPTURE"
    $PFCTL -E > "$ENABLE_CAPTURE" 2>&1 || die "cannot enable PF"
    token_value=$($AWK '/Token[[:space:]]*:/ {print $NF; exit}' "$ENABLE_CAPTURE")
    if [ -n "$token_value" ]; then
        atomic_state_write "$PF_STATE" "pf-token" "$token_value" || true
    fi
fi

# Flush states on tunnel interface when switching to blocks-only, releasing rules, or removing a group
if [ "$OWNED_TUNNEL" -eq 1 ]; then
    if [ "$BLOCKS_ONLY" -eq 1 ] || [ "$REMOVED" -eq 1 ] || [ "$NEED_PF" -eq 0 ]; then
        $PFCTL -i "$IFACE" -F states >/dev/null 2>&1 || true
    fi
fi

if [ "$NVPNG" -gt 0 ]; then
    groups_val=""
    for group in "${ROUTE_GROUPS[@]}"; do
        groups_val="${groups_val}${group}"$'\n'
    done
    atomic_state_write "$PF_STATE" "routed-groups" "${groups_val%$'\n'}" || true
else
    /bin/rm -f "$PREV" 2>/dev/null || true
fi

POLICY_COMPLETE=1
mode_out="full"
[ "$BLOCKS_ONLY" -eq 1 ] && mode_out="blocks-only"
[ "$NEED_PF" -eq 0 ] && mode_out="direct"
echo "ROUTED mode=$mode_out count=$NVPNG local_network=$LOCAL_NETWORK inbound=$INBOUND_ACTIVE"
