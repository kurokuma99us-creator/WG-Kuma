#!/bin/bash
# Shared validation, process ownership, physical network introspection, routing,
# and DNS lifecycle helpers for WG-Kuma privileged engine scripts.

WGK_ENGINE_DIR="${WGK_ENGINE_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}"
WGK_STATE_ROOT="/var/run/wg-kuma"
WGK_ANCHOR="com.apple/wg-kuma"
WGK_DNS_ALIAS="127.0.0.53"
WGK_WG="$WGK_ENGINE_DIR/bin/wg"
WGK_WG_GO="$WGK_ENGINE_DIR/bin/wireguard-go"
WGK_PARSE="$WGK_ENGINE_DIR/bin/wgkparse"
WGK_DNSD="$WGK_ENGINE_DIR/bin/wgkuma-dnsd"

valid_interface() {
    case "$1" in utun[0-9]*) ;; *) return 1 ;; esac
    case "${1#utun}" in ''|*[!0-9]*) return 1 ;; esac
}

valid_phys_interface() {
    case "$1" in
        en[0-9]*|bridge[0-9]*) ;;
        *) return 1 ;;
    esac
    local rest="${1#en}"
    [ "$rest" = "$1" ] && rest="${1#bridge}"
    case "$rest" in ''|*[!0-9]*) return 1 ;; esac
}

valid_pid() {
    case "$1" in ''|*[!0-9]*) return 1 ;; esac
    [ "$1" -gt 1 ] 2>/dev/null
}

valid_port() {
    case "$1" in ''|*[!0-9]*) return 1 ;; esac
    [ "$1" -ge 1 ] 2>/dev/null && [ "$1" -le 65535 ] 2>/dev/null
}

valid_ipv4() {
    local a b c d extra octet
    case "$1" in ''|.*|*.|*..*|*[!0-9.]*) return 1 ;; esac
    IFS=. read -r a b c d extra <<< "$1"
    [ -z "$extra" ] || return 1
    for octet in "$a" "$b" "$c" "$d"; do
        case "$octet" in ''|*[!0-9]*) return 1 ;; esac
        [ "${#octet}" -le 3 ] && [ "$octet" -le 255 ] 2>/dev/null || return 1
    done
}

valid_ipv4_cidr() {
    local cidr="$1" ip prefix
    case "$cidr" in */*) ;; *) return 1 ;; esac
    ip="${cidr%/*}"
    prefix="${cidr#*/}"
    valid_ipv4 "$ip" || return 1
    case "$prefix" in ''|*[!0-9]*) return 1 ;; esac
    [ "$prefix" -ge 1 ] 2>/dev/null && [ "$prefix" -le 32 ] 2>/dev/null
}

cidr_to_network() {
    local cidr="$1" ip prefix a b c d mask net
    valid_ipv4_cidr "$cidr" || return 1
    ip="${cidr%/*}"
    prefix="${cidr#*/}"
    IFS=. read -r a b c d <<< "$ip"
    mask=$(( (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF ))
    net=$(( ((a << 24) | (b << 16) | (c << 8) | d) & mask ))
    printf '%d.%d.%d.%d/%d\n' \
        $(( (net >> 24) & 255 )) $(( (net >> 16) & 255 )) \
        $(( (net >> 8) & 255 )) $(( net & 255 )) "$prefix"
}

valid_domain() {
    local d="$1"
    [ -n "$d" ] && [ "${#d}" -le 253 ] || return 1
    case "$d" in .*|*.|*..*|*[!A-Za-z0-9.-]*) return 1 ;; esac
}

valid_wgk_group() {
    case "$1" in
        wgk_[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) return 0 ;;
        *) return 1 ;;
    esac
}

safe_root_dir() {
    [ -d "$1" ] && [ ! -L "$1" ] &&
        [ "$(/usr/bin/stat -f '%u:%g:%Lp' "$1" 2>/dev/null)" = "0:0:700" ]
}

safe_state_file() {
    [ -f "$1" ] && [ ! -L "$1" ] &&
        [ "$(/usr/bin/stat -f '%u:%g:%Lp' "$1" 2>/dev/null)" = "0:0:600" ]
}

safe_root_socket() {
    [ -S "$1" ] && [ ! -L "$1" ] &&
        [ "$(/usr/bin/stat -f '%u' "$1" 2>/dev/null)" = "0" ]
}

ensure_root_dir() {
    local path="$1"
    [ ! -L "$path" ] || return 1
    if [ ! -e "$path" ]; then
        /bin/mkdir -m 700 "$path" || return 1
    fi
    [ -d "$path" ] && [ ! -L "$path" ] || return 1
    [ "$(/usr/bin/stat -f '%u' "$path" 2>/dev/null)" = "0" ] || return 1
    /usr/sbin/chown root:wheel "$path" || return 1
    /bin/chmod 700 "$path" || return 1
}

root_process_matches_prefix() {
    local pid="$1" expected_prefix="$2" uid command
    valid_pid "$pid" || return 1
    kill -0 "$pid" 2>/dev/null || return 1
    uid=$(/bin/ps -ww -p "$pid" -o uid= 2>/dev/null | /usr/bin/tr -d '[:space:]') || return 1
    [ "$uid" = "0" ] || return 1
    command=$(/bin/ps -ww -p "$pid" -o command= 2>/dev/null) || return 1
    case "$command" in
        "$expected_prefix"*) return 0 ;;
        *) return 1 ;;
    esac
}

process_is_wg() {
    local pid="$1" uid command
    valid_pid "$pid" || return 1
    kill -0 "$pid" 2>/dev/null || return 1
    uid=$(/bin/ps -ww -p "$pid" -o uid= 2>/dev/null | /usr/bin/tr -d '[:space:]') || return 1
    [ "$uid" = "0" ] || return 1
    command=$(/bin/ps -ww -p "$pid" -o command= 2>/dev/null) || return 1
    [ "$command" = "$WGK_WG_GO -f utun" ]
}

process_is_dnsd() {
    root_process_matches_prefix "$1" "$WGK_DNSD proxy "
}

stop_verified_process() {
    local pid="$1" matcher="$2" i=0
    "$matcher" "$pid" || return 0
    kill -TERM "$pid" 2>/dev/null || true
    while "$matcher" "$pid" && [ "$i" -lt 30 ]; do
        /bin/sleep 0.1
        i=$((i + 1))
    done
    if "$matcher" "$pid"; then
        kill -KILL "$pid" 2>/dev/null || true
        i=0
        while "$matcher" "$pid" && [ "$i" -lt 20 ]; do
            /bin/sleep 0.1
            i=$((i + 1))
        done
    fi
    ! "$matcher" "$pid"
}

atomic_state_write() {
    local dir="$1" name="$2" value="$3" tmp
    safe_root_dir "$dir" || return 1
    tmp=$(/usr/bin/mktemp "$dir/.$name.XXXXXX") || return 1
    printf '%s\n' "$value" > "$tmp" || { /bin/rm -f "$tmp"; return 1; }
    /bin/chmod 600 "$tmp" || { /bin/rm -f "$tmp"; return 1; }
    /usr/sbin/chown root:wheel "$tmp" || { /bin/rm -f "$tmp"; return 1; }
    /bin/mv -f "$tmp" "$dir/$name"
}

validate_invoking_user() {
    local ruser="$1"
    [ "$(/usr/bin/id -u)" = "0" ] || { echo "must run as root" >&2; exit 1; }
    [ -n "$ruser" ] && [ "$ruser" != "root" ] || { echo "invalid target user" >&2; exit 1; }
    case "$ruser" in *[!A-Za-z0-9._-]*) echo "refusing odd username: $ruser" >&2; exit 1 ;; esac
    /usr/bin/id "$ruser" >/dev/null 2>&1 || { echo "no such user: $ruser" >&2; exit 1; }
    if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ] && [ "$ruser" != "$SUDO_USER" ]; then
        echo "refusing: asked to act for '$ruser' but invoked by '$SUDO_USER'" >&2
        exit 1
    fi
}

# Lock helpers: callers initialize WGK_LOCK_DIR, WGK_LOCK_HELD=0, WGK_LOCK_PID_TMP=""
acquire_op_lock() {
    local lock_dir="$1"
    ensure_root_dir "$WGK_STATE_ROOT" || return 1
    if ! /bin/mkdir -m 700 "$lock_dir" 2>/dev/null; then
        safe_root_dir "$lock_dir" || { echo "unsafe WG-Kuma operation lock" >&2; return 1; }
        if safe_state_file "$lock_dir/pid"; then
            local lock_pid
            lock_pid=$(/bin/cat "$lock_dir/pid") || return 1
            if valid_pid "$lock_pid" && kill -0 "$lock_pid" 2>/dev/null; then
                echo "BUSY: another WG-Kuma operation is running" >&2
                return 9
            fi
        elif [ -e "$lock_dir/pid" ] || [ -L "$lock_dir/pid" ]; then
            echo "unsafe WG-Kuma operation lock state" >&2
            return 1
        else
            local lock_mtime now
            lock_mtime=$(/usr/bin/stat -f '%m' "$lock_dir" 2>/dev/null || echo 0)
            now=$(/bin/date +%s)
            if [ "$lock_mtime" -gt 0 ] 2>/dev/null && [ $((now - lock_mtime)) -lt 30 ] 2>/dev/null; then
                echo "BUSY: another WG-Kuma operation is starting" >&2
                return 9
            fi
        fi
        /bin/rm -f "$lock_dir/pid" "$lock_dir"/.pid.*
        /bin/rmdir "$lock_dir" 2>/dev/null || { echo "BUSY: another WG-Kuma operation is running" >&2; return 9; }
        /bin/mkdir -m 700 "$lock_dir" 2>/dev/null || { echo "BUSY: another WG-Kuma operation is running" >&2; return 9; }
    fi
    WGK_LOCK_HELD=1
    /usr/sbin/chown root:wheel "$lock_dir"
    /bin/chmod 700 "$lock_dir"
    WGK_LOCK_PID_TMP=$(/usr/bin/mktemp "$lock_dir/.pid.XXXXXX") || return 1
    printf '%s\n' "$$" > "$WGK_LOCK_PID_TMP" || return 1
    /bin/chmod 600 "$WGK_LOCK_PID_TMP" || return 1
    /usr/sbin/chown root:wheel "$WGK_LOCK_PID_TMP" || return 1
    /bin/mv -f "$WGK_LOCK_PID_TMP" "$lock_dir/pid" || return 1
    WGK_LOCK_PID_TMP=""
}

release_op_lock() {
    local lock_dir="$1"
    [ -n "${WGK_LOCK_PID_TMP:-}" ] && /bin/rm -f "$WGK_LOCK_PID_TMP"
    if [ "${WGK_LOCK_HELD:-0}" -eq 1 ] && safe_root_dir "$lock_dir"; then
        if safe_state_file "$lock_dir/pid" && [ "$(/bin/cat "$lock_dir/pid" 2>/dev/null)" = "$$" ]; then
            /bin/rm -f "$lock_dir/pid"
            /bin/rmdir "$lock_dir" 2>/dev/null || true
        elif [ ! -e "$lock_dir/pid" ] && [ ! -L "$lock_dir/pid" ]; then
            /bin/rm -f "$lock_dir"/.pid.*
            /bin/rmdir "$lock_dir" 2>/dev/null || true
        fi
    fi
    WGK_LOCK_HELD=0
}

# Detect the underlying physical network interface, router gateway, SystemConfiguration
# PrimaryService UUID, and physical DHCP/system DNS servers (never returning 127.0.0.53).
detect_phys_network() {
    PHYS_IF=""
    PHYS_GW=""
    PHYS_SERVICE=""
    PHYS_DNS=""

    local global_ipv4
    global_ipv4=$(/usr/sbin/scutil <<< "show State:/Network/Global/IPv4" 2>/dev/null || true)
    PHYS_IF=$(printf '%s\n' "$global_ipv4" | /usr/bin/awk '/PrimaryInterface[[:space:]]*:/ {print $NF; exit}')
    PHYS_GW=$(printf '%s\n' "$global_ipv4" | /usr/bin/awk '/Router[[:space:]]*:/ {print $NF; exit}')
    PHYS_SERVICE=$(printf '%s\n' "$global_ipv4" | /usr/bin/awk '/PrimaryService[[:space:]]*:/ {print $NF; exit}')

    # If Global/IPv4 points to a utun (e.g. during global mode or another VPN), inspect
    # the routing table and active en* interfaces to find the real physical link.
    if ! valid_phys_interface "${PHYS_IF:-}"; then
        PHYS_IF=""
        PHYS_GW=""
        local cand gw
        for cand in $(/sbin/ifconfig -l 2>/dev/null); do
            valid_phys_interface "$cand" || continue
            gw=$(/sbin/route -n get -ifscope "$cand" default 2>/dev/null | /usr/bin/awk '/gateway:/ {print $2; exit}')
            if valid_ipv4 "${gw:-}"; then
                PHYS_IF="$cand"
                PHYS_GW="$gw"
                break
            fi
        done
    fi

    # Collect physical DNS servers from DHCP (ipconfig) first, then SystemConfiguration.
    local dns_list="" ip
    if [ -n "$PHYS_IF" ]; then
        for ip in $(/usr/sbin/ipconfig getoption "$PHYS_IF" domain_name_server 2>/dev/null || true); do
            if valid_ipv4 "$ip" && [ "$ip" != "$WGK_DNS_ALIAS" ] && [ "$ip" != "127.0.0.1" ]; then
                case ",$dns_list," in *",$ip,"*) ;; *) dns_list="${dns_list:+$dns_list,}$ip" ;; esac
            fi
        done
    fi

    if [ -z "$dns_list" ] && [ -n "$PHYS_SERVICE" ]; then
        local svc_dns
        svc_dns=$(/usr/sbin/scutil <<< "show State:/Network/Service/$PHYS_SERVICE/DNS" 2>/dev/null || true)
        for ip in $(printf '%s\n' "$svc_dns" | /usr/bin/awk '/[0-9]+[[:space:]]*:[[:space:]]*[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/ {print $NF}'); do
            if valid_ipv4 "$ip" && [ "$ip" != "$WGK_DNS_ALIAS" ] && [ "$ip" != "127.0.0.1" ]; then
                case ",$dns_list," in *",$ip,"*) ;; *) dns_list="${dns_list:+$dns_list,}$ip" ;; esac
            fi
        done
    fi

    if [ -z "$dns_list" ]; then
        local all_dns
        all_dns=$(/usr/sbin/scutil --dns 2>/dev/null | /usr/bin/awk '/nameserver\[[0-9]+\][[:space:]]*:/ {print $NF}')
        for ip in $all_dns; do
            if valid_ipv4 "$ip" && [ "$ip" != "$WGK_DNS_ALIAS" ] && [ "$ip" != "127.0.0.1" ]; then
                case ",$dns_list," in *",$ip,"*) ;; *) dns_list="${dns_list:+$dns_list,}$ip" ;; esac
            fi
        done
    fi

    PHYS_DNS="$dns_list"
}

flush_macos_dns_cache() {
    /usr/bin/dscacheutil -flushcache 2>/dev/null || true
    /usr/bin/killall -HUP mDNSResponder 2>/dev/null || true
}

apply_dns_routes() {
    local state_dir="$1" iface="$2" dns_csv="$3"
    local applied="" ip
    IFS=',' read -r -a ips <<< "$dns_csv"
    for ip in "${ips[@]}"; do
        valid_ipv4 "$ip" || continue
        /sbin/route -n delete -host "$ip" >/dev/null 2>&1 || true
        if /sbin/route -n add -host "$ip" -interface "$iface" >/dev/null 2>&1; then
            applied="${applied:+$applied,}$ip"
        fi
    done
    atomic_state_write "$state_dir" "dns-routes" "$applied" || true
}

clear_dns_routes() {
    local state_dir="$1"
    if safe_state_file "$state_dir/dns-routes"; then
        local routes ip
        routes=$(/bin/cat "$state_dir/dns-routes" 2>/dev/null || true)
        IFS=',' read -r -a ips <<< "$routes"
        for ip in "${ips[@]}"; do
            valid_ipv4 "$ip" || continue
            /sbin/route -n delete -host "$ip" >/dev/null 2>&1 || true
        done
        /bin/rm -f "$state_dir/dns-routes"
    fi
}

apply_tunnel_subnets() {
    local state_dir="$1" iface="$2" subnets_csv="$3"
    clear_tunnel_subnets "$state_dir"
    [ -n "$subnets_csv" ] || return 0
    local applied="" raw norm
    IFS=',' read -r -a cidrs <<< "$subnets_csv"
    for raw in "${cidrs[@]}"; do
        [ -n "$raw" ] || continue
        [ "$raw" = "0.0.0.0/0" ] && continue
        valid_ipv4_cidr "$raw" || continue
        norm=$(cidr_to_network "$raw") || continue
        case ",$applied," in *",$norm,"*) continue ;; esac
        /sbin/route -n delete -net "$norm" >/dev/null 2>&1 || true
        if /sbin/route -n add -net "$norm" -interface "$iface" >/dev/null 2>&1; then
            applied="${applied:+$applied,}$norm"
        fi
    done
    if [ -n "$applied" ]; then
        atomic_state_write "$state_dir" "subnet-routes" "$applied" || true
    fi
}

clear_tunnel_subnets() {
    local state_dir="$1"
    if safe_state_file "$state_dir/subnet-routes"; then
        local routes cidr
        routes=$(/bin/cat "$state_dir/subnet-routes" 2>/dev/null || true)
        IFS=',' read -r -a cidrs <<< "$routes"
        for cidr in "${cidrs[@]}"; do
            valid_ipv4_cidr "$cidr" || continue
            /sbin/route -n delete -net "$cidr" >/dev/null 2>&1 || true
        done
        /bin/rm -f "$state_dir/subnet-routes"
    fi
}

apply_global_routes() {
    local state_dir="$1" iface="$2" endpoint_ip="$3" phys_gw="$4"
    if valid_ipv4 "$endpoint_ip" && valid_ipv4 "$phys_gw"; then
        /sbin/route -n delete -host "$endpoint_ip" >/dev/null 2>&1 || true
        /sbin/route -n add -host "$endpoint_ip" "$phys_gw" >/dev/null 2>&1 || true
        atomic_state_write "$state_dir" "global-endpoint-route" "$endpoint_ip" || true
    fi
    /sbin/route -n delete -net 0.0.0.0/1 >/dev/null 2>&1 || true
    /sbin/route -n delete -net 128.0.0.0/1 >/dev/null 2>&1 || true
    /sbin/route -n add -net 0.0.0.0/1 -interface "$iface" >/dev/null 2>&1
    /sbin/route -n add -net 128.0.0.0/1 -interface "$iface" >/dev/null 2>&1
    atomic_state_write "$state_dir" "global-routes" "1" || true
}

clear_global_routes() {
    local state_dir="$1"
    if safe_state_file "$state_dir/global-routes"; then
        /sbin/route -n delete -net 0.0.0.0/1 >/dev/null 2>&1 || true
        /sbin/route -n delete -net 128.0.0.0/1 >/dev/null 2>&1 || true
        /bin/rm -f "$state_dir/global-routes"
    fi
    if safe_state_file "$state_dir/global-endpoint-route"; then
        local ep_ip
        ep_ip=$(/bin/cat "$state_dir/global-endpoint-route" 2>/dev/null || true)
        if valid_ipv4 "$ep_ip"; then
            /sbin/route -n delete -host "$ep_ip" >/dev/null 2>&1 || true
        fi
        /bin/rm -f "$state_dir/global-endpoint-route"
    fi
}

clear_split_dns() {
    local state_dir="$1"
    if safe_state_file "$state_dir/resolvers"; then
        local dom f
        while IFS= read -r dom || [ -n "$dom" ]; do
            valid_domain "$dom" || continue
            f="/etc/resolver/$dom"
            if [ -f "$f" ] && [ ! -L "$f" ] && /usr/bin/grep -q '^# managed-by: wg-kuma$' "$f" 2>/dev/null; then
                /bin/rm -f "$f"
            fi
        done < "$state_dir/resolvers"
        /bin/rm -f "$state_dir/resolvers"
        flush_macos_dns_cache
    fi
}

apply_split_dns() {
    local state_dir="$1" dns_csv="$2" domains_csv="$3"
    clear_split_dns "$state_dir"
    [ -n "$dns_csv" ] && [ -n "$domains_csv" ] || return 0

    /bin/mkdir -p /etc/resolver
    /bin/chmod 755 /etc/resolver
    local written="" dom ip tmp
    IFS=',' read -r -a doms <<< "$domains_csv"
    IFS=',' read -r -a ips <<< "$dns_csv"
    for dom in "${doms[@]}"; do
        dom="${dom#*.}"
        valid_domain "$dom" || continue
        local target="/etc/resolver/$dom"
        # Never overwrite an existing user-managed resolver file.
        if [ -e "$target" ] && ! /usr/bin/grep -q '^# managed-by: wg-kuma$' "$target" 2>/dev/null; then
            continue
        fi
        tmp=$(/usr/bin/mktemp "/etc/resolver/.wgkuma.XXXXXX") || continue
        {
            echo "# managed-by: wg-kuma"
            for ip in "${ips[@]}"; do
                valid_ipv4 "$ip" && echo "nameserver $ip"
            done
        } > "$tmp"
        /bin/chmod 644 "$tmp"
        /usr/sbin/chown root:wheel "$tmp"
        /bin/mv -f "$tmp" "$target"
        written="${written}${dom}"$'\n'
    done
    if [ -n "$written" ]; then
        atomic_state_write "$state_dir" "resolvers" "${written%$'\n'}" || true
        flush_macos_dns_cache
    fi
}

write_dnsd_config() {
    local cfg_path="$1" tunnel_if="$2" tunnel_ip="$3" tunnel_dns_csv="$4" phys_if="$5" phys_dns_csv="$6" bypass_csv="$7"
    csv_to_json_array() {
        local csv="$1" out="" item
        IFS=',' read -r -a arr <<< "$csv"
        for item in "${arr[@]}"; do
            [ -n "$item" ] || continue
            # Escape quotes/backslashes conservatively
            item="${item//\\/}"
            item="${item//\"/}"
            out="${out:+$out, }\"$item\""
        done
        printf '[%s]' "$out"
    }
    local tmp
    tmp=$(/usr/bin/mktemp "${cfg_path}.XXXXXX") || return 1
    {
        printf '{\n'
        printf '  "listen_addr": "%s:53",\n' "$WGK_DNS_ALIAS"
        printf '  "tunnel_interface": "%s",\n' "$tunnel_if"
        printf '  "tunnel_ip": "%s",\n' "$tunnel_ip"
        printf '  "tunnel_dns": %s,\n' "$(csv_to_json_array "$tunnel_dns_csv")"
        printf '  "phys_interface": "%s",\n' "$phys_if"
        printf '  "phys_dns": %s,\n' "$(csv_to_json_array "$phys_dns_csv")"
        printf '  "bypass_domains": %s,\n' "$(csv_to_json_array "$bypass_csv")"
        printf '  "timeout_ms": 3500\n'
        printf '}\n'
    } > "$tmp"
    /bin/chmod 600 "$tmp"
    /usr/sbin/chown root:wheel "$tmp"
    /bin/mv -f "$tmp" "$cfg_path"
}

clear_strict_dns() {
    local state_dir="$1"
    if safe_state_file "$state_dir/dnsd-pid"; then
        local dpid
        dpid=$(/bin/cat "$state_dir/dnsd-pid" 2>/dev/null || true)
        stop_verified_process "$dpid" process_is_dnsd || true
        /bin/rm -f "$state_dir/dnsd-pid" "$state_dir/dnsd.json"
    fi
    if safe_state_file "$state_dir/dns-alias-set"; then
        /sbin/ifconfig lo0 -alias "$WGK_DNS_ALIAS" >/dev/null 2>&1 || true
        /bin/rm -f "$state_dir/dns-alias-set"
    fi
    if safe_state_file "$state_dir/orig-dns-service"; then
        local svc orig_servers
        svc=$(/bin/cat "$state_dir/orig-dns-service" 2>/dev/null || true)
        orig_servers=""
        if safe_state_file "$state_dir/orig-dns-servers"; then
            orig_servers=$(/bin/cat "$state_dir/orig-dns-servers" 2>/dev/null || true)
        fi
        if [ -n "$svc" ]; then
            if [ -n "$orig_servers" ]; then
                /usr/sbin/scutil >/dev/null 2>&1 <<EOF || true
get State:/Network/Service/$svc/DNS
d.add ServerAddresses * $orig_servers
set State:/Network/Service/$svc/DNS
EOF
            else
                /usr/sbin/scutil >/dev/null 2>&1 <<EOF || true
get State:/Network/Service/$svc/DNS
d.remove ServerAddresses
set State:/Network/Service/$svc/DNS
EOF
            fi
        fi
        /bin/rm -f "$state_dir/orig-dns-service" "$state_dir/orig-dns-servers"
        flush_macos_dns_cache
    fi
}

apply_strict_dns() {
    local state_dir="$1" tunnel_if="$2" client_ip="$3" dns_csv="$4" phys_if="$5" phys_dns_csv="$6" phys_svc="$7" bypass_csv="$8"
    [ -n "$dns_csv" ] || return 0
    [ -n "$phys_svc" ] || return 0

    # Snapshot original scutil DNS servers only once before modifying.
    if [ ! -e "$state_dir/orig-dns-service" ]; then
        local cur_dns cur_ips
        cur_dns=$(/usr/sbin/scutil <<< "show State:/Network/Service/$phys_svc/DNS" 2>/dev/null || true)
        cur_ips=$(printf '%s\n' "$cur_dns" | /usr/bin/awk '/[0-9]+[[:space:]]*:[[:space:]]*[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/ {print $NF}' | /usr/bin/grep -v "^${WGK_DNS_ALIAS}$" | /usr/bin/tr '\n' ' ' | /usr/bin/sed 's/[[:space:]]*$//')
        atomic_state_write "$state_dir" "orig-dns-service" "$phys_svc" || return 1
        atomic_state_write "$state_dir" "orig-dns-servers" "$cur_ips" || return 1
    fi

    # Stop any prior dnsd before starting fresh
    if safe_state_file "$state_dir/dnsd-pid"; then
        local old_dpid
        old_dpid=$(/bin/cat "$state_dir/dnsd-pid" 2>/dev/null || true)
        stop_verified_process "$old_dpid" process_is_dnsd || true
        /bin/rm -f "$state_dir/dnsd-pid"
    fi

    local target_dns_servers=""
    if [ -x "$WGK_DNSD" ]; then
        /sbin/ifconfig lo0 alias "$WGK_DNS_ALIAS" up >/dev/null 2>&1 || true
        atomic_state_write "$state_dir" "dns-alias-set" "1" || true
        write_dnsd_config "$state_dir/dnsd.json" "$tunnel_if" "$client_ip" "$dns_csv" "$phys_if" "$phys_dns_csv" "$bypass_csv"
        /usr/bin/nohup "$WGK_DNSD" proxy --config "$state_dir/dnsd.json" </dev/null >/dev/null 2>&1 &
        local dpid=$!
        /bin/sleep 0.25
        if process_is_dnsd "$dpid"; then
            atomic_state_write "$state_dir" "dnsd-pid" "$dpid" || true
            target_dns_servers="$WGK_DNS_ALIAS"
        else
            /sbin/ifconfig lo0 -alias "$WGK_DNS_ALIAS" >/dev/null 2>&1 || true
            /bin/rm -f "$state_dir/dns-alias-set"
        fi
    fi

    # Graceful fallback if port 53 on 127.0.0.53 is occupied by another local DNS service
    if [ -z "$target_dns_servers" ]; then
        target_dns_servers="${dns_csv//,/ }"
    fi

    /usr/sbin/scutil >/dev/null 2>&1 <<EOF || true
d.init
get State:/Network/Service/$phys_svc/DNS
d.add ServerAddresses * $target_dns_servers
set State:/Network/Service/$phys_svc/DNS
EOF
    flush_macos_dns_cache
}
