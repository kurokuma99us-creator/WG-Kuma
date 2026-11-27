#!/bin/bash
# usage:
#   sleep-policy.sh <user> status
#   sleep-policy.sh <user> enable <app_pid>
#   sleep-policy.sh <user> disable [--sleep-if-closed] [--force]
#   sleep-policy.sh <user> _watchdog <app_pid>   (internal root watchdog)
#
# Safely manages macOS `pmset -a disablesleep` so a MacBook stays awake with its
# lid closed ONLY while connected to AC power and while WG-Kuma is running.
# Automatically restores normal sleep (`disablesleep 0`) when switched to battery,
# when toggled off, when WG-Kuma quits/crashes, or during engine uninstall/shutdown.
set -euo pipefail
umask 077
PATH=/usr/bin:/bin:/usr/sbin:/sbin
LC_ALL=C
export PATH LC_ALL

DIR0="$(cd "$(dirname "$0")" && pwd)"
WGK_ENGINE_DIR="$DIR0"
# shellcheck source=lib-common.sh
source "$DIR0/lib-common.sh"

RUSER="${1:?usage: sleep-policy.sh <user> <status|enable|disable> [args]}"; shift
ACTION="${1:?usage: sleep-policy.sh <user> <status|enable|disable> [args]}"; shift
validate_invoking_user "$RUSER"

SLEEP_STATE="$WGK_STATE_ROOT/.sleep-$RUSER"
SLEEP_LOCK="$WGK_STATE_ROOT/.sleep-lock-$RUSER"
PERSIST_DIR="/Library/Application Support/WG-Kuma/state"
PERSIST_MARKER="$PERSIST_DIR/sleep-managed-$RUSER"

WGK_LOCK_HELD=0
WGK_LOCK_PID_TMP=""

get_power_source() {
    local ps_line
    ps_line=$(/usr/bin/pmset -g ps 2>/dev/null | /usr/bin/head -n 1 || true)
    case "$ps_line" in
        *"'AC Power'"*) echo "ac" ;;
        *"'Battery Power'"*) echo "battery" ;;
        *) echo "unknown" ;;
    esac
}

get_sleep_disabled() {
    local val
    val=$(/usr/bin/pmset -g 2>/dev/null | /usr/bin/awk '$1 == "SleepDisabled" { print $2; exit }' || true)
    case "$val" in
        1) echo "1" ;;
        *) echo "0" ;;
    esac
}

is_lid_closed() {
    local state
    state=$(/usr/sbin/ioreg -r -k AppleClamshellState -d 1 2>/dev/null |
        /usr/bin/awk -F'=' '/"AppleClamshellState"/ { gsub(/[[:space:]]/, "", $2); print $2; exit }' || true)
    [ "$state" = "Yes" ]
}

user_owns_pid() {
    local expected_user="$1" pid="$2" expected_uid actual_uid
    valid_pid "$pid" || return 1
    kill -0 "$pid" 2>/dev/null || return 1
    expected_uid=$(/usr/bin/id -u "$expected_user" 2>/dev/null) || return 1
    actual_uid=$(/bin/ps -p "$pid" -o uid= 2>/dev/null | /usr/bin/tr -d '[:space:]') || return 1
    [ -n "$actual_uid" ] && [ "$actual_uid" = "$expected_uid" ]
}

process_is_sleep_watchdog() {
    local pid="$1"
    root_process_matches_prefix "$pid" "/bin/bash $DIR0/sleep-policy.sh $RUSER _watchdog "
}

stop_sleep_watchdog() {
    if safe_root_dir "$SLEEP_STATE" && safe_state_file "$SLEEP_STATE/watchdog-pid"; then
        local wpid
        wpid=$(/bin/cat "$SLEEP_STATE/watchdog-pid" 2>/dev/null || true)
        if process_is_sleep_watchdog "$wpid"; then
            # USR1 instructs the watchdog to exit silently without touching pmset or locks.
            kill -USR1 "$wpid" 2>/dev/null || true
            local i=0
            while process_is_sleep_watchdog "$wpid" && [ "$i" -lt 20 ]; do
                /bin/sleep 0.05
                i=$((i + 1))
            done
            if process_is_sleep_watchdog "$wpid"; then
                kill -KILL "$wpid" 2>/dev/null || true
            fi
        fi
        /bin/rm -f "$SLEEP_STATE/watchdog-pid" "$SLEEP_STATE/app-pid"
    fi
}

acquire_sleep_lock() {
    local tries=0 rc=0
    while true; do
        if acquire_op_lock "$SLEEP_LOCK" 2>/dev/null; then
            return 0
        fi
        rc=$?
        if [ "$rc" -ne 9 ] || [ "$tries" -ge 20 ]; then
            # Run once more without suppressing stderr so the real error is visible.
            acquire_op_lock "$SLEEP_LOCK"
            return $?
        fi
        /bin/sleep 0.1
        tries=$((tries + 1))
    done
}

is_managed() {
    safe_root_dir "$PERSIST_DIR" && safe_state_file "$PERSIST_MARKER"
}

write_managed_marker() {
    local install_root="/Library/Application Support/WG-Kuma"
    [ -d "$install_root" ] && [ ! -L "$install_root" ] || return 1
    [ "$(/usr/bin/stat -f '%u' "$install_root" 2>/dev/null)" = "0" ] || return 1
    ensure_root_dir "$PERSIST_DIR" || return 1
    atomic_state_write "$PERSIST_DIR" "sleep-managed-$RUSER" "1"
}

clear_managed_marker() {
    if safe_root_dir "$PERSIST_DIR" && [ -e "$PERSIST_MARKER" ] && [ ! -L "$PERSIST_MARKER" ]; then
        /bin/rm -f "$PERSIST_MARKER"
    fi
}

cleanup_runtime_dir() {
    if safe_root_dir "$SLEEP_STATE"; then
        /bin/rm -f "$SLEEP_STATE/watchdog-pid" "$SLEEP_STATE/app-pid" 2>/dev/null || true
        /bin/rmdir "$SLEEP_STATE" 2>/dev/null || true
    fi
}

maybe_sleep_if_unplugged_closed() {
    # After restoring disablesleep=0 on AC disconnect, macOS may not always sleep
    # immediately if the lid was already shut. Wait briefly and verify wall clock
    # did not jump (which would mean the Mac already slept and later woke up),
    # then sleep only if still on battery AND lid is still physically closed.
    local t0 t1
    t0=$(/bin/date +%s)
    /bin/sleep 1
    t1=$(/bin/date +%s)
    if [ $((t1 - t0)) -le 3 ] && [ "$(get_power_source)" = "battery" ] && is_lid_closed; then
        /usr/bin/pmset sleepnow >/dev/null 2>&1 || true
    fi
}

emit_status() {
    local prefix="$1" sd mg ps lid wd
    sd=$(get_sleep_disabled)
    mg=0
    if is_managed; then mg=1; fi
    ps=$(get_power_source)
    lid=0
    if is_lid_closed; then lid=1; fi
    wd=0
    if safe_root_dir "$SLEEP_STATE" && safe_state_file "$SLEEP_STATE/watchdog-pid"; then
        local wpid
        wpid=$(/bin/cat "$SLEEP_STATE/watchdog-pid" 2>/dev/null || true)
        if process_is_sleep_watchdog "$wpid"; then wd=1; fi
    fi
    echo "$prefix sleep_disabled=$sd managed=$mg power=$ps lid_closed=$lid watchdog=$wd"
}

case "$ACTION" in
    status)
        emit_status "SLEEP"
        exit 0
        ;;

    enable)
        APP_PID="${1:-}"
        user_owns_pid "$RUSER" "$APP_PID" || {
            echo "BADPID: target app process ($APP_PID) is not running or not owned by $RUSER" >&2
            exit 1
        }

        trap 'set +e; release_op_lock "$SLEEP_LOCK"' EXIT
        acquire_sleep_lock || exit $?

        CUR_POWER=$(get_power_source)
        if [ "$CUR_POWER" != "ac" ]; then
            stop_sleep_watchdog
            if is_managed; then
                /usr/bin/pmset -a disablesleep 0 >/dev/null 2>&1 || true
                clear_managed_marker
            fi
            cleanup_runtime_dir
            emit_status "SKIPPED_NON_AC"
            exit 0
        fi

        ensure_root_dir "$WGK_STATE_ROOT"
        ensure_root_dir "$SLEEP_STATE"
        stop_sleep_watchdog

        /usr/bin/pmset -a disablesleep 1
        write_managed_marker
        atomic_state_write "$SLEEP_STATE" "app-pid" "$APP_PID"

        /usr/bin/nohup /bin/bash "$DIR0/sleep-policy.sh" "$RUSER" _watchdog "$APP_PID" </dev/null >/dev/null 2>&1 &
        WD_PID=$!
        atomic_state_write "$SLEEP_STATE" "watchdog-pid" "$WD_PID"

        emit_status "ENABLED"
        exit 0
        ;;

    disable)
        SLEEP_IF_CLOSED=0
        FORCE_RESET=0
        while [ $# -gt 0 ]; do
            case "$1" in
                --sleep-if-closed) SLEEP_IF_CLOSED=1; shift ;;
                --force) FORCE_RESET=1; shift ;;
                *) echo "unknown option: $1" >&2; exit 1 ;;
            esac
        done

        trap 'set +e; release_op_lock "$SLEEP_LOCK"' EXIT
        acquire_sleep_lock || exit $?

        stop_sleep_watchdog

        WAS_MANAGED=0
        if is_managed; then WAS_MANAGED=1; fi
        if [ "$WAS_MANAGED" -eq 1 ] || [ "$FORCE_RESET" -eq 1 ]; then
            /usr/bin/pmset -a disablesleep 0
            clear_managed_marker
        fi
        cleanup_runtime_dir

        release_op_lock "$SLEEP_LOCK"
        trap - EXIT

        if [ "$SLEEP_IF_CLOSED" -eq 1 ] && [ "$WAS_MANAGED" -eq 1 ]; then
            maybe_sleep_if_unplugged_closed
        fi

        emit_status "DISABLED"
        exit 0
        ;;

    _watchdog)
        APP_PID="${1:-}"
        valid_pid "$APP_PID" || exit 1

        SLEEP_CHILD=""

        stop_sleep_child() {
            if [ -n "$SLEEP_CHILD" ]; then
                kill "$SLEEP_CHILD" 2>/dev/null || true
                SLEEP_CHILD=""
            fi
        }

        revert_from_watchdog() {
            local trigger="$1"
            set +e
            if ! acquire_sleep_lock 2>/dev/null; then
                return 1
            fi
            if ! is_managed; then
                release_op_lock "$SLEEP_LOCK"
                return 0
            fi
            # Re-verify inside lock so we never fight a fresh enable.
            if [ "$trigger" = "app-exited" ] && user_owns_pid "$RUSER" "$APP_PID"; then
                release_op_lock "$SLEEP_LOCK"
                return 2
            fi
            if [ "$trigger" = "non-ac" ] && [ "$(get_power_source)" = "ac" ]; then
                release_op_lock "$SLEEP_LOCK"
                return 2
            fi
            /usr/bin/pmset -a disablesleep 0 >/dev/null 2>&1 || true
            clear_managed_marker
            cleanup_runtime_dir
            release_op_lock "$SLEEP_LOCK"
            if [ "$trigger" = "non-ac" ]; then
                maybe_sleep_if_unplugged_closed
            fi
            return 0
        }

        trap 'stop_sleep_child; exit 0' USR1
        trap 'stop_sleep_child; revert_from_watchdog "shutdown"; exit 0' TERM HUP INT

        while true; do
            /bin/sleep 4 &
            SLEEP_CHILD=$!
            wait "$SLEEP_CHILD" 2>/dev/null || true
            SLEEP_CHILD=""

            if ! is_managed; then
                exit 0
            fi

            # Stop if another watchdog replaced us.
            if safe_root_dir "$SLEEP_STATE" && safe_state_file "$SLEEP_STATE/watchdog-pid"; then
                CUR_WD=$(/bin/cat "$SLEEP_STATE/watchdog-pid" 2>/dev/null || true)
                if [ "$CUR_WD" != "$$" ]; then
                    exit 0
                fi
            fi

            if ! user_owns_pid "$RUSER" "$APP_PID"; then
                if revert_from_watchdog "app-exited"; then
                    exit 0
                fi
                continue
            fi

            if [ "$(get_power_source)" != "ac" ]; then
                if revert_from_watchdog "non-ac"; then
                    exit 0
                fi
                continue
            fi
        done
        ;;

    *)
        echo "unknown action: $ACTION" >&2
        exit 1
        ;;
esac
