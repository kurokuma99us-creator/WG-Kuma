#!/bin/bash
# usage: run.sh <user> <wgk_group> </Applications/App.app or /path/to/binary> [args...]
# Launches an application or binary tagged with its dedicated WG-Kuma Unix group.
set -euo pipefail
PATH=/usr/bin:/bin:/usr/sbin:/sbin
LC_ALL=C
export PATH LC_ALL

DIR0="$(cd "$(dirname "$0")" && pwd)"
WGK_ENGINE_DIR="$DIR0"
# shellcheck source=lib-common.sh
source "$DIR0/lib-common.sh"

RUSER="${1:?usage: run.sh <user> <group> <app> [args...]}"; shift
GROUP="${1:?usage: run.sh <user> <group> <app> [args...]}"; shift
TARGET="${1:?usage: run.sh <user> <group> <app> [args...]}"; shift || true

validate_invoking_user "$RUSER"
valid_wgk_group "$GROUP" || { echo "invalid WG-Kuma group: $GROUP" >&2; exit 1; }

if /usr/bin/sudo -u "$RUSER" /bin/test -d "$TARGET" 2>/dev/null && [[ "$TARGET" == *.app ]]; then
    EXE=$(/usr/bin/sudo -u "$RUSER" /usr/bin/defaults read "$TARGET/Contents/Info" CFBundleExecutable 2>/dev/null) || {
        echo "cannot read app bundle executable safely" >&2
        exit 1
    }
    case "$EXE" in
        ""|.|..|*/*|*\\*|*$'\n'*|*$'\r'*)
            echo "invalid CFBundleExecutable" >&2
            exit 1
            ;;
    esac
    BIN="$TARGET/Contents/MacOS/$EXE"
    GUI=1
else
    BIN="$TARGET"
    GUI=0
fi

/usr/bin/sudo -u "$RUSER" /bin/test -x "$BIN" 2>/dev/null || {
    echo "target is not executable by $RUSER: $BIN" >&2
    exit 1
}
[ -x "$DIR0/wgk-run" ] || { echo "wgk-run missing from engine" >&2; exit 1; }

if [ "$GUI" -eq 1 ]; then
    /usr/bin/nohup "$DIR0/wgk-run" "$RUSER" "$GROUP" "$BIN" "$@" </dev/null >/dev/null 2>&1 &
    echo "LAUNCHED pid=$! bin=$BIN"
else
    exec "$DIR0/wgk-run" "$RUSER" "$GROUP" "$BIN" "$@"
fi
