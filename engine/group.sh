#!/bin/bash
# usage: group.sh <user> <wgk_xxxxxxxxxxxx>
# Ensures a dedicated macOS Unix group exists in GID range 7900-8699 for one app.
set -euo pipefail
umask 077
PATH=/usr/bin:/bin:/usr/sbin:/sbin
LC_ALL=C
export PATH LC_ALL

DIR0="$(cd "$(dirname "$0")" && pwd)"
WGK_ENGINE_DIR="$DIR0"
# shellcheck source=lib-common.sh
source "$DIR0/lib-common.sh"

RUSER="${1:?usage: group.sh <user> <wgk_group>}"
GROUP="${2:?usage: group.sh <user> <wgk_group>}"
validate_invoking_user "$RUSER"
valid_wgk_group "$GROUP" || { echo "invalid WG-Kuma group: $GROUP" >&2; exit 1; }

ensure_root_dir "$WGK_STATE_ROOT" || { echo "unsafe WG-Kuma runtime directory" >&2; exit 1; }
GROUP_LOCK="$WGK_STATE_ROOT/.group-lock"

LOCK_HELD=0
release_group_lock() {
    if [ "$LOCK_HELD" -eq 1 ] && safe_state_file "$GROUP_LOCK" &&
       [ "$(/bin/cat "$GROUP_LOCK" 2>/dev/null)" = "$$" ]; then
        /bin/rm -f "$GROUP_LOCK"
    fi
}
trap release_group_lock EXIT

tries=0
while ! /usr/bin/shlock -p $$ -f "$GROUP_LOCK" 2>/dev/null; do
    tries=$((tries + 1))
    [ "$tries" -lt 50 ] || { echo "BUSY: another WG-Kuma app group is being created" >&2; exit 9; }
    /bin/sleep 0.1
done
LOCK_HELD=1
/bin/chmod 600 "$GROUP_LOCK"
/usr/sbin/chown root:wheel "$GROUP_LOCK"

gid_is_unique() {
    /usr/bin/dscl . -list /Groups PrimaryGroupID 2>/dev/null |
        /usr/bin/awk -v wanted_gid="$1" -v wanted_group="$2" '
            $2 == wanted_gid { count++; if ($1 != wanted_group) bad=1 }
            END { exit !(count == 1 && !bad) }
        '
}

if GID=$(/usr/bin/dscl . -read "/Groups/$GROUP" PrimaryGroupID 2>/dev/null | /usr/bin/awk '{print $2}') && [ -n "${GID:-}" ]; then
    case "$GID" in ""|*[!0-9]*) echo "invalid existing group id" >&2; exit 1 ;; esac
    [ "$GID" -ge 7900 ] && [ "$GID" -lt 8700 ] || { echo "existing gid outside WG-Kuma range" >&2; exit 1; }
    gid_is_unique "$GID" "$GROUP" || { echo "WG-Kuma gid collides with another group" >&2; exit 1; }
    echo "GID $GID"
    exit 0
fi

USED=$(/usr/bin/dscl . -list /Groups PrimaryGroupID | /usr/bin/awk '$2>=7900 && $2<8700 {print $2}' | /usr/bin/sort -n | /usr/bin/tail -1)
GID=$(( ${USED:-7899} + 1 ))
[ "$GID" -lt 8700 ] || { echo "WG-Kuma group range is full" >&2; exit 1; }

/usr/sbin/dseditgroup -o create -i "$GID" -r "WG-Kuma app split group" "$GROUP" >/dev/null
CREATED_GID=$(/usr/bin/dscl . -read "/Groups/$GROUP" PrimaryGroupID 2>/dev/null | /usr/bin/awk '{print $2}') || {
    echo "could not verify created WG-Kuma group" >&2
    exit 1
}
[ "$CREATED_GID" = "$GID" ] && gid_is_unique "$GID" "$GROUP" || {
    echo "created WG-Kuma group id was not unique" >&2
    exit 1
}
echo "GID $GID"
