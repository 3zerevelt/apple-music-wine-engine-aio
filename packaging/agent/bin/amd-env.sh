# SPDX-License-Identifier: LGPL-2.1-or-later
# Bundled AppImage runtime environment for Apple Music Wine Engine AIO.
# Sourced by packaging/agent/bin/amd (not executed directly).
# Derived from upstream/wine-engine/bin/amd-env.sh for prebuilt engine + bundled Wine
# (zero build tools or system Wine required on the user's machine).

AM_NAME="apple-music-wine-engine-aio"
AM_PREFIX="${AM_PREFIX:-${XDG_DATA_HOME:-$HOME/.local/share}/$AM_NAME/prefix}"
AM_LOG_DIR="${AM_LOG_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/$AM_NAME/logs}"
AM_CACHE_DIR="${AM_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/$AM_NAME}"

case "$AM_PREFIX" in /*) ;; *) AM_PREFIX="$PWD/$AM_PREFIX" ;; esac
case "$AM_LOG_DIR" in /*) ;; *) AM_LOG_DIR="$PWD/$AM_LOG_DIR" ;; esac
case "$AM_CACHE_DIR" in /*) ;; *) AM_CACHE_DIR="$PWD/$AM_CACHE_DIR" ;; esac

BUNDLE_ROOT="${AM_BUNDLE_DIR:-$(cd "$ROOT/.." && pwd)}"
ENGINE_DIR="${AM_ENGINE_DIR:-$BUNDLE_ROOT/engine}"
WINE_DIR="${AM_WINE_DIR:-$BUNDLE_ROOT/wine}"

if [ -d "$WINE_DIR/bin" ]; then
    PATH="$WINE_DIR/bin:$PATH"
    export PATH
    WINE="${WINE:-$WINE_DIR/bin/wine}"
    WINESERVER="${WINESERVER:-$WINE_DIR/bin/wineserver}"
else
    WINE="${WINE:-wine}"
    WINESERVER="${WINESERVER:-wineserver}"
fi
export WINE WINESERVER

export WINEPREFIX="$AM_PREFIX"
unset WINEARCH

APPDIR="$WINEPREFIX/drive_c/Program Files/AppleMusic"
LOGS="$AM_LOG_DIR"

am_logs() { mkdir -p "$LOGS"; }

am_install() {
    [ -f "$ENGINE_DIR/bin/$1" ] || {
        echo "error: missing bundled engine binary: $ENGINE_DIR/bin/$1" >&2
        exit 1
    }
    cmp -s "$ENGINE_DIR/bin/$1" "$APPDIR/$1" || cp -f "$ENGINE_DIR/bin/$1" "$APPDIR/$1"
}

am_pids() {
    _dir="$(readlink -f "$APPDIR" 2>/dev/null)" || _dir="$APPDIR"
    [ -n "$_dir" ] || _dir="$APPDIR"
    _pat="$(printf '%s' "$1" | sed 's/\./\\./g; s/^\(.\)/[\1]/')"
    for _pid in $(pgrep -u "$(id -u)" -f "$_pat" 2>/dev/null); do
        _rc=0
        grep -qsF "$_dir/$1" "/proc/$_pid/maps" || _rc=$?
        case $_rc in
            0) echo "$_pid" ;;
            2) if [ -e "/proc/$_pid" ]; then echo "$_pid"; fi ;;
        esac
    done
    true
}

am_running() { [ -n "$(am_pids "$1")" ]; }

am_busy() { am_running amd.exe || am_running AMPLibraryAgent.exe; }

am_lock() {
    [ "${AM_LOCK_HELD-}" = 1 ] && return 0
    command -v flock >/dev/null 2>&1 || {
        echo "error: flock (util-linux) is missing" >&2
        exit 1
    }
    mkdir -p "$AM_PREFIX"
    exec 9>"$AM_PREFIX/amd.lock"
    flock -n 9 && return 0
    [ "${1:-0}" -gt 0 ] || return 1
    echo "waiting for another script in $AM_PREFIX (up to $1 s)" >&2
    flock -w "$1" 9
}

am_token() { cat "$WINEPREFIX"/drive_c/users/*/AppData/Local/AppleMusicWrapper/token 2>/dev/null; }

am_unstick() {
    [ -z "${AM_KEEP_WINESERVER-}" ] || return 1
    _pid="$(am_pids amd.exe | sed -n '1p')"
    [ -n "$_pid" ] || return 1
    _port="$(tr '\0' ' ' <"/proc/$_pid/cmdline" 2>/dev/null | sed -n 's/.*amd\.exe serve \([0-9][0-9]*\).*/\1/p')"
    _rc=0
    curl -s -o /dev/null -m 15 -H "Authorization: Bearer $(am_token)" \
        "http://127.0.0.1:${_port:-${AM_PORT:-7654}}/status" || _rc=$?
    [ "$_rc" = 28 ] || return 1
    echo "amd.exe (pid $_pid) does not answer: ending the Wine session in $AM_PREFIX" >&2
    "$WINESERVER" -k 2>/dev/null 9>&-
    flock -w 15 9
}

am_need_app() {
    [ -f "$APPDIR/AMPLibraryAgent.exe" ] && return 0
    echo "error: Apple Music prefix is not initialized ($APPDIR missing; complete first-run setup or set AM_PREFIX)" >&2
    exit 1
}

am_clean_session() {
    [ -n "${AM_KEEP_WINESERVER-}" ] && return 0
    for _ in 1 2 3 4 5 6; do
        am_running amd.exe || break
        sleep 0.5
    done
    if "$WINESERVER" -k 2>/dev/null 9>&-; then
        for _ in $(seq 20); do
            "$WINESERVER" -k 2>/dev/null 9>&- || break
            sleep 0.2
        done
    fi
}

am_rotate_log() {
    am_logs
    _i=$((${2:-5} - 1))
    while [ "$_i" -gt 1 ]; do
        [ -f "$LOGS/$1.$((_i - 1)).log" ] && mv -f "$LOGS/$1.$((_i - 1)).log" "$LOGS/$1.$_i.log"
        _i=$((_i - 1))
    done
    [ -f "$LOGS/$1.log" ] && mv -f "$LOGS/$1.log" "$LOGS/$1.1.log"
    true
}
