#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
# AppImage entrypoint wrapper for Apple Music Wine Engine AIO.
# Wires Sidra to the bundled LGPL engine, bundled Wine runtime, compiled aio-setup helper,
# first-run setup wizard, audio/engine settings, recovery UI, and app-owned XDG paths.
set -eu

APP_ROOT="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
BUNDLE_DIR="$APP_ROOT/resources"

export AM_BUNDLE_DIR="$BUNDLE_DIR"
export AM_ENGINE_DIR="$BUNDLE_DIR/engine"
export AM_WINE_DIR="$BUNDLE_DIR/wine"
export AM_AGENT_DIR="$BUNDLE_DIR/agent"
export AM_SETUP_BIN="$BUNDLE_DIR/bin/aio-setup"
export AM_VERSIONS_FILE="$BUNDLE_DIR/versions.json"

# Pin bundled Wine binaries when present so inherited shell WINE/WINESERVER vars
# (e.g. WINE=wine) never break or bypass the bundled pure-WoW64 runtime.
if [ -x "$AM_WINE_DIR/bin/wine" ] && [ -x "$AM_WINE_DIR/bin/wineserver" ]; then
    export WINE="$AM_WINE_DIR/bin/wine"
    export WINESERVER="$AM_WINE_DIR/bin/wineserver"
fi

export AM_PREFIX="${AM_PREFIX:-${XDG_DATA_HOME:-$HOME/.local/share}/apple-music-wine-engine-aio/prefix}"
export AM_CONFIG_DIR="${AM_CONFIG_DIR:-${XDG_CONFIG_HOME:-$HOME/.config}/apple-music-wine-engine-aio}"
export AM_CACHE_DIR="${AM_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/apple-music-wine-engine-aio}"
export AM_LOG_DIR="${AM_LOG_DIR:-$AM_CACHE_DIR/logs}"
export AM_WEBUI_DESKTOP_ID="${AM_WEBUI_DESKTOP_ID:-apple-music-wine-engine-aio}"
PROFILE_DIR="${AM_WEBUI_PROFILE:-$AM_CONFIG_DIR/profile}"
SETUP_PROFILE_DIR="$AM_CACHE_DIR/setup-profile"

if [ "${1:-}" = "--bundle-info" ]; then
    printf 'app_root=%s\n' "$APP_ROOT"
    printf 'engine_dir=%s\n' "$AM_ENGINE_DIR"
    printf 'wine_dir=%s\n' "$AM_WINE_DIR"
    printf 'agent_dir=%s\n' "$AM_AGENT_DIR"
    printf 'setup_bin=%s\n' "$AM_SETUP_BIN"
    printf 'setup_ui=%s\n' "$BUNDLE_DIR/setup-ui"
    printf 'versions_file=%s\n' "$AM_VERSIONS_FILE"
    printf 'prefix_default=%s\n' "$AM_PREFIX"
    printf 'config_default=%s\n' "$AM_CONFIG_DIR"
    printf 'profile_default=%s\n' "$PROFILE_DIR"
    if [ -x "$AM_WINE_DIR/bin/wine" ]; then
        printf 'wine_version=%s\n' "$(env -u WINEPREFIX -u AM_PREFIX "$AM_WINE_DIR/bin/wine" --version 2>/dev/null || echo unknown)"
    fi
    if [ -x "$AM_SETUP_BIN" ]; then
        printf 'setup_version=%s\n' "$("$AM_SETUP_BIN" --version 2>/dev/null || echo unknown)"
    fi
    exit 0
fi

if [ "${1:-}" = "--status" ]; then
    shift
    exec "$AM_SETUP_BIN" status "$@"
fi

if [ "${1:-}" = "--audio-probe" ]; then
    shift
    exec "$AM_SETUP_BIN" audio-probe "$@"
fi

run_electron() {
    if [ -n "${AM_ELECTRON_WRAPPER:-}" ]; then
        # shellcheck disable=SC2086
        "$AM_ELECTRON_WRAPPER" "$APP_ROOT/apple-music-wine-engine-aio.bin" ${AM_ELECTRON_EXTRA_FLAGS:-} "$@"
    else
        # shellcheck disable=SC2086
        "$APP_ROOT/apple-music-wine-engine-aio.bin" ${AM_ELECTRON_EXTRA_FLAGS:-} "$@"
    fi
}

exec_electron() {
    if [ -n "${AM_ELECTRON_WRAPPER:-}" ]; then
        # shellcheck disable=SC2086
        exec "$AM_ELECTRON_WRAPPER" "$APP_ROOT/apple-music-wine-engine-aio.bin" ${AM_ELECTRON_EXTRA_FLAGS:-} "$@"
    else
        # shellcheck disable=SC2086
        exec "$APP_ROOT/apple-music-wine-engine-aio.bin" ${AM_ELECTRON_EXTRA_FLAGS:-} "$@"
    fi
}

run_wizard() {
    _mode="$1"
    shift
    [ -d "$BUNDLE_DIR/setup-ui" ] || {
        echo "error: bundled setup-ui missing at $BUNDLE_DIR/setup-ui" >&2
        exit 1
    }
    set +e
    AM_SETUP_MODE="$_mode" run_electron \
        --user-data-dir="$SETUP_PROFILE_DIR" "$@"
    _wrc=$?
    set -e
    # 0 = user chose Launch; 10 = cancelled; 11 = saved/closed without launching.
    if [ "$_wrc" -eq 10 ] || [ "$_wrc" -eq 11 ]; then
        exit 0
    elif [ "$_wrc" -ne 0 ]; then
        exit "$_wrc"
    fi
}

try_refresh_shims() {
    set +e
    _err="$("$AM_SETUP_BIN" refresh-shims --wait 10 2>&1)"
    _rc=$?
    set -e
    # rc 0 = refreshed/up-to-date; rc 2 = prefix busy (active/closing instance);
    # rc 3 = prefix not initialized/incomplete (handled by Setup wizard, not Recovery).
    if [ "$_rc" -eq 0 ] || [ "$_rc" -eq 2 ] || [ "$_rc" -eq 3 ]; then
        return 0
    fi
    "$AM_SETUP_BIN" record-startup --state failed --attempt 1 --max-attempts 1 \
        --exit-code "$_rc" --reason shims_refresh_failed \
        --detail "${_err:-Failed to refresh bundled LGPL compatibility shims.}" \
        >/dev/null 2>&1 || true
    run_wizard recover
}

if [ "${1:-}" = "--setup" ]; then
    shift
    run_wizard setup "$@"
elif [ "${1:-}" = "--signin" ]; then
    shift
    run_wizard signin "$@"
elif [ "${1:-}" = "--settings" ]; then
    shift
    run_wizard settings "$@"
elif [ "${1:-}" = "--recover" ]; then
    shift
    run_wizard recover "$@"
elif [ "${AM_SKIP_SETUP:-0}" != 1 ] && [ -x "$AM_SETUP_BIN" ]; then
    STATUS_OUT="$("$AM_SETUP_BIN" status 2>/dev/null || true)"
    READY="$(printf '%s\n' "$STATUS_OUT" | sed -n 's/^ready=//p' | head -n 1)"
    NEEDS_SETUP="$(printf '%s\n' "$STATUS_OUT" | sed -n 's/^needs_setup=//p' | head -n 1)"
    SHIMS_OK="$(printf '%s\n' "$STATUS_OUT" | sed -n 's/^shims_up_to_date=//p' | head -n 1)"
    APP_OK="$(printf '%s\n' "$STATUS_OUT" | sed -n 's/^app_installed=//p' | head -n 1)"
    VER_MISMATCH="$(printf '%s\n' "$STATUS_OUT" | sed -n 's/^version_mismatch=//p' | head -n 1)"
    MISMATCH_ACCEPTED="$(printf '%s\n' "$STATUS_OUT" | sed -n 's/^mismatch_accepted=//p' | head -n 1)"

    if [ "$READY" = "true" ]; then
        if [ "$VER_MISMATCH" = "true" ] && [ "$MISMATCH_ACCEPTED" != "true" ]; then
            run_wizard mismatch
        elif [ "$SHIMS_OK" = "false" ]; then
            try_refresh_shims
        fi
    else
        # Auto-refresh shims silently before launching sign-in wizard only when prefix setup is complete.
        if [ "$NEEDS_SETUP" = "false" ] && [ "$APP_OK" = "true" ] && [ "$SHIMS_OK" = "false" ]; then
            try_refresh_shims
        fi
        run_wizard auto
    fi
fi

unset AM_SETUP_MODE
exec_electron --user-data-dir="$PROFILE_DIR" "$@"
