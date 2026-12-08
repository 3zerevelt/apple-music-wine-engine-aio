#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Build and optionally smoke-test the prototype Apple Music Wine Engine AIO Flatpak bundle.
# Takes an already-built AppImage, stages its open-source squashfs-root into a
# temporary flatpak-builder workspace, builds an OSTree repo + single-file .flatpak
# bundle, and (with --smoke-test) runs empirical bwrap sandbox probes covering:
#   1. Runtime tool/library inventory inside org.freedesktop.Platform//25.08
#   2. Bundled WoW64 Wine 11.23 wineboot + wineserver + flock + libampulse.so LD_PRELOAD
#   3. Real userspace PipeWire dynamic-rate probing (with & without xdg-run/pipewire-0)
#   4. CastLabs Electron v45 setup-ui under Xvfb via zypak-wrapper (Test 4A)
#   5. CastLabs Electron v45 setup-ui under Xvfb via --no-sandbox fallback (Test 4B)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
FLATPAK_SRC_DIR="$REPO_ROOT/packaging/flatpak"
APP_ID="io.github._3zerevelt.AppleMusicWineEngineAIO"

APPIMAGE=""
OUT_DIR="$REPO_ROOT/dist/flatpak"
APP_VERSION="0.1.0-dev"
DO_BUNDLE=1
DO_SMOKE=0
REPORT_MD=""

usage() {
    cat <<'EOF'
Usage: scripts/build-flatpak.sh [options]

Options:
  --appimage PATH     Path to AppleMusicWineEngineAIO-*.AppImage (default: first in dist/appimage/)
  --out-dir DIR       Output directory (default: dist/flatpak)
  --version VER       Version label for bundle filename (default: 0.1.0-dev)
  --no-bundle         Skip flatpak build-bundle single-file export
  --smoke-test        Install --user and run empirical bwrap sandbox probes
  --report-md PATH    Write Markdown probe summary (with --smoke-test)
  -h, --help          Show this help
EOF
}

die() { printf 'error: %s\n' "$*" >&2; exit 1; }
say() { printf '==> %s\n' "$*" >&2; }

while [ $# -gt 0 ]; do
    case "$1" in
        --appimage)
            [ $# -ge 2 ] && [ -n "$2" ] || die "--appimage requires a non-empty path"
            APPIMAGE="$2"
            shift 2
            ;;
        --out-dir)
            [ $# -ge 2 ] && [ -n "$2" ] || die "--out-dir requires a non-empty path"
            OUT_DIR="$2"
            shift 2
            ;;
        --version)
            [ $# -ge 2 ] && [ -n "$2" ] || die "--version requires a non-empty value"
            APP_VERSION="$2"
            shift 2
            ;;
        --no-bundle)
            DO_BUNDLE=0
            shift
            ;;
        --smoke-test)
            DO_SMOKE=1
            shift
            ;;
        --report-md)
            [ $# -ge 2 ] && [ -n "$2" ] || die "--report-md requires a non-empty path"
            REPORT_MD="$2"
            shift 2
            ;;
        -h | --help)
            usage
            exit 0
            ;;
        *)
            die "unknown option: $1 (try --help)"
            ;;
    esac
done

if [ -z "$APPIMAGE" ]; then
    APPIMAGE="$(find "$REPO_ROOT/dist/appimage" -maxdepth 1 -type f -name '*.AppImage' 2>/dev/null | head -n 1 || true)"
fi
[ -n "$APPIMAGE" ] && [ -f "$APPIMAGE" ] || die "AppImage not found (pass --appimage PATH)"
APPIMAGE="$(readlink -f "$APPIMAGE")"
chmod +x "$APPIMAGE"

for tool in flatpak flatpak-builder sha256sum; do
    command -v "$tool" >/dev/null 2>&1 || die "missing required tool: $tool"
done

mkdir -p "$OUT_DIR"
OUT_DIR="$(readlink -f "$OUT_DIR")"

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/aio-flatpak-build.XXXXXX")"
SMOKE_REMOTE_ADDED=0
SMOKE_APP_INSTALLED=0
cleanup() {
    if [ "$SMOKE_APP_INSTALLED" -eq 1 ]; then
        flatpak uninstall --user -y "$APP_ID" >/dev/null 2>&1 || true
        SMOKE_APP_INSTALLED=0
    fi
    if [ "$SMOKE_REMOTE_ADDED" -eq 1 ]; then
        flatpak remote-delete --user --force aio-spike-local >/dev/null 2>&1 || true
        SMOKE_REMOTE_ADDED=0
    fi
    rm -rf "$WORK_DIR"
}
trap cleanup EXIT

say "extracting AppImage into temporary staging directory"
mkdir -p "$WORK_DIR/ctx/stage" "$WORK_DIR/build-dir" "$WORK_DIR/repo"
(
    cd "$WORK_DIR/ctx/stage"
    "$APPIMAGE" --appimage-extract >/dev/null
)

cp -a "$FLATPAK_SRC_DIR/$APP_ID.yml" "$WORK_DIR/ctx/"
cp -a "$FLATPAK_SRC_DIR/flatpak-launcher.sh" "$WORK_DIR/ctx/"
cp -a "$FLATPAK_SRC_DIR/$APP_ID.metainfo.xml" "$WORK_DIR/ctx/"

if command -v appstreamcli >/dev/null 2>&1; then
    say "validating AppStream metainfo"
    appstreamcli validate --no-net "$WORK_DIR/ctx/$APP_ID.metainfo.xml"
fi

say "building Flatpak via flatpak-builder"
(
    cd "$WORK_DIR/ctx"
    flatpak-builder \
        --user \
        --force-clean \
        --disable-rofiles-fuse \
        --state-dir="$WORK_DIR/fb-state" \
        --repo="$WORK_DIR/repo" \
        "$WORK_DIR/build-dir" \
        "$APP_ID.yml"
)

BUNDLE_PATH=""
if [ "$DO_BUNDLE" -eq 1 ]; then
    BUNDLE_PATH="$OUT_DIR/AppleMusicWineEngineAIO-${APP_VERSION}-linux-x86_64.flatpak"
    say "exporting single-file Flatpak bundle: $BUNDLE_PATH"
    flatpak build-bundle \
        "$WORK_DIR/repo" \
        "$BUNDLE_PATH" \
        "$APP_ID" \
        master
    (
        cd "$OUT_DIR"
        sha256sum "$(basename "$BUNDLE_PATH")" >SHA256SUMS
    )
    BUNDLE_SIZE="$(du -h "$BUNDLE_PATH" | awk '{print $1}')"
    say "bundle ready ($BUNDLE_SIZE): $BUNDLE_PATH"
fi

if [ "$DO_SMOKE" -eq 0 ]; then
    exit 0
fi

# Resolve actual runtime/Wine/Electron versions for the probe summary.
FLATPAK_RUNTIME_VER="$(sed -n "s/^runtime-version:[[:space:]]*['\"]\?\([^'\"]*\)['\"]\?$/\1/p" "$FLATPAK_SRC_DIR/$APP_ID.yml" | head -n 1)"
FLATPAK_RUNTIME_VER="${FLATPAK_RUNTIME_VER:-unknown}"
BUNDLED_VERSIONS_JSON="$WORK_DIR/ctx/stage/squashfs-root/resources/versions.json"
[ -f "$BUNDLED_VERSIONS_JSON" ] || BUNDLED_VERSIONS_JSON="$REPO_ROOT/versions.json"
BUNDLED_WINE_VER="unknown"
BUNDLED_ELECTRON_VER="unknown"
if [ -f "$BUNDLED_VERSIONS_JSON" ] && command -v python3 >/dev/null 2>&1; then
    BUNDLED_WINE_VER="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["runtime_wine"]["version"])' "$BUNDLED_VERSIONS_JSON" 2>/dev/null || echo unknown)"
    BUNDLED_ELECTRON_VER="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["frontend"]["electron_version"])' "$BUNDLED_VERSIONS_JSON" 2>/dev/null || echo unknown)"
fi

if flatpak info --user "$APP_ID" >/dev/null 2>&1; then
    die "$APP_ID is already installed in --user; uninstall it first so --smoke-test does not clobber your installation"
fi

say "installing prototype Flatpak into --user remote for empirical bwrap smoke probes"
# Delete any stale aio-spike-local remote from a prior interrupted run before adding the new repo URL.
flatpak remote-delete --user --force aio-spike-local >/dev/null 2>&1 || true
flatpak remote-add --user --no-gpg-verify aio-spike-local "file://$WORK_DIR/repo"
SMOKE_REMOTE_ADDED=1
flatpak install --user -y aio-spike-local "$APP_ID"
SMOKE_APP_INSTALLED=1

SMOKE_LOG_DIR="$WORK_DIR/smoke-logs"
mkdir -p "$SMOKE_LOG_DIR"

run_probe() {
    local name="$1"
    shift
    local out_file="$SMOKE_LOG_DIR/${name}.log"
    set +e
    "$@" </dev/null >"$out_file" 2>&1
    local rc=$?
    set -e
    printf -- '--- [%s] rc=%d ---\n' "$name" "$rc" >&2
    sed -n '1,80p' "$out_file" >&2
    return "$rc"
}

# Probe 1: Runtime inventory & ELF ldd inside bwrap
P1_STATUS="FAIL"
if run_probe "inventory" timeout 60s flatpak run --command=sh "$APP_ID" -c '
    set -eu
    echo "flatpak_info=$(test -f /.flatpak-info && echo yes || echo no)"
    for cmd in pw-metadata pactl curl flock pgrep zypak-wrapper dbus-send; do
        p="$(command -v "$cmd" 2>/dev/null || true)"
        echo "cmd_${cmd}=${p:-MISSING}"
    done
    ldconfig -p 2>/dev/null | grep -E "libpulse\.so\.0|libpipewire-0\.3\.so\.0" || true
    APP="/app/lib/apple-music-wine-engine-aio"
    "$APP/apple-music-wine-engine-aio" --bundle-info
    command -v ldd >/dev/null 2>&1 || { echo "MISSING_CMD_ldd"; exit 1; }
    for bin in \
        "$APP/resources/wine/bin/wine" \
        "$APP/resources/wine/bin/wineserver" \
        "$APP/resources/engine/lib/libampulse.so"; do
        echo "ldd $(basename "$bin"):"
        ldd_out="$(ldd "$bin" 2>&1)"
        printf "%s\n" "$ldd_out"
        if printf "%s\n" "$ldd_out" | grep -q "not found"; then
            echo "MISSING_LIB_IN_$(basename "$bin")"
            exit 1
        fi
    done
    echo "ldd_all_ok=1"
'; then
    P1_STATUS="PASS"
fi

# Probe 2: Bundled WoW64 Wine 11.23 wineboot + wineserver + flock + libampulse.so LD_PRELOAD inside bwrap
P2_STATUS="FAIL"
if run_probe "wine_and_preload" timeout 90s flatpak run --command=sh "$APP_ID" -c '
    set -eu
    APP="/app/lib/apple-music-wine-engine-aio"
    WINE="$APP/resources/wine/bin/wine"
    WINESERVER="$APP/resources/wine/bin/wineserver"
    AMPULSE="$APP/resources/engine/lib/libampulse.so"
    PFX="$(mktemp -d "${XDG_CACHE_HOME:-/tmp}/wine-probe.XXXXXX")"
    trap "WINEPREFIX=\"$PFX\" \"$WINESERVER\" -k 2>/dev/null || true; rm -rf \"$PFX\"" EXIT
    export WINEPREFIX="$PFX"
    export WINEDEBUG=-all
    export WINEDLLOVERRIDES="mscoree,mshtml="
    export DISPLAY=""
    export WAYLAND_DISPLAY=""
    # Verify flock on prefix lock (amd.lock pattern)
    ( exec 9>"$PFX/amd.lock"; flock -n 9; echo "flock_ok=1" )
    # Verify wineboot --init inside bwrap
    "$WINE" wineboot --init
    test -d "$PFX/drive_c/windows/system32"
    echo "wineboot_ok=1"
    # Verify LD_PRELOAD libampulse.so loads cleanly with zero ld.so errors
    PRELOAD_OUT="$(LD_PRELOAD="$AMPULSE" "$WINE" --version 2>&1)"
    echo "preload_wine_version=$PRELOAD_OUT"
    if printf "%s\n" "$PRELOAD_OUT" | grep -qiE "ERROR: ld\.so|cannot be preloaded|undefined symbol"; then
        echo "PRELOAD_ERROR"
        exit 1
    fi
    "$WINESERVER" -k || true
    echo "wineserver_clean=1"
'; then
    P2_STATUS="PASS"
fi

# Probe 3: Real userspace PipeWire dynamic-rate probing inside bwrap (with & without xdg-run/pipewire-0)
P3A_STATUS="SKIP"
P3B_STATUS="SKIP"
if command -v pipewire >/dev/null 2>&1 && command -v pipewire-pulse >/dev/null 2>&1 && command -v dbus-run-session >/dev/null 2>&1; then
    PW_HOST_DIR="$WORK_DIR/pw-host"
    mkdir -p "$PW_HOST_DIR/run/pulse" "$PW_HOST_DIR/cfg/pipewire/pipewire.conf.d"
    chmod 700 "$PW_HOST_DIR/run"
    cat >"$PW_HOST_DIR/cfg/pipewire/pipewire.conf.d/99-dynamic.conf" <<'EOF'
context.properties = {
    default.clock.rate          = 48000
    default.clock.allowed-rates = [ 44100 48000 88200 96000 176400 192000 ]
}
EOF
    # Export XDG_RUNTIME_DIR / XDG_CONFIG_HOME BEFORE dbus-run-session so dbus-daemon,
    # pipewire, pipewire-pulse, and flatpak run share the exact same runtime directory.
    set +e
    env -u DBUS_SESSION_BUS_ADDRESS \
        XDG_RUNTIME_DIR="$PW_HOST_DIR/run" \
        XDG_CONFIG_HOME="$PW_HOST_DIR/cfg" \
        DISABLE_RTKIT=1 \
        PIPEWIRE_RUNTIME_DIR="$PW_HOST_DIR/run" \
        PULSE_RUNTIME_PATH="$PW_HOST_DIR/run/pulse" \
        dbus-run-session -- bash -euo pipefail -c '
        APP_ID="$1"
        SMOKE_LOG_DIR="$2"

        pipewire </dev/null >"$SMOKE_LOG_DIR/host-pipewire.log" 2>&1 &
        PW_PID=$!
        sleep 1
        pipewire-pulse </dev/null >"$SMOKE_LOG_DIR/host-pipewire-pulse.log" 2>&1 &
        PWP_PID=$!
        trap "kill \"$PWP_PID\" \"$PW_PID\" 2>/dev/null || true" EXIT

        ready=0
        for _ in $(seq 30); do
            if [ -S "$XDG_RUNTIME_DIR/pipewire-0" ] && [ -S "$XDG_RUNTIME_DIR/pulse/native" ]; then
                ready=1
                break
            fi
            sleep 0.2
        done
        [ "$ready" -eq 1 ] || { echo "host pipewire sockets did not appear" >&2; exit 1; }

        pw-metadata -n settings >"$SMOKE_LOG_DIR/host-pw-metadata.log" 2>&1 || true
        pactl info >"$SMOKE_LOG_DIR/host-pactl.log" 2>&1 || true

        # Run audio-probe inside bwrap without leaking host PIPEWIRE_RUNTIME_DIR / PULSE_RUNTIME_PATH
        # (Flatpak remaps XDG_RUNTIME_DIR to /run/user/$UID and pulse to /run/flatpak/pulse).
        env -u DBUS_SESSION_BUS_ADDRESS -u PIPEWIRE_RUNTIME_DIR -u PULSE_RUNTIME_PATH \
            timeout 20s flatpak run --command=sh "$APP_ID" -c "
                env | grep -iE \"pipewire|pulse|xdg\" | sort || true
                ls -la \"\${XDG_RUNTIME_DIR:-/nonexistent}\" /run/flatpak /run/flatpak/pulse 2>&1 || true
                echo \"=== sandbox pw-metadata ===\"
                timeout 8s pw-metadata -n settings 2>&1 || echo \"pw-metadata rc=\$?\"
                echo \"=== sandbox pactl ===\"
                timeout 8s pactl info 2>&1 || echo \"pactl rc=\$?\"
            " </dev/null >"$SMOKE_LOG_DIR/probe_pw_sockets.log" 2>&1 || true

        # 3A: Default Flatpak permissions (with xdg-run/pipewire-0 + pulseaudio)
        env -u DBUS_SESSION_BUS_ADDRESS -u PIPEWIRE_RUNTIME_DIR -u PULSE_RUNTIME_PATH \
            timeout 20s flatpak run "$APP_ID" --audio-probe --json </dev/null >"$SMOKE_LOG_DIR/probe_pw_with_socket.log" 2>&1 || true
        # 3B: Without xdg-run/pipewire-0 (pulseaudio socket only)
        env -u DBUS_SESSION_BUS_ADDRESS -u PIPEWIRE_RUNTIME_DIR -u PULSE_RUNTIME_PATH \
            timeout 20s flatpak run --nofilesystem=xdg-run/pipewire-0 "$APP_ID" --audio-probe --json </dev/null >"$SMOKE_LOG_DIR/probe_pw_pulse_only.log" 2>&1 || true
    ' _ "$APP_ID" "$SMOKE_LOG_DIR"
    PW_HARNESS_RC=$?
    set -e
    if [ "$PW_HARNESS_RC" -eq 0 ]; then
        printf -- '--- [host_pw_metadata] ---\n' >&2
        cat "$SMOKE_LOG_DIR/host-pw-metadata.log" >&2
        printf -- '--- [probe_pw_sockets] ---\n' >&2
        cat "$SMOKE_LOG_DIR/probe_pw_sockets.log" >&2
        printf -- '--- [probe_pw_with_socket] ---\n' >&2
        cat "$SMOKE_LOG_DIR/probe_pw_with_socket.log" >&2
        printf -- '--- [probe_pw_pulse_only] ---\n' >&2
        cat "$SMOKE_LOG_DIR/probe_pw_pulse_only.log" >&2
        if grep -q '"backend": "pipewire-dynamic"' "$SMOKE_LOG_DIR/probe_pw_with_socket.log"; then
            P3A_STATUS="PASS (pipewire-dynamic)"
        else
            b="$(sed -n 's/.*"backend": "\([^"]*\)".*/\1/p' "$SMOKE_LOG_DIR/probe_pw_with_socket.log" | head -n 1)"
            P3A_STATUS="FALLBACK (${b:-unknown})"
            printf -- '--- [host-pipewire.log] ---\n' >&2
            tail -n 30 "$SMOKE_LOG_DIR/host-pipewire.log" >&2 || true
            printf -- '--- [host-pipewire-pulse.log] ---\n' >&2
            tail -n 30 "$SMOKE_LOG_DIR/host-pipewire-pulse.log" >&2 || true
        fi
        b2="$(sed -n 's/.*"backend": "\([^"]*\)".*/\1/p' "$SMOKE_LOG_DIR/probe_pw_pulse_only.log" | head -n 1)"
        P3B_STATUS="OBSERVED (${b2:-unknown})"
    else
        P3A_STATUS="HARNESS_FAIL (rc=$PW_HARNESS_RC)"
        P3B_STATUS="HARNESS_FAIL"
    fi
fi

# Probe 4A & 4B: CastLabs Electron v45 setup-ui under Xvfb inside bwrap (zypak vs --no-sandbox)
P4A_STATUS="SKIP"
P4B_STATUS="SKIP"
if command -v xvfb-run >/dev/null 2>&1; then
    X11_RUN_DIR="$WORK_DIR/x11-run"
    mkdir -p "$X11_RUN_DIR"
    chmod 700 "$X11_RUN_DIR"

    # 4A: zypak-wrapper needs a session D-Bus with org.freedesktop.portal.Flatpak (flatpak-spawn).
    if command -v dbus-run-session >/dev/null 2>&1; then
        if run_probe "electron_zypak" timeout 45s env -u DBUS_SESSION_BUS_ADDRESS \
            XDG_RUNTIME_DIR="$X11_RUN_DIR" \
            dbus-run-session -- xvfb-run -a -s "-screen 0 1280x800x24" \
            flatpak run \
            --env=AM_SETUP_SMOKE_EXIT_MS=1500 \
            "$APP_ID" --settings --disable-gpu --ozone-platform=x11; then
            if grep -q 'setup-ui: smoke ok' "$SMOKE_LOG_DIR/electron_zypak.log"; then
                P4A_STATUS="PASS (zypak-wrapper)"
            else
                P4A_STATUS="EXITED_0_NO_MARKER"
            fi
        else
            P4A_STATUS="FAIL (zypak-wrapper)"
        fi
    fi

    # 4B: --no-sandbox fallback inside bwrap (no nested userns or flatpak-spawn required).
    if run_probe "electron_nosandbox" timeout 45s env -u DBUS_SESSION_BUS_ADDRESS \
        xvfb-run -a -s "-screen 0 1280x800x24" \
        flatpak run \
        --env=AM_FLATPAK_NO_ZYPAK=1 \
        --env=AM_SETUP_SMOKE_EXIT_MS=1500 \
        "$APP_ID" --settings --disable-gpu --ozone-platform=x11; then
        if grep -q 'setup-ui: smoke ok' "$SMOKE_LOG_DIR/electron_nosandbox.log"; then
            P4B_STATUS="PASS (--no-sandbox)"
        else
            P4B_STATUS="EXITED_0_NO_MARKER"
        fi
    else
        P4B_STATUS="FAIL (--no-sandbox)"
    fi
fi

# Uninstall ephemeral test app + remote now (EXIT trap also cleans up on failure/interrupt).
if [ "$SMOKE_APP_INSTALLED" -eq 1 ]; then
    flatpak uninstall --user -y "$APP_ID" >/dev/null 2>&1 || true
    SMOKE_APP_INSTALLED=0
fi
if [ "$SMOKE_REMOTE_ADDED" -eq 1 ]; then
    flatpak remote-delete --user --force aio-spike-local >/dev/null 2>&1 || true
    SMOKE_REMOTE_ADDED=0
fi

SUMMARY="$(cat <<EOF
## Flatpak Spike Empirical Probe Results (\`$APP_ID\`)

| Probe | Result | Notes |
|---|---|---|
| 1. Runtime inventory & ELF \`ldd\` (\`org.freedesktop.Platform//$FLATPAK_RUNTIME_VER\`) | **$P1_STATUS** | \`$(grep '^cmd_pw-metadata=' "$SMOKE_LOG_DIR/inventory.log" 2>/dev/null || echo 'pw-metadata=?')\`, \`$(grep '^cmd_pactl=' "$SMOKE_LOG_DIR/inventory.log" 2>/dev/null || echo 'pactl=?')\`, \`$(grep '^cmd_zypak-wrapper=' "$SMOKE_LOG_DIR/inventory.log" 2>/dev/null || echo 'zypak=?')\` |
| 2. Bundled WoW64 Wine \`$BUNDLED_WINE_VER\` \`wineboot\` + \`wineserver\` + \`flock\` + \`libampulse.so\` \`LD_PRELOAD\` | **$P2_STATUS** | Pure-WoW64 inside \`bwrap\` |
| 3A. PipeWire dynamic \`audio-probe\` (with \`xdg-run/pipewire-0\`) | **$P3A_STATUS** | Real userspace PipeWire (6 allowed rates) |
| 3B. PipeWire \`audio-probe\` (PulseAudio socket only, no \`pipewire-0\`) | **$P3B_STATUS** | Measures fallback when \`pipewire-0\` is not granted |
| 4A. CastLabs Electron \`$BUNDLED_ELECTRON_VER\` \`setup-ui\` via \`zypak-wrapper\` (Xvfb) | **$P4A_STATUS** | Sandboxed Electron inside \`bwrap\` without \`--no-sandbox\` |
| 4B. CastLabs Electron \`$BUNDLED_ELECTRON_VER\` \`setup-ui\` via \`--no-sandbox\` fallback (Xvfb) | **$P4B_STATUS** | Unsandboxed fallback inside \`bwrap\` |
EOF
)"

printf '%s\n' "$SUMMARY"
if [ -n "$REPORT_MD" ]; then
    mkdir -p "$(dirname "$REPORT_MD")"
    printf '%s\n' "$SUMMARY" >"$REPORT_MD"
fi

# Fail only on core runtime/Wine/Electron total inability (4A zypak failure is informational if 4B succeeds,
# because measuring zypak vs --no-sandbox is the primary goal of the spike).
[ "$P1_STATUS" = "PASS" ] || die "Probe 1 (runtime inventory / ldd) failed"
[ "$P2_STATUS" = "PASS" ] || die "Probe 2 (Wine wineboot / libampulse LD_PRELOAD) failed"
if [ "$P4A_STATUS" = "SKIP" ] && [ "$P4B_STATUS" = "SKIP" ]; then
    die "Electron smoke probes skipped (xvfb-run not found on PATH)"
fi
if [[ "$P4A_STATUS" != PASS* ]] && [[ "$P4B_STATUS" != PASS* ]]; then
    die "Both Electron probes (zypak and --no-sandbox) failed"
fi
