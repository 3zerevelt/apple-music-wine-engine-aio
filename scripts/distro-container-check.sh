#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Runs INSIDE a clean Arch, Fedora, or Ubuntu LTS container against an assembled
# Apple Music Wine Engine AIO AppImage (mounted read-only at /work/appimage.AppImage).
#
# Verifies with ZERO host Wine / winetricks / Python runtime dependencies:
#   1. Shared library linkage (ldd) of Electron, libampulse.so, and bundled Wine 11.23
#   2. Bundled Wine 11.23 prefix creation (wineboot --init + wineserver -k)
#   3. Real PipeWire + pipewire-pulse (dynamic multi-rate + conflict warning + libampulse LD_PRELOAD + headless setup-ui)
#   4. Real PipeWire + pipewire-pulse (fixed 48 kHz -> Auto safely off, Always On override)
#   5. Real plain PulseAudio (null sink -> Auto safely off + libampulse LD_PRELOAD)
#   6. On Arch: AUR PKGBUILD build, namcap audit, package install, and installed CLI smoke check
set -euo pipefail

DISTRO="${1:?usage: distro-container-check.sh <arch|fedora|ubuntu>}"
APPIMAGE="/work/appimage.AppImage"
REPO_RO="/work/repo"

die() {
    printf 'error [%s]: %s\n' "$DISTRO" "$*" >&2
    exit 1
}

say() {
    printf '==> [%s] %s\n' "$DISTRO" "$*" >&2
}

[ -f "$APPIMAGE" ] || die "missing mounted AppImage at $APPIMAGE"

install_base_and_pipewire() {
    case "$DISTRO" in
        arch)
            say "installing minimal Arch runtime packages + PipeWire (no host Wine)"
            pacman -Syu --noconfirm --needed \
                alsa-lib at-spi2-core cairo curl dbus expat fontconfig freetype2 \
                glib2 gnutls gtk3 hicolor-icon-theme jq libcups libdrm libpulse \
                libx11 libxcb libxcomposite libxdamage libxext libxfixes \
                libxkbcommon libxrandr mesa nspr nss pango pipewire pipewire-pulse \
                procps-ng systemd-libs util-linux wayland xorg-server-xvfb
            ;;
        fedora)
            say "installing minimal Fedora runtime packages + PipeWire (no host Wine)"
            dnf install -y --setopt=install_weak_deps=False \
                alsa-lib atk at-spi2-atk at-spi2-core cairo cups-libs dbus-daemon \
                expat fontconfig freetype glib2 gnutls gtk3 hicolor-icon-theme jq \
                libdrm libX11 libxcb libXcomposite libXdamage libXext libXfixes \
                libxkbcommon libXrandr mesa-libEGL mesa-libGL nspr nss pango \
                pipewire pipewire-pulseaudio pipewire-utils procps-ng \
                pulseaudio-libs pulseaudio-utils shadow-utils util-linux \
                libwayland-client libwayland-egl xorg-x11-server-Xvfb
            command -v curl >/dev/null 2>&1 || dnf install -y --setopt=install_weak_deps=False curl-minimal
            ;;
        ubuntu)
            say "installing minimal Ubuntu LTS runtime packages + PipeWire (no host Wine)"
            export DEBIAN_FRONTEND=noninteractive
            apt-get update
            apt-get install -y --no-install-recommends \
                ca-certificates curl dbus jq libasound2t64 libatk-bridge2.0-0t64 \
                libatk1.0-0t64 libcairo2 libcups2t64 libdbus-1-3 libdrm2 libexpat1 \
                libfontconfig1 libfreetype6 libgbm1 libglib2.0-0t64 libgnutls30t64 \
                libgtk-3-0t64 libnspr4 libnss3 libpango-1.0-0 libpulse0 \
                libwayland-client0 libwayland-egl1 libx11-6 libxcb1 libxcomposite1 \
                libxdamage1 libxext6 libxfixes3 libxkbcommon0 libxrandr2 pipewire \
                pipewire-bin pipewire-pulse procps pulseaudio-utils util-linux \
                xauth xvfb
            ;;
        *)
            die "unsupported distro: $DISTRO (expected arch, fedora, or ubuntu)"
            ;;
    esac
}

swap_to_pulseaudio() {
    case "$DISTRO" in
        arch)
            say "swapping pipewire-pulse -> plain pulseaudio"
            pacman -Rdd --noconfirm pipewire-pulse
            pacman -S --noconfirm --needed pulseaudio
            ;;
        fedora)
            say "swapping pipewire-pulseaudio -> plain pulseaudio"
            dnf swap -y --allowerasing pipewire-pulseaudio pulseaudio
            ;;
        ubuntu)
            say "swapping pipewire-pulse -> plain pulseaudio"
            export DEBIAN_FRONTEND=noninteractive
            apt-get remove -y pipewire-pulse
            apt-get install -y --no-install-recommends pulseaudio
            ;;
    esac
}

ensure_test_user() {
    if ! id -u aiotest >/dev/null 2>&1; then
        useradd -m -s /bin/bash aiotest
    fi
}

install_base_and_pipewire
ensure_test_user

if command -v wine >/dev/null 2>&1; then
    die "host wine unexpectedly present on PATH: $(command -v wine)"
fi

STAGE="/tmp/aio-distro-test"
rm -rf "$STAGE"
mkdir -p "$STAGE"
cp "$APPIMAGE" "$STAGE/appimage.AppImage"
chmod +x "$STAGE/appimage.AppImage"

say "extracting AppImage (no FUSE required in container)"
(cd "$STAGE" && ./appimage.AppImage --appimage-extract >/dev/null)
APP_DIR="$STAGE/squashfs-root"
chown -R aiotest:aiotest "$STAGE"

say "auditing shared library resolution (ldd) for Electron, libampulse.so, and bundled Wine"
check_ldd() {
    local target="$1"
    local extra_path="${2:-}"
    local out
    if [ -n "$extra_path" ]; then
        out="$(LD_LIBRARY_PATH="$extra_path" ldd "$target" 2>&1)"
    else
        out="$(ldd "$target" 2>&1)"
    fi
    if grep -q 'not found' <<<"$out"; then
        printf '%s\n' "$out" >&2
        die "missing shared library for $target"
    fi
}

check_ldd "$APP_DIR/apple-music-wine-engine-aio.bin" "$APP_DIR"
check_ldd "$APP_DIR/resources/engine/lib/libampulse.so"
check_ldd "$APP_DIR/resources/wine/bin/wine"
check_ldd "$APP_DIR/resources/wine/bin/wineserver"
for so in ntdll.so win32u.so winepulse.so; do
    check_ldd "$APP_DIR/resources/wine/lib/wine/x86_64-unix/$so" \
        "$APP_DIR/resources/wine/lib/wine/x86_64-unix"
done

export APP_DIR STAGE

say "verifying launcher --bundle-info, --status, and bundled Wine wineboot --init"
su -s /bin/bash aiotest <<'BASHEOF'
set -euo pipefail
HOME_TEST="$STAGE/home-base"
mkdir -p "$HOME_TEST"
export HOME="$HOME_TEST"

EXPECTED_WINE_VER="$(jq -r '.runtime_wine.version // empty' "$APP_DIR/resources/versions.json")"
if [ -z "$EXPECTED_WINE_VER" ]; then
    echo "error: missing runtime_wine.version in $APP_DIR/resources/versions.json" >&2
    exit 1
fi
WINE_VER_ESC="$(printf '%s' "$EXPECTED_WINE_VER" | sed 's/[.[\*^()+?{|\\$]/\\&/g')"

INFO_RC=0
INFO="$("$APP_DIR/apple-music-wine-engine-aio" --bundle-info 2>&1)" || INFO_RC=$?
printf '%s\n' "$INFO"
if [ "$INFO_RC" -ne 0 ]; then
    echo "error: --bundle-info exited with status $INFO_RC" >&2
    exit "$INFO_RC"
fi
if ! grep -qE "^wine_version=wine-${WINE_VER_ESC}([^0-9]|$)" <<<"$INFO"; then
    echo "error: expected wine_version matching wine-${EXPECTED_WINE_VER}, got: $(grep '^wine_version=' <<<"$INFO" || echo '<missing>')" >&2
    exit 1
fi
if ! grep -q '^setup_version=aio-setup ' <<<"$INFO"; then
    echo "error: unexpected setup_version in --bundle-info" >&2
    exit 1
fi

STATUS="$(AM_PREFIX="$HOME_TEST/empty-prefix" "$APP_DIR/apple-music-wine-engine-aio" --status --json)"
jq -e '.needs_setup == true' <<<"$STATUS" >/dev/null

# Verify bundled Wine initializes a fresh prefix cleanly on this distro.
export WINEPREFIX="$HOME_TEST/wine-smoke"
export WINEDEBUG=-all
unset DISPLAY WAYLAND_DISPLAY
timeout 90 "$APP_DIR/resources/wine/bin/wineboot" --init
"$APP_DIR/resources/wine/bin/wineserver" -k || true
test -f "$WINEPREFIX/system.reg"
test -d "$WINEPREFIX/drive_c/windows/system32"
BASHEOF

say "testing Scenario 1: real PipeWire + pipewire-pulse (dynamic multi-rate + conflict check + xvfb setup-ui)"
su -s /bin/bash aiotest <<'BASHEOF'
set -euo pipefail
SCEN="$STAGE/scen-pw-dynamic"
mkdir -p "$SCEN/home/.config/pipewire/pipewire.conf.d" "$SCEN/rt"
chmod 700 "$SCEN/rt"
cat >"$SCEN/home/.config/pipewire/pipewire.conf.d/10-test-rates.conf" <<'CONFEOF'
context.properties = {
    default.clock.rate = 48000
    default.clock.allowed-rates = [ 44100 48000 88200 96000 176400 192000 ]
}
CONFEOF

export HOME="$SCEN/home"
export XDG_CONFIG_HOME="$SCEN/home/.config"
export XDG_DATA_HOME="$SCEN/home/.local/share"
export XDG_CACHE_HOME="$SCEN/home/.cache"
export XDG_RUNTIME_DIR="$SCEN/rt"
export PIPEWIRE_RUNTIME_DIR="$SCEN/rt"
export PULSE_RUNTIME_PATH="$SCEN/rt/pulse"
export PULSE_SERVER="unix:$SCEN/rt/pulse/native"
export DISABLE_RTKIT=1
export SCEN

dbus-run-session -- bash -euo pipefail <<'INNEREOF'
pw_pid=""
pwp_pid=""
cleanup() {
    [ -n "$pwp_pid" ] && kill "$pwp_pid" 2>/dev/null || true
    [ -n "$pw_pid" ] && kill "$pw_pid" 2>/dev/null || true
    wait 2>/dev/null || true
}
trap cleanup EXIT

pipewire >"$SCEN/pipewire.log" 2>&1 &
pw_pid=$!
pw_meta=""
for _ in $(seq 50); do
    pw_meta="$(pw-metadata -n settings 2>/dev/null || true)"
    if grep -q "clock.rate" <<<"$pw_meta"; then
        break
    fi
    sleep 0.2
done
grep -q "clock.allowed-rates" <<<"$pw_meta" || {
    printf 'pw-metadata output:\n%s\n' "$pw_meta" >&2
    cat "$SCEN/pipewire.log" >&2
    exit 1
}

pipewire-pulse >"$SCEN/pipewire-pulse.log" 2>&1 &
pwp_pid=$!
pa_info=""
for _ in $(seq 50); do
    pa_info="$(pactl info 2>/dev/null || true)"
    if grep -qi "PipeWire" <<<"$pa_info"; then
        break
    fi
    sleep 0.2
done
grep -qi "PipeWire" <<<"$pa_info" || {
    printf 'pactl info output:\n%s\n' "$pa_info" >&2
    cat "$SCEN/pipewire-pulse.log" >&2
    exit 1
}

PROBE="$("$APP_DIR/apple-music-wine-engine-aio" --audio-probe --json)"
printf 'pw-dynamic probe: %s\n' "$PROBE"
jq -e '.backend == "pipewire-dynamic" and .supports_dynamic_rates == true and (.supported_allowed_rates | length) == 6 and (.conflicting_pulse_rules | length) == 0' <<<"$PROBE" >/dev/null

RT="$("$APP_DIR/resources/bin/aio-setup" runtime-env)"
printf '%s\n' "$RT"
grep -q '^AM_RESOLVED_MIX_RATE_SWITCH=1$' <<<"$RT"
grep -q '^AM_RESOLVED_ALLOWED_RATES=44100,48000,88200,96000,176400,192000$' <<<"$RT"

# Verify conflicting pulse.fix.rate drop-in detection.
mkdir -p "$XDG_CONFIG_HOME/pipewire/pipewire-pulse.conf.d"
printf 'pulse.rules = [ { actions = { update-props = { pulse.fix.rate = 48000 } } } ]\n' \
    >"$XDG_CONFIG_HOME/pipewire/pipewire-pulse.conf.d/99-test-fix.conf"
PROBE_CONFLICT="$("$APP_DIR/apple-music-wine-engine-aio" --audio-probe --json)"
jq -e '(.conflicting_pulse_rules | length) == 1 and (.hint | contains("pulse.fix.rate"))' <<<"$PROBE_CONFLICT" >/dev/null
rm -f "$XDG_CONFIG_HOME/pipewire/pipewire-pulse.conf.d/99-test-fix.conf"

# Verify libampulse.so loads cleanly against distro glibc + real pipewire-pulse.
PRELOAD_RC=0
PRELOAD_INFO="$(LD_PRELOAD="$APP_DIR/resources/engine/lib/libampulse.so" pactl info 2>&1)" || PRELOAD_RC=$?
if [ "$PRELOAD_RC" -ne 0 ]; then
    printf '%s\n' "$PRELOAD_INFO" >&2
    echo "error: LD_PRELOAD libampulse.so pactl info exited with $PRELOAD_RC" >&2
    exit "$PRELOAD_RC"
fi
if grep -qiE 'ERROR: ld\.so|cannot be preloaded|undefined symbol' <<<"$PRELOAD_INFO"; then
    printf '%s\n' "$PRELOAD_INFO" >&2
    echo "error: ld.so preload error detected for libampulse.so" >&2
    exit 1
fi
grep -qi "PipeWire" <<<"$PRELOAD_INFO"

# Verify headless Electron setup-ui boots, renders, and queries aio-setup over IPC under Xvfb.
SMOKE_RC=0
SMOKE_OUT="$(AM_SETUP_SMOKE_EXIT_MS=800 xvfb-run -a -s "-screen 0 1280x800x24" \
    timeout 45 "$APP_DIR/apple-music-wine-engine-aio" --settings --no-sandbox --disable-gpu --ozone-platform=x11 2>&1)" || SMOKE_RC=$?
printf '%s\n' "$SMOKE_OUT"
if [ "$SMOKE_RC" -ne 0 ]; then
    echo "error: setup-ui smoke test exited with status $SMOKE_RC" >&2
    exit "$SMOKE_RC"
fi
grep -q 'setup-ui: smoke ok (mode=settings, backend=pipewire-dynamic)' <<<"$SMOKE_OUT"
INNEREOF
BASHEOF

say "testing Scenario 2: real PipeWire + pipewire-pulse (fixed 48 kHz -> Auto safely off)"
su -s /bin/bash aiotest <<'BASHEOF'
set -euo pipefail
SCEN="$STAGE/scen-pw-fixed"
mkdir -p "$SCEN/home/.config/pipewire/pipewire.conf.d" "$SCEN/rt"
chmod 700 "$SCEN/rt"
cat >"$SCEN/home/.config/pipewire/pipewire.conf.d/10-test-rates.conf" <<'CONFEOF'
context.properties = {
    default.clock.rate = 48000
    default.clock.allowed-rates = [ 48000 ]
}
CONFEOF

export HOME="$SCEN/home"
export XDG_CONFIG_HOME="$SCEN/home/.config"
export XDG_DATA_HOME="$SCEN/home/.local/share"
export XDG_CACHE_HOME="$SCEN/home/.cache"
export XDG_RUNTIME_DIR="$SCEN/rt"
export PIPEWIRE_RUNTIME_DIR="$SCEN/rt"
export PULSE_RUNTIME_PATH="$SCEN/rt/pulse"
export PULSE_SERVER="unix:$SCEN/rt/pulse/native"
export DISABLE_RTKIT=1
export SCEN

dbus-run-session -- bash -euo pipefail <<'INNEREOF'
pw_pid=""
pwp_pid=""
cleanup() {
    [ -n "$pwp_pid" ] && kill "$pwp_pid" 2>/dev/null || true
    [ -n "$pw_pid" ] && kill "$pw_pid" 2>/dev/null || true
    wait 2>/dev/null || true
}
trap cleanup EXIT

pipewire >"$SCEN/pipewire.log" 2>&1 &
pw_pid=$!
pw_meta=""
for _ in $(seq 50); do
    pw_meta="$(pw-metadata -n settings 2>/dev/null || true)"
    if grep -q "clock.rate" <<<"$pw_meta"; then
        break
    fi
    sleep 0.2
done
grep -q "clock.rate" <<<"$pw_meta" || {
    printf 'pw-metadata output:\n%s\n' "$pw_meta" >&2
    cat "$SCEN/pipewire.log" >&2
    exit 1
}

pipewire-pulse >"$SCEN/pipewire-pulse.log" 2>&1 &
pwp_pid=$!
pa_info=""
for _ in $(seq 50); do
    pa_info="$(pactl info 2>/dev/null || true)"
    if grep -qi "PipeWire" <<<"$pa_info"; then
        break
    fi
    sleep 0.2
done
grep -qi "PipeWire" <<<"$pa_info" || {
    printf 'pactl info output:\n%s\n' "$pa_info" >&2
    cat "$SCEN/pipewire-pulse.log" >&2
    exit 1
}

PROBE="$("$APP_DIR/apple-music-wine-engine-aio" --audio-probe --json)"
printf 'pw-fixed probe: %s\n' "$PROBE"
jq -e '.backend == "pipewire-fixed" and .supports_dynamic_rates == false' <<<"$PROBE" >/dev/null

RT_AUTO="$("$APP_DIR/resources/bin/aio-setup" runtime-env)"
grep -q '^AM_RESOLVED_MIX_RATE_SWITCH=0$' <<<"$RT_AUTO"

"$APP_DIR/resources/bin/aio-setup" settings set --dynamic-rate on --json >/dev/null
RT_ON="$("$APP_DIR/resources/bin/aio-setup" runtime-env)"
grep -q '^AM_RESOLVED_MIX_RATE_SWITCH=1$' <<<"$RT_ON"
INNEREOF
BASHEOF

swap_to_pulseaudio

say "testing Scenario 3: real plain PulseAudio (null sink -> Auto safely off + libampulse LD_PRELOAD)"
su -s /bin/bash aiotest <<'BASHEOF'
set -euo pipefail
SCEN="$STAGE/scen-pulseaudio"
mkdir -p "$SCEN/home/.config" "$SCEN/rt/pulse"
chmod 700 "$SCEN/rt"

export HOME="$SCEN/home"
export XDG_CONFIG_HOME="$SCEN/home/.config"
export XDG_DATA_HOME="$SCEN/home/.local/share"
export XDG_CACHE_HOME="$SCEN/home/.cache"
export XDG_RUNTIME_DIR="$SCEN/rt"
export PIPEWIRE_RUNTIME_DIR="$SCEN/rt-no-pw"
export PULSE_RUNTIME_PATH="$SCEN/rt/pulse"
export PULSE_SERVER="unix:$SCEN/rt/pulse/native"
export SCEN

dbus-run-session -- bash -euo pipefail <<'INNEREOF'
pa_pid=""
cleanup() {
    [ -n "$pa_pid" ] && kill "$pa_pid" 2>/dev/null || true
    wait 2>/dev/null || true
}
trap cleanup EXIT

pulseaudio -n --daemonize=no --disallow-exit --exit-idle-time=-1 --use-pid-file=no \
    --load="module-null-sink sink_name=aio_test_null" \
    --load="module-native-protocol-unix auth-anonymous=1 socket=$XDG_RUNTIME_DIR/pulse/native" \
    >"$SCEN/pulseaudio.log" 2>&1 &
pa_pid=$!
pa_info=""
for _ in $(seq 50); do
    pa_info="$(pactl info 2>/dev/null || true)"
    if grep -qi "Server Name: pulseaudio" <<<"$pa_info"; then
        break
    fi
    sleep 0.2
done
grep -qi "Server Name: pulseaudio" <<<"$pa_info" || {
    printf 'pactl info output:\n%s\n' "$pa_info" >&2
    cat "$SCEN/pulseaudio.log" >&2
    exit 1
}

PROBE="$("$APP_DIR/apple-music-wine-engine-aio" --audio-probe --json)"
printf 'pulseaudio probe: %s\n' "$PROBE"
jq -e '.backend == "pulseaudio" and .supports_dynamic_rates == false' <<<"$PROBE" >/dev/null

RT_AUTO="$("$APP_DIR/resources/bin/aio-setup" runtime-env)"
grep -q '^AM_RESOLVED_MIX_RATE_SWITCH=0$' <<<"$RT_AUTO"

PRELOAD_RC=0
PRELOAD_INFO="$(LD_PRELOAD="$APP_DIR/resources/engine/lib/libampulse.so" pactl info 2>&1)" || PRELOAD_RC=$?
if [ "$PRELOAD_RC" -ne 0 ]; then
    printf '%s\n' "$PRELOAD_INFO" >&2
    echo "error: LD_PRELOAD libampulse.so pactl info exited with $PRELOAD_RC" >&2
    exit "$PRELOAD_RC"
fi
if grep -qiE 'ERROR: ld\.so|cannot be preloaded|undefined symbol' <<<"$PRELOAD_INFO"; then
    printf '%s\n' "$PRELOAD_INFO" >&2
    echo "error: ld.so preload error detected for libampulse.so" >&2
    exit 1
fi
grep -qi "pulseaudio" <<<"$PRELOAD_INFO"
INNEREOF
BASHEOF

if [ "$DISTRO" = "arch" ] && [ -f "$REPO_RO/packaging/aur/PKGBUILD" ]; then
    say "testing AUR PKGBUILD build, namcap audit, and package install on clean Arch"
    pacman -S --noconfirm --needed base-devel namcap
    AUR_DIR="$STAGE/aur-build"
    mkdir -p "$AUR_DIR"
    cp "$REPO_RO/packaging/aur/PKGBUILD" "$AUR_DIR/PKGBUILD"
    APPVER="$(sed -n 's/^_appver=//p' "$AUR_DIR/PKGBUILD" | head -n 1)"
    cp "$APPIMAGE" "$AUR_DIR/AppleMusicWineEngineAIO-${APPVER}-linux-x86_64.AppImage"
    chown -R aiotest:aiotest "$AUR_DIR"

    export AUR_DIR
    su -s /bin/bash aiotest <<'BASHEOF'
set -euo pipefail
cd "$AUR_DIR"
makepkg --noconfirm --skipchecksums
BASHEOF

    PKG_FILE="$(find "$AUR_DIR" -maxdepth 1 -type f -name 'apple-music-wine-engine-aio-bin-*.pkg.tar.*' | head -n 1)"
    [ -n "$PKG_FILE" ] || die "makepkg did not produce a package archive"

    say "running namcap on PKGBUILD and $(basename "$PKG_FILE")"
    NAMCAP_RC=0
    NAMCAP_OUT="$(namcap "$AUR_DIR/PKGBUILD" "$PKG_FILE" 2>&1)" || NAMCAP_RC=$?
    printf '%s\n' "$NAMCAP_OUT"
    if [ "$NAMCAP_RC" -ne 0 ]; then
        die "namcap exited with status $NAMCAP_RC"
    fi
    if grep -qE ' E: ' <<<"$NAMCAP_OUT"; then
        die "namcap reported errors"
    fi

    pacman -U --noconfirm "$PKG_FILE"
    test -x /usr/bin/apple-music-wine-engine-aio
    test -f /usr/share/applications/apple-music-wine-engine-aio.desktop
    grep -q '^Exec=/usr/bin/apple-music-wine-engine-aio %U$' /usr/share/applications/apple-music-wine-engine-aio.desktop
    grep -q '^\[Desktop Action Settings\]$' /usr/share/applications/apple-music-wine-engine-aio.desktop
    grep -q '^\[Desktop Action Recover\]$' /usr/share/applications/apple-music-wine-engine-aio.desktop
    test -f /usr/share/icons/hicolor/256x256/apps/apple-music-wine-engine-aio.png
    test -f /usr/share/licenses/apple-music-wine-engine-aio-bin/LICENSE
    test -f /usr/share/licenses/apple-music-wine-engine-aio-bin/NOTICE.md

    su -s /bin/bash aiotest <<'BASHEOF'
set -euo pipefail
EXPECTED_WINE_VER="$(jq -r '.runtime_wine.version // empty' /usr/lib/apple-music-wine-engine-aio/resources/versions.json)"
if [ -z "$EXPECTED_WINE_VER" ]; then
    echo "error: missing runtime_wine.version in installed resources/versions.json" >&2
    exit 1
fi
WINE_VER_ESC="$(printf '%s' "$EXPECTED_WINE_VER" | sed 's/[.[\*^()+?{|\\$]/\\&/g')"

INFO_RC=0
INFO="$(/usr/bin/apple-music-wine-engine-aio --bundle-info 2>&1)" || INFO_RC=$?
printf '%s\n' "$INFO"
if [ "$INFO_RC" -ne 0 ]; then
    echo "error: installed --bundle-info exited with status $INFO_RC" >&2
    exit "$INFO_RC"
fi
grep -q '^app_root=/usr/lib/apple-music-wine-engine-aio$' <<<"$INFO"
if ! grep -qE "^wine_version=wine-${WINE_VER_ESC}([^0-9]|$)" <<<"$INFO"; then
    echo "error: expected installed wine_version matching wine-${EXPECTED_WINE_VER}, got: $(grep '^wine_version=' <<<"$INFO" || echo '<missing>')" >&2
    exit 1
fi
STATUS="$(AM_PREFIX=/tmp/aio-aur-empty /usr/bin/apple-music-wine-engine-aio --status --json)"
jq -e '.needs_setup == true' <<<"$STATUS" >/dev/null
BASHEOF
fi

say "all multi-distro runtime & audio checks PASSED"
