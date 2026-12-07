#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Assemble the Apple Music Wine Engine AIO Linux x86_64 AppImage from:
#   - upstream/sidra (built cleanly without modifying tracked submodule files)
#   - dist/engine/   (output of scripts/build-engine.sh)
#   - dist/wine/     (output of scripts/build-wine.sh)
#   - dist/setup/    (output of scripts/build-setup.sh)
#   - packaging/     (AppImage launcher wrapper, setup wizard UI, bundled agent scripts, electron-builder config)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
SIDRA_DIR="$REPO_ROOT/upstream/sidra"
ENGINE_DIR="$REPO_ROOT/dist/engine"
WINE_DIR="$REPO_ROOT/dist/wine"
SETUP_DIR="$REPO_ROOT/dist/setup"
OUT_DIR="$REPO_ROOT/dist/appimage"
CONFIG_FILE="$REPO_ROOT/packaging/electron-builder.cjs"

APP_VERSION="0.1.0-dev"
ALLOW_INCOMPLETE_ENGINE=0
SKIP_NPM_CI=0
SMOKE_TEST=1

usage() {
    cat <<'EOF'
Usage: scripts/build-appimage.sh [options]

Assemble the Linux x86_64 AppImage skeleton combining Sidra, LGPL engine bundle, and bundled Wine.

Options:
  --version VER              App version embedded in AppImage metadata (default: 0.1.0-dev)
  --engine-dir DIR           Prebuilt engine bundle dir (default: dist/engine)
  --wine-dir DIR             Prebuilt Wine runtime dir (default: dist/wine)
  --out-dir DIR              Output directory for AppImage (default: dist/appimage)
  --skip-npm-ci              Reuse existing upstream/sidra/node_modules
  --allow-incomplete-engine  Permit engine manifest with complete=false (local dev only)
  --no-smoke-test            Skip --appimage-extract verification
  -h, --help                 Show this help
EOF
}

die() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

say() {
    printf '==> %s\n' "$*" >&2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --version)
            [ $# -ge 2 ] || die "--version requires an argument"
            APP_VERSION="$2"
            shift 2
            ;;
        --engine-dir)
            [ $# -ge 2 ] || die "--engine-dir requires an argument"
            ENGINE_DIR="$2"
            shift 2
            ;;
        --wine-dir)
            [ $# -ge 2 ] || die "--wine-dir requires an argument"
            WINE_DIR="$2"
            shift 2
            ;;
        --out-dir)
            [ $# -ge 2 ] || die "--out-dir requires an argument"
            OUT_DIR="$2"
            shift 2
            ;;
        --skip-npm-ci)
            SKIP_NPM_CI=1
            shift
            ;;
        --allow-incomplete-engine)
            ALLOW_INCOMPLETE_ENGINE=1
            shift
            ;;
        --no-smoke-test)
            SMOKE_TEST=0
            shift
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

abs_path() {
    case "$1" in
        /*) printf '%s\n' "$1" ;;
        *) printf '%s/%s\n' "$PWD" "$1" ;;
    esac
}

ENGINE_DIR="$(abs_path "$ENGINE_DIR")"
WINE_DIR="$(abs_path "$WINE_DIR")"
OUT_DIR="$(abs_path "$OUT_DIR")"

unset AM_PREFIX WINEPREFIX WINEARCH

for tool in node npm python3 sha256sum; do
    command -v "$tool" >/dev/null 2>&1 || die "missing required tool: $tool"
done

[ -f "$ENGINE_DIR/manifest.json" ] || die "missing engine bundle: $ENGINE_DIR/manifest.json (run scripts/build-engine.sh first)"
[ -f "$WINE_DIR/manifest.json" ] || die "missing Wine runtime: $WINE_DIR/manifest.json (run scripts/build-wine.sh first)"
[ -x "$SETUP_DIR/bin/aio-setup" ] || die "missing compiled setup helper: $SETUP_DIR/bin/aio-setup (run scripts/build-setup.sh first)"

python3 - "$ENGINE_DIR/manifest.json" "$ALLOW_INCOMPLETE_ENGINE" <<'PYEOF'
import json, sys
m = json.load(open(sys.argv[1], encoding="utf-8"))
allow_incomplete = sys.argv[2] == "1"
if not m.get("complete") and not allow_incomplete:
    raise SystemExit("error: dist/engine/manifest.json has complete=false (pass --allow-incomplete-engine for dev builds)")
PYEOF

# Verify bundled checksums before packing.
(cd "$ENGINE_DIR" && sha256sum -c SHA256SUMS >/dev/null)
(cd "$WINE_DIR" && sha256sum -c SHA256SUMS >/dev/null)
if [ -f "$SETUP_DIR/SHA256SUMS" ]; then
    (cd "$SETUP_DIR" && sha256sum -c SHA256SUMS >/dev/null)
fi

# Stage dist/engine and dist/wine at default paths if caller passed custom directories,
# because packaging/electron-builder.cjs references ../../dist/{engine,wine}.
if [ "$ENGINE_DIR" != "$REPO_ROOT/dist/engine" ]; then
    die "--engine-dir must be $REPO_ROOT/dist/engine (referenced by packaging/electron-builder.cjs)"
fi
if [ "$WINE_DIR" != "$REPO_ROOT/dist/wine" ]; then
    die "--wine-dir must be $REPO_ROOT/dist/wine (referenced by packaging/electron-builder.cjs)"
fi

if [ "$SKIP_NPM_CI" -eq 0 ]; then
    say "installing Sidra dependencies (npm ci)"
    (cd "$SIDRA_DIR" && npm ci)
fi

say "building Sidra TypeScript frontend"
# Unset GITHUB_REF_TYPE so Sidra's prebuild script does not require upstream's Last.fm secrets on our tag builds.
(cd "$SIDRA_DIR" && env -u GITHUB_REF_TYPE npm run build)

rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"

say "packing AppImage (version $APP_VERSION)"
(
    cd "$SIDRA_DIR"
    npx electron-builder \
        --config "$CONFIG_FILE" \
        --linux AppImage \
        --x64 \
        --publish never \
        "-c.extraMetadata.version=$APP_VERSION" \
        "-c.directories.output=$OUT_DIR"
)

APPIMAGE="$(find "$OUT_DIR" -maxdepth 1 -type f -name '*.AppImage' | sed -n '1p')"
[ -n "$APPIMAGE" ] || die "no .AppImage produced in $OUT_DIR"
chmod +x "$APPIMAGE"

if [ "$SMOKE_TEST" -eq 1 ]; then
    say "running headless AppImage extraction smoke test"
    SMOKE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/aio-appimage-smoke.XXXXXX")"
    trap 'rm -rf "$SMOKE_DIR"' EXIT
    (cd "$SMOKE_DIR" && "$APPIMAGE" --appimage-extract >/dev/null)
    EXT="$SMOKE_DIR/squashfs-root"
    for req in \
        apple-music-wine-engine-aio \
        apple-music-wine-engine-aio.bin \
        resources/app/main.js \
        resources/app/package.json \
        resources/sidra.asar \
        resources/agent/bin/amd \
        resources/agent/bin/amd-env.sh \
        resources/agent/bin/amd-signin \
        resources/agent/bin/amctl \
        resources/bin/aio-setup \
        resources/setup-ui/main.js \
        resources/setup-ui/preload.js \
        resources/setup-ui/index.html \
        resources/versions.json \
        resources/engine/bin/amd.exe \
        resources/engine/lib/libampulse.so \
        resources/engine/manifest.json \
        resources/wine/bin/wine \
        resources/wine/bin/wineserver \
        resources/wine/manifest.json; do
        [ -e "$EXT/$req" ] || die "smoke test failed: missing $req inside extracted AppImage"
    done
    INFO_OUT="$("$EXT/apple-music-wine-engine-aio" --bundle-info)"
    printf '%s\n' "$INFO_OUT" >&2
    grep -q '^wine_version=wine-' <<<"$INFO_OUT" ||
        die "smoke test failed: bundled wine did not report a valid version"
    grep -q '^setup_version=aio-setup ' <<<"$INFO_OUT" ||
        die "smoke test failed: bundled aio-setup did not report a valid version"
    STATUS_OUT="$(AM_PREFIX="$SMOKE_DIR/empty-prefix" "$EXT/apple-music-wine-engine-aio" --status --json)"
    grep -q '"needs_setup": true' <<<"$STATUS_OUT" ||
        die "smoke test failed: aio-setup --status did not report needs_setup=true on empty prefix"
    rm -rf "$SMOKE_DIR"
    trap - EXIT
fi

(
    cd "$OUT_DIR"
    sha256sum "$(basename "$APPIMAGE")" >SHA256SUMS
)
say "done: $APPIMAGE"
cat "$OUT_DIR/SHA256SUMS" >&2
