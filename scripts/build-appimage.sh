#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Assemble the Apple Music Wine Engine AIO Linux x86_64 AppImage from:
#   - upstream/sidra (built cleanly without modifying tracked submodule files)
#   - dist/engine/   (output of scripts/build-engine.sh)
#   - dist/wine/     (output of scripts/build-wine.sh)
#   - dist/setup/    (output of scripts/build-setup.sh)
#   - packaging/     (AppImage launcher wrapper, setup wizard UI, bundled agent scripts, electron-builder config)
set -euo pipefail
export LC_ALL=C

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
            [ $# -ge 2 ] && [ -n "$2" ] || die "--version requires a non-empty argument"
            APP_VERSION="$2"
            shift 2
            ;;
        --engine-dir)
            [ $# -ge 2 ] && [ -n "$2" ] || die "--engine-dir requires a non-empty argument"
            ENGINE_DIR="$2"
            shift 2
            ;;
        --wine-dir)
            [ $# -ge 2 ] && [ -n "$2" ] || die "--wine-dir requires a non-empty argument"
            WINE_DIR="$2"
            shift 2
            ;;
        --out-dir)
            [ $# -ge 2 ] && [ -n "$2" ] || die "--out-dir requires a non-empty argument"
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
    [ -n "${1:-}" ] || die "path argument must not be empty"
    realpath -m -- "$1"
}

assert_safe_clean_dir() {
    local label="$1"
    local dir="$2"
    shift 2
    [ -n "$dir" ] || die "refusing to remove empty $label path"
    case "$dir" in
        / | "${HOME:-}" | "$PWD" | "$REPO_ROOT")
            die "refusing to clean $label at protected path: $dir"
            ;;
    esac
    local protected
    for protected in "$PWD" "$REPO_ROOT" "$@"; do
        [ -n "$protected" ] || continue
        case "$protected" in
            "$dir" | "$dir"/*)
                die "refusing to clean $label ($dir): equals or contains protected path $protected"
                ;;
        esac
    done
}

ENGINE_DIR="$(abs_path "$ENGINE_DIR")"
WINE_DIR="$(abs_path "$WINE_DIR")"
SETUP_DIR="$(abs_path "$SETUP_DIR")"
OUT_DIR="$(abs_path "$OUT_DIR")"

assert_safe_clean_dir "--out-dir" "$OUT_DIR" "$ENGINE_DIR" "$WINE_DIR" "$SETUP_DIR" "$SIDRA_DIR"

unset AM_PREFIX WINEPREFIX WINEARCH

for tool in node npm python3 sha256sum git; do
    command -v "$tool" >/dev/null 2>&1 || die "missing required tool: $tool"
done

[ -f "$ENGINE_DIR/manifest.json" ] || die "missing engine bundle: $ENGINE_DIR/manifest.json (run scripts/build-engine.sh first)"
[ -f "$WINE_DIR/manifest.json" ] || die "missing Wine runtime: $WINE_DIR/manifest.json (run scripts/build-wine.sh first)"
[ -x "$SETUP_DIR/bin/aio-setup" ] || die "missing compiled setup helper: $SETUP_DIR/bin/aio-setup (run scripts/build-setup.sh first)"

WINE_ENGINE_HEAD="$(git -C "$REPO_ROOT/upstream/wine-engine" rev-parse HEAD)"
python3 - "$REPO_ROOT/versions.json" "$ENGINE_DIR/manifest.json" "$WINE_DIR/manifest.json" "$WINE_ENGINE_HEAD" "$ALLOW_INCOMPLETE_ENGINE" <<'PYEOF'
import json, sys

versions_path, eng_path, wine_path, engine_head, allow_incomplete_s = sys.argv[1:6]
v = json.load(open(versions_path, encoding="utf-8"))
eng = json.load(open(eng_path, encoding="utf-8"))
wine = json.load(open(wine_path, encoding="utf-8"))
allow_incomplete = allow_incomplete_s == "1"

if not eng.get("complete") and not allow_incomplete:
    raise SystemExit("error: dist/engine/manifest.json has complete=false (pass --allow-incomplete-engine for dev builds)")

want_commit = v["submodules"]["wine_engine"]["commit"]
got_commit = eng.get("wine_engine_commit")
if got_commit != want_commit or got_commit != engine_head:
    raise SystemExit(
        f"error: stale engine bundle: manifest wine_engine_commit={got_commit!r} "
        f"(versions.json={want_commit!r}, submodule HEAD={engine_head!r}); rebuild via scripts/build-engine.sh"
    )

want_wine_ver = v["runtime_wine"]["version"]
got_wine_ver = wine.get("version")
want_wine_sha = v["runtime_wine"]["sha256"]
got_wine_sha = (wine.get("upstream_archive") or {}).get("sha256")
if got_wine_ver != want_wine_ver or got_wine_sha != want_wine_sha:
    raise SystemExit(
        f"error: stale Wine runtime: manifest version={got_wine_ver!r} sha256={got_wine_sha!r} "
        f"(versions.json version={want_wine_ver!r} sha256={want_wine_sha!r}); rebuild via scripts/build-wine.sh"
    )
PYEOF

# Verify bundled checksums AND reject unlisted regular files before packing.
verify_bundle_checksums() {
    local dir="$1"
    [ -f "$dir/SHA256SUMS" ] || die "missing SHA256SUMS in $dir"
    (cd "$dir" && sha256sum -c SHA256SUMS >/dev/null)
    python3 - "$dir" <<'PYEOF'
import os, re, sys

root = sys.argv[1]
listed = set()
with open(os.path.join(root, "SHA256SUMS"), encoding="utf-8") as f:
    for raw in f:
        line = raw.strip()
        if not line:
            continue
        m = re.match(r"^[0-9a-fA-F]{64}\s+\*?(\./)?(.+)$", line)
        if not m:
            raise SystemExit(f"error: malformed SHA256SUMS line in {root}: {raw!r}")
        listed.add(m.group(2))

actual = set()
for cur, dirs, files in os.walk(root):
    dirs.sort()
    for fn in files:
        p = os.path.join(cur, fn)
        if os.path.islink(p):
            continue
        rel = os.path.relpath(p, root).replace(os.sep, "/")
        if rel == "SHA256SUMS":
            continue
        actual.add(rel)

unlisted = sorted(actual - listed)
if unlisted:
    raise SystemExit(f"error: unlisted file(s) in {root} not covered by SHA256SUMS: {unlisted[:5]}")
PYEOF
}

verify_bundle_checksums "$ENGINE_DIR"
verify_bundle_checksums "$WINE_DIR"
if [ -f "$SETUP_DIR/SHA256SUMS" ]; then
    verify_bundle_checksums "$SETUP_DIR"
fi

if [ "$SKIP_NPM_CI" -eq 0 ]; then
    say "installing Sidra dependencies (npm ci)"
    (cd "$SIDRA_DIR" && npm ci)
fi

say "building Sidra TypeScript frontend"
# Remove any leftover Last.fm credential file and scrub credential/tag env vars so local builds
# never leak developer Last.fm keys into resources/app.asar.unpacked/assets/lastfm-credentials.json.
rm -f "$SIDRA_DIR/assets/lastfm-credentials.json"
(cd "$SIDRA_DIR" && env -u GITHUB_REF_TYPE -u SIDRA_LASTFM_API_KEY -u SIDRA_LASTFM_API_SECRET npm run build)

rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"

say "packing AppImage (version $APP_VERSION)"
(
    cd "$SIDRA_DIR"
    AM_BUILD_ENGINE_DIR="$ENGINE_DIR" \
        AM_BUILD_WINE_DIR="$WINE_DIR" \
        AM_BUILD_SETUP_DIR="$SETUP_DIR/bin" \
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
