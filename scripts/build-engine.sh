#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Build all LGPL engine artifacts (wrapper + shims + stubs + addroot.exe) from a clean staged
# copy of unmodified upstream/wine-engine. Never touches AM_PREFIX/WINEPREFIX and never modifies
# upstream/wine-engine in place.
set -euo pipefail
export LC_ALL=C
umask 022

SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
ENGINE_DIR="$REPO_ROOT/upstream/wine-engine"

OUT_DIR="$REPO_ROOT/dist/engine"
TARBALL="$REPO_ROOT/dist/apple-music-engine-linux-x64.tar.gz"
MAKE_TARBALL=1
STAGE_DIR="$REPO_ROOT/build/stage/wine-engine"
CACHE_DIR="${AM_CACHE_DIR:-$REPO_ROOT/.cache/wine-engine}"
METADATA_DIR="${AM_METADATA_DIR:-}"
KEEP_STAGE=0
SKIP_AMSHIM=0
MAX_GLIBC=""
LIBAMPULSE_ONLY_OUT=""
PREBUILT_LIBAMPULSE=""

usage() {
    cat <<'EOF'
Usage: scripts/build-engine.sh [options]

Build all LGPL wine-engine artifacts into a self-contained bundle from unmodified upstream/wine-engine.

Options:
  --out-dir DIR           Output bundle directory (default: dist/engine)
  --tarball PATH          Output .tar.gz path (default: dist/apple-music-engine-linux-x64.tar.gz)
  --no-tarball            Do not create a tarball
  --stage-dir DIR         Disposable staging directory (default: build/stage/wine-engine)
  --cache-dir DIR         Build cache for NuGet metadata (default: .cache/wine-engine)
  --metadata-dir DIR      Explicit WinRT .winmd metadata directory (overrides cache-dir/metadata)
  --libampulse-only PATH  Build only libampulse.so (no Wine SDK needed) and write it to PATH
  --libampulse PATH       Bundle a prebuilt libampulse.so instead of compiling it here
  --max-glibc VER         Fail if libampulse.so requires a GLIBC symbol newer than VER (e.g. 2.36)
  --skip-amshim           Skip amshim.dll (offline dev build; marks manifest complete=false)
  --keep-stage            Keep staging directory after build
  -h, --help              Show this help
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
        --out-dir)
            [ $# -ge 2 ] && [ -n "$2" ] || die "--out-dir requires a non-empty argument"
            OUT_DIR="$2"
            shift 2
            ;;
        --tarball)
            [ $# -ge 2 ] && [ -n "$2" ] || die "--tarball requires a non-empty argument"
            TARBALL="$2"
            MAKE_TARBALL=1
            shift 2
            ;;
        --no-tarball)
            MAKE_TARBALL=0
            shift
            ;;
        --stage-dir)
            [ $# -ge 2 ] && [ -n "$2" ] || die "--stage-dir requires a non-empty argument"
            STAGE_DIR="$2"
            shift 2
            ;;
        --cache-dir)
            [ $# -ge 2 ] && [ -n "$2" ] || die "--cache-dir requires a non-empty argument"
            CACHE_DIR="$2"
            shift 2
            ;;
        --metadata-dir)
            [ $# -ge 2 ] && [ -n "$2" ] || die "--metadata-dir requires a non-empty argument"
            METADATA_DIR="$2"
            shift 2
            ;;
        --libampulse-only)
            [ $# -ge 2 ] && [ -n "$2" ] || die "--libampulse-only requires a non-empty argument"
            LIBAMPULSE_ONLY_OUT="$2"
            shift 2
            ;;
        --libampulse)
            [ $# -ge 2 ] && [ -n "$2" ] || die "--libampulse requires a non-empty argument"
            PREBUILT_LIBAMPULSE="$2"
            shift 2
            ;;
        --max-glibc)
            [ $# -ge 2 ] && [ -n "$2" ] || die "--max-glibc requires a non-empty argument"
            MAX_GLIBC="$2"
            shift 2
            ;;
        --skip-amshim)
            SKIP_AMSHIM=1
            shift
            ;;
        --keep-stage)
            KEEP_STAGE=1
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

OUT_DIR="$(abs_path "$OUT_DIR")"
TARBALL="$(abs_path "$TARBALL")"
STAGE_DIR="$(abs_path "$STAGE_DIR")"
CACHE_DIR="$(abs_path "$CACHE_DIR")"
if [ -n "$METADATA_DIR" ]; then
    METADATA_DIR="$(abs_path "$METADATA_DIR")"
else
    METADATA_DIR="$CACHE_DIR/metadata"
fi
[ -z "$LIBAMPULSE_ONLY_OUT" ] || LIBAMPULSE_ONLY_OUT="$(abs_path "$LIBAMPULSE_ONLY_OUT")"
[ -z "$PREBUILT_LIBAMPULSE" ] || PREBUILT_LIBAMPULSE="$(abs_path "$PREBUILT_LIBAMPULSE")"
if [ -n "$LIBAMPULSE_ONLY_OUT" ] && [ -n "$PREBUILT_LIBAMPULSE" ]; then
    die "--libampulse-only and --libampulse cannot be combined"
fi
if [ -n "$MAX_GLIBC" ] && [[ ! "$MAX_GLIBC" =~ ^[0-9]+(\.[0-9]+)+$ ]]; then
    die "invalid --max-glibc version: $MAX_GLIBC (expected numeric X.Y, e.g. 2.36)"
fi

# Never touch any Wine prefix during a build-only run.
unset AM_PREFIX WINEPREFIX WINEARCH

[ -d "$ENGINE_DIR/.git" ] || [ -f "$ENGINE_DIR/.git" ] || die "upstream/wine-engine submodule not initialized"

check_glibc() {
    local so_path="$1"
    local max_ver=""
    if command -v readelf >/dev/null 2>&1; then
        max_ver="$(
            readelf --version-info "$so_path" 2>/dev/null |
                grep -oE 'GLIBC_[0-9]+(\.[0-9]+)+' |
                sed 's/^GLIBC_//' |
                sort -Vu |
                tail -n 1 || true
        )"
    fi
    if [ -n "$MAX_GLIBC" ]; then
        [ -n "$max_ver" ] || die "--max-glibc requested but readelf could not determine GLIBC version"
        local highest
        highest="$(printf '%s\n%s\n' "$MAX_GLIBC" "$max_ver" | sort -V | tail -n 1)"
        if [ "$highest" != "$MAX_GLIBC" ]; then
            die "libampulse.so requires GLIBC_$max_ver, exceeding --max-glibc $MAX_GLIBC"
        fi
        say "libampulse.so max GLIBC: $max_ver (<= $MAX_GLIBC)"
    elif [ -n "$max_ver" ]; then
        say "libampulse.so max GLIBC: $max_ver"
    fi
    LIBAMPULSE_MAX_GLIBC="$max_ver"
}

if [ -n "$LIBAMPULSE_ONLY_OUT" ]; then
    for tool in git tar make cc; do
        command -v "$tool" >/dev/null 2>&1 || die "missing required tool: $tool"
    done
    if ! printf '#include <pulse/stream.h>\n' | cc -x c -E - >/dev/null 2>&1; then
        die "missing libpulse development headers (<pulse/stream.h>)"
    fi
else
    for tool in git tar make winegcc widl sha256sum python3; do
        command -v "$tool" >/dev/null 2>&1 || die "missing required tool: $tool"
    done
    if [ -z "$PREBUILT_LIBAMPULSE" ]; then
        command -v cc >/dev/null 2>&1 || die "missing required tool: cc"
        if ! printf '#include <pulse/stream.h>\n' | cc -x c -E - >/dev/null 2>&1; then
            die "missing libpulse development headers (<pulse/stream.h>)"
        fi
    else
        [ -f "$PREBUILT_LIBAMPULSE" ] || die "prebuilt libampulse.so not found: $PREBUILT_LIBAMPULSE"
    fi
fi

# Resolve Python interpreter with dnfile + pefile for amshim.dll generation.
PYTHON_BIN="${AM_PYTHON:-}"
if [ -z "$LIBAMPULSE_ONLY_OUT" ] && [ "$SKIP_AMSHIM" -eq 0 ]; then
    if [ -n "$PYTHON_BIN" ]; then
        case "$PYTHON_BIN" in
            # Preserve symlinks so Python virtualenvs (e.g. /opt/am-venv/bin/python -> /usr/bin/python3.12)
            # keep resolving pyvenv.cfg via argv[0] rather than dereferencing to system Python.
            */*) PYTHON_BIN="$(realpath -s -m -- "$PYTHON_BIN")" ;;
        esac
        "$PYTHON_BIN" -I -c 'import dnfile, pefile' 2>/dev/null ||
            die "AM_PYTHON=$PYTHON_BIN cannot import dnfile/pefile"
    else
        for candidate in \
            /opt/am-venv/bin/python \
            "$ENGINE_DIR/.venv/bin/python" \
            python3; do
            if command -v "$candidate" >/dev/null 2>&1 || [ -x "$candidate" ]; then
                if "$candidate" -I -c 'import dnfile, pefile' 2>/dev/null; then
                    PYTHON_BIN="$candidate"
                    break
                fi
            fi
        done
        [ -n "$PYTHON_BIN" ] || die "no Python with dnfile/pefile found (set AM_PYTHON or create upstream/wine-engine/.venv)"
    fi
    for tool in curl unzip; do
        command -v "$tool" >/dev/null 2>&1 || die "missing required tool for amshim metadata: $tool"
    done
fi

ENGINE_COMMIT="$(git -C "$ENGINE_DIR" rev-parse HEAD)"
if [ -n "$(git -C "$ENGINE_DIR" status --porcelain --untracked-files=no)" ]; then
    printf 'warning: upstream/wine-engine has tracked working-tree modifications; staging clean HEAD (%s)\n' "$ENGINE_COMMIT" >&2
fi

assert_safe_clean_dir "--stage-dir" "$STAGE_DIR" "$ENGINE_DIR" "$CACHE_DIR" "$METADATA_DIR" "${PREBUILT_LIBAMPULSE:-}"
if [ -z "$LIBAMPULSE_ONLY_OUT" ]; then
    assert_safe_clean_dir "--out-dir" "$OUT_DIR" "$ENGINE_DIR" "$CACHE_DIR" "$METADATA_DIR" "${PREBUILT_LIBAMPULSE:-}" "$STAGE_DIR"
fi

STAGE_READY=0
cleanup() {
    if [ "$STAGE_READY" -eq 1 ] && [ "$KEEP_STAGE" -eq 0 ] && [ -d "$STAGE_DIR" ]; then
        rm -rf "$STAGE_DIR"
    fi
}
trap cleanup EXIT

say "staging unmodified upstream/wine-engine@$ENGINE_COMMIT into $STAGE_DIR"
rm -rf "$STAGE_DIR"
mkdir -p "$STAGE_DIR"
STAGE_READY=1
git -C "$ENGINE_DIR" archive HEAD | tar -x -C "$STAGE_DIR"

if [ -n "$LIBAMPULSE_ONLY_OUT" ]; then
    say "building libampulse.so only"
    env -u AM_PREFIX -u WINEPREFIX make -C "$STAGE_DIR/wrapper" build/libampulse.so
    LIBAMPULSE_MAX_GLIBC=""
    check_glibc "$STAGE_DIR/wrapper/build/libampulse.so"
    mkdir -p "$(dirname "$LIBAMPULSE_ONLY_OUT")"
    install -m 755 "$STAGE_DIR/wrapper/build/libampulse.so" "$LIBAMPULSE_ONLY_OUT"
    say "done: $LIBAMPULSE_ONLY_OUT"
    exit 0
fi

if [ -n "$PREBUILT_LIBAMPULSE" ]; then
    say "building wrapper (amd.exe; using prebuilt libampulse.so)"
    env -u AM_PREFIX -u WINEPREFIX make -C "$STAGE_DIR/wrapper" build/amd.exe
    LIBAMPULSE_SRC="$PREBUILT_LIBAMPULSE"
else
    say "building wrapper (amd.exe, libampulse.so)"
    env -u AM_PREFIX -u WINEPREFIX make -C "$STAGE_DIR/wrapper" all
    LIBAMPULSE_SRC="$STAGE_DIR/wrapper/build/libampulse.so"
fi

say "building ampkg.dll"
env -u AM_PREFIX -u WINEPREFIX "$STAGE_DIR/shim/ampkg/build.sh"

say "building amps.dll"
env -u AM_PREFIX -u WINEPREFIX "$STAGE_DIR/shim/ps/build.sh"

say "building stubs (webauthn.dll, bcp47mrm.dll, amcertreq.dll)"
env -u AM_PREFIX -u WINEPREFIX "$STAGE_DIR/shim/build-stubs.sh"

say "building addroot.exe"
mkdir -p "$STAGE_DIR/build"
winegcc -b x86_64-windows -municode -O1 "$STAGE_DIR/tools/addroot.c" -lcrypt32 -o "$STAGE_DIR/build/addroot.exe"

if [ "$SKIP_AMSHIM" -eq 0 ]; then
    say "building amshim.dll (metadata cache: $METADATA_DIR)"
    env -u AM_PREFIX -u WINEPREFIX \
        AM_CACHE_DIR="$CACHE_DIR" \
        AM_METADATA_DIR="$METADATA_DIR" \
        AM_PYTHON="$PYTHON_BIN" \
        "$STAGE_DIR/shim/build.sh"
else
    say "skipping amshim.dll (--skip-amshim)"
fi

# Verify upstream native AM_AUDIO_RATE support made it into built binaries.
if ! grep -qa 'ampkg: per-track output rate' "$STAGE_DIR/shim/ampkg/ampkg.dll"; then
    die "ampkg.dll missing expected upstream AM_AUDIO_RATE=track marker"
fi
if ! grep -qa 'AM_AUDIO_RATE' "$LIBAMPULSE_SRC"; then
    die "libampulse.so missing expected upstream AM_AUDIO_RATE marker"
fi

# Inspect libampulse.so GLIBC floor.
LIBAMPULSE_MAX_GLIBC=""
check_glibc "$LIBAMPULSE_SRC"

say "assembling bundle in $OUT_DIR"
rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR/bin" "$OUT_DIR/lib" "$OUT_DIR/shims/app" "$OUT_DIR/shims/system32" "$OUT_DIR/data"

install -m 755 "$STAGE_DIR/wrapper/build/amd.exe" "$OUT_DIR/bin/amd.exe"
install -m 755 "$STAGE_DIR/build/addroot.exe" "$OUT_DIR/bin/addroot.exe"
install -m 755 "$LIBAMPULSE_SRC" "$OUT_DIR/lib/libampulse.so"

install -m 755 "$STAGE_DIR/shim/ampkg/ampkg.dll" "$OUT_DIR/shims/app/ampkg.dll"
install -m 755 "$STAGE_DIR/shim/ps/amps.dll" "$OUT_DIR/shims/system32/amps.dll"
install -m 755 "$STAGE_DIR/shim/certreq/amcertreq.dll" "$OUT_DIR/shims/system32/amcertreq.dll"
install -m 755 "$STAGE_DIR/shim/webauthn/webauthn.dll" "$OUT_DIR/shims/system32/webauthn.dll"
install -m 755 "$STAGE_DIR/shim/bcp47mrm/bcp47mrm.dll" "$OUT_DIR/shims/system32/bcp47mrm.dll"
if [ "$SKIP_AMSHIM" -eq 0 ]; then
    install -m 755 "$STAGE_DIR/shim/amshim.dll" "$OUT_DIR/shims/system32/amshim.dll"
fi

install -m 644 "$STAGE_DIR/shim/classes.txt" "$OUT_DIR/data/classes.txt"
install -m 644 "$STAGE_DIR/tools/known-build.txt" "$OUT_DIR/data/known-build.txt"
install -m 644 "$STAGE_DIR/LICENSE" "$OUT_DIR/LICENSE"
install -m 644 "$REPO_ROOT/NOTICE.md" "$OUT_DIR/NOTICE.md"

# Pre-generate amshim.reg from classes.txt (matches upstream shim/build.sh) so the runtime
# bootstrapper can import WinRT registrations without needing upstream build scripts.
{
    printf 'Windows Registry Editor Version 5.00\n\n'
    sed 's/#.*//' "$STAGE_DIR/shim/classes.txt" | while IFS= read -r cls; do
        cls="$(printf '%s' "$cls" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
        [ -n "$cls" ] || continue
        printf '[HKEY_LOCAL_MACHINE\\Software\\Microsoft\\WindowsRuntime\\ActivatableClassId\\%s]\n' "$cls"
        printf '"DllPath"="C:\\\\windows\\\\system32\\\\amshim.dll"\n"ActivationType"=dword:00000000\n"Threading"=dword:00000000\n\n'
    done
} >"$OUT_DIR/data/amshim.reg"

# Hard-rule guard: ensure no proprietary metadata or vendor installers leaked into OUT_DIR.
leaked="$(find "$OUT_DIR" -type f \( -name '*.winmd' -o -name '*.msix' -o -name '*.msixbundle' -o -name '*.nupkg' -o -name '*.cer' \))"
[ -z "$leaked" ] || die "forbidden proprietary file found in output bundle: $leaked"

first_line() {
    "$@" 2>/dev/null | sed -n '1p' || true
}
WINE_VER="$(first_line wine --version)"
[ -n "$WINE_VER" ] || WINE_VER="$(first_line winegcc --version)"
[ -n "$WINE_VER" ] || WINE_VER="unknown"
CC_VER="$(command -v cc >/dev/null 2>&1 && first_line cc --version || echo none)"
CLANG_VER="$(command -v clang >/dev/null 2>&1 && first_line clang --version || echo none)"

say "writing manifest.json and SHA256SUMS"
COMPLETE_FLAG="$([ "$SKIP_AMSHIM" -eq 0 ] && echo 1 || echo 0)"
python3 - "$OUT_DIR" "$ENGINE_COMMIT" "$WINE_VER" "$CC_VER" "$CLANG_VER" "$LIBAMPULSE_MAX_GLIBC" "$COMPLETE_FLAG" <<'PYEOF'
import hashlib
import json
import os
import sys

out_dir, engine_commit, wine_ver, cc_ver, clang_ver, max_glibc, complete_flag = sys.argv[1:8]

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

files = {}
for root, dirs, filenames in os.walk(out_dir):
    dirs.sort()
    for fname in sorted(filenames):
        if fname in ("manifest.json", "SHA256SUMS"):
            continue
        full = os.path.join(root, fname)
        rel = os.path.relpath(full, out_dir).replace(os.sep, "/")
        files[rel] = {
            "sha256": sha256_file(full),
            "size": os.path.getsize(full),
        }

manifest = {
    "schema_version": 1,
    "complete": complete_flag == "1",
    "license": "LGPL-2.1-or-later",
    "wine_engine_commit": engine_commit,
    "patches": [],
    "toolchain": {
        "wine": wine_ver,
        "cc": cc_ver,
        "clang": clang_ver,
        "libampulse_max_glibc": max_glibc or None,
    },
    "files": files,
}

manifest_path = os.path.join(out_dir, "manifest.json")
with open(manifest_path, "w", encoding="utf-8") as f:
    json.dump(manifest, f, indent=2)
    f.write("\n")

sums_path = os.path.join(out_dir, "SHA256SUMS")
with open(sums_path, "w", encoding="utf-8") as f:
    for rel in sorted(files):
        f.write(f"{files[rel]['sha256']}  {rel}\n")
    f.write(f"{sha256_file(manifest_path)}  manifest.json\n")
PYEOF

if [ "$MAKE_TARBALL" -eq 1 ]; then
    say "creating tarball $TARBALL"
    mkdir -p "$(dirname "$TARBALL")"
    COMMIT_EPOCH="$(git -C "$ENGINE_DIR" show -s --format=%ct HEAD)"
    tar \
        --sort=name \
        --mtime="@$COMMIT_EPOCH" \
        --owner=0 --group=0 --numeric-owner \
        --mode='u+rw,go=rX,a-s' \
        -C "$OUT_DIR" \
        -cf - . | gzip -n >"$TARBALL"
    printf 'tarball: %s (%s)\n' "$TARBALL" "$(sha256sum "$TARBALL" | awk '{print $1}')" >&2
fi

say "done: $OUT_DIR"
