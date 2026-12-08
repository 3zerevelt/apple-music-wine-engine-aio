#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Fetch, SHA-256 verify, strip, and audit the pinned pure-WoW64 x86_64 Wine runtime
# configured in versions.json (.runtime_wine).
#
# W2-A (current): source="kron4ek-wow64" - downloads the pinned Kron4ek Wine-Builds
#   amd64-wow64 tarball, verifies its SHA-256, strips SDK/dev-only files, audits ELF
#   GLIBC floor and required audio/TLS modules, and writes dist/wine + tarball.
# W2-B (future swap): source="winehq-source" - plugs into the exact same output layout,
#   audit, manifest.json, and tarball contract so release.yml and packaging/ stay unchanged.
set -euo pipefail
export LC_ALL=C
umask 022

SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
VERSIONS_FILE="$REPO_ROOT/versions.json"

OUT_DIR="$REPO_ROOT/dist/wine"
TARBALL="$REPO_ROOT/dist/apple-music-wine-linux-x64.tar.gz"
CACHE_DIR="$REPO_ROOT/.cache/wine"
STAGE_DIR="$REPO_ROOT/build/stage/wine-runtime"
SOURCE_TARBALL=""
MAKE_TARBALL=1
MAX_GLIBC=""
KEEP_SDK=0

usage() {
    cat <<'EOF'
Usage: scripts/build-wine.sh [options]

Assemble the pinned, stripped pure-WoW64 Wine runtime from versions.json (.runtime_wine).

Options:
  --out-dir DIR           Output runtime directory (default: dist/wine)
  --tarball PATH          Output .tar.gz path (default: dist/apple-music-wine-linux-x64.tar.gz)
  --no-tarball            Do not create a tarball
  --cache-dir DIR         Download cache directory (default: .cache/wine)
  --stage-dir DIR         Disposable staging directory (default: build/stage/wine-runtime)
  --source-tarball PATH   Use a pre-downloaded Wine archive instead of downloading
  --max-glibc VER         Override runtime_wine.glibc_max ELF symbol ceiling check
  --keep-sdk              Keep headers/import libs/build tools (for SDK inspection)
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
        --cache-dir)
            [ $# -ge 2 ] && [ -n "$2" ] || die "--cache-dir requires a non-empty argument"
            CACHE_DIR="$2"
            shift 2
            ;;
        --stage-dir)
            [ $# -ge 2 ] && [ -n "$2" ] || die "--stage-dir requires a non-empty argument"
            STAGE_DIR="$2"
            shift 2
            ;;
        --source-tarball)
            [ $# -ge 2 ] && [ -n "$2" ] || die "--source-tarball requires a non-empty argument"
            SOURCE_TARBALL="$2"
            shift 2
            ;;
        --max-glibc)
            [ $# -ge 2 ] && [ -n "$2" ] || die "--max-glibc requires a non-empty argument"
            MAX_GLIBC="$2"
            shift 2
            ;;
        --keep-sdk)
            KEEP_SDK=1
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
CACHE_DIR="$(abs_path "$CACHE_DIR")"
STAGE_DIR="$(abs_path "$STAGE_DIR")"
[ -z "$SOURCE_TARBALL" ] || SOURCE_TARBALL="$(abs_path "$SOURCE_TARBALL")"

assert_safe_clean_dir "--stage-dir" "$STAGE_DIR" "$CACHE_DIR" "${SOURCE_TARBALL:-}"
assert_safe_clean_dir "--out-dir" "$OUT_DIR" "$CACHE_DIR" "${SOURCE_TARBALL:-}" "$STAGE_DIR"

unset AM_PREFIX WINEPREFIX WINEARCH

for tool in python3 tar sha256sum readelf find; do
    command -v "$tool" >/dev/null 2>&1 || die "missing required tool: $tool"
done
[ -f "$VERSIONS_FILE" ] || die "versions.json not found: $VERSIONS_FILE"

# Read runtime_wine pins safely from versions.json (preserve Python exit status, no whitespace collapse).
PIN_LINES="$(
    python3 - "$VERSIONS_FILE" <<'PYEOF'
import json, sys
rw = json.load(open(sys.argv[1], encoding="utf-8"))["runtime_wine"]
for k in ("source", "version", "asset", "url", "sha256", "glibc_max", "license"):
    v = rw.get(k)
    if not isinstance(v, str) or not v or "\n" in v or "\r" in v:
        raise SystemExit(f"error: invalid versions.json runtime_wine.{k}: {v!r}")
    print(v)
PYEOF
)"
mapfile -t _RW_FIELDS <<<"$PIN_LINES"
[ "${#_RW_FIELDS[@]}" -eq 7 ] || die "unexpected runtime_wine pin field count: ${#_RW_FIELDS[@]}"
WINE_SOURCE="${_RW_FIELDS[0]}"
WINE_VERSION="${_RW_FIELDS[1]}"
WINE_ASSET="${_RW_FIELDS[2]}"
WINE_URL="${_RW_FIELDS[3]}"
WINE_SHA256="${_RW_FIELDS[4]}"
PIN_GLIBC_MAX="${_RW_FIELDS[5]}"
WINE_LICENSE="${_RW_FIELDS[6]}"

[ -n "$MAX_GLIBC" ] || MAX_GLIBC="$PIN_GLIBC_MAX"
if [ -n "$MAX_GLIBC" ] && [[ ! "$MAX_GLIBC" =~ ^[0-9]+(\.[0-9]+)+$ ]]; then
    die "invalid --max-glibc version: $MAX_GLIBC (expected numeric X.Y, e.g. 2.36)"
fi

case "$WINE_SOURCE" in
    kron4ek-wow64) ;;
    winehq-source)
        die "runtime_wine.source=winehq-source (W2-B) is not wired yet; switch versions.json or implement W2-B builder"
        ;;
    *)
        die "unsupported runtime_wine.source: $WINE_SOURCE"
        ;;
esac

ARCHIVE="$SOURCE_TARBALL"
if [ -z "$ARCHIVE" ]; then
    command -v curl >/dev/null 2>&1 || die "missing required tool for download: curl"
    mkdir -p "$CACHE_DIR"
    ARCHIVE="$CACHE_DIR/$WINE_ASSET"
    need_dl=1
    if [ -f "$ARCHIVE" ]; then
        got_sha="$(sha256sum "$ARCHIVE" | awk '{print $1}')"
        if [ "$got_sha" = "$WINE_SHA256" ]; then
            say "using cached $ARCHIVE (SHA-256 verified)"
            need_dl=0
        else
            say "cached archive checksum mismatch; re-downloading"
            rm -f "$ARCHIVE"
        fi
    fi
    if [ "$need_dl" -eq 1 ]; then
        say "downloading $WINE_URL"
        tmp_dl="$ARCHIVE.part.$$"
        trap 'rm -f "$tmp_dl"' EXIT
        curl -fL --proto '=https' --tlsv1.2 --retry 3 --retry-delay 2 -o "$tmp_dl" "$WINE_URL"
        mv -f "$tmp_dl" "$ARCHIVE"
        trap - EXIT
    fi
fi

[ -f "$ARCHIVE" ] || die "source Wine archive not found: $ARCHIVE"
GOT_SHA="$(sha256sum "$ARCHIVE" | awk '{print $1}')"
if [ "$GOT_SHA" != "$WINE_SHA256" ]; then
    die "SHA-256 mismatch for $ARCHIVE: got $GOT_SHA, expected $WINE_SHA256"
fi
say "verified $ARCHIVE (SHA-256 $GOT_SHA)"

cleanup() {
    [ ! -d "$STAGE_DIR" ] || rm -rf "$STAGE_DIR"
}
trap cleanup EXIT

rm -rf "$STAGE_DIR"
mkdir -p "$STAGE_DIR"

say "extracting Wine $WINE_VERSION ($WINE_SOURCE)"
tar --strip-components=1 -xf "$ARCHIVE" -C "$STAGE_DIR"

RAW_KB="$(du -sk "$STAGE_DIR" | awk '{print $1}')"

if [ "$KEEP_SDK" -eq 0 ]; then
    say "stripping build-time SDK, headers, docs, and unused static libraries"
    rm -rf \
        "$STAGE_DIR/include" \
        "$STAGE_DIR/share/man" \
        "$STAGE_DIR/share/doc" \
        "$STAGE_DIR/share/applications" \
        "$STAGE_DIR/lib/pkgconfig" \
        "$STAGE_DIR/lib64/pkgconfig"

    for dev_bin in \
        function_grep.pl \
        widl \
        winebuild \
        winecpp \
        winedump \
        wineg++ \
        winegcc \
        winemaker \
        wmc \
        wrc; do
        rm -f "$STAGE_DIR/bin/$dev_bin"
    done

    # Static PE import libraries (.a / .def) are only needed by winegcc at compile time.
    find "$STAGE_DIR" -type f \( -name '*.a' -o -name '*.def' \) -delete

    # Strip unused hardware/packet-capture Wine unixlibs so packaged installs do not
    # carry unnecessary host shared-library dependencies (libpcap, libusb, libsane, etc.).
    for unused_unix in \
        capi2032.so \
        gphoto2.so \
        opencl.so \
        sane.so \
        wineusb.so \
        winscard.so \
        wpcap.so; do
        rm -f "$STAGE_DIR/lib/wine/x86_64-unix/$unused_unix" \
            "$STAGE_DIR/lib64/wine/x86_64-unix/$unused_unix"
    done
fi

STRIPPED_KB="$(du -sk "$STAGE_DIR" | awk '{print $1}')"
say "runtime tree size: $((RAW_KB / 1024)) MiB raw -> $((STRIPPED_KB / 1024)) MiB stripped"

# Verify required core runtime binaries and audio/TLS/display unixlibs exist.
say "auditing Wine runtime modules and ELF constraints"
for req_bin in bin/wine bin/wineserver; do
    [ -x "$STAGE_DIR/$req_bin" ] || die "missing required Wine binary: $req_bin"
done

UNIX_DIR=""
for cand in "$STAGE_DIR/lib/wine/x86_64-unix" "$STAGE_DIR/lib64/wine/x86_64-unix"; do
    if [ -d "$cand" ]; then
        UNIX_DIR="$cand"
        break
    fi
done
[ -n "$UNIX_DIR" ] || die "could not locate wine x86_64-unix directory in extracted archive"

# Check for WinePulse audio driver and GnuTLS/bcrypt/secur32 TLS support.
PULSE_MOD="$(find "$UNIX_DIR" -maxdepth 1 \( -name 'winepulse.so' -o -name 'winepulse.drv.so' \) | sed -n '1p' || true)"
[ -n "$PULSE_MOD" ] || die "missing winepulse audio driver in $UNIX_DIR"

# Wine dlopens libgnutls.so.30 from secur32.so (and/or links it directly); verify GnuTLS
# support is compiled in, otherwise Apple HTTPS sign-in and streaming fail silently.
if [ ! -f "$UNIX_DIR/secur32.so" ] || ! grep -qa 'libgnutls\.so' "$UNIX_DIR/secur32.so"; then
    die "secur32.so missing GnuTLS support in $UNIX_DIR (required for Apple HTTPS)"
fi

# Audit every ELF file in the runtime:
#   1. Zero 32-bit ELF binaries/libraries (pure 64-bit host WoW64 requirement).
#   2. Every GLIBC symbol version <= MAX_GLIBC.
#   3. Collect external DT_NEEDED host libraries for manifest transparency.
AUDIT_JSON="$(
    python3 - "$STAGE_DIR" "$MAX_GLIBC" <<'PYEOF'
import json
import os
import re
import subprocess
import sys

stage_dir, max_glibc = sys.argv[1], sys.argv[2]

def ver_tuple(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in v.split("."))

elf_files = []
elf_non64 = []
for root, dirs, files in os.walk(stage_dir):
    dirs.sort()
    for name in sorted(files):
        p = os.path.join(root, name)
        if os.path.islink(p):
            continue
        try:
            with open(p, "rb") as f:
                hdr5 = f.read(5)
                if len(hdr5) >= 5 and hdr5[:4] == b"\x7fELF":
                    elf_files.append(p)
                    if hdr5[4] != 2:  # ELFCLASS64 == 2; ELFCLASS32 == 1
                        rel = os.path.relpath(p, stage_dir).replace(os.sep, "/")
                        elf_non64.append(f"{rel} (EI_CLASS={hdr5[4]})")
        except OSError:
            continue

if not elf_files:
    raise SystemExit("error: no ELF binaries found in Wine runtime")

if elf_non64:
    raise SystemExit(
        f"error: non-64-bit Linux ELF files found (expected pure 64-bit WoW64): {elf_non64[:5]}"
    )

c_env = {**os.environ, "LC_ALL": "C"}
max_found = None
max_found_file = None
needed_libs = set()
own_sonames = {os.path.basename(p) for p in elf_files}

for p in elf_files:
    rel = os.path.relpath(p, stage_dir).replace(os.sep, "/")
    dyn = subprocess.check_output(["readelf", "-d", p], text=True, stderr=subprocess.DEVNULL, env=c_env)
    for m in re.finditer(r"\(NEEDED\)\s+Shared library:\s+\[([^\]]+)\]", dyn):
        lib = m.group(1)
        if lib not in own_sonames:
            needed_libs.add(lib)

    vinfo = subprocess.check_output(["readelf", "--version-info", p], text=True, stderr=subprocess.DEVNULL, env=c_env)
    for m in re.finditer(r"GLIBC_(\d+(?:\.\d+)+)", vinfo):
        ver = m.group(1)
        if max_found is None or ver_tuple(ver) > ver_tuple(max_found):
            max_found = ver
            max_found_file = rel

if max_glibc and max_found and ver_tuple(max_found) > ver_tuple(max_glibc):
    raise SystemExit(
        f"error: {max_found_file} requires GLIBC_{max_found}, exceeding max {max_glibc}"
    )

print(
    json.dumps(
        {
            "elf_count": len(elf_files),
            "max_glibc": max_found,
            "max_glibc_file": max_found_file,
            "external_needed_libs": sorted(needed_libs),
        }
    )
)
PYEOF
)"

AUDIT_SUMMARY="$(
    python3 - "$AUDIT_JSON" <<'PYEOF'
import json, sys
d = json.loads(sys.argv[1])
print(f"{d['elf_count']} ELF files, max GLIBC {d['max_glibc']} ({d['max_glibc_file']}), {len(d['external_needed_libs'])} host libs")
PYEOF
)"
say "ELF audit passed: $AUDIT_SUMMARY"

say "assembling runtime in $OUT_DIR"
rm -rf "$OUT_DIR"
mkdir -p "$(dirname "$OUT_DIR")"
mv "$STAGE_DIR" "$OUT_DIR"

# Write manifest.json + SHA256SUMS for the assembled runtime.
python3 - "$OUT_DIR" "$WINE_SOURCE" "$WINE_VERSION" "$WINE_ASSET" "$WINE_URL" "$WINE_SHA256" "$WINE_LICENSE" "$RAW_KB" "$STRIPPED_KB" "$AUDIT_JSON" <<'PYEOF'
import hashlib
import json
import os
import sys

(
    out_dir,
    source,
    version,
    asset,
    url,
    source_sha256,
    license_id,
    raw_kb,
    stripped_kb,
    audit_json,
) = sys.argv[1:11]

audit = json.loads(audit_json)
file_count = 0
total_bytes = 0
key_files = {}
all_sums = {}

def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

for root, dirs, files in os.walk(out_dir):
    dirs.sort()
    for name in sorted(files):
        if name in ("manifest.json", "SHA256SUMS"):
            continue
        p = os.path.join(root, name)
        if os.path.islink(p):
            continue
        file_count += 1
        sz = os.path.getsize(p)
        total_bytes += sz
        rel = os.path.relpath(p, out_dir).replace(os.sep, "/")
        digest = sha256_file(p)
        all_sums[rel] = digest
        if rel in ("bin/wine", "bin/wineserver") or rel.endswith(("winepulse.so", "winepulse.drv.so")):
            key_files[rel] = {"sha256": digest, "size": sz}

manifest = {
    "schema_version": 1,
    "source": source,
    "version": version,
    "license": license_id,
    "upstream_archive": {
        "asset": asset,
        "url": url,
        "sha256": source_sha256,
    },
    "size_kib": {
        "raw": int(raw_kb),
        "stripped": int(stripped_kb),
        "regular_bytes": total_bytes,
        "regular_files": file_count,
    },
    "audit": audit,
    "key_files": key_files,
}

manifest_path = os.path.join(out_dir, "manifest.json")
with open(manifest_path, "w", encoding="utf-8") as f:
    json.dump(manifest, f, indent=2)
    f.write("\n")

sums_path = os.path.join(out_dir, "SHA256SUMS")
with open(sums_path, "w", encoding="utf-8") as f:
    for rel in sorted(all_sums):
        f.write(f"{all_sums[rel]}  {rel}\n")
    f.write(f"{sha256_file(manifest_path)}  manifest.json\n")
PYEOF

if [ "$MAKE_TARBALL" -eq 1 ]; then
    say "creating tarball $TARBALL"
    mkdir -p "$(dirname "$TARBALL")"
    tar \
        --sort=name \
        --mtime="@0" \
        --owner=0 --group=0 --numeric-owner \
        --mode='u+rw,go=rX,a-s' \
        -C "$OUT_DIR" \
        -cf - . | gzip -n >"$TARBALL"
    printf 'tarball: %s (%s)\n' "$TARBALL" "$(sha256sum "$TARBALL" | awk '{print $1}')" >&2
fi

say "done: $OUT_DIR"
