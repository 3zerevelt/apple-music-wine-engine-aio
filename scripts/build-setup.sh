#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Build and audit the compiled Rust setup helper (tools/aio-setup) into dist/setup/.
# In CI/releases, pass --target x86_64-unknown-linux-musl --require-static for a zero-libc static binary.
set -euo pipefail
export LC_ALL=C
umask 022

SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
CRATE_DIR="$REPO_ROOT/tools/aio-setup"

OUT_DIR="$REPO_ROOT/dist/setup"
TARBALL="$REPO_ROOT/dist/apple-music-aio-setup-linux-x64.tar.gz"
MAKE_TARBALL=1
TARGET=""
REQUIRE_STATIC=0
MAX_GLIBC=""

usage() {
    cat <<'EOF'
Usage: scripts/build-setup.sh [options]

Build tools/aio-setup into dist/setup/bin/aio-setup with manifest.json and SHA256SUMS.

Options:
  --target TRIPLE      Rust target triple (e.g. x86_64-unknown-linux-musl)
  --require-static     Fail unless resulting ELF has no PT_INTERP and no DT_NEEDED entries
  --max-glibc VER      Fail if dynamic ELF requires GLIBC newer than VER (e.g. 2.36)
  --out-dir DIR        Output directory (default: dist/setup)
  --tarball PATH       Output tarball path (default: dist/apple-music-aio-setup-linux-x64.tar.gz)
  --no-tarball         Skip tarball creation
  -h, --help           Show this help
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
        --target)
            [ $# -ge 2 ] && [ -n "$2" ] || die "--target requires a non-empty argument"
            TARGET="$2"
            shift 2
            ;;
        --require-static)
            REQUIRE_STATIC=1
            shift
            ;;
        --max-glibc)
            [ $# -ge 2 ] && [ -n "$2" ] || die "--max-glibc requires a non-empty argument"
            MAX_GLIBC="$2"
            shift 2
            ;;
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
assert_safe_clean_dir "--out-dir" "$OUT_DIR" "$CRATE_DIR"
if [ -n "$MAX_GLIBC" ] && [[ ! "$MAX_GLIBC" =~ ^[0-9]+(\.[0-9]+)+$ ]]; then
    die "invalid --max-glibc version: $MAX_GLIBC (expected numeric X.Y, e.g. 2.36)"
fi

unset AM_PREFIX WINEPREFIX WINEARCH

for tool in cargo rustc readelf python3 sha256sum tar; do
    command -v "$tool" >/dev/null 2>&1 || die "missing required tool: $tool"
done

CARGO_ARGS=(build --manifest-path "$CRATE_DIR/Cargo.toml" --release --locked)
if [ -n "$TARGET" ]; then
    CARGO_ARGS+=(--target "$TARGET")
fi

# When targeting musl and musl-gcc is available, wire ring/cc cleanly without requiring host musl-clang.
if [ "$TARGET" = "x86_64-unknown-linux-musl" ] && [ -z "${CC_x86_64_unknown_linux_musl:-}" ]; then
    if command -v musl-gcc >/dev/null 2>&1; then
        export CC_x86_64_unknown_linux_musl="musl-gcc"
    fi
fi

say "building aio-setup (${TARGET:-${CARGO_BUILD_TARGET:-host-default}})"
CARGO_JSON="$(mktemp "${TMPDIR:-/tmp}/aio-cargo-msg.XXXXXX")"
trap 'rm -f "$CARGO_JSON"' EXIT
cargo "${CARGO_ARGS[@]}" --message-format=json-render-diagnostics >"$CARGO_JSON"
BIN_SRC="$(
    python3 - "$CARGO_JSON" <<'PYEOF'
import json, sys

exes = []
with open(sys.argv[1], encoding="utf-8") as f:
    for raw in f:
        line = raw.strip()
        if not line.startswith("{"):
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        if (
            msg.get("reason") == "compiler-artifact"
            and msg.get("target", {}).get("name") == "aio-setup"
            and msg.get("executable")
        ):
            exes.append(msg["executable"])
if not exes:
    raise SystemExit("error: cargo did not report an aio-setup executable artifact")
print(exes[-1])
PYEOF
)"
rm -f "$CARGO_JSON"
trap - EXIT

[ -x "$BIN_SRC" ] || die "expected binary not found: $BIN_SRC"

IS_STATIC=0
READELF_D="$(readelf -d "$BIN_SRC")" || die "readelf -d failed on $BIN_SRC"
READELF_L="$(readelf -l "$BIN_SRC")" || die "readelf -l failed on $BIN_SRC"
NEEDED_LIBS="$(printf '%s\n' "$READELF_D" | sed -n 's/.*(NEEDED).*Shared library: \[\(.*\)\]/\1/p' || true)"
HAS_INTERP="$(printf '%s\n' "$READELF_L" | grep -c 'INTERP' || true)"
if [ "$HAS_INTERP" -eq 0 ] && [ -z "$NEEDED_LIBS" ]; then
    IS_STATIC=1
    say "ELF audit: static binary (no PT_INTERP, zero DT_NEEDED)"
else
    say "ELF audit: dynamic binary (NEEDED: $(printf '%s' "$NEEDED_LIBS" | tr '\n' ' '))"
    if [ "$REQUIRE_STATIC" -eq 1 ]; then
        die "--require-static set, but $BIN_SRC is dynamically linked"
    fi
fi

READELF_V="$(readelf --version-info "$BIN_SRC")" || die "readelf --version-info failed on $BIN_SRC"
MAX_VER="$(
    printf '%s\n' "$READELF_V" |
        grep -oE 'GLIBC_[0-9]+(\.[0-9]+)+' |
        sed 's/^GLIBC_//' |
        sort -Vu |
        tail -n 1 || true
)"
if [ -n "$MAX_GLIBC" ]; then
    if [ -n "$MAX_VER" ]; then
        highest="$(printf '%s\n%s\n' "$MAX_GLIBC" "$MAX_VER" | sort -V | tail -n 1)"
        if [ "$highest" != "$MAX_GLIBC" ]; then
            die "aio-setup requires GLIBC_$MAX_VER, exceeding --max-glibc $MAX_GLIBC"
        fi
        say "ELF audit: max GLIBC $MAX_VER (<= $MAX_GLIBC)"
    elif [ "$IS_STATIC" -eq 0 ]; then
        die "--max-glibc requested on dynamic binary $BIN_SRC, but readelf found no GLIBC version symbols"
    fi
fi

VER_OUT="$("$BIN_SRC" --version)"
say "smoke check: $VER_OUT"

rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR/bin"
install -m 755 "$BIN_SRC" "$OUT_DIR/bin/aio-setup"

RUSTC_VER="$(rustc --version)"
MANIFEST_TARGET="${TARGET:-${CARGO_BUILD_TARGET:-host}}"
python3 - "$OUT_DIR" "$MANIFEST_TARGET" "$IS_STATIC" "$MAX_VER" "$RUSTC_VER" "$VER_OUT" <<'PYEOF'
import hashlib, json, os, sys

out_dir, target, is_static, max_glibc, rustc_ver, ver_out = sys.argv[1:7]
bin_path = os.path.join(out_dir, "bin", "aio-setup")
h = hashlib.sha256(open(bin_path, "rb").read()).hexdigest()
size = os.path.getsize(bin_path)

manifest = {
    "schema_version": 1,
    "license": "LGPL-2.1-or-later",
    "version": ver_out,
    "target": target,
    "static": is_static == "1",
    "max_glibc": max_glibc or None,
    "rustc": rustc_ver,
    "files": {
        "bin/aio-setup": {
            "sha256": h,
            "size": size,
        }
    },
}
manifest_path = os.path.join(out_dir, "manifest.json")
with open(manifest_path, "w", encoding="utf-8") as f:
    json.dump(manifest, f, indent=2)
    f.write("\n")

m_sha = hashlib.sha256(open(manifest_path, "rb").read()).hexdigest()
with open(os.path.join(out_dir, "SHA256SUMS"), "w", encoding="utf-8") as f:
    f.write(f"{h}  bin/aio-setup\n")
    f.write(f"{m_sha}  manifest.json\n")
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
