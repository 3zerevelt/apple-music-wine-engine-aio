#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Build and audit the compiled Rust setup helper (tools/aio-setup) into dist/setup/.
# In CI/releases, pass --target x86_64-unknown-linux-musl --require-static for a zero-libc static binary.
set -euo pipefail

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
            [ $# -ge 2 ] || die "--target requires an argument"
            TARGET="$2"
            shift 2
            ;;
        --require-static)
            REQUIRE_STATIC=1
            shift
            ;;
        --max-glibc)
            [ $# -ge 2 ] || die "--max-glibc requires an argument"
            MAX_GLIBC="$2"
            shift 2
            ;;
        --out-dir)
            [ $# -ge 2 ] || die "--out-dir requires an argument"
            OUT_DIR="$2"
            shift 2
            ;;
        --tarball)
            [ $# -ge 2 ] || die "--tarball requires an argument"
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
    case "$1" in
        /*) printf '%s\n' "$1" ;;
        *) printf '%s/%s\n' "$PWD" "$1" ;;
    esac
}

OUT_DIR="$(abs_path "$OUT_DIR")"
TARBALL="$(abs_path "$TARBALL")"

unset AM_PREFIX WINEPREFIX WINEARCH

for tool in cargo rustc readelf python3 sha256sum tar; do
    command -v "$tool" >/dev/null 2>&1 || die "missing required tool: $tool"
done

CARGO_ARGS=(build --manifest-path "$CRATE_DIR/Cargo.toml" --release --locked)
if [ -n "$TARGET" ]; then
    CARGO_ARGS+=(--target "$TARGET")
    BIN_SRC="$CRATE_DIR/target/$TARGET/release/aio-setup"
else
    BIN_SRC="$CRATE_DIR/target/release/aio-setup"
fi

# When targeting musl and musl-gcc is available, wire ring/cc cleanly without requiring host musl-clang.
if [ "$TARGET" = "x86_64-unknown-linux-musl" ] && [ -z "${CC_x86_64_unknown_linux_musl:-}" ]; then
    if command -v musl-gcc >/dev/null 2>&1; then
        export CC_x86_64_unknown_linux_musl="musl-gcc"
    fi
fi

say "building aio-setup (${TARGET:-host-default})"
cargo "${CARGO_ARGS[@]}"

[ -x "$BIN_SRC" ] || die "expected binary not found: $BIN_SRC"

IS_STATIC=0
NEEDED_LIBS="$(readelf -d "$BIN_SRC" 2>/dev/null | sed -n 's/.*(NEEDED).*Shared library: \[\(.*\)\]/\1/p' || true)"
HAS_INTERP="$(readelf -l "$BIN_SRC" 2>/dev/null | grep -c 'INTERP' || true)"
if [ "$HAS_INTERP" -eq 0 ] && [ -z "$NEEDED_LIBS" ]; then
    IS_STATIC=1
    say "ELF audit: static binary (no PT_INTERP, zero DT_NEEDED)"
else
    say "ELF audit: dynamic binary (NEEDED: $(printf '%s' "$NEEDED_LIBS" | tr '\n' ' '))"
    if [ "$REQUIRE_STATIC" -eq 1 ]; then
        die "--require-static set, but $BIN_SRC is dynamically linked"
    fi
fi

MAX_VER="$(
    readelf --version-info "$BIN_SRC" 2>/dev/null |
        grep -oE 'GLIBC_[0-9]+(\.[0-9]+)+' |
        sed 's/^GLIBC_//' |
        sort -Vu |
        tail -n 1 || true
)"
if [ -n "$MAX_GLIBC" ] && [ -n "$MAX_VER" ]; then
    highest="$(printf '%s\n%s\n' "$MAX_GLIBC" "$MAX_VER" | sort -V | tail -n 1)"
    if [ "$highest" != "$MAX_GLIBC" ]; then
        die "aio-setup requires GLIBC_$MAX_VER, exceeding --max-glibc $MAX_GLIBC"
    fi
    say "ELF audit: max GLIBC $MAX_VER (<= $MAX_GLIBC)"
fi

VER_OUT="$("$BIN_SRC" --version)"
say "smoke check: $VER_OUT"

rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR/bin"
install -m 755 "$BIN_SRC" "$OUT_DIR/bin/aio-setup"

RUSTC_VER="$(rustc --version)"
python3 - "$OUT_DIR" "${TARGET:-host}" "$IS_STATIC" "$MAX_VER" "$RUSTC_VER" "$VER_OUT" <<'PYEOF'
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
        -C "$OUT_DIR" \
        -cf - . | gzip -n >"$TARBALL"
    printf 'tarball: %s (%s)\n' "$TARBALL" "$(sha256sum "$TARBALL" | awk '{print $1}')" >&2
fi

say "done: $OUT_DIR"
