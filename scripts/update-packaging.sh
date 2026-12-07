#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Synchronize release version and AppImage SHA-256 across:
#   - packaging/aur/PKGBUILD
#   - packaging/aur/.SRCINFO
#   - flake.nix
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

VERSION=""
SHA256=""
SHA256SUMS_FILE=""

usage() {
    cat <<'EOF'
Usage: scripts/update-packaging.sh --version VER (--sha256 HEX | --sha256sums FILE)

Updates packaging/aur/PKGBUILD, packaging/aur/.SRCINFO, and flake.nix for a release.

Options:
  --version VER        App version string (e.g. 0.1.0 or 0.1.0-dev; leading 'v' stripped)
  --sha256 HEX         64-char lowercase SHA-256 hex digest of the x86_64 AppImage
  --sha256sums FILE    Read AppImage SHA-256 from a SHA256SUMS file
  -h, --help           Show this help
EOF
}

die() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

while [ $# -gt 0 ]; do
    case "$1" in
        --version)
            [ $# -ge 2 ] || die "--version requires an argument"
            VERSION="${2#v}"
            shift 2
            ;;
        --sha256)
            [ $# -ge 2 ] || die "--sha256 requires an argument"
            SHA256="$2"
            shift 2
            ;;
        --sha256sums)
            [ $# -ge 2 ] || die "--sha256sums requires an argument"
            SHA256SUMS_FILE="$2"
            shift 2
            ;;
        -h | --help)
            usage
            exit 0
            ;;
        *)
            die "unknown option: $1"
            ;;
    esac
done

[ -n "$VERSION" ] || die "--version is required"

if [ -n "$SHA256SUMS_FILE" ]; then
    [ -f "$SHA256SUMS_FILE" ] || die "SHA256SUMS file not found: $SHA256SUMS_FILE"
    SHA256="$(awk '/\.AppImage$/ { print $1; exit }' "$SHA256SUMS_FILE")"
fi

[ -n "$SHA256" ] || die "provide --sha256 HEX or --sha256sums FILE"

python3 - "$REPO_ROOT" "$VERSION" "$SHA256" <<'PYEOF'
import base64
import pathlib
import re
import sys

root = pathlib.Path(sys.argv[1])
appver = sys.argv[2]
sha_hex = sys.argv[3].strip().lower()

if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?", appver):
    raise SystemExit(f"error: invalid version format: {appver!r}")
if not re.fullmatch(r"[0-9a-f]{64}", sha_hex):
    raise SystemExit(f"error: invalid sha256 hex digest: {sha_hex!r}")

pkgver = appver.replace("-", ".")
sri_hash = "sha256-" + base64.b64encode(bytes.fromhex(sha_hex)).decode("ascii")

pkgbuild_path = root / "packaging/aur/PKGBUILD"
pb = pkgbuild_path.read_text(encoding="utf-8")
pb, n1 = re.subn(r"^pkgver=.*$", f"pkgver={pkgver}", pb, count=1, flags=re.MULTILINE)
pb, n2 = re.subn(r"^_appver=.*$", f"_appver={appver}", pb, count=1, flags=re.MULTILINE)
pb, n3 = re.subn(r"^pkgrel=.*$", "pkgrel=1", pb, count=1, flags=re.MULTILINE)
pb, n4 = re.subn(r"^sha256sums=\('[^']*'\)$", f"sha256sums=('{sha_hex}')", pb, count=1, flags=re.MULTILINE)
if not (n1 and n2 and n3 and n4):
    raise SystemExit("error: failed to update expected fields in packaging/aur/PKGBUILD")
pkgbuild_path.write_text(pb, encoding="utf-8")

flake_path = root / "flake.nix"
fl = flake_path.read_text(encoding="utf-8")
fl, f1 = re.subn(r'appVersion = "[^"]*";', f'appVersion = "{appver}";', fl, count=1)
fl, f2 = re.subn(r'appImageHash = "[^"]*";', f'appImageHash = "{sri_hash}";', fl, count=1)
if not (f1 and f2):
    raise SystemExit("error: failed to update expected fields in flake.nix")
flake_path.write_text(fl, encoding="utf-8")

srcinfo_path = root / "packaging/aur/.SRCINFO"
if srcinfo_path.exists():
    si = srcinfo_path.read_text(encoding="utf-8")
    si = re.sub(r"^\tpkgver = .*$", f"\tpkgver = {pkgver}", si, flags=re.MULTILINE)
    si = re.sub(r"^\tpkgrel = .*$", "\tpkgrel = 1", si, flags=re.MULTILINE)
    si = re.sub(
        r"^\tsource = AppleMusicWineEngineAIO-.*$",
        f"\tsource = AppleMusicWineEngineAIO-{appver}-linux-x86_64.AppImage::https://github.com/3zerevelt/apple-music-wine-engine-aio/releases/download/v{appver}/AppleMusicWineEngineAIO-{appver}-linux-x86_64.AppImage",
        si,
        flags=re.MULTILINE,
    )
    si = re.sub(
        r"^\tnoextract = AppleMusicWineEngineAIO-.*$",
        f"\tnoextract = AppleMusicWineEngineAIO-{appver}-linux-x86_64.AppImage",
        si,
        flags=re.MULTILINE,
    )
    si = re.sub(r"^\tsha256sums = .*$", f"\tsha256sums = {sha_hex}", si, flags=re.MULTILINE)
    srcinfo_path.write_text(si, encoding="utf-8")

print(f"updated PKGBUILD (pkgver={pkgver}, _appver={appver}) and flake.nix ({sri_hash})")
PYEOF

if command -v makepkg >/dev/null 2>&1; then
    (cd "$REPO_ROOT/packaging/aur" && makepkg --printsrcinfo >.SRCINFO)
    printf 'regenerated packaging/aur/.SRCINFO via makepkg\n'
fi
