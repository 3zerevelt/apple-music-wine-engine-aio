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
    EXPECTED_APPIMAGE="AppleMusicWineEngineAIO-${VERSION}-linux-x86_64.AppImage"
    SHA256="$(
        python3 - "$SHA256SUMS_FILE" "$EXPECTED_APPIMAGE" <<'PYEOF'
import pathlib, re, sys

sums_path = pathlib.Path(sys.argv[1])
want_name = sys.argv[2]
matches = []
for raw in sums_path.read_text(encoding="utf-8").splitlines():
    line = raw.strip()
    if not line or line.startswith("#"):
        continue
    m = re.match(r"^([0-9A-Fa-f]{64})\s+\*?(\./)?(.+)$", line)
    if not m:
        continue
    digest, fname = m.group(1).lower(), m.group(3).strip()
    if fname == want_name:
        matches.append(digest)
if not matches:
    raise SystemExit(f"error: {sums_path} has no checksum entry for {want_name}")
if len(set(matches)) != 1:
    raise SystemExit(f"error: {sums_path} has conflicting checksum entries for {want_name}")
print(matches[0])
PYEOF
    )"
fi

[ -n "$SHA256" ] || die "provide --sha256 HEX or --sha256sums FILE"

python3 - "$REPO_ROOT" "$VERSION" "$SHA256" <<'PYEOF'
import base64
import os
import pathlib
import re
import tempfile
import sys

root = pathlib.Path(sys.argv[1])
appver = sys.argv[2]
sha_hex = sys.argv[3].strip().lower()

if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z][0-9A-Za-z.]*)?", appver):
    raise SystemExit(
        f"error: invalid version format {appver!r} (expected MAJOR.MINOR.PATCH or MAJOR.MINOR.PATCH-<letter>...)"
    )
if not re.fullmatch(r"[0-9a-f]{64}", sha_hex):
    raise SystemExit(f"error: invalid sha256 hex digest: {sha_hex!r}")

# Drop the hyphen without inserting a dot so pacman vercmp orders 0.1.0dev / 1.0.0rc.1 < final.
pkgver = appver.replace("-", "", 1)
sri_hash = "sha256-" + base64.b64encode(bytes.fromhex(sha_hex)).decode("ascii")

pkgbuild_path = root / "packaging/aur/PKGBUILD"
pb = pkgbuild_path.read_text(encoding="utf-8")
m_url = re.search(r'^url="([^"]+)"', pb, re.MULTILINE)
if not m_url:
    raise SystemExit("error: failed to parse url in packaging/aur/PKGBUILD")
pb_url = m_url.group(1)
pb, n1 = re.subn(r"^pkgver=.*$", f"pkgver={pkgver}", pb, count=1, flags=re.MULTILINE)
pb, n2 = re.subn(r"^_appver=.*$", f"_appver={appver}", pb, count=1, flags=re.MULTILINE)
pb, n3 = re.subn(r"^pkgrel=.*$", "pkgrel=1", pb, count=1, flags=re.MULTILINE)
pb, n4 = re.subn(r"^sha256sums=\('[^']*'\)$", f"sha256sums=('{sha_hex}')", pb, count=1, flags=re.MULTILINE)
if not (n1 and n2 and n3 and n4):
    raise SystemExit("error: failed to update expected fields in packaging/aur/PKGBUILD")

flake_path = root / "flake.nix"
fl = flake_path.read_text(encoding="utf-8")
fl, f1 = re.subn(r'appVersion = "[^"]*";', f'appVersion = "{appver}";', fl, count=1)
fl, f2 = re.subn(r'appImageHash = "[^"]*";', f'appImageHash = "{sri_hash}";', fl, count=1)
if not (f1 and f2):
    raise SystemExit("error: failed to update expected fields in flake.nix")

srcinfo_path = root / "packaging/aur/.SRCINFO"
si = None
if srcinfo_path.exists():
    si = srcinfo_path.read_text(encoding="utf-8")
    asset = f"AppleMusicWineEngineAIO-{appver}-linux-x86_64.AppImage"
    si, s1 = re.subn(r"^\tpkgver = .*$", f"\tpkgver = {pkgver}", si, count=1, flags=re.MULTILINE)
    si, s2 = re.subn(r"^\tpkgrel = .*$", "\tpkgrel = 1", si, count=1, flags=re.MULTILINE)
    si, s3 = re.subn(
        r"^\tsource = AppleMusicWineEngineAIO-.*$",
        f"\tsource = {asset}::{pb_url}/releases/download/v{appver}/{asset}",
        si,
        count=1,
        flags=re.MULTILINE,
    )
    si, s4 = re.subn(
        r"^\tnoextract = AppleMusicWineEngineAIO-.*$",
        f"\tnoextract = {asset}",
        si,
        count=1,
        flags=re.MULTILINE,
    )
    si, s5 = re.subn(r"^\tsha256sums = .*$", f"\tsha256sums = {sha_hex}", si, count=1, flags=re.MULTILINE)
    if not (s1 and s2 and s3 and s4 and s5):
        raise SystemExit("error: failed to update expected fields in packaging/aur/.SRCINFO")

def write_atomic(path: pathlib.Path, content: str) -> None:
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.tmp.", dir=str(path.parent))
    tmp_path = pathlib.Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
        mode = path.stat().st_mode & 0o777 if path.exists() else 0o644
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise

# All validations succeeded; write updated files atomically.
write_atomic(pkgbuild_path, pb)
write_atomic(flake_path, fl)
if si is not None:
    write_atomic(srcinfo_path, si)

print(f"updated PKGBUILD (pkgver={pkgver}, _appver={appver}) and flake.nix ({sri_hash})")
PYEOF

if command -v makepkg >/dev/null 2>&1; then
    TMP_SRCINFO="$(mktemp "$REPO_ROOT/packaging/aur/.SRCINFO.tmp.XXXXXX")"
    trap 'rm -f "$TMP_SRCINFO"' EXIT
    (cd "$REPO_ROOT/packaging/aur" && makepkg --printsrcinfo >"$TMP_SRCINFO")
    [ -s "$TMP_SRCINFO" ] || die "makepkg --printsrcinfo produced empty output"
    chmod 644 "$TMP_SRCINFO"
    mv -f "$TMP_SRCINFO" "$REPO_ROOT/packaging/aur/.SRCINFO"
    trap - EXIT
    printf 'regenerated packaging/aur/.SRCINFO via makepkg\n'
fi
