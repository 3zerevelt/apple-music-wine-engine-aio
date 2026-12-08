#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Host/CI driver for multi-distro container testing (Arch, Fedora, Ubuntu LTS).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

APPIMAGE=""
DISTROS=()
RUNTIME=""

usage() {
    cat <<'EOF'
Usage: scripts/test-distros.sh [options] [arch|fedora|ubuntu ...]

Run scripts/distro-container-check.sh inside clean Linux containers against an AppImage.

Options:
  --appimage PATH     Path to AppleMusicWineEngineAIO-*.AppImage (auto-detected in dist/appimage/)
  --runtime BIN       Container runtime (docker or podman; auto-detected)
  -h, --help          Show this help
EOF
}

die() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

while [ $# -gt 0 ]; do
    case "$1" in
        --appimage)
            [ $# -ge 2 ] && [ -n "$2" ] || die "--appimage requires a non-empty argument"
            APPIMAGE="$2"
            shift 2
            ;;
        --runtime)
            [ $# -ge 2 ] && [ -n "$2" ] || die "--runtime requires a non-empty argument"
            RUNTIME="$2"
            shift 2
            ;;
        -h | --help)
            usage
            exit 0
            ;;
        arch | fedora | ubuntu)
            DISTROS+=("$1")
            shift
            ;;
        *)
            die "unknown option or distro: $1"
            ;;
    esac
done

if [ "${#DISTROS[@]}" -eq 0 ]; then
    DISTROS=(arch fedora ubuntu)
fi

if [ -z "$RUNTIME" ]; then
    if command -v docker >/dev/null 2>&1; then
        RUNTIME="docker"
    elif command -v podman >/dev/null 2>&1; then
        RUNTIME="podman"
    else
        die "neither docker nor podman found on PATH"
    fi
fi

if [ -z "$APPIMAGE" ]; then
    APPIMAGE="$(find "$REPO_ROOT/dist/appimage" -maxdepth 1 -type f -name '*.AppImage' | head -n 1 || true)"
fi
[ -n "$APPIMAGE" ] && [ -f "$APPIMAGE" ] || die "AppImage not found (pass --appimage PATH or run scripts/build-appimage.sh)"
APPIMAGE="$(readlink -f "$APPIMAGE")"

image_for() {
    case "$1" in
        arch) echo "archlinux:latest" ;;
        fedora) echo "fedora:latest" ;;
        ubuntu) echo "ubuntu:24.04" ;;
        *) die "unknown distro: $1" ;;
    esac
}

RUNTIME_ARGS=(run --rm)
if [ "$(basename "$RUNTIME")" = "podman" ]; then
    # Allow read-only bind mounts on SELinux-enforcing hosts without relabeling $REPO_ROOT.
    RUNTIME_ARGS+=(--security-opt label=disable)
fi

for d in "${DISTROS[@]}"; do
    img="$(image_for "$d")"
    printf '==> Running %s container verification (%s)\n' "$d" "$img" >&2
    "$RUNTIME" "${RUNTIME_ARGS[@]}" \
        -v "$APPIMAGE:/work/appimage.AppImage:ro" \
        -v "$REPO_ROOT:/work/repo:ro" \
        "$img" \
        bash /work/repo/scripts/distro-container-check.sh "$d"
done
