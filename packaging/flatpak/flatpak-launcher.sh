#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
# Flatpak entrypoint wrapper for Apple Music Wine Engine AIO.
# Runs inside the Flatpak bwrap sandbox and delegates to the bundled launcher.sh.
set -eu

APP_ID="io.github._3zerevelt.AppleMusicWineEngineAIO"
export AM_WEBUI_DESKTOP_ID="${AM_WEBUI_DESKTOP_ID:-$APP_ID}"

# Flatpak's bwrap sandbox forbids nested Chromium userns/SUID sandboxes.
# Prefer zypak-wrapper (from org.electronjs.Electron2.BaseApp) unless explicitly
# bypassed via AM_FLATPAK_NO_ZYPAK=1 (which falls back to --no-sandbox).
if [ "${AM_FLATPAK_NO_ZYPAK:-0}" = "1" ]; then
    unset AM_ELECTRON_WRAPPER
    export AM_ELECTRON_EXTRA_FLAGS="${AM_ELECTRON_EXTRA_FLAGS:+$AM_ELECTRON_EXTRA_FLAGS }--no-sandbox"
elif command -v zypak-wrapper >/dev/null 2>&1; then
    export AM_ELECTRON_WRAPPER="${AM_ELECTRON_WRAPPER:-zypak-wrapper}"
else
    unset AM_ELECTRON_WRAPPER
    export AM_ELECTRON_EXTRA_FLAGS="${AM_ELECTRON_EXTRA_FLAGS:+$AM_ELECTRON_EXTRA_FLAGS }--no-sandbox"
fi

exec /app/lib/apple-music-wine-engine-aio/apple-music-wine-engine-aio "$@"
