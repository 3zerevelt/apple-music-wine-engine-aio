# Apple Music Wine Engine AIO

> **Work in Progress - Unofficial.** Not affiliated with, endorsed by, or sponsored by Apple Inc. or Microsoft Corporation.
>
> All playback, DRM/FairPlay hosting, and desktop UI engineering is upstream work by Filip (`Terrails`) in **[Terrails/wine-engine-for-apple-music](https://github.com/Terrails/wine-engine-for-apple-music)** and **[Terrails/sidra](https://github.com/Terrails/sidra)** (`wine-engine` branch, forked from [wimpysworld/sidra](https://github.com/wimpysworld/sidra)). This repository focuses strictly on all-in-one Linux packaging.

## Aim

Package **unmodified** upstream `wine-engine-for-apple-music` and `sidra` into a polished, self-contained Linux desktop app that installs cleanly with no host Wine, compiler toolchain, Python dependencies, or manual terminal setup:

- **Zero patches to upstream:** both `upstream/wine-engine` and `upstream/sidra` are consumed verbatim via pinned Git submodules (including upstream's native per-track `AM_AUDIO_RATE=track` sample-rate switching).
- **Prebuilt open-source stack:** CI compiles the LGPL engine shims/wrapper (`amd.exe`, `libampulse.so`, `ampkg.dll`, `amshim.dll`, `amps.dll`, `amcertreq.dll`, stubs) and bundles them with a stripped, pinned pure-WoW64 Wine runtime and Sidra's Electron UI.
- **Guided first-run setup (no proprietary files redistributed):** a static Rust helper (`aio-setup`) and Electron wizard fetch, hash-verify, and Authenticode-verify the user's own official Apple Music for Windows MSIX package, Microsoft VC++ 2022 runtime, and Apple Root CA into an app-owned XDG Wine prefix on first launch.
- **Safe out-of-the-box audio defaults:** automatically enables upstream `AM_AUDIO_RATE=track` on multi-rate PipeWire systems while staying safely off on fixed-48 kHz PipeWire or PulseAudio, with an in-app settings view (`--settings`) and startup recovery view (`--recover`).

## Current Progress

- [x] **Prebuilt LGPL engine pipeline:** reproducible two-stage container build (`Debian 12` `libampulse.so` `glibc <= 2.36` + `Ubuntu 24.04` Wine SDK PE shims/wrapper) from unmodified `upstream/wine-engine`.
- [x] **Bundled pure-WoW64 Wine runtime:** pinned, stripped `Wine 11.23` (`34` ELF64 files, `max GLIBC_2.25`, zero `dxvk` required).
- [x] **Zero-dependency setup backend & wizard:** static `musl` `tools/aio-setup` (direct Microsoft Store DisplayCatalog + strict-TLS FE3 download, pure-Rust `AppxSignature.p7x` Authenticode + `AppxBlockMap.xml` block verification, native MS-CAB VC++ 2022 extraction, native Wine sandboxing, PE/COM registration, PipeWire probing) + Electron onboarding/settings/recovery UI (`packaging/setup-ui/`).
- [x] **Upstream `AM_AUDIO_RATE=track` hardware-verified:** verified unmodified `wine-engine@5c9742b` on PipeWire + USB DAC across `44.1 / 48 / 88.2 / 96 / 192 kHz` direct opens, bidirectional cross-rate gapless rollovers (`44.1 ↔ 96 kHz`), and `44.1 kHz` AAC output.
- [x] **Distribution targets & CI:** AppImage assembly (`scripts/build-appimage.sh`), Arch/Fedora/Ubuntu container verification, AUR `PKGBUILD`/`.SRCINFO`, Nix flake (`flake.nix`), upstream drift tracking (`scripts/check-upstream.py`), MSIX ABI audit tooling (`scripts/audit-msix-abi.py`), and prototype Flatpak `bwrap` manifest (`packaging/flatpak/`).
- [ ] **Remaining:** end-to-end polish, live Flatpak desktop PipeWire+WirePlumber check, and first public release.

## Repository Layout

| Path | Purpose |
|---|---|
| `upstream/wine-engine` | Submodule: [Terrails/wine-engine-for-apple-music](https://github.com/Terrails/wine-engine-for-apple-music) (unmodified, LGPL-2.1-or-later) |
| `upstream/sidra` | Submodule: [Terrails/sidra](https://github.com/Terrails/sidra) (`wine-engine` branch, unmodified, Blue Oak 1.0.0) |
| `versions.json` | Single source of truth pinning submodules, Wine runtime, build images, and runtime dependency checksums |
| `tools/aio-setup` | Compiled Rust setup & runtime helper (`aio-setup`, statically linked via `musl` in CI) |
| `packaging/` | AppImage (`electron-builder.cjs`, `afterPack.cjs`, `bin/launcher.sh`, `agent/`, `setup-ui/`), AUR, and Flatpak prototype |
| `containers/` | Reproducible Debian 12 + Ubuntu 24.04 engine builder container |
| `scripts/` | Build, verification, upstream tracking, MSIX ABI audit, and release-stamping scripts |
| `flake.nix` | Nix flake (`appimageTools.wrapType2`, `aio-setup`, `devShell`) |
| `docs/` | Concise technical docs: [architecture.md](docs/architecture.md) and [packaging.md](docs/packaging.md) |

## Legal & Licensing Boundary

- Proprietary Apple and Microsoft binaries (`.msix`, `.msixbundle`, `vcrun2022`, NuGet `.winmd` metadata) are **never** committed or attached to releases.
- FairPlay DRM, decryption, and Apple ID auth remain entirely inside Apple's own unmodified Windows binaries.
- See [NOTICE.md](NOTICE.md) for upstream attributions and licenses. First-party packaging and setup code is licensed under **LGPL-2.1-or-later**.
