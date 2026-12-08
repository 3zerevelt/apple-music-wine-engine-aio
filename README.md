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

## Quickstart

### Build an AppImage

Prerequisites: `git`, `docker`, `cargo` / `rustc`, `node` 24, `curl`, `python3`, and `binutils` (`readelf`). No host Wine installation is required.

```sh
git clone --recurse-submodules https://github.com/3zerevelt/apple-music-wine-engine-aio.git
cd apple-music-wine-engine-aio

# 1. Build the LGPL engine in containers (Debian 12 libampulse + Ubuntu 24.04 Wine SDK PE shims)
docker build -f containers/engine-builder.Containerfile --target elf-builder -t aio-elf-builder .
docker build -f containers/engine-builder.Containerfile --target pe-builder -t aio-pe-builder .
mkdir -p build/elf .cache/wine-engine
docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$PWD:/workspace" -w /workspace \
  aio-elf-builder scripts/build-engine.sh --libampulse-only /workspace/build/elf/libampulse.so --max-glibc 2.36
docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$PWD:/workspace" -w /workspace \
  aio-pe-builder scripts/build-engine.sh --cache-dir /workspace/.cache/wine-engine --libampulse /workspace/build/elf/libampulse.so --max-glibc 2.36

# 2. Fetch & strip bundled Wine, build aio-setup, and assemble the AppImage
bash scripts/build-wine.sh
bash scripts/build-setup.sh
bash scripts/build-appimage.sh --version 0.1.0-dev
```

### Run & First-Time Setup

```sh
./dist/appimage/AppleMusicWineEngineAIO-*.AppImage
```

- **First launch:** the guided wizard downloads and cryptographically verifies Apple Music for Windows, VC++ 2022, and the Apple Root CA into `~/.local/share/apple-music-wine-engine-aio/prefix/` (or accepts a local `.msix`/`.msixbundle`), then opens Apple's native Apple ID + 2FA sign-in.
- **Web UI sign-in:** once Sidra opens, sign in on the Apple Music web view as well (the audio engine and web UI keep separate sessions).
- **Useful flags:** `--settings` (audio / PipeWire sample-rate matching), `--recover` (diagnostics and repair), `--signin` (re-authenticate the audio engine), `--status`, `--audio-probe`.

### Storage & Footprint

All runtime state lives under standard XDG directories (nothing is written outside them or inside the AppImage):

| Path | Contents | Typical Size |
|---|---|---|
| `AppleMusicWineEngineAIO-*.AppImage` | Bundled Sidra UI, CastLabs Electron, LGPL shims, stripped WoW64 Wine, `aio-setup` | ~290 MiB |
| `~/.local/share/apple-music-wine-engine-aio/prefix/` | Sandboxed Wine prefix (no `Z:` drive), Apple Music app, VC++ 2022, AuthKit session, stream cache | ~1.5 GiB |
| `~/.config/apple-music-wine-engine-aio/` | Electron web UI profile (`profile/`) and audio settings (`settings.json`) | ~80 MiB |
| `~/.cache/apple-music-wine-engine-aio/` | Rotated engine logs (`logs/`), wizard profile (`setup-profile/`), and verified root CAs (`certs/`) | ~10 MiB steady (~880 MiB peak during setup) |

- **Automatic setup-cache cleanup (and side effect):** after setup or repair succeeds, `aio-setup` removes the temporary installer downloads (`downloads/`, ~436 MiB) and unpacked MSIX staging tree (`msix/`, ~445 MiB) from `~/.cache/apple-music-wine-engine-aio/`. As a result, running **Repair / Re-Install Engine** (`--settings` / `--recover`) later will re-download Apple Music and VC++ 2022 from Microsoft's servers unless you supply a local `.msix`/`.msixbundle` file. (If setup fails mid-way, cached downloads are kept so **Retry** can resume without re-downloading.)
- **Clean uninstall:** remove the AppImage and the three `apple-music-wine-engine-aio` XDG directories above.

For offline verification tests, static `musl` release builds, AUR, Nix, and CI workflows, see [docs/packaging.md](docs/packaging.md).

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
- See [NOTICE.md](NOTICE.md) for upstream attributions and licenses. First-party packaging and setup code is licensed under **[LGPL-2.1-or-later](LICENSE)**.
