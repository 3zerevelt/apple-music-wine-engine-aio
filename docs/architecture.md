# Architecture

Apple Music Wine Engine AIO wraps unmodified [Terrails/wine-engine-for-apple-music](https://github.com/Terrails/wine-engine-for-apple-music) and [Terrails/sidra](https://github.com/Terrails/sidra) (`wine-engine` branch) into a single self-contained Linux package.

## Runtime Stack

```
+------------------------------------------------------------------------------+
|  Apple Music Wine Engine AIO (AppImage / AUR / Nix / Flatpak prototype)      |
|                                                                              |
|  1. Entrypoint & Router                                                      |
|     - apple-music-wine-engine-aio (packaging/bin/launcher.sh)                |
|     - resources/app/main.js routes AM_SETUP_MODE -> resources/setup-ui/      |
|       or normal launch -> resources/sidra.asar (unmodified Sidra UI)         |
|       | HTTP/1.1 + JSON on 127.0.0.1:<port> (random 256-bit Bearer token)    |
|       v                                                                      |
|  2. Bundled Open-Source Runtime (read-only inside app bundle)                |
|     - resources/wine/    Stripped pure-WoW64 Wine (ELF64, max GLIBC_2.25)    |
|     - resources/bin/     Static musl Rust helper (aio-setup)                 |
|     - resources/engine/  Prebuilt LGPL shims & wrapper (zero patches):       |
|                          amd.exe, addroot.exe, libampulse.so (glibc <= 2.36),|
|                          ampkg.dll, amshim.dll, amps.dll, amcertreq.dll,     |
|                          webauthn.dll, bcp47mrm.dll                          |
|     - resources/agent/   Bundled amd / amd-env.sh / amd-signin / amctl       |
|       |                                                                      |
|       v                                                                      |
|  3. User-Owned XDG Data, Config, & Cache                                     |
|     - ~/.local/share/apple-music-wine-engine-aio/prefix/                     |
|         Sandboxed Wine prefix (no Z: drive), Apple Music MSIX, VC++ 2022,    |
|         AuthKit session, .aio-state.json                                     |
|     - ~/.config/apple-music-wine-engine-aio/{profile/,settings.json}         |
|     - ~/.cache/apple-music-wine-engine-aio/{logs/,engine-startup.json}       |
+------------------------------------------------------------------------------+
        |
        v  libampulse.so -> pipewire-pulse / PulseAudio -> PipeWire -> DAC
```

## Components

### 1. Prebuilt LGPL Engine (`scripts/build-engine.sh`, `containers/engine-builder.Containerfile`)
- Builds directly from a clean `git archive` of `upstream/wine-engine` with **zero local patches**.
- Split into two container targets so every binary stays portable across distros:
  - `elf-builder` (`debian:12-slim`): compiles `libampulse.so` capped at `<= GLIBC_2.36`.
  - `pe-builder` (`ubuntu:24.04` + WineHQ SDK): compiles `amd.exe`, `addroot.exe`, `ampkg.dll`, `amshim.dll`, `amps.dll`, `amcertreq.dll`, `webauthn.dll`, and `bcp47mrm.dll`.
- Build-time NuGet Windows SDK `.winmd` metadata is discarded before assembling `dist/engine/`.

### 2. Stripped Pure-WoW64 Wine Runtime (`scripts/build-wine.sh`)
- Downloads and SHA-256-verifies the pinned `Kron4ek/Wine-Builds` `amd64-wow64` release (`versions.json#runtime_wine`), strips headers, docs, dev tools, `.a`/`.def` libs, and unused hardware unixlibs (`capi2032`, `gphoto2`, `opencl`, `sane`, `wineusb`, `winscard`, `wpcap`).
- Audits every remaining ELF binary for zero 32-bit ELFs, `GLIBC <= 2.36`, `winepulse.so`, and GnuTLS support in `secur32.so`.
- No `dxvk` or host Vulkan driver is required (music videos render in Electron/Sidra; `AMPLibraryAgent.exe` is audio-only).

### 3. First-Run Setup Helper & Wizard (`tools/aio-setup/`, `packaging/setup-ui/`)
- Compiled static `musl` Rust binary (`aio-setup`, zero runtime Python/`winetricks`/`cabextract` dependencies) paired with a standalone Electron UI launched through `resources/app/main.js` (reusing the bundled CastLabs Electron binary with zero patches to `upstream/sidra`).
- On first launch (`launcher.sh` checks `aio-setup status`), the wizard:
  1. Fetches and SHA-256-verifies Microsoft Root CA 2011 and Apple Root CA.
  2. Resolves and downloads the pinned Apple Music for Windows `.msixbundle` via Microsoft DisplayCatalog + FE3 SOAP (strict TLS against the pinned Microsoft Root CA 2011), or accepts a local `.msix`/`.msixbundle`.
  3. Verifies `AppxSignature.p7x` (full PKCS#7 certificate chain + `AXCT`/`AXBM`/`AXCI` digests) and every 64 KiB block hash in `AppxBlockMap.xml`, plus pinned SHA-256 / `known-build.txt`.
  4. Downloads and SHA-256-verifies the pinned immutable `VC_redist.x64.exe` and extracts all 12 x64 VC++ 2022 DLLs natively from its embedded MS-CAB archives into `drive_c/windows/system32/`.
  5. Runs `wineboot -i`, applies native sandboxing (`dosdevices/z:` removed, `$HOME` symlinks replaced, `.update-timestamp=disable`), installs percent-decoded app files, patches `AMPLibraryAgent.exe` (`+ampkg.dll!ampkg_init`) and `AMPLibraryAgent.Proxies.dll` (`NdrStubCall3` → `NdrStubCall2`), registers COM/WinRT shims and Apple Root CA, prunes the temporary `downloads/` and `msix/` cache directories on success, and launches `amd.exe signin` for native Apple ID + 2FA authentication.
- On app upgrades, `launcher.sh` silently runs `aio-setup refresh-shims` whenever `resources/engine/manifest.json` changes, or shows a version-mismatch prompt if the pinned MSIX version changed.

### 4. Sample-Rate Switching & Startup Recovery (`packaging/agent/bin/amd`)
- Upstream `wine-engine` natively handles per-track sample-rate switching via `AM_AUDIO_RATE=track` (CoreMedia `AudioQueue*` + `AudioComponentInstanceNew` + `IMMNotificationClient::OnPropertyValueChanged`) and fixed rates via `AM_AUDIO_RATE=<Hz>` (`libampulse.so`).
- `aio-setup audio-probe` / `runtime-env` inspects `pw-metadata -n settings` (`clock.rate`, `clock.force-rate`, `clock.allowed-rates`), `pactl info`, and `{/etc,~/.config}/pipewire/pipewire-pulse.conf.d/` for conflicting `pulse.fix.rate` rules:
  - In `Auto` mode (default), `packaging/agent/bin/amd` exports `AM_AUDIO_RATE=track` only when PipeWire exposes `>= 2` allowed rates with `clock.force-rate == 0`, staying off on fixed-rate PipeWire or PulseAudio.
  - Users can switch `Auto / Always On / Off` in `--settings` (`settings.json`) or pass an explicit `AM_AUDIO_RATE` (`track`, `trace`, `0`, or a fixed Hz) in the environment.
- Startup failures retry up to 3 times, record strictly credential-sanitized diagnostics (`engine-startup.json`, stripping HTTP/cookie/token lines), and open `--recover` if startup fails.
