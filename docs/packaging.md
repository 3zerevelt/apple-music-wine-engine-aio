# Building, Testing, & Packaging

All external pins live in [versions.json](../versions.json) and are enforced by `scripts/check-versions.py`.

## Local Build & Verification

Clone with submodules (`git clone --recurse-submodules`, or run `git submodule update --init --recursive`). Build-only checks never touch any user Wine prefix (`AM_PREFIX` / `WINEPREFIX` are unset):

```sh
# 1. Lint pins, MSIX ABI contract, script tests, and Rust helper tests
python3 scripts/check-versions.py
python3 scripts/audit-msix-abi.py --verify-contract
python3 -m unittest -v scripts/test-audit-msix-abi.py scripts/test-scripts.py
cargo test --manifest-path tools/aio-setup/Cargo.toml --locked

# 2. Build the setup helper (add --target x86_64-unknown-linux-musl --require-static for portable releases)
bash scripts/build-setup.sh

# 3. Run offline mock-daemon, amctl, amd retry/redaction, and launcher smoke test
bash scripts/test-mock-daemon.sh --require-setup-bin

# 4. Build the complete LGPL engine bundle in containers (no host Wine SDK required)
docker build -f containers/engine-builder.Containerfile --target elf-builder -t aio-elf-builder .
docker build -f containers/engine-builder.Containerfile --target pe-builder -t aio-pe-builder .
mkdir -p build/elf .cache/wine-engine
docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$PWD:/workspace" -w /workspace \
  aio-elf-builder scripts/build-engine.sh --libampulse-only /workspace/build/elf/libampulse.so --max-glibc 2.36
docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$PWD:/workspace" -w /workspace \
  aio-pe-builder scripts/build-engine.sh --cache-dir /workspace/.cache/wine-engine --libampulse /workspace/build/elf/libampulse.so --max-glibc 2.36
#    (For quick offline host builds without amshim.dll when a host Wine SDK is installed,
#    use `bash scripts/build-engine.sh --skip-amshim --no-tarball` and pass
#    `--allow-incomplete-engine` to build-appimage.sh.)

# 5. Fetch, strip, and audit the pinned WoW64 Wine runtime
bash scripts/build-wine.sh

# 6. Assemble and smoke-test the Linux x86_64 AppImage (requires complete dist/engine, dist/wine, dist/setup)
bash scripts/build-appimage.sh --version 0.1.0-dev
```

For portable release binaries, CI compiles `libampulse.so` inside `containers/engine-builder.Containerfile` (`--target elf-builder`, Debian 12) and the Windows PE shims/wrapper inside `--target pe-builder` (Ubuntu 24.04 + WineHQ SDK), and compiles `aio-setup` against `x86_64-unknown-linux-musl`.

## CI Workflows (`.github/workflows/`)

- **`ci.yml`** (push / PR): `actionlint`, `check-versions.py`, `audit-msix-abi.py --verify-contract`, `shellcheck`, syntax checks, containerized LGPL engine build, static `musl` `aio-setup` build + tests, offline `test-mock-daemon.sh`, Nix flake check + `aio-setup` build, Sidra type-check + unit tests (plus optional `workflow_dispatch` live Sidra Xvfb smoke).
- **`release.yml`** (`v*` tags / manual dispatch): builds engine + Wine + static `aio-setup` + AppImage, verifies the AppImage across clean **Arch**, **Fedora**, and **Ubuntu LTS** containers (`scripts/test-distros.sh` - zero host Wine, `ldd`, bundled `wineboot --init`, real PipeWire dynamic & fixed 48 kHz, real PulseAudio, Xvfb `setup-ui`, Arch AUR `makepkg`/`namcap`/`pacman -U`) plus Nix FHS wrapping, and publishes a draft GitHub Release with `SHA256SUMS`.
- **`track-upstream.yml`** (weekly schedule / manual): runs `scripts/check-upstream.py` against upstream submodules, Microsoft DisplayCatalog/FE3, Kron4ek Wine, CastLabs Electron, immutable `vcrun2022`, and Apple Root CA, opening/updating an `upstream-drift` issue on drift.
- **`flatpak-spike.yml`** (manual): packages an AppImage into a single-file `.flatpak` on `org.freedesktop.Platform//25.08` + `org.electronjs.Electron2.BaseApp//25.08` and runs empirical `bwrap` sandbox probes.

## Packaging Targets

| Target | Location | Notes |
|---|---|---|
| **AppImage** (primary) | `packaging/electron-builder.cjs`, `packaging/afterPack.cjs` | Universal x86_64 bundle (~285 MiB). `afterPack.cjs` enforces a hard guard blocking any proprietary Apple/Microsoft files from entering `resources/`. |
| **AUR (`-bin`)** | `packaging/aur/PKGBUILD`, `packaging/aur/.SRCINFO` | Installs extracted AppImage under `/usr/lib/apple-music-wine-engine-aio/`, symlinks `/usr/bin/apple-music-wine-engine-aio`, desktop actions, icons, licenses (0 `namcap` errors). |
| **Nix Flake** | `flake.nix` | Exposes `packages.x86_64-linux.{default,apple-music-wine-engine-aio,aio-setup}`, `lib.mkAppImagePackage`, `apps`, and `devShells`. |
| **Flatpak** (prototype) | `packaging/flatpak/`, `scripts/build-flatpak.sh` | `Platform//25.08` + `Electron2.BaseApp//25.08`: WoW64 Wine `11.23`, `libampulse.so` `LD_PRELOAD`, and CastLabs Electron via `zypak-wrapper` pass in CI `bwrap`; pending live desktop PipeWire+WirePlumber playback check before release promotion. |

## Maintainer Maintenance Flows

- **Track upstream updates:** `python3 scripts/check-upstream.py` reports submodule, MSIX, Wine, Electron, VC++, and root CA drift against `versions.json`.
- **Audit a new Apple Music MSIX build:** `python3 scripts/audit-msix-abi.py --old <old.msix> --new <new.msix>` (requires `dnfile` and `pefile` from `upstream/wine-engine/requirements.txt`) diffs WinRT interface IIDs/vtables, enums, PE imports/exports, `AppxManifest.xml` COM servers, and `codehash.py` changes against `scripts/msix-abi-contract.json`.
- **Stamp a release into AUR & Nix:** after a tag build produces `SHA256SUMS`, run:
  ```sh
  bash scripts/update-packaging.sh --version <ver> --sha256sums <path/to/SHA256SUMS>
  python3 scripts/check-versions.py
  ```
