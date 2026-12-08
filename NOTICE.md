# Third-Party Notices & Licenses

Apple Music Wine Engine AIO is an unofficial community all-in-one packaging project. It bundles unmodified open-source builds of two independent upstream projects via Git submodules and adds packaging, runtime assembly, and a first-run setup helper.

## Upstream Projects (Unmodified Submodules)

1. **`upstream/wine-engine`** - [Terrails/wine-engine-for-apple-music](https://github.com/Terrails/wine-engine-for-apple-music)
   - Author: Filip (`Terrails`)
   - License: **LGPL-2.1-or-later** (see `upstream/wine-engine/LICENSE`)
   - Pinned at `15246e3` (`main`).

2. **`upstream/sidra`** - [Terrails/sidra](https://github.com/Terrails/sidra) (`wine-engine` branch), forked from [wimpysworld/sidra](https://github.com/wimpysworld/sidra)
   - Authors: Martin Wimpress, Sidra contributors, and Filip (`Terrails`)
   - License: **Blue Oak Model License 1.0.0** (see `upstream/sidra/LICENSE`)
   - Pinned at `afc630a` (`wine-engine`).

## First-Party Packaging & Setup Code (`tools/aio-setup/`, `packaging/`, `scripts/`, `containers/`, `docs/`)

Licensed under **LGPL-2.1-or-later** (see `LICENSE`) to stay compatible with `upstream/wine-engine`. `tools/aio-setup` additionally links permissively licensed Rust crates (MIT / Apache-2.0 / ISC / MPL-2.0 - see `tools/aio-setup/Cargo.lock`).

## Bundled Open-Source Runtime Components (Release Artifacts Only; Not Committed to Git)

1. **Wine** - packaged from [Kron4ek/Wine-Builds](https://github.com/Kron4ek/Wine-Builds) `amd64-wow64`, pinned by SHA-256 in `versions.json`
   - License: **LGPL-2.1-or-later** (WineHQ; includes Wine's own clean-room LGPL `.winmd` files under `share/wine/winmd/`).
2. **Electron for Content Security (ECS)** - [castlabs/electron-releases](https://github.com/castlabs/electron-releases), pinned by `upstream/sidra/package.json`
   - License: **MIT** (Electron / Chromium third-party notices bundled inside the Electron runtime).

## Proprietary / Vendor Components (NOT Redistributed)

The following files are **never** included in this repository or its releases; on first run `aio-setup` downloads and cryptographically verifies them directly from official vendor endpoints (or build-time NuGet metadata is discarded before packaging):

- **Apple Music for Windows (`AppleInc.AppleMusicWin`)** - proprietary software of Apple Inc., subject to Apple's terms.
- **Apple Root CA** - distributed by Apple Inc. (`apple.com/certificateauthority/`).
- **Microsoft Root Certificate Authority 2011** - public Microsoft PKI root CA (`microsoft.com/pki/certs/`), SHA-256-verified to enforce strict TLS against Microsoft's Store FE3 endpoint and verify `AppxSignature.p7x`.
- **Microsoft Visual C++ Redistributable (`vcrun2022`)** - proprietary runtime of Microsoft Corporation (immutable `download.visualstudio.microsoft.com` URL pinned in `versions.json`).
- **Windows SDK / Windows App SDK `.winmd` metadata** - build-time only (used by CI to generate `amshim.dll`; never committed or bundled).
