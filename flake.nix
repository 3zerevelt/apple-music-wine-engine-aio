# SPDX-License-Identifier: LGPL-2.1-or-later
{
  description = "Unofficial all-in-one Linux package for Apple Music Wine Engine + Sidra";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs { inherit system; };
      repoUrl = "https://github.com/3zerevelt/apple-music-wine-engine-aio";

      # Stamped by scripts/update-packaging.sh on release tags.
      appVersion = "0.1.0-dev";
      appImageHash = "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

      mkAppImagePackage =
        {
          pkgs ? import nixpkgs { inherit system; },
          version ? appVersion,
          src,
        }:
        let
          pname = "apple-music-wine-engine-aio";
          appimageContents = pkgs.appimageTools.extractType2 {
            inherit pname version src;
          };
        in
        pkgs.appimageTools.wrapType2 {
          inherit pname version src;

          extraPkgs =
            p:
            (with p; [
              alsa-lib
              at-spi2-atk
              at-spi2-core
              cairo
              cups
              curl
              dbus
              expat
              fontconfig
              freetype
              glib
              gnutls
              gtk3
              libdrm
              libGL
              libnotify
              libpulseaudio
              libsecret
              libxkbcommon
              mesa
              nspr
              nss
              pango
              pipewire
              procps
              pulseaudio
              udev
              util-linux
              wayland
              xdg-utils
              xorg.libX11
              xorg.libXcomposite
              xorg.libXcursor
              xorg.libXdamage
              xorg.libXext
              xorg.libXfixes
              xorg.libXi
              xorg.libXrandr
              xorg.libXrender
              xorg.libxcb
            ])
            ++ pkgs.lib.optional (p ? libgbm) p.libgbm;

          extraInstallCommands = ''
            install -Dm644 ${appimageContents}/apple-music-wine-engine-aio.desktop \
              "$out/share/applications/apple-music-wine-engine-aio.desktop"
            substituteInPlace "$out/share/applications/apple-music-wine-engine-aio.desktop" \
              --replace-fail 'Exec=AppRun %U' 'Exec=apple-music-wine-engine-aio %U'
            sed -i '/^X-AppImage-Version=/d' \
              "$out/share/applications/apple-music-wine-engine-aio.desktop"

            if [ -d ${appimageContents}/usr/share/icons/hicolor ]; then
              mkdir -p "$out/share/icons"
              cp -r ${appimageContents}/usr/share/icons/hicolor "$out/share/icons/"
              chmod -R u+w "$out/share/icons/hicolor"
            fi

            install -Dm644 ${appimageContents}/resources/engine/LICENSE \
              "$out/share/licenses/apple-music-wine-engine-aio/LICENSE"
            install -Dm644 ${appimageContents}/resources/engine/NOTICE.md \
              "$out/share/licenses/apple-music-wine-engine-aio/NOTICE.md"
            if [ -f ${appimageContents}/LICENSE.electron.txt ]; then
              install -Dm644 ${appimageContents}/LICENSE.electron.txt \
                "$out/share/licenses/apple-music-wine-engine-aio/LICENSE.electron.txt"
            fi
          '';

          meta = with pkgs.lib; {
            description = "Unofficial all-in-one Linux package for Apple Music Wine Engine + Sidra";
            homepage = repoUrl;
            license = [
              licenses.lgpl21Plus
              licenses.mit
            ];
            platforms = [ "x86_64-linux" ];
            mainProgram = "apple-music-wine-engine-aio";
          };
        };

      releaseAppImageSrc = pkgs.fetchurl {
        url = "${repoUrl}/releases/download/v${appVersion}/AppleMusicWineEngineAIO-${appVersion}-linux-x86_64.AppImage";
        hash = appImageHash;
      };

      aioSetupPkg = pkgs.rustPlatform.buildRustPackage {
        pname = "aio-setup";
        version = "0.1.0";
        src = pkgs.lib.fileset.toSource {
          root = ./.;
          fileset = pkgs.lib.fileset.unions [
            ./versions.json
            ./tools/aio-setup
          ];
        };
        cargoRoot = "tools/aio-setup";
        buildAndTestSubdir = "tools/aio-setup";
        cargoLock.lockFile = ./tools/aio-setup/Cargo.lock;
        meta = with pkgs.lib; {
          description = "Compiled zero-dependency setup & runtime helper for Apple Music Wine Engine AIO";
          homepage = repoUrl;
          license = licenses.lgpl21Plus;
          platforms = [ "x86_64-linux" ];
          mainProgram = "aio-setup";
        };
      };

      appleMusicAioPkg = mkAppImagePackage {
        inherit pkgs;
        version = appVersion;
        src = releaseAppImageSrc;
      };
    in
    {
      lib = {
        inherit mkAppImagePackage;
      };

      packages.${system} = {
        default = appleMusicAioPkg;
        apple-music-wine-engine-aio = appleMusicAioPkg;
        aio-setup = aioSetupPkg;
      };

      apps.${system} = {
        default = {
          type = "app";
          program = "${appleMusicAioPkg}/bin/apple-music-wine-engine-aio";
        };
        aio-setup = {
          type = "app";
          program = "${aioSetupPkg}/bin/aio-setup";
        };
      };

      devShells.${system}.default = pkgs.mkShell {
        packages = with pkgs; [
          actionlint
          cargo
          clippy
          curl
          jq
          nodejs_24
          python3
          rustc
          rustfmt
          shellcheck
        ];
      };
    };
}
