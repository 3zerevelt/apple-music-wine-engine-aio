// SPDX-License-Identifier: LGPL-2.1-or-later
// electron-builder configuration for Apple Music Wine Engine AIO Linux AppImage.
// Inherits Sidra's asarUnpack, files, icons, CastLabs electronDownload mirror,
// and AppImage toolset directly from upstream/sidra/package.json so upstream
// updates never drift and upstream/sidra stays completely unmodified.
"use strict";

const path = require("path");

const afterPack = require("./afterPack.cjs").default;
const sidraPkg = require(path.resolve(__dirname, "../upstream/sidra/package.json"));
const base = sidraPkg.build || {};

const mprisDest = "org.mpris.MediaPlayer2.applemusicwineengineaio";
const mprisCmd = (method) =>
  `dbus-send --print-reply --dest=${mprisDest} /org/mpris/MediaPlayer2 org.mpris.MediaPlayer2.Player.${method}`;

module.exports = {
  ...base,
  appId: "io.github.apple-music-wine-engine-aio",
  productName: "AppleMusicWineEngineAIO",
  copyright: "LGPL-2.1-or-later / BlueOak-1.0.0 - see bundled LICENSE and NOTICE.md",
  publish: [],
  extraMetadata: {
    name: "apple-music-wine-engine-aio",
    productName: "AppleMusicWineEngineAIO",
  },
  directories: {
    ...(base.directories || {}),
    output: "../../dist/appimage",
  },
  afterPack,
  afterSign: null,
  // afterPack moves resources/app.asar -> resources/sidra.asar and installs the
  // resources/app/ router so setup-ui and Sidra share one bundled Electron binary.
  disableSanityCheckAsar: true,
  extraResources: [
    { from: process.env.AM_BUILD_ENGINE_DIR || "../../dist/engine", to: "engine" },
    { from: process.env.AM_BUILD_WINE_DIR || "../../dist/wine", to: "wine" },
    { from: process.env.AM_BUILD_SETUP_DIR || "../../dist/setup/bin", to: "bin" },
    { from: "../../packaging/agent", to: "agent" },
    { from: "../../packaging/setup-ui", to: "setup-ui" },
    { from: "../../versions.json", to: "versions.json" },
  ],
  linux: {
    ...(base.linux || {}),
    target: [{ target: "AppImage", arch: ["x64"] }],
    executableName: "apple-music-wine-engine-aio",
    category: "Audio",
    desktop: {
      entry: {
        Name: "Apple Music Wine Engine AIO",
        Comment: "Unofficial all-in-one Linux packaging for Apple Music Wine Engine + Sidra",
        Categories: "AudioVideo;Audio;Player;",
        StartupWMClass: "apple-music-wine-engine-aio",
        Actions: "PlayPause;Next;Previous;Stop;Settings;Recover;",
        MimeType: "x-scheme-handler/itms;",
      },
      desktopActions: {
        PlayPause: { Name: "Play-Pause", Exec: mprisCmd("PlayPause") },
        Next: { Name: "Next", Exec: mprisCmd("Next") },
        Previous: { Name: "Previous", Exec: mprisCmd("Previous") },
        Stop: { Name: "Stop", Exec: mprisCmd("Stop") },
        Settings: { Name: "Audio & Engine Settings", Exec: "apple-music-wine-engine-aio --settings" },
        Recover: { Name: "Engine Recovery & Sign-In", Exec: "apple-music-wine-engine-aio --recover" },
      },
    },
  },
  appImage: {
    ...(base.appImage || {}),
    artifactName: "${productName}-${version}-linux-${arch}.${ext}",
  },
};
