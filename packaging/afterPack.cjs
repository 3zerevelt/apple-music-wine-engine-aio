// SPDX-License-Identifier: LGPL-2.1-or-later
"use strict";

const fs = require("fs");
const path = require("path");

const FORBIDDEN_EXTENSIONS = new Set([
  ".msix",
  ".msixbundle",
  ".appx",
  ".appxbundle",
  ".winmd",
  ".nupkg",
  ".cer",
]);

const FORBIDDEN_BASENAMES = new Set([
  "amp.services.dll",
  "amplibraryagent.exe",
  "amplibraryagent.proxies.dll",
  "vc_redist.x64.exe",
]);

function scanForbidden(rootDir, dir = rootDir) {
  const hits = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isSymbolicLink()) continue;
    if (entry.isDirectory()) {
      hits.push(...scanForbidden(rootDir, full));
      continue;
    }
    const rel = path.relative(rootDir, full).replace(/\\/g, "/");
    const lower = entry.name.toLowerCase();
    const ext = path.extname(lower);
    // Wine 11 ships its own LGPL clean-room metadata under wine/share/wine/winmd/.
    if (ext === ".winmd" && rel.startsWith("wine/share/wine/winmd/")) {
      continue;
    }
    if (FORBIDDEN_EXTENSIONS.has(ext) || FORBIDDEN_BASENAMES.has(lower)) {
      hits.push(full);
    }
  }
  return hits;
}

exports.default = async function afterPack(context) {
  if (context.electronPlatformName !== "linux") {
    return;
  }

  const appOutDir = context.appOutDir;
  const execName = context.packager.executableName;
  const binPath = path.join(appOutDir, execName);
  const realBinPath = path.join(appOutDir, `${execName}.bin`);
  const launcherSrc = path.resolve(__dirname, "bin", "launcher.sh");

  if (!fs.existsSync(binPath)) {
    throw new Error(`afterPack: expected Electron binary at ${binPath}`);
  }
  fs.renameSync(binPath, realBinPath);
  fs.copyFileSync(launcherSrc, binPath);
  fs.chmodSync(binPath, 0o755);

  const resourcesDir = path.join(appOutDir, "resources");

  // Electron unconditionally boots resources/app.asar when present, ignoring any
  // positional app path (such as resources/setup-ui). Move Sidra's archive to
  // resources/sidra.asar (keeping resources/app.asar.unpacked intact for Sidra's
  // paths.ts) and install a tiny router at resources/app/ that dispatches
  // AM_SETUP_MODE to resources/setup-ui/main.js and normal launches to Sidra.
  const origAsar = path.join(resourcesDir, "app.asar");
  const sidraAsar = path.join(resourcesDir, "sidra.asar");
  const routerDir = path.join(resourcesDir, "app");
  if (!fs.existsSync(origAsar)) {
    throw new Error(`afterPack: expected Sidra archive at ${origAsar}`);
  }
  fs.renameSync(origAsar, sidraAsar);
  fs.mkdirSync(routerDir, { recursive: true });
  const appVersion =
    (context.packager && context.packager.appInfo && context.packager.appInfo.version) ||
    "0.1.0-dev";
  fs.writeFileSync(
    path.join(routerDir, "package.json"),
    `${JSON.stringify(
      {
        name: "apple-music-wine-engine-aio",
        productName: "AppleMusicWineEngineAIO",
        version: appVersion,
        main: "main.js",
      },
      null,
      2,
    )}\n`,
    "utf8",
  );
  fs.writeFileSync(
    path.join(routerDir, "main.js"),
    [
      "// SPDX-License-Identifier: LGPL-2.1-or-later",
      '"use strict";',
      'const path = require("path");',
      "if (process.env.AM_SETUP_MODE) {",
      '  require(path.join(process.resourcesPath, "setup-ui", "main.js"));',
      "} else {",
      '  require(path.join(process.resourcesPath, "sidra.asar", "dist", "main.js"));',
      "}",
      "",
    ].join("\n"),
    "utf8",
  );

  for (const rel of [
    "agent/bin/amd",
    "agent/bin/amd-signin",
    "agent/bin/amctl",
    "bin/aio-setup",
    "wine/bin/wine",
    "wine/bin/wineserver",
  ]) {
    const target = path.join(resourcesDir, rel);
    if (!fs.existsSync(target)) {
      throw new Error(`afterPack: missing required bundled file: ${target}`);
    }
    fs.chmodSync(target, 0o755);
  }
  for (const rel of [
    "setup-ui/main.js",
    "setup-ui/preload.js",
    "setup-ui/index.html",
    "versions.json",
  ]) {
    const target = path.join(resourcesDir, rel);
    if (!fs.existsSync(target)) {
      throw new Error(`afterPack: missing required bundled file: ${target}`);
    }
  }

  const leaked = scanForbidden(resourcesDir);
  if (leaked.length > 0) {
    throw new Error(
      `afterPack: forbidden proprietary file(s) detected in AppImage resources: ${leaked.join(", ")}`,
    );
  }
};
