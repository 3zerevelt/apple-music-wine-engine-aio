// SPDX-License-Identifier: LGPL-2.1-or-later
"use strict";

const { app, BrowserWindow, clipboard, dialog, ipcMain, nativeTheme } = require("electron");
const { execFile, spawn } = require("child_process");
const fs = require("fs");
const path = require("path");

const EXIT_LAUNCH = 0;
const EXIT_CANCELLED = 10;
const EXIT_CLOSE_ONLY = 11;

if (process.platform === "linux") {
  app.commandLine.appendSwitch(
    "enable-features",
    "UseOzonePlatform,WaylandWindowDecorations",
  );
  app.commandLine.appendSwitch(
    "disable-features",
    "MediaSessionService,WaylandWpColorManagerV1",
  );
  const desktopId = process.env.AM_WEBUI_DESKTOP_ID || "apple-music-wine-engine-aio";
  app.setDesktopName(`${desktopId}.desktop`);
}

function resolveBundleDir() {
  if (process.env.AM_BUNDLE_DIR && fs.existsSync(process.env.AM_BUNDLE_DIR)) {
    return process.env.AM_BUNDLE_DIR;
  }
  return path.resolve(__dirname, "..");
}

function resolveSetupBin() {
  if (process.env.AM_SETUP_BIN && fs.existsSync(process.env.AM_SETUP_BIN)) {
    return process.env.AM_SETUP_BIN;
  }
  return path.join(resolveBundleDir(), "bin", "aio-setup");
}

function loadVersionsSummary() {
  const bundleDir = resolveBundleDir();
  const candidates = [
    process.env.AM_VERSIONS_FILE,
    path.join(bundleDir, "versions.json"),
    path.resolve(__dirname, "../../versions.json"),
  ].filter(Boolean);

  for (const p of candidates) {
    try {
      const raw = JSON.parse(fs.readFileSync(p, "utf8"));
      return {
        appleMusicVersion: raw?.runtime_deps?.apple_music?.version || "unknown",
        appleMusicSizeMb: Math.round(
          (raw?.runtime_deps?.apple_music?.fe3?.bundle_size || 437_000_000) /
            (1024 * 1024),
        ),
        vcrunVersion: raw?.runtime_deps?.vcrun2022?.version || "unknown",
        wineVersion: raw?.runtime_wine?.version || "unknown",
      };
    } catch {
      // Try next candidate
    }
  }
  return {
    appleMusicVersion: "1.1792.x",
    appleMusicSizeMb: 437,
    vcrunVersion: "2022",
    wineVersion: "11.x",
  };
}

function execHelperJson(args, timeoutMs = 15_000) {
  return new Promise((resolve, reject) => {
    const bin = resolveSetupBin();
    execFile(
      bin,
      args,
      { env: process.env, timeout: timeoutMs },
      (err, stdout, stderr) => {
        if (err) {
          reject(new Error(stderr.trim() || err.message));
          return;
        }
        try {
          resolve(JSON.parse(stdout));
        } catch (parseErr) {
          reject(new Error(`Invalid helper JSON: ${parseErr.message}`));
        }
      },
    );
  });
}

function queryStatus() {
  return execHelperJson(["status", "--json"]);
}

let mainWindow = null;
let activeChild = null;
let activeKillPromise = null;
let exitCodeOnClose = EXIT_CANCELLED;
let exitingAfterClose = false;

function killActiveChildAndWait(timeoutMs = 2500) {
  if (activeKillPromise) return activeKillPromise;
  const child = activeChild;
  if (!child || child.exitCode !== null || child.signalCode !== null) {
    activeChild = null;
    return Promise.resolve();
  }
  activeKillPromise = new Promise((resolve) => {
    let settled = false;
    const finish = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (activeChild === child) activeChild = null;
      activeKillPromise = null;
      resolve();
    };
    child.once("close", finish);
    child.once("exit", finish);
    const timer = setTimeout(() => {
      try {
        child.kill("SIGKILL");
      } catch {
        // Ignore if already exited
      }
      finish();
    }, timeoutMs);
    try {
      child.kill("SIGTERM");
    } catch {
      finish();
    }
  });
  return activeKillPromise;
}

function runHelper(args, eventChannel) {
  return new Promise((resolve) => {
    if (activeChild) {
      resolve({ ok: false, error: "Another setup operation is already running." });
      return;
    }

    const bin = resolveSetupBin();
    const child = spawn(bin, args, {
      env: process.env,
      stdio: ["ignore", "pipe", "pipe"],
    });
    activeChild = child;

    let stdoutBuf = "";
    let stderrTail = "";
    let lastError = null;
    let doneStatus = null;

    const sendEvent = (ev) => {
      if (mainWindow && !mainWindow.isDestroyed()) {
        mainWindow.webContents.send(eventChannel, ev);
      }
    };

    child.stdout.setEncoding("utf8");
    child.stdout.on("data", (chunk) => {
      stdoutBuf += chunk;
      let idx;
      while ((idx = stdoutBuf.indexOf("\n")) !== -1) {
        const line = stdoutBuf.slice(0, idx).trim();
        stdoutBuf = stdoutBuf.slice(idx + 1);
        if (!line) continue;
        try {
          const ev = JSON.parse(line);
          if (ev.type === "error" && ev.message) {
            lastError = ev.message;
          } else if (ev.type === "done" && ev.status) {
            doneStatus = ev.status;
          }
          sendEvent(ev);
        } catch {
          sendEvent({ type: "info", message: line });
        }
      }
    });

    child.stderr.setEncoding("utf8");
    child.stderr.on("data", (chunk) => {
      stderrTail = (stderrTail + chunk).slice(-4000);
    });

    child.on("error", (err) => {
      if (activeChild === child) activeChild = null;
      resolve({ ok: false, error: `Failed to launch setup helper: ${err.message}` });
    });

    child.on("close", (code) => {
      if (activeChild === child) activeChild = null;
      if (code === 0) {
        resolve({ ok: true, status: doneStatus });
      } else {
        resolve({
          ok: false,
          error: lastError || stderrTail.trim() || `Setup helper exited with code ${code}`,
        });
      }
    });
  });
}

function createWindow() {
  const isDark = nativeTheme.shouldUseDarkColors;
  const mode = process.env.AM_SETUP_MODE || "auto";
  const titles = {
    settings: "Apple Music Wine Engine AIO - Audio & Engine Settings",
    mismatch: "Apple Music Wine Engine AIO - Version Update",
    recover: "Apple Music Wine Engine AIO - Engine Recovery",
  };
  mainWindow = new BrowserWindow({
    width: 620,
    height: 640,
    minWidth: 540,
    minHeight: 540,
    resizable: true,
    center: true,
    autoHideMenuBar: true,
    title: titles[mode] || "Apple Music Wine Engine AIO - Setup",
    backgroundColor: isDark ? "#141416" : "#f5f5f7",
    webPreferences: {
      preload: path.join(__dirname, "preload.js"),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  });

  mainWindow.loadFile(path.join(__dirname, "index.html"));

  const smokeExitMs = Number.parseInt(process.env.AM_SETUP_SMOKE_EXIT_MS || "", 10);
  if (Number.isFinite(smokeExitMs) && smokeExitMs > 0) {
    mainWindow.webContents.once("did-fail-load", (_ev, code, desc) => {
      console.error(`setup-ui: smoke load failed (${code}: ${desc})`);
      exitCodeOnClose = 1;
      app.exit(1);
    });
    mainWindow.webContents.once("did-finish-load", async () => {
      try {
        const status = await queryStatus();
        console.log(
          `setup-ui: smoke ok (mode=${mode}, backend=${status?.audio?.backend || "unknown"})`,
        );
        setTimeout(() => {
          exitCodeOnClose = EXIT_CLOSE_ONLY;
          if (mainWindow && !mainWindow.isDestroyed()) {
            mainWindow.close();
          } else {
            app.exit(EXIT_CLOSE_ONLY);
          }
        }, smokeExitMs);
      } catch (err) {
        console.error(`setup-ui: smoke status check failed: ${err.message}`);
        exitCodeOnClose = 1;
        app.exit(1);
      }
    });
  }

  mainWindow.on("closed", () => {
    void killActiveChildAndWait();
    mainWindow = null;
  });
}

ipcMain.handle("setup:get-initial-state", async () => {
  const versions = loadVersionsSummary();
  const mode = process.env.AM_SETUP_MODE || "auto";
  try {
    const status = await queryStatus();
    return { ok: true, status, versions, mode };
  } catch (err) {
    return { ok: false, error: err.message, versions, mode };
  }
});

ipcMain.handle("setup:refresh-status", async () => {
  try {
    const status = await queryStatus();
    return { ok: true, status };
  } catch (err) {
    return { ok: false, error: err.message };
  }
});

ipcMain.handle("setup:pick-msix", async () => {
  if (!mainWindow) return { canceled: true };
  const result = await dialog.showOpenDialog(mainWindow, {
    title: "Select Apple Music Package (.msix or .msixbundle)",
    properties: ["openFile"],
    filters: [
      { name: "Apple Music Windows Package", extensions: ["msixbundle", "Msixbundle", "msix"] },
      { name: "All Files", extensions: ["*"] },
    ],
  });
  if (result.canceled || !result.filePaths.length) {
    return { canceled: true };
  }
  return { canceled: false, filePath: result.filePaths[0] };
});

ipcMain.handle("setup:bootstrap", async (_event, opts) => {
  const args = ["bootstrap", "--json-progress"];
  if (opts && opts.localMsix) {
    args.push("--msix", String(opts.localMsix));
  }
  if (opts && opts.allowUntested) {
    args.push("--allow-untested");
  }
  return runHelper(args, "setup:progress");
});

ipcMain.handle("setup:signin", async () => {
  return runHelper(["signin", "--json-progress"], "setup:progress");
});

ipcMain.handle("setup:save-settings", async (_event, opts) => {
  const args = ["settings", "set", "--json"];
  if (opts && typeof opts.dynamicSampleRate === "string") {
    args.push("--dynamic-rate", opts.dynamicSampleRate);
  }
  if (opts && typeof opts.acceptVersion === "string" && opts.acceptVersion.length > 0) {
    args.push("--accept-version", opts.acceptVersion);
  }
  if (
    opts &&
    typeof opts.acceptExpectedVersion === "string" &&
    opts.acceptExpectedVersion.length > 0
  ) {
    args.push("--accept-expected-version", opts.acceptExpectedVersion);
  }
  if (opts && opts.clearAcceptVersion === true) {
    args.push("--clear-accept-version");
  }
  try {
    const settings = await execHelperJson(args);
    const status = await queryStatus();
    return { ok: true, settings, status };
  } catch (err) {
    return { ok: false, error: err.message };
  }
});

ipcMain.handle("setup:clean-session", async () => {
  return runHelper(["clean-session", "--json-progress"], "setup:progress");
});

ipcMain.handle("setup:refresh-shims", async () => {
  const res = await runHelper(["refresh-shims", "--force", "--json-progress"], "setup:progress");
  if (res.ok) {
    try {
      res.status = await queryStatus();
    } catch {
      // ignore
    }
  }
  return res;
});

ipcMain.handle("setup:copy-text", async (_event, text) => {
  clipboard.writeText(String(text || ""));
  return { ok: true };
});

ipcMain.handle("setup:cancel-op", async () => {
  await killActiveChildAndWait();
  return { ok: true };
});

ipcMain.handle("setup:finish-launch", async () => {
  exitCodeOnClose = EXIT_LAUNCH;
  if (mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.close();
  } else {
    app.quit();
  }
  return { ok: true };
});

ipcMain.handle("setup:finish-close", async () => {
  exitCodeOnClose = EXIT_CLOSE_ONLY;
  if (mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.close();
  } else {
    app.quit();
  }
  return { ok: true };
});

ipcMain.handle("setup:quit-cancel", async () => {
  exitCodeOnClose = EXIT_CANCELLED;
  await killActiveChildAndWait();
  app.quit();
  return { ok: true };
});

app.whenReady().then(() => {
  createWindow();
});

app.on("window-all-closed", () => {
  if (exitingAfterClose) return;
  exitingAfterClose = true;
  killActiveChildAndWait().finally(() => {
    app.exit(exitCodeOnClose);
  });
});
