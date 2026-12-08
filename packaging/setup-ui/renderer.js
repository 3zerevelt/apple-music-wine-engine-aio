// SPDX-License-Identifier: LGPL-2.1-or-later
"use strict";

(() => {
  const WIZARD_STEPS = ["welcome", "install", "signin", "ready"];
  const ALL_VIEWS = [...WIZARD_STEPS, "settings", "mismatch", "recover"];
  let selectedMsixPath = null;
  let lastStatus = null;
  let currentMode = "auto";
  let currentDiagText = "";

  const $ = (id) => document.getElementById(id);

  const REASON_LABELS = {
    prefix_missing: "Apple Music engine files are missing from the prefix",
    lock_busy: "Another Apple Music engine process is stuck holding the prefix lock",
    port_busy: "Local API port is already in use",
    agent_timeout: "AMPLibraryAgent did not start within 30 seconds",
    wine_start_failed: "Wine engine exited before reaching ready state",
    shims_refresh_failed: "Could not refresh bundled LGPL compatibility shims",
    version_mismatch: "Installed Apple Music build does not match expected version",
  };

  function showView(view) {
    const isWizard = WIZARD_STEPS.includes(view);
    const stepper = $("stepper");
    stepper.classList.toggle("hidden", !isWizard);

    const subtitleMap = {
      settings: "Audio & Engine Settings",
      mismatch: "Engine Version Check",
      recover: "Engine Diagnostics & Recovery",
    };
    $("header-subtitle").textContent =
      subtitleMap[view] || "First-Run Lossless Engine Setup";

    const targetIdx = WIZARD_STEPS.indexOf(view);
    for (const v of ALL_VIEWS) {
      $(`view-${v}`).classList.toggle("active", v === view);
    }
    if (isWizard) {
      for (const li of document.querySelectorAll("#stepper li")) {
        const idx = WIZARD_STEPS.indexOf(li.dataset.step);
        li.classList.toggle("active", idx === targetIdx);
        li.classList.toggle("done", idx < targetIdx);
      }
    }
  }

  function appendLog(msg, level = "info") {
    const box = $("install-log");
    const div = document.createElement("div");
    div.className = `log-line ${level}`;
    div.textContent = msg;
    box.appendChild(div);
    while (box.childElementCount > 150) {
      box.removeChild(box.firstElementChild);
    }
    box.scrollTop = box.scrollHeight;
  }

  function formatProgress(ev) {
    if (ev.id === "download_msix" || ev.id === "download_vcredist") {
      const doneMb = (ev.done / (1024 * 1024)).toFixed(1);
      if (ev.total) {
        const totMb = (ev.total / (1024 * 1024)).toFixed(1);
        const pct = ev.percent != null ? ev.percent.toFixed(1) : "0.0";
        return `${pct}% - ${doneMb} / ${totMb} MiB`;
      }
      return `${doneMb} MiB downloaded`;
    }
    if (ev.total) {
      const pct = ev.percent != null ? ev.percent.toFixed(0) : "0";
      return `${pct}% (${ev.done} / ${ev.total})`;
    }
    return `${ev.done}`;
  }

  function updateLocalFileUI() {
    const banner = $("local-file-banner");
    const btnStart = $("btn-start-install");
    if (selectedMsixPath) {
      const base = selectedMsixPath.split(/[\\/]/).pop();
      $("local-file-name").textContent = base;
      banner.classList.remove("hidden");
      btnStart.textContent = "Install Local Package";
    } else {
      banner.classList.add("hidden");
      btnStart.textContent = "Download & Set Up";
    }
  }

  function formatEffectiveAudio(st) {
    const rt = st?.runtime_env;
    if (!rt) return "Unknown";
    if (rt.dynamic_rate_enabled) {
      const rates = (rt.allowed_rates || [])
        .map((r) => (r % 1000 === 0 ? `${r / 1000}` : `${(r / 1000).toFixed(1)}`))
        .join(", ");
      return `Enabled (${rates} kHz) - ${rt.dynamic_rate_reason}`;
    }
    return `Off - ${rt.dynamic_rate_reason}`;
  }

  function populateReady(status) {
    const st = status || lastStatus;
    $("ready-am-ver").textContent = st?.apple_music_version || "Installed";
    $("ready-wine-ver").textContent = st?.bundled_wine_version || "Ready";
    $("ready-signin-state").textContent = st?.signed_in
      ? "Signed in"
      : "Skipped (sign in anytime via --signin)";
    $("ready-audio-state").textContent = st?.runtime_env?.dynamic_rate_enabled
      ? "Active (PipeWire dynamic)"
      : `Off (${st?.audio?.backend || "auto"})`;
  }

  function populateSettings(status) {
    const st = status || lastStatus;
    const audio = st?.audio || {};
    const cfg = st?.settings || {};

    $("settings-audio-summary").textContent = audio.summary || "Unknown";
    $("settings-audio-effective").textContent = formatEffectiveAudio(st);

    const warnBox = $("settings-audio-warn");
    const hintBox = $("settings-audio-hint");
    const conflicts = audio.conflicting_pulse_rules || [];
    if (conflicts.length > 0) {
      warnBox.textContent = `Conflicting pipewire-pulse rule detected in ${conflicts.join(", ")} (pulse.fix.rate overrides dynamic rate switching).`;
      warnBox.classList.remove("hidden");
    } else {
      warnBox.classList.add("hidden");
    }

    if (audio.hint && conflicts.length === 0) {
      hintBox.textContent = audio.hint;
      hintBox.classList.remove("hidden");
    } else {
      hintBox.classList.add("hidden");
    }

    $("sel-dynamic-rate").value = cfg.dynamic_sample_rate || "auto";
  }

  function populateMismatch(status) {
    const st = status || lastStatus;
    $("mismatch-installed").textContent = st?.apple_music_version || "Unknown";
    $("mismatch-expected").textContent = st?.expected_apple_music_version || "Unknown";
    $("mismatch-error").classList.add("hidden");
  }

  function populateRecover(status) {
    const st = status || lastStatus;
    const err = st?.last_startup_error || null;
    const reasonKey = err?.reason || (st?.version_mismatch ? "version_mismatch" : "");
    $("recover-reason").textContent =
      REASON_LABELS[reasonKey] || err?.reason || "Engine failed to start or is unresponsive";
    $("recover-attempts").textContent =
      err && err.max_attempts ? `${err.attempt || 1} of ${err.max_attempts} (exit ${err.exit_code})` : "-";
    $("recover-version").textContent = st?.apple_music_version
      ? `${st.apple_music_version}${st.version_mismatch ? ` (expected ${st.expected_apple_music_version})` : ""}`
      : "Not installed";

    const detailBox = $("recover-detail");
    if (err?.detail) {
      detailBox.textContent = err.detail;
      detailBox.classList.remove("hidden");
    } else {
      detailBox.classList.add("hidden");
    }

    const logBox = $("recover-log");
    logBox.innerHTML = "";
    const lines = err?.safe_log_tail || [];
    const headerLines = [
      `prefix=${st?.prefix || "?"}`,
      `wine=${st?.bundled_wine_version || "?"}`,
      `apple_music=${st?.apple_music_version || "none"} (expected ${st?.expected_apple_music_version || "?"})`,
      `audio=${st?.audio?.backend || "?"} (${st?.audio?.summary || "?"})`,
      `reason=${reasonKey || "unknown"} exit=${err?.exit_code ?? "?"}`,
      ...(lines.length ? ["--- safe log tail ---", ...lines] : ["(no recent startup failure log recorded)"]),
    ];
    currentDiagText = headerLines.join("\n");
    for (const line of headerLines) {
      const div = document.createElement("div");
      div.className = "log-line";
      div.textContent = line;
      logBox.appendChild(div);
    }
  }

  async function saveCurrentSettings() {
    $("settings-error").classList.add("hidden");
    $("settings-feedback").classList.add("hidden");
    const res = await window.aioSetup.saveSettings({
      dynamicSampleRate: $("sel-dynamic-rate").value,
    });
    if (!res.ok) {
      $("settings-error").textContent = res.error || "Failed to save settings.";
      $("settings-error").classList.remove("hidden");
      return;
    }
    lastStatus = res.status || lastStatus;
    populateSettings(lastStatus);
    $("settings-feedback").textContent =
      "Settings saved. Changes apply when the audio engine starts or restarts.";
    $("settings-feedback").classList.remove("hidden");
  }

  async function runInstall() {
    showView("install");
    $("install-log").innerHTML = "";
    $("install-error").classList.add("hidden");
    $("btn-install-back").classList.add("hidden");
    $("btn-install-retry").classList.add("hidden");
    $("btn-install-cancel").classList.remove("hidden");
    $("stage-counter").textContent = "Step 1 of 8";
    $("stage-title").textContent = "Starting setup…";
    $("progress-bar").className = "progress-bar indeterminate";
    $("progress-bar").style.width = "";
    $("progress-detail").textContent = "Initializing…";

    const res = await window.aioSetup.startBootstrap({
      localMsix: selectedMsixPath,
      allowUntested: $("chk-allow-untested").checked,
    });

    if (res.ok) {
      lastStatus = res.status || lastStatus;
      if (lastStatus && lastStatus.signed_in) {
        populateReady(lastStatus);
        showView("ready");
      } else {
        showView("signin");
      }
      return;
    }

    $("progress-bar").className = "progress-bar";
    $("install-error").textContent = res.error || "Setup failed.";
    $("install-error").classList.remove("hidden");
    $("btn-install-back").classList.remove("hidden");
    $("btn-install-retry").classList.remove("hidden");
    $("btn-install-cancel").classList.add("hidden");
  }

  async function runSignin() {
    $("signin-error").classList.add("hidden");
    $("signin-status").classList.remove("hidden");
    $("btn-start-signin").disabled = true;
    $("btn-skip-signin").disabled = true;

    const res = await window.aioSetup.startSignin();
    $("signin-status").classList.add("hidden");
    $("btn-start-signin").disabled = false;
    $("btn-skip-signin").disabled = false;

    if (res.ok) {
      lastStatus = res.status || lastStatus;
      populateReady(lastStatus);
      showView("ready");
      return;
    }

    $("signin-error").textContent =
      res.error || "Apple ID sign-in was cancelled or did not complete.";
    $("signin-error").classList.remove("hidden");
  }

  window.aioSetup.onProgress((ev) => {
    if (!ev || !ev.type) return;
    if (ev.type === "stage") {
      if (ev.id === "signin") {
        $("signin-status-text").textContent = ev.label;
        return;
      }
      $("stage-counter").textContent = `Step ${ev.step} of ${ev.total}`;
      $("stage-title").textContent = ev.label;
      $("progress-bar").className = "progress-bar indeterminate";
      $("progress-bar").style.width = "";
      $("progress-detail").textContent = ev.label;
      appendLog(`[${ev.step}/${ev.total}] ${ev.label}`);
    } else if (ev.type === "progress") {
      const bar = $("progress-bar");
      if (ev.percent != null) {
        bar.classList.remove("indeterminate");
        bar.style.width = `${Math.max(1, Math.min(100, ev.percent))}%`;
      }
      $("progress-detail").textContent = formatProgress(ev);
    } else if (ev.type === "info") {
      appendLog(ev.message, "info");
    } else if (ev.type === "warn") {
      appendLog(`warning: ${ev.message}`, "warn");
    } else if (ev.type === "error") {
      appendLog(`error: ${ev.message}`, "err");
    }
  });

  // Step 1-4 controls
  $("btn-pick-local").addEventListener("click", async () => {
    const res = await window.aioSetup.pickMsix();
    if (!res.canceled && res.filePath) {
      selectedMsixPath = res.filePath;
      updateLocalFileUI();
    }
  });

  $("btn-clear-local").addEventListener("click", () => {
    selectedMsixPath = null;
    updateLocalFileUI();
  });

  $("btn-start-install").addEventListener("click", runInstall);
  $("btn-install-retry").addEventListener("click", runInstall);
  $("btn-install-back").addEventListener("click", () => showView("welcome"));
  $("btn-install-cancel").addEventListener("click", async () => {
    await window.aioSetup.cancelOperation();
    await window.aioSetup.quitCancel();
  });

  $("btn-start-signin").addEventListener("click", runSignin);
  $("btn-skip-signin").addEventListener("click", () => {
    populateReady(lastStatus);
    showView("ready");
  });
  $("btn-ready-settings").addEventListener("click", () => {
    populateSettings(lastStatus);
    showView("settings");
  });
  $("btn-launch").addEventListener("click", () => window.aioSetup.finishLaunch());

  // Settings view controls
  $("sel-dynamic-rate").addEventListener("change", saveCurrentSettings);
  $("btn-settings-signin").addEventListener("click", () => showView("signin"));
  $("btn-settings-reinstall").addEventListener("click", () => showView("welcome"));
  $("btn-settings-clean").addEventListener("click", async () => {
    $("settings-error").classList.add("hidden");
    $("settings-feedback").textContent = "Stopping Wine session…";
    $("settings-feedback").classList.remove("hidden");
    const res = await window.aioSetup.cleanSession();
    if (res.ok) {
      lastStatus = res.status || lastStatus;
      $("settings-feedback").textContent =
        "Wine session stopped cleanly. The engine will start fresh with your settings.";
    } else {
      $("settings-feedback").classList.add("hidden");
      $("settings-error").textContent = res.error || "Failed to clean Wine session.";
      $("settings-error").classList.remove("hidden");
    }
  });
  $("btn-settings-close").addEventListener("click", () => {
    if (currentMode === "settings") {
      window.aioSetup.finishClose();
    } else {
      populateReady(lastStatus);
      showView("ready");
    }
  });
  $("btn-settings-launch").addEventListener("click", () => window.aioSetup.finishLaunch());

  // Mismatch view controls
  $("btn-mismatch-keep").addEventListener("click", async () => {
    const installed = lastStatus?.apple_music_version;
    if (installed) {
      const res = await window.aioSetup.saveSettings({
        acceptVersion: installed,
        acceptExpectedVersion: lastStatus?.expected_apple_music_version || "",
      });
      if (!res.ok) {
        $("mismatch-error").textContent = res.error || "Could not save preference.";
        $("mismatch-error").classList.remove("hidden");
        return;
      }
    }
    window.aioSetup.finishLaunch();
  });
  $("btn-mismatch-local").addEventListener("click", async () => {
    const res = await window.aioSetup.pickMsix();
    if (!res.canceled && res.filePath) {
      selectedMsixPath = res.filePath;
      updateLocalFileUI();
      runInstall();
    }
  });
  $("btn-mismatch-update").addEventListener("click", () => {
    selectedMsixPath = null;
    updateLocalFileUI();
    runInstall();
  });

  // Recovery view controls
  $("btn-recover-copy").addEventListener("click", async () => {
    await window.aioSetup.copyText(currentDiagText);
    $("recover-feedback").textContent = "Sanitized diagnostics copied to clipboard.";
    $("recover-feedback").classList.remove("hidden");
  });
  $("btn-recover-signin").addEventListener("click", () => showView("signin"));
  $("btn-recover-reinstall").addEventListener("click", () => showView("welcome"));
  $("btn-recover-settings").addEventListener("click", () => {
    populateSettings(lastStatus);
    showView("settings");
  });
  $("btn-recover-shims").addEventListener("click", async () => {
    $("recover-feedback").textContent = "Refreshing bundled LGPL shims…";
    $("recover-feedback").classList.remove("hidden");
    const res = await window.aioSetup.refreshShims();
    if (res.ok) {
      lastStatus = res.status || lastStatus;
      populateRecover(lastStatus);
      $("recover-feedback").textContent = "Shims refreshed cleanly. You can retry launching now.";
    } else {
      $("recover-feedback").classList.add("hidden");
      $("recover-detail").textContent = res.error || "Failed to refresh shims.";
      $("recover-detail").classList.remove("hidden");
    }
  });
  $("btn-recover-clean-launch").addEventListener("click", async () => {
    $("recover-feedback").textContent = "Cleaning Wine session…";
    $("recover-feedback").classList.remove("hidden");
    const res = await window.aioSetup.cleanSession();
    if (res.ok) {
      window.aioSetup.finishLaunch();
    } else {
      $("recover-feedback").classList.add("hidden");
      $("recover-detail").textContent = res.error || "Failed to stop Wine session.";
      $("recover-detail").classList.remove("hidden");
    }
  });
  $("btn-recover-close").addEventListener("click", () => window.aioSetup.finishClose());

  async function init() {
    const initData = await window.aioSetup.getInitialState();
    currentMode = initData.mode || "auto";
    const v = initData.versions || {};
    $("ver-am").textContent = v.appleMusicVersion || "…";
    $("size-am").textContent = String(v.appleMusicSizeMb || 437);
    $("ver-vc").textContent = v.vcrunVersion || "…";

    if (!initData.ok) {
      $("welcome-error").textContent =
        initData.error || "Could not inspect prefix status.";
      $("welcome-error").classList.remove("hidden");
      showView("welcome");
      return;
    }

    lastStatus = initData.status;
    $("prefix-path").textContent = lastStatus.prefix;

    if (currentMode === "settings") {
      populateSettings(lastStatus);
      showView("settings");
    } else if (currentMode === "mismatch") {
      populateMismatch(lastStatus);
      showView("mismatch");
    } else if (currentMode === "recover") {
      populateRecover(lastStatus);
      showView("recover");
    } else if (currentMode === "signin" && !lastStatus.needs_setup) {
      showView("signin");
    } else if (currentMode === "setup") {
      showView("welcome");
    } else if (lastStatus.needs_setup) {
      showView("welcome");
    } else if (lastStatus.needs_signin) {
      showView("signin");
    } else if (lastStatus.version_mismatch && !lastStatus.mismatch_accepted) {
      populateMismatch(lastStatus);
      showView("mismatch");
    } else {
      populateReady(lastStatus);
      showView("ready");
    }
  }

  init();
})();
