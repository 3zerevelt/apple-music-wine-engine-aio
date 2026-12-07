// SPDX-License-Identifier: LGPL-2.1-or-later
"use strict";

const { contextBridge, ipcRenderer } = require("electron");

contextBridge.exposeInMainWorld("aioSetup", {
  getInitialState: () => ipcRenderer.invoke("setup:get-initial-state"),
  refreshStatus: () => ipcRenderer.invoke("setup:refresh-status"),
  pickMsix: () => ipcRenderer.invoke("setup:pick-msix"),
  startBootstrap: (opts) => ipcRenderer.invoke("setup:bootstrap", opts),
  startSignin: () => ipcRenderer.invoke("setup:signin"),
  saveSettings: (opts) => ipcRenderer.invoke("setup:save-settings", opts),
  cleanSession: () => ipcRenderer.invoke("setup:clean-session"),
  refreshShims: () => ipcRenderer.invoke("setup:refresh-shims"),
  copyText: (text) => ipcRenderer.invoke("setup:copy-text", text),
  cancelOperation: () => ipcRenderer.invoke("setup:cancel-op"),
  finishLaunch: () => ipcRenderer.invoke("setup:finish-launch"),
  finishClose: () => ipcRenderer.invoke("setup:finish-close"),
  quitCancel: () => ipcRenderer.invoke("setup:quit-cancel"),
  onProgress: (cb) => {
    const listener = (_event, payload) => cb(payload);
    ipcRenderer.on("setup:progress", listener);
    return () => ipcRenderer.removeListener("setup:progress", listener);
  },
});
