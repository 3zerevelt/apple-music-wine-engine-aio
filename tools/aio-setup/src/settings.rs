// SPDX-License-Identifier: LGPL-2.1-or-later
//! Persistent user settings (`~/.config/apple-music-wine-engine-aio/settings.json`) and
//! structured engine startup status (`$AM_CACHE_DIR/engine-startup.json`).

use crate::config::{format_utc_iso8601, AppPaths};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

fn default_schema_version() -> u32 {
    1
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DynamicSampleRateMode {
    Auto,
    On,
    Off,
}

impl Default for DynamicSampleRateMode {
    fn default() -> Self {
        Self::Auto
    }
}

impl DynamicSampleRateMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::On => "on",
            Self::Off => "off",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "on" | "1" | "true" => Ok(Self::On),
            "off" | "0" | "false" => Ok(Self::Off),
            other => Err(format!(
                "invalid dynamic_sample_rate '{other}' (expected auto, on, or off)"
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserSettings {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub dynamic_sample_rate: DynamicSampleRateMode,
    #[serde(default)]
    pub accepted_apple_music_version: Option<String>,
    #[serde(default)]
    pub accepted_for_expected_version: Option<String>,
}

impl Default for UserSettings {
    fn default() -> Self {
        Self {
            schema_version: default_schema_version(),
            dynamic_sample_rate: DynamicSampleRateMode::Auto,
            accepted_apple_music_version: None,
            accepted_for_expected_version: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartupStatus {
    pub state: String,
    #[serde(default)]
    pub attempt: u32,
    #[serde(default)]
    pub max_attempts: u32,
    #[serde(default)]
    pub exit_code: i32,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub detail: String,
    #[serde(default)]
    pub updated_at: String,
    #[serde(default)]
    pub safe_log_tail: Vec<String>,
}

pub fn read_settings_strict(paths: &AppPaths) -> Result<UserSettings, String> {
    let path = paths.settings_file();
    let bytes = match fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(UserSettings::default()),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    serde_json::from_slice(&bytes)
        .map_err(|e| format!("invalid JSON in {}: {e}", path.display()))
}

pub fn read_settings(paths: &AppPaths) -> UserSettings {
    match read_settings_strict(paths) {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("warning: {e}; using default settings");
            UserSettings::default()
        }
    }
}

pub fn write_settings(paths: &AppPaths, settings: &UserSettings) -> Result<(), String> {
    fs::create_dir_all(&paths.config_dir)
        .map_err(|e| format!("cannot create {}: {e}", paths.config_dir.display()))?;
    let target = paths.settings_file();
    let tmp = paths.config_dir.join("settings.json.tmp");
    let mut data = serde_json::to_vec_pretty(settings)
        .map_err(|e| format!("failed to serialize settings: {e}"))?;
    data.push(b'\n');
    fs::write(&tmp, &data).map_err(|e| format!("failed to write {}: {e}", tmp.display()))?;
    fs::rename(&tmp, &target).map_err(|e| format!("failed to commit {}: {e}", target.display()))
}

pub fn read_startup_status(paths: &AppPaths) -> Option<StartupStatus> {
    let bytes = fs::read(paths.startup_status_file()).ok()?;
    serde_json::from_slice(&bytes).ok()
}

pub fn clear_startup_status(paths: &AppPaths) {
    let _ = fs::remove_file(paths.startup_status_file());
}

/// Extract strictly credential-free audio/engine status lines from an `amd.log` file.
/// Never retains HTTP request lines, cookies, tokens, or account identifiers.
pub fn filter_safe_log_tail(log_text: &str, max_lines: usize) -> Vec<String> {
    const ALLOW_CONTAINS: &[&str] = &[
        "ampkg:",
        "ampulse:",
        "wrapper: SERVE ",
        "wrapper: playback service",
        "wrapper: clock:",
    ];
    const ALLOW_PREFIX: &[&str] = &["error:", "amd: "];
    const DENY_LOWER: &[&str] = &[
        "cookie",
        "authorization",
        "bearer",
        "apple.com",
        "mzstatic",
        "password",
        "dsid",
        "x-dsid",
        "x-apple-",
        "media-user-token",
        "access_token",
        "auth_token",
    ];

    let mut kept = Vec::new();
    for raw in log_text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let allowed = ALLOW_CONTAINS.iter().any(|pat| line.contains(pat))
            || ALLOW_PREFIX.iter().any(|pre| line.starts_with(pre));
        if !allowed {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if DENY_LOWER.iter().any(|bad| lower.contains(bad)) {
            continue;
        }
        // Strip local token path if SERVE ready line is present.
        let clean = match line.find(" (token in ") {
            Some(idx) => &line[..idx],
            None => line,
        };
        let truncated: String = clean.chars().take(240).collect();
        kept.push(truncated);
    }
    if kept.len() > max_lines {
        kept.drain(0..kept.len() - max_lines);
    }
    kept
}

pub fn write_startup_status(
    paths: &AppPaths,
    state: &str,
    attempt: u32,
    max_attempts: u32,
    exit_code: i32,
    reason: &str,
    detail: &str,
    log_path: Option<&Path>,
) -> Result<(), String> {
    fs::create_dir_all(&paths.cache_dir)
        .map_err(|e| format!("cannot create {}: {e}", paths.cache_dir.display()))?;
    let safe_log_tail = log_path
        .and_then(|p| fs::read(p).ok())
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .map(|txt| filter_safe_log_tail(&txt, 16))
        .unwrap_or_default();

    let status = StartupStatus {
        state: state.to_string(),
        attempt,
        max_attempts,
        exit_code,
        reason: reason.to_string(),
        detail: detail.to_string(),
        updated_at: format_utc_iso8601(0),
        safe_log_tail,
    };
    let target = paths.startup_status_file();
    let tmp = paths.cache_dir.join("engine-startup.json.tmp");
    let mut data = serde_json::to_vec_pretty(&status)
        .map_err(|e| format!("failed to serialize startup status: {e}"))?;
    data.push(b'\n');
    fs::write(&tmp, &data).map_err(|e| format!("failed to write {}: {e}", tmp.display()))?;
    fs::rename(&tmp, &target).map_err(|e| format!("failed to commit {}: {e}", target.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn tmp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let d = std::env::temp_dir().join(format!(
            "aio-settings-test-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn paths_in(d: &Path) -> AppPaths {
        AppPaths {
            prefix: d.join("prefix"),
            config_dir: d.join("config"),
            cache_dir: d.join("cache"),
            log_dir: d.join("logs"),
            engine_dir: None,
            wine_dir: None,
            versions_file: None,
            known_build_file: None,
        }
    }

    #[test]
    fn nit2_and_refuted2_non_utf8_log_preserves_safe_tail_and_blocks_midline_error_and_bearer() {
        let d = tmp_dir("nit2-log");
        let paths = paths_in(&d);
        let log = d.join("amd.log");
        let mut raw = Vec::new();
        raw.extend_from_slice(b"binary garbage \xff\xfe line\n");
        raw.extend_from_slice(b"12:00:00 ampkg: per-track output rate on\n");
        raw.extend_from_slice(b"error: real shell error prefix\n");
        raw.extend_from_slice(b"{\"status\":\"error: leaked user@example.com\"}\n");
        raw.extend_from_slice(b"ampkg: Authorization: Bearer supersecret\n");
        fs::write(&log, &raw).unwrap();

        write_startup_status(&paths, "failed", 1, 3, 4, "agent_timeout", "detail", Some(&log))
            .unwrap();
        let st = read_startup_status(&paths).unwrap();
        assert_eq!(st.safe_log_tail.len(), 2, "tail={:?}", st.safe_log_tail);
        assert!(st.safe_log_tail[0].contains("ampkg: per-track output rate on"));
        assert_eq!(st.safe_log_tail[1], "error: real shell error prefix");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn nit4_corrupt_settings_json_fails_strict_read() {
        let d = tmp_dir("nit4-corrupt");
        let paths = paths_in(&d);
        fs::create_dir_all(&paths.config_dir).unwrap();
        fs::write(paths.settings_file(), b"{ invalid json,").unwrap();
        let err = read_settings_strict(&paths).unwrap_err();
        assert!(err.contains("invalid JSON"), "unexpected err: {err}");
        let _ = fs::remove_dir_all(&d);
    }
}
