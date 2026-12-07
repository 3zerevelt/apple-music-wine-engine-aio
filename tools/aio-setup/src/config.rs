// SPDX-License-Identifier: LGPL-2.1-or-later
//! Configuration structs (versions.json, engine/manifest.json, prefix state) and XDG paths.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const EMBEDDED_VERSIONS_JSON: &str = include_str!("../../../versions.json");

#[derive(Debug, Deserialize)]
pub struct VersionsFile {
    pub runtime_deps: RuntimeDeps,
}

#[derive(Debug, Deserialize)]
pub struct RuntimeDeps {
    pub apple_music: AppleMusicDep,
    pub apple_root_ca: SimpleDep,
    pub vcrun2022: VcRunDep,
}

#[derive(Debug, Deserialize)]
pub struct AppleMusicDep {
    pub store_product_id: String,
    pub wu_category_id: String,
    pub version: String,
    pub sha256: String,
    pub fe3: Fe3Pin,
}

#[derive(Debug, Deserialize)]
pub struct Fe3Pin {
    pub update_id: String,
    pub revision: u32,
    pub bundle_size: u64,
    pub bundle_sha1_b64: String,
    pub root_ca_url: String,
    pub root_ca_sha256: String,
}

#[derive(Debug, Deserialize)]
pub struct SimpleDep {
    pub url: String,
    pub sha256: String,
}

#[derive(Debug, Deserialize)]
pub struct VcRunDep {
    pub version: String,
    pub url: String,
    pub sha256: String,
}

#[derive(Debug, Deserialize)]
pub struct EngineManifest {
    pub complete: bool,
    pub wine_engine_commit: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PrefixState {
    pub schema_version: u32,
    pub apple_music_version: String,
    pub apple_music_msix_sha256: String,
    pub vcrun2022_version: String,
    pub vcrun2022_sha256: String,
    pub engine_manifest_sha256: String,
    pub engine_commit: String,
    pub wine_version: String,
    pub bootstrapped_at: String,
    #[serde(default)]
    pub signed_in_at: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AppPaths {
    pub prefix: PathBuf,
    pub config_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub log_dir: PathBuf,
    pub engine_dir: Option<PathBuf>,
    pub wine_dir: Option<PathBuf>,
    pub versions_file: Option<PathBuf>,
    pub known_build_file: Option<PathBuf>,
}

impl AppPaths {
    pub fn resolve() -> Result<Self, String> {
        let home = env::var_os("HOME")
            .map(PathBuf::from)
            .ok_or_else(|| "HOME environment variable is not set".to_string())?;
        let xdg_data = env::var_os("XDG_DATA_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".local/share"));
        let xdg_config = env::var_os("XDG_CONFIG_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".config"));
        let xdg_cache = env::var_os("XDG_CACHE_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".cache"));

        let app_name = "apple-music-wine-engine-aio";
        let prefix = env_path("AM_PREFIX").unwrap_or_else(|| xdg_data.join(app_name).join("prefix"));
        let config_dir =
            env_path("AM_CONFIG_DIR").unwrap_or_else(|| xdg_config.join(app_name));
        let cache_dir = env_path("AM_CACHE_DIR").unwrap_or_else(|| xdg_cache.join(app_name));
        let log_dir = env_path("AM_LOG_DIR").unwrap_or_else(|| cache_dir.join("logs"));

        // Infer bundle root (<resources>) relative to the binary if placed at <resources>/bin/aio-setup.
        let inferred_bundle = env::current_exe()
            .ok()
            .and_then(|p| fs::canonicalize(p).ok())
            .and_then(|p| p.parent()?.parent().map(Path::to_path_buf))
            .filter(|d| d.join("engine/manifest.json").is_file() || d.join("versions.json").is_file());

        let bundle_dir = env_path("AM_BUNDLE_DIR").or(inferred_bundle);
        let engine_dir = env_path("AM_ENGINE_DIR")
            .or_else(|| bundle_dir.as_ref().map(|b| b.join("engine")))
            .filter(|d| d.is_dir());
        let wine_dir = env_path("AM_WINE_DIR")
            .or_else(|| bundle_dir.as_ref().map(|b| b.join("wine")))
            .filter(|d| d.is_dir());
        let versions_file = env_path("AM_VERSIONS_FILE")
            .or_else(|| bundle_dir.as_ref().map(|b| b.join("versions.json")))
            .filter(|f| f.is_file());
        let known_build_file = env_path("AM_KNOWN_BUILD")
            .or_else(|| engine_dir.as_ref().map(|e| e.join("data/known-build.txt")))
            .filter(|f| f.is_file());

        Ok(Self {
            prefix,
            config_dir,
            cache_dir,
            log_dir,
            engine_dir,
            wine_dir,
            versions_file,
            known_build_file,
        })
    }

    pub fn settings_file(&self) -> PathBuf {
        self.config_dir.join("settings.json")
    }

    pub fn startup_status_file(&self) -> PathBuf {
        self.cache_dir.join("engine-startup.json")
    }

    pub fn app_dir(&self) -> PathBuf {
        self.prefix.join("drive_c/Program Files/AppleMusic")
    }

    pub fn system32_dir(&self) -> PathBuf {
        self.prefix.join("drive_c/windows/system32")
    }

    pub fn win_temp_dir(&self) -> PathBuf {
        self.prefix.join("drive_c/windows/temp")
    }

    pub fn state_file(&self) -> PathBuf {
        self.prefix.join(".aio-state.json")
    }

    pub fn wine_bin(&self) -> PathBuf {
        if let Some(p) = env_path("WINE") {
            return p;
        }
        if let Some(ref w) = self.wine_dir {
            let cand = w.join("bin/wine");
            if cand.is_file() {
                return cand;
            }
        }
        PathBuf::from("wine")
    }

    pub fn wineserver_bin(&self) -> PathBuf {
        if let Some(p) = env_path("WINESERVER") {
            return p;
        }
        if let Some(ref w) = self.wine_dir {
            let cand = w.join("bin/wineserver");
            if cand.is_file() {
                return cand;
            }
        }
        PathBuf::from("wineserver")
    }

    pub fn wineboot_bin(&self) -> PathBuf {
        if let Some(ref w) = self.wine_dir {
            let cand = w.join("bin/wineboot");
            if cand.is_file() {
                return cand;
            }
        }
        PathBuf::from("wineboot")
    }

    pub fn load_versions(&self) -> Result<VersionsFile, String> {
        let raw = if let Some(ref path) = self.versions_file {
            fs::read_to_string(path)
                .map_err(|e| format!("failed to read {}: {e}", path.display()))?
        } else {
            EMBEDDED_VERSIONS_JSON.to_string()
        };
        serde_json::from_str(&raw).map_err(|e| format!("failed to parse versions.json: {e}"))
    }

    pub fn engine_manifest_info(&self) -> Result<(EngineManifest, String), String> {
        let engine_dir = self
            .engine_dir
            .as_ref()
            .ok_or_else(|| "engine bundle directory not found (set AM_ENGINE_DIR)".to_string())?;
        let mpath = engine_dir.join("manifest.json");
        let bytes = fs::read(&mpath)
            .map_err(|e| format!("failed to read {}: {e}", mpath.display()))?;
        let sha = sha256_hex(&bytes);
        let manifest: EngineManifest = serde_json::from_slice(&bytes)
            .map_err(|e| format!("failed to parse {}: {e}", mpath.display()))?;
        Ok((manifest, sha))
    }

    pub fn read_state(&self) -> Option<PrefixState> {
        let bytes = fs::read(self.state_file()).ok()?;
        serde_json::from_slice(&bytes).ok()
    }

    pub fn write_state(&self, state: &PrefixState) -> Result<(), String> {
        let tmp = self.prefix.join(".aio-state.json.tmp");
        let data = serde_json::to_vec_pretty(state)
            .map_err(|e| format!("failed to serialize prefix state: {e}"))?;
        fs::write(&tmp, data).map_err(|e| format!("failed to write {}: {e}", tmp.display()))?;
        fs::rename(&tmp, self.state_file())
            .map_err(|e| format!("failed to commit {}: {e}", self.state_file().display()))
    }
}

fn env_path(var: &str) -> Option<PathBuf> {
    let val = env::var_os(var)?;
    if val.is_empty() {
        return None;
    }
    let p = PathBuf::from(val);
    if p.is_absolute() {
        Some(p)
    } else {
        env::current_dir().ok().map(|cwd| cwd.join(p))
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

pub fn sha256_file(path: &Path) -> Result<String, String> {
    let mut file =
        fs::File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let mut h = Sha256::new();
    std::io::copy(&mut file, &mut h)
        .map_err(|e| format!("failed to hash {}: {e}", path.display()))?;
    Ok(hex::encode(h.finalize()))
}

/// Format UTC unix timestamp (seconds) as ISO-8601 `YYYY-MM-DDTHH:MM:SSZ` without chrono.
pub fn format_utc_iso8601(offset_secs: i64) -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
        + offset_secs;
    let days = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400);
    let hour = tod / 3_600;
    let min = (tod % 3_600) / 60;
    let sec = tod % 60;

    // Howard Hinnant's civil_from_days algorithm (Gregorian calendar).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}
