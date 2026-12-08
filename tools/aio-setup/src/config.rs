// SPDX-License-Identifier: LGPL-2.1-or-later
//! Configuration structs (versions.json, engine/manifest.json, prefix state) and XDG paths.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::env;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static CANCELLED: AtomicBool = AtomicBool::new(false);
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

extern "C" fn handle_term_signal(_sig: libc::c_int) {
    CANCELLED.store(true, Ordering::SeqCst);
}

/// Install SIGTERM and SIGINT handlers (without `SA_RESTART`) so cancellation stops child Wine
/// processes and triggers cleanup instead of terminating immediately and stranding `wineserver`.
pub fn install_signal_handlers() {
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handle_term_signal as *const () as usize;
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_flags = 0;
        libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
    }
}

pub fn is_cancelled() -> bool {
    CANCELLED.load(Ordering::SeqCst)
}

pub fn check_cancelled() -> Result<(), String> {
    if is_cancelled() {
        Err("operation cancelled by signal".to_string())
    } else {
        Ok(())
    }
}

fn unique_sibling_tmp(dst: &Path) -> PathBuf {
    let fname = dst
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    dst.with_file_name(format!(".{fname}.tmp.{}.{seq}", std::process::id()))
}

/// Atomically write `bytes` to `dst` via a sibling temp file with explicit Unix `mode`,
/// succeeding even when an existing `dst` is read-only (e.g. `0444`/`0555` from `/nix/store`).
pub fn write_writable_atomic(dst: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    let tmp = unique_sibling_tmp(dst);
    let res = (|| -> Result<(), String> {
        let mut f = fs::File::create(&tmp)
            .map_err(|e| format!("cannot create {}: {e}", tmp.display()))?;
        f.write_all(bytes)
            .map_err(|e| format!("failed to write {}: {e}", tmp.display()))?;
        f.flush()
            .map_err(|e| format!("failed to flush {}: {e}", tmp.display()))?;
        drop(f);
        fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))
            .map_err(|e| format!("failed to chmod {}: {e}", tmp.display()))?;
        fs::rename(&tmp, dst)
            .map_err(|e| format!("failed to install {}: {e}", dst.display()))?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

/// Atomically copy `src` to `dst` via a sibling temp file with explicit writable Unix `mode`,
/// avoiding `std::fs::copy` propagating `0444`/`0555` Nix store modes onto destination files.
pub fn copy_writable_atomic(src: &Path, dst: &Path, mode: u32) -> Result<(), String> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    let tmp = unique_sibling_tmp(dst);
    let res = (|| -> Result<(), String> {
        let mut reader = fs::File::open(src)
            .map_err(|e| format!("cannot open {}: {e}", src.display()))?;
        let mut writer = fs::File::create(&tmp)
            .map_err(|e| format!("cannot create {}: {e}", tmp.display()))?;
        std::io::copy(&mut reader, &mut writer)
            .map_err(|e| format!("failed to copy {} -> {}: {e}", src.display(), dst.display()))?;
        writer
            .flush()
            .map_err(|e| format!("failed to flush {}: {e}", tmp.display()))?;
        drop(writer);
        fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))
            .map_err(|e| format!("failed to chmod {}: {e}", tmp.display()))?;
        fs::rename(&tmp, dst)
            .map_err(|e| format!("failed to install {}: {e}", dst.display()))?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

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

fn default_apple_music_identity_name() -> String {
    "AppleInc.AppleMusicWin".to_string()
}

fn default_apple_music_publisher() -> String {
    "CN=5BD5593D-A41B-4F89-884E-B4F3E0FBAA75".to_string()
}

#[derive(Debug, Deserialize)]
pub struct AppleMusicDep {
    pub store_product_id: String,
    #[serde(default = "default_apple_music_identity_name")]
    pub identity_name: String,
    #[serde(default = "default_apple_music_publisher")]
    pub publisher: String,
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
    #[serde(default)]
    pub bundle_sha256: Option<String>,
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
    #[serde(default)]
    pub incomplete: bool,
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
        if let Some(p) = env_bin("WINE") {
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
        if let Some(p) = env_bin("WINESERVER") {
            return p;
        }
        if let Some(wine_override) = env_bin("WINE") {
            return derive_sibling_bin(&wine_override, "wineserver");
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
        if let Some(wine_override) = env_bin("WINE") {
            return derive_sibling_bin(&wine_override, "wineboot");
        }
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

/// Resolve an executable env override (`WINE`, `WINESERVER`): bare slash-less names (e.g. `"wine"`)
/// are preserved as-is for `PATH` lookup instead of being joined to `cwd`.
pub(crate) fn resolve_bin_value(val: &std::ffi::OsStr, cwd: Option<&Path>) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    if val.is_empty() {
        return None;
    }
    let p = PathBuf::from(val);
    if p.is_absolute() || !val.as_bytes().contains(&b'/') {
        Some(p)
    } else {
        cwd.map(|c| c.join(p))
    }
}

fn env_bin(var: &str) -> Option<PathBuf> {
    let val = env::var_os(var)?;
    let cwd = env::current_dir().ok();
    resolve_bin_value(&val, cwd.as_deref())
}

pub(crate) fn derive_sibling_bin(wine_override: &Path, tool_name: &str) -> PathBuf {
    if let Some(parent) = wine_override.parent() {
        if !parent.as_os_str().is_empty() {
            let sib = parent.join(tool_name);
            if sib.is_file() {
                return sib;
            }
        }
    }
    PathBuf::from(tool_name)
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    #[test]
    fn f12_resolve_bin_preserves_bare_names_and_derives_siblings() {
        let cwd = Path::new("/tmp/some-cwd");
        assert_eq!(
            resolve_bin_value(OsStr::new("wine"), Some(cwd)),
            Some(PathBuf::from("wine"))
        );
        assert_eq!(
            resolve_bin_value(OsStr::new("wineserver"), Some(cwd)),
            Some(PathBuf::from("wineserver"))
        );
        assert_eq!(
            resolve_bin_value(OsStr::new("./custom/wine"), Some(cwd)),
            Some(PathBuf::from("/tmp/some-cwd/./custom/wine"))
        );
        assert_eq!(
            resolve_bin_value(OsStr::new("/opt/wine/bin/wine"), Some(cwd)),
            Some(PathBuf::from("/opt/wine/bin/wine"))
        );
        assert_eq!(
            resolve_bin_value(OsStr::new(""), Some(cwd)),
            None
        );

        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let d = env::temp_dir().join(format!("aio-cfg-sib-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        let fake_wine = d.join("wine");
        let fake_wb = d.join("wineboot");
        fs::write(&fake_wine, b"").unwrap();
        fs::write(&fake_wb, b"").unwrap();
        assert_eq!(derive_sibling_bin(&fake_wine, "wineboot"), fake_wb);
        assert_eq!(
            derive_sibling_bin(Path::new("wine"), "wineboot"),
            PathBuf::from("wineboot")
        );
        let _ = fs::remove_dir_all(&d);
    }
}
