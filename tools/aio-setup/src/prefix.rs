// SPDX-License-Identifier: LGPL-2.1-or-later
//! Wine prefix locking, bootstrapping, native sandboxing, shim installation, and `signin`.

use crate::audio::{probe_audio, resolve_runtime_env, AudioProbeReport, ResolvedRuntimeEnv};
use crate::config::{
    check_cancelled, copy_writable_atomic, format_utc_iso8601, is_cancelled, sha256_file,
    AppPaths, PrefixState,
};
use crate::fe3::{download_bundle, resolve_apple_music_bundle};
use crate::http::{download_streaming, fetch_verified_cached};
use crate::msix::{generate_agent_reg, install_app, stage_and_verify_msix};
use crate::pe::{add_import, patch_ndr_stub_call};
use crate::progress::Reporter;
use crate::settings::{
    clear_startup_status, read_settings, read_startup_status, write_settings, StartupStatus,
    UserSettings,
};
use crate::vcredist::{extract_vcredist_x64, VCPP_X64_DLLS};
use serde::Serialize;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug)]
pub enum LockError {
    Busy(String),
    Io(String),
}

impl LockError {
    pub fn into_message(self) -> String {
        match self {
            Self::Busy(m) | Self::Io(m) => m,
        }
    }
}

#[derive(Debug)]
pub enum RefreshOutcome {
    Refreshed,
    UpToDate,
    Busy(String),
    NotInitialized(String),
}

struct DirCleanupGuard {
    path: Option<PathBuf>,
}

impl DirCleanupGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for DirCleanupGuard {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = fs::remove_dir_all(p);
        }
    }
}

/// Holds an exclusive `flock` on `$AM_PREFIX/amd.lock` matching `amd-env.sh`.
/// Rust opens files with `O_CLOEXEC`, so child Wine processes never inherit the lock fd,
/// and `Drop` explicitly calls `LOCK_UN` before closing so a concurrently `fork()`'d
/// child in another thread cannot hold the lock until its `execve()` closes `O_CLOEXEC` fds.
pub struct PrefixLock {
    _file: File,
}

impl Drop for PrefixLock {
    fn drop(&mut self) {
        unsafe {
            libc::flock(self._file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

impl PrefixLock {
    pub fn acquire(prefix: &Path) -> Result<Self, String> {
        Self::acquire_with_timeout(prefix, Duration::ZERO).map_err(LockError::into_message)
    }

    pub fn acquire_with_timeout(prefix: &Path, timeout: Duration) -> Result<Self, LockError> {
        fs::create_dir_all(prefix)
            .map_err(|e| LockError::Io(format!("cannot create {}: {e}", prefix.display())))?;
        let lock_path = prefix.join("amd.lock");
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| LockError::Io(format!("cannot open lock {}: {e}", lock_path.display())))?;
        let deadline = Instant::now() + timeout;
        loop {
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc == 0 {
                return Ok(Self { _file: file });
            }
            if let Err(msg) = check_cancelled() {
                return Err(LockError::Io(msg));
            }
            if Instant::now() >= deadline {
                return Err(LockError::Busy(format!(
                    "another Apple Music Wine Engine AIO service or setup process is using {}",
                    prefix.display()
                )));
            }
            thread::sleep(Duration::from_millis(100));
        }
    }
}

fn is_exe_running_in_prefix(app_dir: &Path, exe_name: &str) -> bool {
    let target = fs::canonicalize(app_dir)
        .unwrap_or_else(|_| app_dir.to_path_buf())
        .join(exe_name)
        .to_string_lossy()
        .into_owned();
    let my_uid = unsafe { libc::getuid() };
    let Ok(proc_dir) = fs::read_dir("/proc") else {
        return false;
    };
    for entry in proc_dir.flatten() {
        let fname = entry.file_name();
        let pid_str = fname.to_string_lossy();
        if !pid_str.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let pid_path = entry.path();
        if let Ok(meta) = fs::metadata(&pid_path) {
            use std::os::unix::fs::MetadataExt;
            if meta.uid() != my_uid {
                continue;
            }
        }
        if let Ok(maps) = fs::read_to_string(pid_path.join("maps")) {
            if maps.contains(&target) {
                return true;
            }
        }
    }
    false
}

fn ensure_prefix_idle(paths: &AppPaths) -> Result<(), String> {
    wait_prefix_idle(paths, Duration::ZERO)
}

fn wait_prefix_idle(paths: &AppPaths, timeout: Duration) -> Result<(), String> {
    let app_dir = paths.app_dir();
    let deadline = Instant::now() + timeout;
    loop {
        let busy = is_exe_running_in_prefix(&app_dir, "amd.exe")
            || is_exe_running_in_prefix(&app_dir, "AMPLibraryAgent.exe");
        if !busy {
            return Ok(());
        }
        check_cancelled()?;
        if Instant::now() >= deadline {
            return Err(format!(
                "Apple Music service or agent is currently running in {}; stop it first",
                paths.prefix.display()
            ));
        }
        thread::sleep(Duration::from_millis(150));
    }
}

fn merge_wine_dll_overrides(extra_overrides: Option<&str>, inherited: Option<&str>) -> String {
    let mut parts: Vec<&str> = vec!["winemenubuilder.exe=d"];
    if let Some(extra) = extra_overrides {
        let trimmed = extra.trim();
        if !trimmed.is_empty() {
            parts.push(trimmed);
        }
    }
    if let Some(inh) = inherited {
        let trimmed = inh.trim();
        if !trimmed.is_empty() {
            parts.push(trimmed);
        }
    }
    parts.join(";")
}

fn run_cmd_bounded(
    cmd: &mut Command,
    label: &str,
    timeout: Duration,
    respect_cancel: bool,
) -> Result<ExitStatus, String> {
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to run {label}: {e}"))?;
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) => {
                if respect_cancel && is_cancelled() {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("{label} cancelled by signal"));
                }
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "{label} timed out after {} s",
                        timeout.as_secs()
                    ));
                }
                thread::sleep(Duration::from_millis(100));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("error waiting for {label}: {e}"));
            }
        }
    }
}

fn wine_command(paths: &AppPaths, bin: &Path) -> Command {
    let mut cmd = Command::new(bin);
    cmd.env("WINEPREFIX", &paths.prefix);
    cmd.env("AM_PREFIX", &paths.prefix);
    cmd.env_remove("WINEARCH");
    if let Some(ref wdir) = paths.wine_dir {
        let wine_bin_dir = wdir.join("bin");
        let cur_path = env::var_os("PATH").unwrap_or_default();
        let mut new_path = wine_bin_dir.into_os_string();
        if !cur_path.is_empty() {
            new_path.push(":");
            new_path.push(cur_path);
        }
        cmd.env("PATH", new_path);
    }
    cmd
}

/// Never pipe Wine's stdout/stderr while a persistent `wineserver` may inherit fds:
/// redirect to `/dev/null` or a file instead.
fn run_wine_quiet(
    paths: &AppPaths,
    bin: &Path,
    args: &[&str],
    extra_overrides: Option<&str>,
    extra_env: &[(&str, &str)],
    timeout: Duration,
) -> Result<(), String> {
    check_cancelled()?;
    let mut cmd = wine_command(paths, bin);
    let inherited_overrides = env::var("WINEDLLOVERRIDES").ok();
    let merged_overrides = merge_wine_dll_overrides(extra_overrides, inherited_overrides.as_deref());
    cmd.env("WINEDEBUG", "-all");
    cmd.env("WINEDLLOVERRIDES", merged_overrides);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let label = format!("{} {:?}", bin.display(), args);
    let status = match run_cmd_bounded(&mut cmd, &label, timeout, true) {
        Ok(st) => st,
        Err(e) => {
            let _ = stop_wineserver(paths);
            return Err(e);
        }
    };
    if !status.success() {
        return Err(format!("{label} exited with {status}"));
    }
    Ok(())
}

fn stop_wineserver(paths: &AppPaths) -> Result<(), String> {
    let ws = paths.wineserver_bin();
    let mut kill_cmd = wine_command(paths, &ws);
    kill_cmd
        .arg("-k")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // Non-zero exit from `wineserver -k` is normal when no server is running,
    // but spawn failure (e.g. broken WINESERVER path) should be surfaced.
    run_cmd_bounded(
        &mut kill_cmd,
        &format!("{} -k", ws.display()),
        Duration::from_secs(10),
        false,
    )?;

    // Wait briefly for wineserver to finish flushing registry files.
    let mut wait_cmd = wine_command(paths, &ws);
    wait_cmd
        .arg("-w")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let _ = run_cmd_bounded(
        &mut wait_cmd,
        &format!("{} -w", ws.display()),
        Duration::from_secs(15),
        false,
    );
    Ok(())
}

pub fn wine_version_string(paths: &AppPaths) -> String {
    let out = Command::new(paths.wine_bin())
        .arg("--version")
        .env_remove("WINEPREFIX")
        .env_remove("AM_PREFIX")
        .stdin(Stdio::null())
        .output();
    match out {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).trim().to_string(),
        _ => "unknown".to_string(),
    }
}

fn normalize_lexical(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() && !out.is_absolute() {
                    out.push("..");
                }
            }
            Component::Normal(c) => out.push(c),
        }
    }
    out
}

/// Native equivalent of `winetricks sandbox` (`dosdevices/z:` removal, replacing any
/// non-file symlink under `drive_c/users/*` whose canonical target escapes the prefix,
/// and `.update-timestamp = disable`).
pub(crate) fn sandbox_prefix_fs(prefix: &Path) -> Result<(), String> {
    let z_drive = prefix.join("dosdevices/z:");
    if z_drive.symlink_metadata().is_ok() {
        fs::remove_file(&z_drive)
            .map_err(|e| format!("failed to remove {}: {e}", z_drive.display()))?;
    }

    let canon_prefix = fs::canonicalize(prefix).unwrap_or_else(|_| normalize_lexical(prefix));
    let users_dir = prefix.join("drive_c/users");
    if let Ok(entries) = fs::read_dir(&users_dir) {
        for entry in entries.flatten() {
            let user_dir = entry.path();
            if user_dir.file_name().and_then(|n| n.to_str()) == Some("Public") {
                continue;
            }
            if user_dir.is_dir() {
                isolate_external_symlinks(&user_dir, &canon_prefix)?;
            }
        }
    }

    fs::write(prefix.join(".update-timestamp"), b"disable\n")
        .map_err(|e| format!("failed to write .update-timestamp: {e}"))?;
    Ok(())
}

fn isolate_external_symlinks(dir: &Path, canon_prefix: &Path) -> Result<(), String> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Ok(());
    };
    let canon_dir = fs::canonicalize(dir).unwrap_or_else(|_| normalize_lexical(dir));
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            let Ok(target) = fs::read_link(&path) else {
                continue;
            };
            let raw_resolved = if target.is_absolute() {
                target.clone()
            } else {
                dir.join(&target)
            };
            let canon_target = fs::canonicalize(&raw_resolved).unwrap_or_else(|_| {
                let base_joined = if target.is_absolute() {
                    target.clone()
                } else {
                    canon_dir.join(&target)
                };
                normalize_lexical(&base_joined)
            });
            // Replace any directory or dangling symlink escaping the prefix (including
            // relocated XDG dirs outside $HOME and relative `..` links) with an isolated dir.
            if !canon_target.starts_with(canon_prefix) && !raw_resolved.is_file() {
                fs::remove_file(&path)
                    .map_err(|e| format!("failed to unlink {}: {e}", path.display()))?;
                fs::create_dir_all(&path)
                    .map_err(|e| format!("failed to mkdir {}: {e}", path.display()))?;
            }
        } else if meta.is_dir() {
            isolate_external_symlinks(&path, canon_prefix)?;
        }
    }
    Ok(())
}

fn build_prefix_config_reg() -> String {
    let mut s = String::from("Windows Registry Editor Version 5.00\n\n");
    s.push_str("[HKEY_CURRENT_USER\\Software\\Wine\\DllOverrides]\n");
    s.push_str("\"winemenubuilder.exe\"=\"\"\n");
    s.push_str("\"winebth.sys\"=\"\"\n");
    for dll in VCPP_X64_DLLS {
        s.push_str(&format!("\"{dll}\"=\"native,builtin\"\n"));
    }
    s.push('\n');
    s.push_str("[HKEY_CURRENT_USER\\Software\\Wine\\WineDbg]\n");
    s.push_str("\"ShowCrashDialog\"=dword:00000000\n\n");
    s.push_str("[-HKEY_LOCAL_MACHINE\\System\\CurrentControlSet\\Enum\\WINEBTH]\n\n");
    s.push_str(
        "[-HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Desktop\\Namespace\\{9D20AAE8-0625-44B0-9CA7-71889C2254D9}]\n\n",
    );
    s
}

fn install_bundled_shims(paths: &AppPaths, reporter: Reporter) -> Result<(), String> {
    let engine_dir = paths
        .engine_dir
        .as_ref()
        .ok_or_else(|| "engine directory not configured (set AM_ENGINE_DIR)".to_string())?;
    let app_dir = paths.app_dir();
    let sys32 = paths.system32_dir();
    let win_temp = paths.win_temp_dir();

    fs::create_dir_all(&sys32)
        .map_err(|e| format!("cannot create {}: {e}", sys32.display()))?;
    fs::create_dir_all(&win_temp)
        .map_err(|e| format!("cannot create {}: {e}", win_temp.display()))?;

    let copy_req = |src_rel: &str, dst: PathBuf, mode: u32| -> Result<(), String> {
        let src = engine_dir.join(src_rel);
        if !src.is_file() {
            return Err(format!("missing bundled engine file: {}", src.display()));
        }
        copy_writable_atomic(&src, &dst, mode)
    };

    copy_req("shims/app/ampkg.dll", app_dir.join("ampkg.dll"), 0o644)?;
    copy_req("bin/amd.exe", app_dir.join("amd.exe"), 0o755)?;
    for dll in [
        "amshim.dll",
        "amps.dll",
        "amcertreq.dll",
        "webauthn.dll",
        "bcp47mrm.dll",
    ] {
        copy_req(&format!("shims/system32/{dll}"), sys32.join(dll), 0o644)?;
    }

    // Register WinRT activatable classes (amshim.reg pre-generated in engine bundle).
    let amshim_reg_src = engine_dir.join("data/amshim.reg");
    let amshim_reg_dst = win_temp.join("amshim.reg");
    copy_writable_atomic(&amshim_reg_src, &amshim_reg_dst, 0o644)?;

    let wine = paths.wine_bin();
    reporter.info("registering WinRT classes (amshim.reg)");
    let reg_res = run_wine_quiet(
        paths,
        &wine,
        &["regedit", "/S", r"C:\windows\temp\amshim.reg"],
        None,
        &[],
        Duration::from_secs(60),
    );
    let _ = fs::remove_file(&amshim_reg_dst);
    reg_res?;

    reporter.info("registering COM proxy/stubs (amps.dll, amcertreq.dll)");
    run_wine_quiet(
        paths,
        &wine,
        &["regsvr32", "/s", "amps.dll"],
        None,
        &[],
        Duration::from_secs(60),
    )?;
    run_wine_quiet(
        paths,
        &wine,
        &["regsvr32", "/s", "amcertreq.dll"],
        None,
        &[],
        Duration::from_secs(60),
    )?;

    Ok(())
}

#[derive(Serialize)]
pub struct StatusReport {
    pub prefix: String,
    pub prefix_exists: bool,
    pub app_installed: bool,
    pub shims_up_to_date: bool,
    pub signed_in: bool,
    pub ready: bool,
    pub needs_setup: bool,
    pub needs_signin: bool,
    pub apple_music_version: Option<String>,
    pub expected_apple_music_version: Option<String>,
    pub version_mismatch: bool,
    pub mismatch_accepted: bool,
    pub bundled_engine_commit: Option<String>,
    pub bundled_wine_version: String,
    pub audio: AudioProbeReport,
    pub settings: UserSettings,
    pub runtime_env: ResolvedRuntimeEnv,
    pub last_startup_error: Option<StartupStatus>,
    pub state: Option<PrefixState>,
}

pub fn collect_status(paths: &AppPaths) -> StatusReport {
    let prefix_exists = paths.prefix.join("drive_c").is_dir();
    let app_installed = paths.app_dir().join("AMPLibraryAgent.exe").is_file()
        && paths.app_dir().join("ampkg.dll").is_file()
        && paths.system32_dir().join("amshim.dll").is_file();
    let state = paths.read_state();
    let state_complete = state.as_ref().map(|s| !s.incomplete).unwrap_or(false);
    let manifest_info = paths.engine_manifest_info().ok();
    let bundled_engine_commit = manifest_info.as_ref().map(|(m, _)| m.wine_engine_commit.clone());
    let shims_up_to_date = match (&state, &manifest_info) {
        (Some(st), Some((_, sha))) if !st.incomplete => st.engine_manifest_sha256 == *sha,
        _ => false,
    };
    let signed_in = state
        .as_ref()
        .filter(|s| !s.incomplete)
        .and_then(|s| s.signed_in_at.as_ref())
        .is_some();
    let needs_setup = !prefix_exists || !app_installed || !state_complete;
    let needs_signin = !needs_setup && !signed_in;
    let ready = !needs_setup && signed_in;

    let apple_music_version = state
        .as_ref()
        .filter(|s| !s.incomplete)
        .map(|s| s.apple_music_version.clone());
    let expected_apple_music_version = paths
        .load_versions()
        .ok()
        .map(|v| v.runtime_deps.apple_music.version);
    let version_mismatch = match (&apple_music_version, &expected_apple_music_version) {
        (Some(inst), Some(exp)) if app_installed => inst != exp,
        _ => false,
    };
    let settings = read_settings(paths);
    let mismatch_accepted = version_mismatch
        && settings.accepted_apple_music_version.as_deref() == apple_music_version.as_deref()
        && settings.accepted_for_expected_version.as_deref()
            == expected_apple_music_version.as_deref();
    let audio = probe_audio();
    let env_switch = env::var("AM_MIX_RATE_SWITCH").ok();
    let env_allowed = env::var("AM_ALLOWED_RATES").ok();
    let runtime_env = resolve_runtime_env(
        &audio,
        &settings,
        env_switch.as_deref(),
        env_allowed.as_deref(),
    );
    let last_startup_error =
        read_startup_status(paths).filter(|st| st.state == "failed" || st.state == "retrying");

    StatusReport {
        prefix: paths.prefix.display().to_string(),
        prefix_exists,
        app_installed,
        shims_up_to_date,
        signed_in,
        ready,
        needs_setup,
        needs_signin,
        apple_music_version,
        expected_apple_music_version,
        version_mismatch,
        mismatch_accepted,
        bundled_engine_commit,
        bundled_wine_version: wine_version_string(paths),
        audio,
        settings,
        runtime_env,
        last_startup_error,
        state,
    }
}

pub fn run_bootstrap(
    paths: &AppPaths,
    local_msix: Option<&Path>,
    allow_untested: bool,
    reporter: Reporter,
) -> Result<StatusReport, String> {
    const TOTAL_STEPS: u32 = 8;

    reporter.stage("preflight", "Checking bundled engine and Wine runtime", 1, TOTAL_STEPS);
    let versions = paths.load_versions()?;
    let (engine_manifest, engine_manifest_sha) = paths.engine_manifest_info()?;
    if !engine_manifest.complete {
        return Err("bundled engine manifest is incomplete (missing amshim.dll)".to_string());
    }
    let wine_ver = wine_version_string(paths);
    if !wine_ver.starts_with("wine-") {
        return Err(format!("bundled Wine executable check failed (got '{wine_ver}')"));
    }
    reporter.info(&format!(
        "engine {}, {wine_ver}",
        &engine_manifest.wine_engine_commit[..12.min(engine_manifest.wine_engine_commit.len())]
    ));

    ensure_prefix_idle(paths)?;
    let _lock = PrefixLock::acquire(&paths.prefix)?;
    ensure_prefix_idle(paths)?;

    // Step 2: Fetch pinned Microsoft Root CA 2011 (for strict FE3 TLS + MSIX Authenticode)
    // and Apple Root CA (for gsa.apple.com sign-in).
    reporter.stage(
        "certificates",
        "Verifying Microsoft & Apple root certificates",
        2,
        TOTAL_STEPS,
    );
    let ms_ca_path = paths.cache_dir.join("certs/MicRooCerAut2011_2011_03_22.crt");
    let ms_root_ca_der = fetch_verified_cached(
        &versions.runtime_deps.apple_music.fe3.root_ca_url,
        &versions.runtime_deps.apple_music.fe3.root_ca_sha256,
        &ms_ca_path,
        "Microsoft Root CA 2011",
        reporter,
    )?;

    let apple_ca_path = paths.cache_dir.join("certs/AppleIncRootCertificate.cer");
    let _ = fetch_verified_cached(
        &versions.runtime_deps.apple_root_ca.url,
        &versions.runtime_deps.apple_root_ca.sha256,
        &apple_ca_path,
        "Apple Root CA",
        reporter,
    )?;

    // Step 3: Acquire Apple Music MSIX (local file OR direct Microsoft DisplayCatalog + FE3).
    reporter.stage(
        "download_msix",
        if local_msix.is_some() {
            "Reading local Apple Music package"
        } else {
            "Downloading Apple Music from Microsoft Store"
        },
        3,
        TOTAL_STEPS,
    );
    let msix_input = if let Some(local) = local_msix {
        reporter.info(&format!("using local package: {}", local.display()));
        local.to_path_buf()
    } else {
        let resolved =
            resolve_apple_music_bundle(&versions.runtime_deps.apple_music, &ms_root_ca_der, reporter)?;
        download_bundle(&resolved, &paths.cache_dir, "download_msix", reporter)?
    };

    // Step 4: Unpack + Authenticode + SHA-256 / known-build.txt verification.
    reporter.stage(
        "verify_msix",
        "Unpacking and verifying Apple Music Authenticode signature",
        4,
        TOTAL_STEPS,
    );
    let staged = stage_and_verify_msix(
        &msix_input,
        &versions.runtime_deps.apple_music,
        paths.known_build_file.as_deref(),
        &ms_root_ca_der,
        &paths.cache_dir,
        allow_untested,
        "verify_msix",
        reporter,
    )?;
    reporter.info(&format!("package accepted: {}", staged.accept_reason));

    // Step 5: Download & verify pinned VC++ 2022 x64 redistributable.
    reporter.stage(
        "download_vcredist",
        "Downloading Microsoft VC++ 2022 x64 runtime",
        5,
        TOTAL_STEPS,
    );
    let vc_cfg = &versions.runtime_deps.vcrun2022;
    let vc_path = paths
        .cache_dir
        .join(format!("downloads/VC_redist.x64-{}.exe", vc_cfg.version));
    let vc_cached_ok = vc_path.is_file()
        && sha256_file(&vc_path)
            .map(|h| h == vc_cfg.sha256.to_ascii_lowercase())
            .unwrap_or(false);
    if vc_cached_ok {
        reporter.info(&format!("reusing cached verified VC_redist.x64 {}", vc_cfg.version));
    } else {
        let dl = download_streaming(&vc_cfg.url, &vc_path, None, "download_vcredist", reporter)?;
        if dl.sha256_hex != vc_cfg.sha256.to_ascii_lowercase() {
            let _ = fs::remove_file(&vc_path);
            return Err(format!(
                "VC_redist.x64.exe SHA-256 mismatch: got {}, expected {}",
                dl.sha256_hex, vc_cfg.sha256
            ));
        }
    }

    // Step 6: Initialize Wine prefix, apply native sandbox & VC++ 2022 DLLs (zero winetricks/dxvk).
    check_cancelled()?;
    reporter.stage(
        "init_prefix",
        "Initializing sandboxed Wine prefix & VC++ 2022 DLLs",
        6,
        TOTAL_STEPS,
    );
    let _ = stop_wineserver(paths);
    if !paths.prefix.join("drive_c").is_dir() {
        reporter.info("running wineboot -i");
        // Disable Mono/Gecko installer dialogs (mscoree/mshtml) during prefix creation so
        // headless and desktop first-runs never block behind modal Wine prompts.
        run_wine_quiet(
            paths,
            &paths.wineboot_bin(),
            &["-i"],
            Some("mscoree=d;mshtml=d"),
            &[],
            Duration::from_secs(120),
        )?;
        let ws = paths.wineserver_bin();
        let mut wait_cmd = wine_command(paths, &ws);
        wait_cmd
            .arg("-w")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let _ = run_cmd_bounded(
            &mut wait_cmd,
            &format!("{} -w", ws.display()),
            Duration::from_secs(30),
            true,
        );
    }

    reporter.info("extracting VC++ 2022 x64 runtime DLLs natively from CAB");
    let extracted_dlls = extract_vcredist_x64(&vc_path, Some(&vc_cfg.sha256), &paths.system32_dir())?;
    reporter.info(&format!(
        "installed {} VC++ runtime DLLs into system32",
        extracted_dlls.len()
    ));

    let win_temp = paths.win_temp_dir();
    fs::create_dir_all(&win_temp)
        .map_err(|e| format!("cannot create {}: {e}", win_temp.display()))?;
    let cfg_reg = win_temp.join("aio-prefix.reg");
    fs::write(&cfg_reg, build_prefix_config_reg())
        .map_err(|e| format!("failed to write {}: {e}", cfg_reg.display()))?;
    let cfg_reg_res = run_wine_quiet(
        paths,
        &paths.wine_bin(),
        &["regedit", "/S", r"C:\windows\temp\aio-prefix.reg"],
        None,
        &[],
        Duration::from_secs(60),
    );
    let _ = fs::remove_file(&cfg_reg);
    cfg_reg_res?;

    reporter.info("applying native prefix sandbox (dropping Z: drive & home symlinks)");
    sandbox_prefix_fs(&paths.prefix)?;

    // Step 7: Stage decoded app files and apply PE patches inside AppleMusic.new BEFORE
    // touching any existing working AppleMusic install.
    check_cancelled()?;
    reporter.stage(
        "install_app",
        "Installing Apple Music engine & applying PE/COM patches",
        7,
        TOTAL_STEPS,
    );
    let engine_dir = paths
        .engine_dir
        .as_ref()
        .ok_or_else(|| "engine directory not configured (set AM_ENGINE_DIR)".to_string())?;
    let app_dir = paths.app_dir();
    let app_new = app_dir.with_extension("new");
    let app_old = app_dir.with_extension("old");
    if app_new.exists() {
        fs::remove_dir_all(&app_new)
            .map_err(|e| format!("cannot clean {}: {e}", app_new.display()))?;
    }
    if app_old.exists() {
        fs::remove_dir_all(&app_old)
            .map_err(|e| format!("cannot clean {}: {e}", app_old.display()))?;
    }

    let mut app_new_guard = DirCleanupGuard::new(app_new.clone());
    let file_count = install_app(&staged.stage_dir, &app_new)?;
    reporter.info(&format!("staged {file_count} decoded app files"));

    let existing_imports = add_import(
        &staged.stage_dir.join("AMPLibraryAgent.exe"),
        &app_new.join("AMPLibraryAgent.exe"),
        "ampkg.dll",
        "ampkg_init",
    )?;
    reporter.info(&format!(
        "patched AMPLibraryAgent.exe (+ampkg.dll!ampkg_init, {existing_imports} existing imports)"
    ));

    patch_ndr_stub_call(
        &staged.stage_dir.join("AMPLibraryAgent.Proxies.dll"),
        &app_new.join("AMPLibraryAgent.Proxies.dll"),
    )?;
    reporter.info("patched AMPLibraryAgent.Proxies.dll (NdrStubCall3 -> NdrStubCall2)");

    // Pre-stage bundled app-dir shims into AppleMusic.new so missing engine files fail before swap.
    copy_writable_atomic(&engine_dir.join("shims/app/ampkg.dll"), &app_new.join("ampkg.dll"), 0o644)?;
    copy_writable_atomic(&engine_dir.join("bin/amd.exe"), &app_new.join("amd.exe"), 0o755)?;

    let agent_reg_path = win_temp.join("agent.reg");
    let (servers, proxies) = generate_agent_reg(
        &staged.stage_dir.join("AppxManifest.xml"),
        &agent_reg_path,
        r"C:\Program Files\AppleMusic",
    )?;

    check_cancelled()?;
    // Preserve any existing signed_in_at timestamp across re-bootstraps and mark state incomplete
    // before mutating the live AppleMusic directory or registry so mid-flight failures never
    // leave `status` reporting `ready=true` with a stale version.
    let prev_signed_in = paths.read_state().and_then(|s| s.signed_in_at);
    let in_progress_state = PrefixState {
        schema_version: 1,
        apple_music_version: staged.version.clone(),
        apple_music_msix_sha256: staged.sha256.clone(),
        vcrun2022_version: vc_cfg.version.clone(),
        vcrun2022_sha256: vc_cfg.sha256.clone(),
        engine_manifest_sha256: engine_manifest_sha.clone(),
        engine_commit: engine_manifest.wine_engine_commit.clone(),
        wine_version: wine_ver.clone(),
        bootstrapped_at: format_utc_iso8601(0),
        signed_in_at: prev_signed_in.clone(),
        incomplete: true,
    };
    paths.write_state(&in_progress_state)?;

    let had_old_app = app_dir.exists();
    if had_old_app {
        fs::rename(&app_dir, &app_old)
            .map_err(|e| format!("cannot rotate {}: {e}", app_dir.display()))?;
    }
    if let Err(e) = fs::rename(&app_new, &app_dir) {
        if had_old_app && app_old.exists() {
            let _ = fs::rename(&app_old, &app_dir);
        }
        let _ = fs::remove_file(&agent_reg_path);
        return Err(format!("cannot move app into {}: {e}", app_dir.display()));
    }
    app_new_guard.disarm();

    let commit_res = (|| -> Result<(), String> {
        let reg_res = run_wine_quiet(
            paths,
            &paths.wine_bin(),
            &["regedit", "/S", r"C:\windows\temp\agent.reg"],
            None,
            &[],
            Duration::from_secs(60),
        );
        let _ = fs::remove_file(&agent_reg_path);
        reg_res?;
        reporter.info(&format!(
            "registered {servers} COM class(es) and {proxies} proxy/stub interface(s)"
        ));

        // Step 8: Install prebuilt LGPL shims + Apple Root CA into Wine trust store.
        check_cancelled()?;
        reporter.stage(
            "install_shims",
            "Installing LGPL compatibility shims & Apple Root CA",
            8,
            TOTAL_STEPS,
        );
        install_bundled_shims(paths, reporter)?;

        let addroot_src = engine_dir.join("bin/addroot.exe");
        let addroot_tmp = win_temp.join("addroot.exe");
        let ca_tmp = win_temp.join("AppleIncRootCertificate.cer");
        copy_writable_atomic(&addroot_src, &addroot_tmp, 0o755)?;
        copy_writable_atomic(&apple_ca_path, &ca_tmp, 0o644)?;
        let addroot_res = run_wine_quiet(
            paths,
            &paths.wine_bin(),
            &[
                r"C:\windows\temp\addroot.exe",
                r"C:\windows\temp\AppleIncRootCertificate.cer",
            ],
            None,
            &[],
            Duration::from_secs(60),
        );
        let _ = fs::remove_file(&addroot_tmp);
        let _ = fs::remove_file(&ca_tmp);
        addroot_res?;

        let _ = stop_wineserver(paths);

        let final_state = PrefixState {
            incomplete: false,
            ..in_progress_state
        };
        paths.write_state(&final_state)?;
        Ok(())
    })();

    if let Err(err) = commit_res {
        let _ = stop_wineserver(paths);
        if had_old_app && app_old.exists() {
            let _ = fs::remove_dir_all(&app_dir);
            let _ = fs::rename(&app_old, &app_dir);
        }
        return Err(err);
    }

    if app_old.exists() {
        let _ = fs::remove_dir_all(&app_old);
    }

    cleanup_bootstrap_cache(&paths.cache_dir, local_msix, reporter);

    clear_startup_status(paths);
    let mut cfg = read_settings(paths);
    let pinned_version = &versions.runtime_deps.apple_music.version;
    if staged.version != *pinned_version {
        cfg.accepted_apple_music_version = Some(staged.version.clone());
        cfg.accepted_for_expected_version = Some(pinned_version.clone());
        let _ = write_settings(paths, &cfg);
    } else if cfg.accepted_apple_music_version.is_some()
        || cfg.accepted_for_expected_version.is_some()
    {
        cfg.accepted_apple_music_version = None;
        cfg.accepted_for_expected_version = None;
        let _ = write_settings(paths, &cfg);
    }

    let status = collect_status(paths);
    if reporter.is_json() {
        let val = serde_json::to_value(&status).unwrap_or(serde_json::Value::Null);
        reporter.done(&val);
    }
    Ok(status)
}

/// Prune temporary downloaded installers and unpacked MSIX staging data after a
/// successful bootstrap/repair so `~/.cache/apple-music-wine-engine-aio/` does not retain
/// ~880 MiB of redundant archives. Preserves any user-supplied `local_msix` as well as
/// `logs/`, `certs/`, and `setup-profile/`.
fn cleanup_bootstrap_cache(cache_dir: &Path, local_msix: Option<&Path>, reporter: Reporter) {
    let mut cleaned = false;

    let msix_dir = cache_dir.join("msix");
    if msix_dir.exists() && fs::remove_dir_all(&msix_dir).is_ok() {
        cleaned = true;
    }

    let downloads_dir = cache_dir.join("downloads");
    if downloads_dir.is_dir() {
        let keep_canon = local_msix.and_then(|p| fs::canonicalize(p).ok());
        let mut kept_any = false;
        if let Ok(entries) = fs::read_dir(&downloads_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                let is_local = local_msix.is_some_and(|p| p == path)
                    || keep_canon
                        .as_ref()
                        .is_some_and(|k| fs::canonicalize(&path).ok().as_ref() == Some(k));
                if is_local {
                    kept_any = true;
                    continue;
                }
                let is_real_dir = entry.file_type().map(|ft| ft.is_dir()).unwrap_or(false);
                let removed = if is_real_dir {
                    fs::remove_dir_all(&path).is_ok()
                } else {
                    fs::remove_file(&path).is_ok()
                };
                if removed {
                    cleaned = true;
                } else {
                    kept_any = true;
                }
            }
        }
        if !kept_any {
            let _ = fs::remove_dir(&downloads_dir);
        }
    }

    if cleaned {
        reporter.info("cleaned temporary installer downloads and MSIX staging cache");
    }
}

/// Fast, non-interactive shim refresh when an AppImage upgrade updates `resources/engine/`.
pub fn run_refresh_shims(
    paths: &AppPaths,
    force: bool,
    wait_secs: u64,
    reporter: Reporter,
) -> Result<RefreshOutcome, String> {
    let (engine_manifest, engine_manifest_sha) = paths.engine_manifest_info()?;
    if !engine_manifest.complete {
        return Err("bundled engine manifest is incomplete".to_string());
    }
    let Some(initial_state) = paths.read_state().filter(|s| !s.incomplete) else {
        return Ok(RefreshOutcome::NotInitialized(
            "prefix is not initialized yet; run bootstrap first".to_string(),
        ));
    };
    if !force && initial_state.engine_manifest_sha256 == engine_manifest_sha {
        reporter.info("bundled shims already match prefix state");
        return Ok(RefreshOutcome::UpToDate);
    }

    let wait = Duration::from_secs(wait_secs);
    if let Err(msg) = wait_prefix_idle(paths, wait) {
        if is_cancelled() {
            return Err(msg);
        }
        return Ok(RefreshOutcome::Busy(msg));
    }
    let _lock = match PrefixLock::acquire_with_timeout(&paths.prefix, wait) {
        Ok(lock) => lock,
        Err(LockError::Busy(msg)) => return Ok(RefreshOutcome::Busy(msg)),
        Err(LockError::Io(msg)) => return Err(msg),
    };
    if let Err(msg) = wait_prefix_idle(paths, Duration::from_secs(2)) {
        if is_cancelled() {
            return Err(msg);
        }
        return Ok(RefreshOutcome::Busy(msg));
    }

    // Re-read state under the exclusive lock so concurrent bootstrap/signin updates are never clobbered.
    let Some(mut state) = paths.read_state().filter(|s| !s.incomplete) else {
        return Ok(RefreshOutcome::NotInitialized(
            "prefix is not initialized yet; run bootstrap first".to_string(),
        ));
    };
    if !force && state.engine_manifest_sha256 == engine_manifest_sha {
        reporter.info("bundled shims already match prefix state");
        return Ok(RefreshOutcome::UpToDate);
    }

    reporter.stage("refresh_shims", "Updating bundled LGPL shims", 1, 1);
    let _ = stop_wineserver(paths);
    install_bundled_shims(paths, reporter)?;
    let _ = stop_wineserver(paths);

    state.engine_manifest_sha256 = engine_manifest_sha;
    state.engine_commit = engine_manifest.wine_engine_commit;
    state.wine_version = wine_version_string(paths);
    paths.write_state(&state)?;
    Ok(RefreshOutcome::Refreshed)
}

/// Interactive `AuthKitWin` sign-in (`wine amd.exe signin`) with lock, timeout, and no secret logs.
pub fn run_signin(
    paths: &AppPaths,
    timeout_secs: u64,
    reporter: Reporter,
) -> Result<StatusReport, String> {
    if !paths.app_dir().join("AMPLibraryAgent.exe").is_file() {
        return Err("prefix is not initialized; run bootstrap first".to_string());
    }
    ensure_prefix_idle(paths)?;
    let _lock = PrefixLock::acquire(&paths.prefix)?;
    ensure_prefix_idle(paths)?;

    let engine_dir = paths
        .engine_dir
        .as_ref()
        .ok_or_else(|| "engine directory not found (set AM_ENGINE_DIR)".to_string())?;
    let amd_src = engine_dir.join("bin/amd.exe");
    let amd_dst = paths.app_dir().join("amd.exe");
    if amd_src.is_file() {
        copy_writable_atomic(&amd_src, &amd_dst, 0o755)
            .map_err(|e| format!("failed to refresh amd.exe: {e}"))?;
    }

    fs::create_dir_all(&paths.log_dir)
        .map_err(|e| format!("cannot create {}: {e}", paths.log_dir.display()))?;
    let signin_log = paths.log_dir.join("signin.log");
    let log_file = File::create(&signin_log)
        .map_err(|e| format!("cannot create {}: {e}", signin_log.display()))?;
    let log_err = log_file
        .try_clone()
        .map_err(|e| format!("cannot clone log fd: {e}"))?;

    reporter.stage(
        "signin",
        "Waiting for Apple ID sign-in dialogs to complete",
        1,
        1,
    );
    let _ = stop_wineserver(paths);

    let mut cmd = wine_command(paths, &paths.wine_bin());
    cmd.current_dir(paths.app_dir())
        .arg("amd.exe")
        .arg("signin")
        .env("AM_ACCEPT_WELCOME", "1")
        .env("WINEDEBUG", "err")
        .env_remove("AM_OSLOG_ARGS")
        .env_remove("AM_DIALOG_AUTO")
        .env_remove("AM_TEST_USER")
        .env_remove("AM_TEST_PASS")
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_err));

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to launch amd.exe signin: {e}"))?;

    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    let exit_code = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.code().unwrap_or(1),
            Ok(None) => {
                if is_cancelled() {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stop_wineserver(paths);
                    return Err("Apple ID sign-in cancelled".to_string());
                }
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stop_wineserver(paths);
                    return Err(format!("sign-in timed out after {timeout_secs} s"));
                }
                thread::sleep(Duration::from_millis(100));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stop_wineserver(paths);
                return Err(format!("error waiting for amd.exe signin: {e}"));
            }
        }
    };

    let _ = stop_wineserver(paths);

    if exit_code != 0 {
        return Err(format!(
            "Apple ID sign-in did not complete (exit code {exit_code})"
        ));
    }

    if let Some(mut state) = paths.read_state() {
        state.signed_in_at = Some(format_utc_iso8601(0));
        paths.write_state(&state)?;
    }

    let status = collect_status(paths);
    if reporter.is_json() {
        let val = serde_json::to_value(&status).unwrap_or(serde_json::Value::Null);
        reporter.done(&val);
    }
    Ok(status)
}

/// Force-clean a stuck Wine session in the prefix and clear stale startup failure state.
pub fn run_clean_session(paths: &AppPaths, reporter: Reporter) -> Result<StatusReport, String> {
    reporter.stage("clean_session", "Stopping Wine session and clearing lock state", 1, 1);
    stop_wineserver(paths)?;
    clear_startup_status(paths);
    let status = collect_status(paths);
    if reporter.is_json() {
        let val = serde_json::to_value(&status).unwrap_or(serde_json::Value::Null);
        reporter.done(&val);
    }
    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn tmp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let d = env::temp_dir().join(format!(
            "aio-prefix-test-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn make_fake_engine_and_wine(root: &Path, readonly_engine: bool) -> (PathBuf, PathBuf) {
        let engine = root.join("engine");
        fs::create_dir_all(engine.join("bin")).unwrap();
        fs::create_dir_all(engine.join("shims/app")).unwrap();
        fs::create_dir_all(engine.join("shims/system32")).unwrap();
        fs::create_dir_all(engine.join("data")).unwrap();

        let files: &[(&str, &[u8], u32)] = &[
            (
                "manifest.json",
                br#"{"complete":true,"wine_engine_commit":"5c9742b00c7420a87ea95b2db39281544ec22c8d"}"#,
                0o444,
            ),
            ("bin/amd.exe", b"amd-v1", 0o555),
            ("bin/addroot.exe", b"addroot-v1", 0o555),
            ("shims/app/ampkg.dll", b"ampkg-v1", 0o444),
            ("shims/system32/amshim.dll", b"amshim-v1", 0o444),
            ("shims/system32/amps.dll", b"amps-v1", 0o444),
            ("shims/system32/amcertreq.dll", b"amcertreq-v1", 0o444),
            ("shims/system32/webauthn.dll", b"webauthn-v1", 0o444),
            ("shims/system32/bcp47mrm.dll", b"bcp47mrm-v1", 0o444),
            ("data/amshim.reg", b"Windows Registry Editor Version 5.00\n", 0o444),
        ];
        for (rel, body, ro_mode) in files {
            let p = engine.join(rel);
            fs::write(&p, body).unwrap();
            if readonly_engine {
                fs::set_permissions(&p, fs::Permissions::from_mode(*ro_mode)).unwrap();
            }
        }

        let wine = root.join("wine");
        fs::create_dir_all(wine.join("bin")).unwrap();
        for (name, script) in [
            (
                "wine",
                "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo wine-11.23-test; exit 0; fi\nexit 0\n",
            ),
            ("wineserver", "#!/bin/sh\nexit 0\n"),
            ("wineboot", "#!/bin/sh\nexit 0\n"),
        ] {
            let p = wine.join("bin").join(name);
            fs::write(&p, script).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        }
        (engine, wine)
    }

    fn test_paths(root: &Path, engine: PathBuf, wine: PathBuf) -> AppPaths {
        AppPaths {
            prefix: root.join("prefix"),
            config_dir: root.join("config"),
            cache_dir: root.join("cache"),
            log_dir: root.join("cache/logs"),
            engine_dir: Some(engine),
            wine_dir: Some(wine),
            versions_file: None,
            known_build_file: None,
        }
    }

    #[test]
    fn f13_readonly_nix_style_engine_files_allow_repeated_install_and_signin() {
        let d = tmp_dir("f13-nix-ro");
        let (engine, wine) = make_fake_engine_and_wine(&d, true);
        let paths = test_paths(&d, engine, wine);
        fs::create_dir_all(paths.app_dir()).unwrap();
        fs::create_dir_all(paths.system32_dir()).unwrap();
        fs::write(paths.app_dir().join("AMPLibraryAgent.exe"), b"agent").unwrap();

        // Install shims twice from 0444/0555 sources (simulating /nix/store).
        install_bundled_shims(&paths, Reporter::new(false))
            .expect("first shim install from read-only sources must succeed");
        install_bundled_shims(&paths, Reporter::new(false))
            .expect("second shim install onto previous outputs must not fail with EACCES");

        // Destination files must be owner-writable.
        let amd_mode = fs::metadata(paths.app_dir().join("amd.exe"))
            .unwrap()
            .permissions()
            .mode();
        assert_ne!(amd_mode & 0o200, 0, "amd.exe must have u+w bit, got {amd_mode:o}");

        // run_signin refreshes amd.exe from the 0555 source and must succeed.
        let _ = run_signin(&paths, 10, Reporter::new(false))
            .expect("run_signin must succeed when engine/bin/amd.exe is 0555");

        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn f6_and_nit7_refresh_shims_returns_not_init_busy_and_rereads_state_after_lock() {
        let d = tmp_dir("f6-nit7");
        let (engine, wine) = make_fake_engine_and_wine(&d, false);
        let paths = test_paths(&d, engine, wine);
        fs::create_dir_all(paths.app_dir()).unwrap();
        fs::create_dir_all(paths.system32_dir()).unwrap();
        fs::write(paths.app_dir().join("AMPLibraryAgent.exe"), b"agent").unwrap();

        // Missing .aio-state.json -> NotInitialized (not fatal error).
        let out_missing = run_refresh_shims(&paths, false, 0, Reporter::new(false)).unwrap();
        assert!(matches!(out_missing, RefreshOutcome::NotInitialized(_)));

        // Write outdated state.
        let init_state = PrefixState {
            schema_version: 1,
            apple_music_version: "1.1792.39942.0".into(),
            apple_music_msix_sha256: "a".repeat(64),
            vcrun2022_version: "14.52.37029.0".into(),
            vcrun2022_sha256: "b".repeat(64),
            engine_manifest_sha256: "old-sha".into(),
            engine_commit: "old".into(),
            wine_version: "wine-11.23-test".into(),
            bootstrapped_at: "2026-01-01T00:00:00Z".into(),
            signed_in_at: None,
            incomplete: false,
        };
        paths.write_state(&init_state).unwrap();

        // Held lock + wait_secs=0 -> Busy (not fatal error).
        let lock = PrefixLock::acquire(&paths.prefix).unwrap();
        let out_busy = run_refresh_shims(&paths, false, 0, Reporter::new(false)).unwrap();
        assert!(matches!(out_busy, RefreshOutcome::Busy(_)));
        drop(lock);

        // Nit 7: hold lock in background thread, update signed_in_at before releasing lock,
        // and verify run_refresh_shims waits and preserves signed_in_at instead of clobbering it.
        let paths_bg = paths.clone();
        let bg_lock = PrefixLock::acquire(&paths.prefix).unwrap();
        let handle = thread::spawn(move || {
            thread::sleep(Duration::from_millis(250));
            let mut st = paths_bg.read_state().unwrap();
            st.signed_in_at = Some("2026-12-07T20:00:00Z".into());
            paths_bg.write_state(&st).unwrap();
            drop(bg_lock);
        });

        let out_ok = run_refresh_shims(&paths, false, 3, Reporter::new(false)).unwrap();
        handle.join().unwrap();
        assert!(matches!(out_ok, RefreshOutcome::Refreshed));
        let final_st = paths.read_state().unwrap();
        assert_eq!(
            final_st.signed_in_at.as_deref(),
            Some("2026-12-07T20:00:00Z"),
            "refresh-shims must not clobber signed_in_at updated while waiting for lock"
        );
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn f7_incomplete_state_never_reports_ready() {
        let d = tmp_dir("f7-incomplete");
        let (engine, wine) = make_fake_engine_and_wine(&d, false);
        let paths = test_paths(&d, engine, wine);
        fs::create_dir_all(paths.app_dir()).unwrap();
        fs::create_dir_all(paths.system32_dir()).unwrap();
        fs::write(paths.app_dir().join("AMPLibraryAgent.exe"), b"agent").unwrap();
        fs::write(paths.app_dir().join("ampkg.dll"), b"ampkg").unwrap();
        fs::write(paths.system32_dir().join("amshim.dll"), b"amshim").unwrap();

        let (_, manifest_sha) = paths.engine_manifest_info().unwrap();
        paths
            .write_state(&PrefixState {
                schema_version: 1,
                apple_music_version: "1.1792.39942.0".into(),
                apple_music_msix_sha256: "a".repeat(64),
                vcrun2022_version: "14.52.37029.0".into(),
                vcrun2022_sha256: "b".repeat(64),
                engine_manifest_sha256: manifest_sha,
                engine_commit: "5c9742b00c7420a87ea95b2db39281544ec22c8d".into(),
                wine_version: "wine-11.23-test".into(),
                bootstrapped_at: "2026-01-01T00:00:00Z".into(),
                signed_in_at: Some("2026-01-01T00:05:00Z".into()),
                incomplete: true,
            })
            .unwrap();

        let st = collect_status(&paths);
        assert!(st.needs_setup, "incomplete bootstrap state must set needs_setup=true");
        assert!(!st.ready, "incomplete bootstrap state must never report ready=true");
        assert!(!st.shims_up_to_date);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn f8_and_cut2_mismatch_acceptance_keys_on_installed_and_expected_pin() {
        let d = tmp_dir("f8-cut2");
        let (engine, wine) = make_fake_engine_and_wine(&d, false);
        let mut paths = test_paths(&d, engine, wine);
        fs::create_dir_all(paths.app_dir()).unwrap();
        fs::create_dir_all(paths.system32_dir()).unwrap();
        fs::write(paths.app_dir().join("AMPLibraryAgent.exe"), b"agent").unwrap();
        fs::write(paths.app_dir().join("ampkg.dll"), b"ampkg").unwrap();
        fs::write(paths.system32_dir().join("amshim.dll"), b"amshim").unwrap();

        let (_, manifest_sha) = paths.engine_manifest_info().unwrap();
        paths
            .write_state(&PrefixState {
                schema_version: 1,
                apple_music_version: "1.1792.40000.0".into(),
                apple_music_msix_sha256: "a".repeat(64),
                vcrun2022_version: "14.52.37029.0".into(),
                vcrun2022_sha256: "b".repeat(64),
                engine_manifest_sha256: manifest_sha,
                engine_commit: "5c9742b00c7420a87ea95b2db39281544ec22c8d".into(),
                wine_version: "wine-11.23-test".into(),
                bootstrapped_at: "2026-01-01T00:00:00Z".into(),
                signed_in_at: Some("2026-01-01T00:05:00Z".into()),
                incomplete: false,
            })
            .unwrap();

        // Accept installed 1.1792.40000.0 for current embedded pin 1.1792.39942.0.
        let pinned = paths.load_versions().unwrap().runtime_deps.apple_music.version;
        write_settings(
            &paths,
            &UserSettings {
                schema_version: 1,
                dynamic_sample_rate: crate::settings::DynamicSampleRateMode::Auto,
                accepted_apple_music_version: Some("1.1792.40000.0".into()),
                accepted_for_expected_version: Some(pinned.clone()),
            },
        )
        .unwrap();

        let st1 = collect_status(&paths);
        assert!(st1.version_mismatch);
        assert!(st1.mismatch_accepted, "accepted pair must suppress mismatch prompt");

        // Now bump the expected pin in a custom versions.json -> must re-prompt (Cut 2).
        let ver_file = d.join("versions-next.json");
        let bumped_json = include_str!("../../../versions.json")
            .replace(&format!("\"version\": \"{pinned}\""), "\"version\": \"1.1800.1.0\"");
        fs::write(&ver_file, bumped_json).unwrap();
        paths.versions_file = Some(ver_file);

        let st2 = collect_status(&paths);
        assert!(st2.version_mismatch);
        assert!(
            !st2.mismatch_accepted,
            "bumping expected pin must invalidate prior mismatch acceptance"
        );
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn f15_wine_dll_overrides_merges_and_timeout_kills_stalled_helper() {
        assert_eq!(
            merge_wine_dll_overrides(Some("mscoree=d;mshtml=d"), Some("foo=n")),
            "winemenubuilder.exe=d;mscoree=d;mshtml=d;foo=n"
        );
        assert_eq!(
            merge_wine_dll_overrides(None, None),
            "winemenubuilder.exe=d"
        );

        let d = tmp_dir("f15-timeout");
        let (engine, wine) = make_fake_engine_and_wine(&d, false);
        let env_out = d.join("wineboot-env.txt");
        let wb_script = format!(
            "#!/bin/sh\nprintf '%s' \"$WINEDLLOVERRIDES\" > '{}'\nexit 0\n",
            env_out.display()
        );
        let wb = wine.join("bin/wineboot");
        fs::write(&wb, wb_script).unwrap();
        fs::set_permissions(&wb, fs::Permissions::from_mode(0o755)).unwrap();

        let paths = test_paths(&d, engine, wine.clone());
        run_wine_quiet(
            &paths,
            &wb,
            &["-i"],
            Some("mscoree=d;mshtml=d"),
            &[],
            Duration::from_secs(5),
        )
        .expect("wineboot with overrides must succeed");
        let recorded = fs::read_to_string(&env_out).unwrap();
        assert!(recorded.contains("winemenubuilder.exe=d"));
        assert!(recorded.contains("mscoree=d;mshtml=d"));

        // Verify a hanging helper hits timeout cleanly.
        let slow = wine.join("bin/wineboot-slow");
        fs::write(&slow, "#!/bin/sh\nsleep 30\n").unwrap();
        fs::set_permissions(&slow, fs::Permissions::from_mode(0o755)).unwrap();
        let err = run_wine_quiet(
            &paths,
            &slow,
            &["-i"],
            Some("mscoree=d;mshtml=d"),
            &[],
            Duration::from_secs(1),
        )
        .unwrap_err();
        assert!(err.contains("timed out"), "expected timeout error, got: {err}");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn f14_sandbox_replaces_external_xdg_relative_and_dangling_symlinks_but_keeps_internal() {
        use std::os::unix::fs::symlink;

        let d = tmp_dir("f14-sandbox");
        let prefix = d.join("prefix");
        let external_music = d.join("mnt-media/Music");
        let external_docs = d.join("mnt-media/Docs");
        let user_dir = prefix.join("drive_c/users/tester");
        let internal_dir = user_dir.join("AppData/Local");
        fs::create_dir_all(&external_music).unwrap();
        fs::create_dir_all(&external_docs).unwrap();
        fs::create_dir_all(&internal_dir).unwrap();
        fs::create_dir_all(prefix.join("dosdevices")).unwrap();

        symlink("/", prefix.join("dosdevices/z:")).unwrap();
        // 1. Absolute symlink outside $HOME (e.g. XDG_MUSIC_DIR=/mnt/media/Music).
        symlink(&external_music, user_dir.join("Music")).unwrap();
        // 2. Relative symlink escaping the prefix via `..`.
        symlink("../../../../mnt-media/Docs", user_dir.join("Documents")).unwrap();
        // 3. Dangling symlink pointing outside the prefix.
        symlink(d.join("nonexistent/Videos"), user_dir.join("Videos")).unwrap();
        // 4. Legitimate internal symlink inside the prefix.
        symlink("AppData/Local", user_dir.join("LocalLink")).unwrap();

        sandbox_prefix_fs(&prefix).expect("sandbox_prefix_fs must succeed");

        assert!(prefix.join("dosdevices/z:").symlink_metadata().is_err());
        for isolated in ["Music", "Documents", "Videos"] {
            let meta = fs::symlink_metadata(user_dir.join(isolated)).unwrap();
            assert!(
                !meta.file_type().is_symlink() && meta.file_type().is_dir(),
                "{isolated} must be replaced with an isolated real directory"
            );
        }
        let internal_meta = fs::symlink_metadata(user_dir.join("LocalLink")).unwrap();
        assert!(
            internal_meta.file_type().is_symlink(),
            "internal prefix symlink must stay intact"
        );
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn cleanup_bootstrap_cache_prunes_installers_and_staging_but_keeps_local_msix_and_logs() {
        let d = tmp_dir("cleanup-cache");
        let cache = d.join("cache");
        fs::create_dir_all(cache.join("msix/1.1792.39942.0")).unwrap();
        fs::write(cache.join("msix/1.1792.39942.0/dummy"), b"stage").unwrap();
        fs::write(cache.join("msix/1.1792.39942.0.complete"), b"ok").unwrap();
        fs::create_dir_all(cache.join("downloads")).unwrap();
        fs::write(cache.join("downloads/AppleMusicWin_1.1792.39942.0.msixbundle"), b"msix").unwrap();
        fs::write(cache.join("downloads/VC_redist.x64-14.52.37029.0.exe"), b"vc").unwrap();
        fs::create_dir_all(cache.join("logs")).unwrap();
        fs::write(cache.join("logs/amd.log"), b"log").unwrap();
        fs::create_dir_all(cache.join("certs")).unwrap();
        fs::write(cache.join("certs/ca.cer"), b"cert").unwrap();
        fs::create_dir_all(cache.join("setup-profile")).unwrap();
        fs::write(cache.join("setup-profile/state"), b"ui").unwrap();

        // Case 1: normal download (local_msix = None) prunes both msix/ and downloads/.
        cleanup_bootstrap_cache(&cache, None, Reporter::new(false));
        assert!(!cache.join("msix").exists());
        assert!(!cache.join("downloads").exists());
        assert!(cache.join("logs/amd.log").is_file());
        assert!(cache.join("certs/ca.cer").is_file());
        assert!(cache.join("setup-profile/state").is_file());

        // Case 2: user-supplied local_msix placed inside downloads/ is preserved while
        // VC_redist and msix/ staging are still cleaned up.
        fs::create_dir_all(cache.join("msix/1.1792.39942.0")).unwrap();
        fs::create_dir_all(cache.join("downloads")).unwrap();
        let user_bundle = cache.join("downloads/user-copy.msixbundle");
        fs::write(&user_bundle, b"user-msix").unwrap();
        fs::write(cache.join("downloads/VC_redist.x64-14.52.37029.0.exe"), b"vc").unwrap();
        cleanup_bootstrap_cache(&cache, Some(&user_bundle), Reporter::new(false));
        assert!(!cache.join("msix").exists());
        assert!(user_bundle.is_file(), "user-supplied local_msix must not be deleted");
        assert!(!cache.join("downloads/VC_redist.x64-14.52.37029.0.exe").exists());

        // Case 3: external local_msix outside cache_dir stays untouched while downloads/ is removed.
        let external_bundle = d.join("external.msixbundle");
        fs::write(&external_bundle, b"external").unwrap();
        fs::create_dir_all(cache.join("msix/1.1792.39942.0")).unwrap();
        fs::write(cache.join("downloads/VC_redist.x64-14.52.37029.0.exe"), b"vc").unwrap();
        let _ = fs::remove_file(&user_bundle);
        cleanup_bootstrap_cache(&cache, Some(&external_bundle), Reporter::new(false));
        assert!(external_bundle.is_file());
        assert!(!cache.join("msix").exists());
        assert!(!cache.join("downloads").exists());

        let _ = fs::remove_dir_all(&d);
    }
}
