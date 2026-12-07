// SPDX-License-Identifier: LGPL-2.1-or-later
//! Wine prefix locking, bootstrapping, native sandboxing, shim installation, and `signin`.

use crate::audio::{probe_audio, resolve_runtime_env, AudioProbeReport, ResolvedRuntimeEnv};
use crate::config::{format_utc_iso8601, sha256_file, AppPaths, PrefixState};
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
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// Holds an exclusive `flock` on `$AM_PREFIX/amd.lock` matching `amd-env.sh`.
/// Rust opens files with `O_CLOEXEC`, so child Wine processes never inherit the lock fd.
pub struct PrefixLock {
    _file: File,
}

impl PrefixLock {
    pub fn acquire(prefix: &Path) -> Result<Self, String> {
        fs::create_dir_all(prefix)
            .map_err(|e| format!("cannot create {}: {e}", prefix.display()))?;
        let lock_path = prefix.join("amd.lock");
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| format!("cannot open lock {}: {e}", lock_path.display()))?;
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            return Err(format!(
                "another Apple Music Wine Engine AIO service or setup process is using {}",
                prefix.display()
            ));
        }
        Ok(Self { _file: file })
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
    let app_dir = paths.app_dir();
    if is_exe_running_in_prefix(&app_dir, "amd.exe")
        || is_exe_running_in_prefix(&app_dir, "AMPLibraryAgent.exe")
    {
        return Err(format!(
            "Apple Music service or agent is currently running in {}; stop it first",
            paths.prefix.display()
        ));
    }
    Ok(())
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
fn run_wine_quiet(paths: &AppPaths, bin: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> Result<(), String> {
    let mut cmd = wine_command(paths, bin);
    cmd.env("WINEDEBUG", "-all");
    cmd.env("WINEDLLOVERRIDES", "winemenubuilder.exe=d");
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let status = cmd
        .status()
        .map_err(|e| format!("failed to run {} {:?}: {e}", bin.display(), args))?;
    if !status.success() {
        return Err(format!(
            "{} {:?} exited with {}",
            bin.display(),
            args,
            status
        ));
    }
    Ok(())
}

fn stop_wineserver(paths: &AppPaths) {
    let ws = paths.wineserver_bin();
    let _ = wine_command(paths, &ws)
        .arg("-k")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    // Wait briefly for wineserver to finish flushing registry files.
    let _ = wine_command(paths, &ws)
        .arg("-w")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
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

/// Native equivalent of `winetricks sandbox` (`dosdevices/z:` removal, `$HOME` symlink
/// replacement under `drive_c/users/*`, and `.update-timestamp = disable`).
fn sandbox_prefix_fs(prefix: &Path) -> Result<(), String> {
    let z_drive = prefix.join("dosdevices/z:");
    if z_drive.symlink_metadata().is_ok() {
        fs::remove_file(&z_drive)
            .map_err(|e| format!("failed to remove {}: {e}", z_drive.display()))?;
    }

    let home = env::var_os("HOME").map(PathBuf::from);
    let users_dir = prefix.join("drive_c/users");
    if let (Some(home_dir), Ok(entries)) = (home, fs::read_dir(&users_dir)) {
        for entry in entries.flatten() {
            let user_dir = entry.path();
            if user_dir.file_name().and_then(|n| n.to_str()) == Some("Public") {
                continue;
            }
            if user_dir.is_dir() {
                unlink_home_symlinks(&user_dir, &home_dir, prefix)?;
            }
        }
    }

    fs::write(prefix.join(".update-timestamp"), b"disable\n")
        .map_err(|e| format!("failed to write .update-timestamp: {e}"))?;
    Ok(())
}

fn unlink_home_symlinks(dir: &Path, home: &Path, prefix: &Path) -> Result<(), String> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            let Ok(target) = fs::read_link(&path) else {
                continue;
            };
            let resolved = if target.is_absolute() {
                target.clone()
            } else {
                dir.join(&target)
            };
            // Replace symlinks pointing into $HOME outside the prefix with isolated directories.
            if resolved.starts_with(home) && !resolved.starts_with(prefix) && !resolved.is_file() {
                fs::remove_file(&path)
                    .map_err(|e| format!("failed to unlink {}: {e}", path.display()))?;
                fs::create_dir_all(&path)
                    .map_err(|e| format!("failed to mkdir {}: {e}", path.display()))?;
            }
        } else if meta.is_dir() {
            unlink_home_symlinks(&path, home, prefix)?;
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

    let copy_req = |src_rel: &str, dst: PathBuf| -> Result<(), String> {
        let src = engine_dir.join(src_rel);
        if !src.is_file() {
            return Err(format!("missing bundled engine file: {}", src.display()));
        }
        fs::copy(&src, &dst)
            .map_err(|e| format!("failed to copy {} -> {}: {e}", src.display(), dst.display()))?;
        Ok(())
    };

    copy_req("shims/app/ampkg.dll", app_dir.join("ampkg.dll"))?;
    copy_req("bin/amd.exe", app_dir.join("amd.exe"))?;
    for dll in [
        "amshim.dll",
        "amps.dll",
        "amcertreq.dll",
        "webauthn.dll",
        "bcp47mrm.dll",
    ] {
        copy_req(&format!("shims/system32/{dll}"), sys32.join(dll))?;
    }

    // Register WinRT activatable classes (amshim.reg pre-generated in engine bundle).
    let amshim_reg_src = engine_dir.join("data/amshim.reg");
    let amshim_reg_dst = win_temp.join("amshim.reg");
    fs::copy(&amshim_reg_src, &amshim_reg_dst).map_err(|e| {
        format!(
            "failed to copy {} -> {}: {e}",
            amshim_reg_src.display(),
            amshim_reg_dst.display()
        )
    })?;

    let wine = paths.wine_bin();
    reporter.info("registering WinRT classes (amshim.reg)");
    run_wine_quiet(paths, &wine, &["regedit", "/S", r"C:\windows\temp\amshim.reg"], &[])?;
    let _ = fs::remove_file(&amshim_reg_dst);

    reporter.info("registering COM proxy/stubs (amps.dll, amcertreq.dll)");
    run_wine_quiet(paths, &wine, &["regsvr32", "/s", "amps.dll"], &[])?;
    run_wine_quiet(paths, &wine, &["regsvr32", "/s", "amcertreq.dll"], &[])?;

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
    let manifest_info = paths.engine_manifest_info().ok();
    let bundled_engine_commit = manifest_info.as_ref().map(|(m, _)| m.wine_engine_commit.clone());
    let shims_up_to_date = match (&state, &manifest_info) {
        (Some(st), Some((_, sha))) => st.engine_manifest_sha256 == *sha,
        _ => false,
    };
    let signed_in = state.as_ref().and_then(|s| s.signed_in_at.as_ref()).is_some();
    let needs_setup = !prefix_exists || !app_installed || state.is_none();
    let needs_signin = !needs_setup && !signed_in;
    let ready = !needs_setup && signed_in;

    let apple_music_version = state.as_ref().map(|s| s.apple_music_version.clone());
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
        && settings.accepted_apple_music_version.as_deref() == apple_music_version.as_deref();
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
    reporter.stage(
        "init_prefix",
        "Initializing sandboxed Wine prefix & VC++ 2022 DLLs",
        6,
        TOTAL_STEPS,
    );
    stop_wineserver(paths);
    if !paths.prefix.join("drive_c").is_dir() {
        reporter.info("running wineboot -i");
        run_wine_quiet(paths, &paths.wineboot_bin(), &["-i"], &[])?;
        let _ = wine_command(paths, &paths.wineserver_bin())
            .arg("-w")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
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
    run_wine_quiet(
        paths,
        &paths.wine_bin(),
        &["regedit", "/S", r"C:\windows\temp\aio-prefix.reg"],
        &[],
    )?;
    let _ = fs::remove_file(&cfg_reg);

    reporter.info("applying native prefix sandbox (dropping Z: drive & home symlinks)");
    sandbox_prefix_fs(&paths.prefix)?;

    // Step 7: Install decoded app files, patch AMPLibraryAgent.exe + Proxies.dll, register COM.
    reporter.stage(
        "install_app",
        "Installing Apple Music engine & applying PE/COM patches",
        7,
        TOTAL_STEPS,
    );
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
    let file_count = install_app(&staged.stage_dir, &app_new)?;
    if app_dir.exists() {
        fs::rename(&app_dir, &app_old)
            .map_err(|e| format!("cannot rotate {}: {e}", app_dir.display()))?;
    }
    fs::rename(&app_new, &app_dir)
        .map_err(|e| format!("cannot move app into {}: {e}", app_dir.display()))?;
    if app_old.exists() {
        let _ = fs::remove_dir_all(&app_old);
    }
    reporter.info(&format!("installed {file_count} decoded app files"));

    let existing_imports = add_import(
        &staged.stage_dir.join("AMPLibraryAgent.exe"),
        &app_dir.join("AMPLibraryAgent.exe"),
        "ampkg.dll",
        "ampkg_init",
    )?;
    reporter.info(&format!(
        "patched AMPLibraryAgent.exe (+ampkg.dll!ampkg_init, {existing_imports} existing imports)"
    ));

    patch_ndr_stub_call(
        &staged.stage_dir.join("AMPLibraryAgent.Proxies.dll"),
        &app_dir.join("AMPLibraryAgent.Proxies.dll"),
    )?;
    reporter.info("patched AMPLibraryAgent.Proxies.dll (NdrStubCall3 -> NdrStubCall2)");

    let agent_reg_path = win_temp.join("agent.reg");
    let (servers, proxies) = generate_agent_reg(
        &staged.stage_dir.join("AppxManifest.xml"),
        &agent_reg_path,
        r"C:\Program Files\AppleMusic",
    )?;
    run_wine_quiet(
        paths,
        &paths.wine_bin(),
        &["regedit", "/S", r"C:\windows\temp\agent.reg"],
        &[],
    )?;
    let _ = fs::remove_file(&agent_reg_path);
    reporter.info(&format!(
        "registered {servers} COM class(es) and {proxies} proxy/stub interface(s)"
    ));

    // Step 8: Install prebuilt LGPL shims + Apple Root CA into Wine trust store.
    reporter.stage(
        "install_shims",
        "Installing LGPL compatibility shims & Apple Root CA",
        8,
        TOTAL_STEPS,
    );
    install_bundled_shims(paths, reporter)?;

    let engine_dir = paths.engine_dir.as_ref().unwrap();
    let addroot_src = engine_dir.join("bin/addroot.exe");
    let addroot_tmp = win_temp.join("addroot.exe");
    let ca_tmp = win_temp.join("AppleIncRootCertificate.cer");
    fs::copy(&addroot_src, &addroot_tmp)
        .map_err(|e| format!("failed to copy addroot.exe: {e}"))?;
    fs::copy(&apple_ca_path, &ca_tmp)
        .map_err(|e| format!("failed to copy Apple Root CA: {e}"))?;
    run_wine_quiet(
        paths,
        &paths.wine_bin(),
        &[
            r"C:\windows\temp\addroot.exe",
            r"C:\windows\temp\AppleIncRootCertificate.cer",
        ],
        &[],
    )?;
    let _ = fs::remove_file(&addroot_tmp);
    let _ = fs::remove_file(&ca_tmp);

    stop_wineserver(paths);

    // Preserve any existing signed_in_at timestamp across re-bootstraps.
    let prev_signed_in = paths.read_state().and_then(|s| s.signed_in_at);
    let state = PrefixState {
        schema_version: 1,
        apple_music_version: staged.version,
        apple_music_msix_sha256: staged.sha256,
        vcrun2022_version: vc_cfg.version.clone(),
        vcrun2022_sha256: vc_cfg.sha256.clone(),
        engine_manifest_sha256: engine_manifest_sha,
        engine_commit: engine_manifest.wine_engine_commit,
        wine_version: wine_ver,
        bootstrapped_at: format_utc_iso8601(0),
        signed_in_at: prev_signed_in,
    };
    paths.write_state(&state)?;
    clear_startup_status(paths);
    let mut cfg = read_settings(paths);
    if cfg.accepted_apple_music_version.is_some() {
        cfg.accepted_apple_music_version = None;
        let _ = write_settings(paths, &cfg);
    }

    let status = collect_status(paths);
    if reporter.is_json() {
        let val = serde_json::to_value(&status).unwrap_or(serde_json::Value::Null);
        reporter.done(&val);
    }
    Ok(status)
}

/// Fast, non-interactive shim refresh when an AppImage upgrade updates `resources/engine/`.
pub fn run_refresh_shims(
    paths: &AppPaths,
    force: bool,
    reporter: Reporter,
) -> Result<bool, String> {
    let (engine_manifest, engine_manifest_sha) = paths.engine_manifest_info()?;
    if !engine_manifest.complete {
        return Err("bundled engine manifest is incomplete".to_string());
    }
    let Some(mut state) = paths.read_state() else {
        return Err("prefix is not initialized yet; run bootstrap first".to_string());
    };
    if !force && state.engine_manifest_sha256 == engine_manifest_sha {
        reporter.info("bundled shims already match prefix state");
        return Ok(false);
    }

    ensure_prefix_idle(paths)?;
    let _lock = PrefixLock::acquire(&paths.prefix)?;
    ensure_prefix_idle(paths)?;

    reporter.stage("refresh_shims", "Updating bundled LGPL shims", 1, 1);
    stop_wineserver(paths);
    install_bundled_shims(paths, reporter)?;
    stop_wineserver(paths);

    state.engine_manifest_sha256 = engine_manifest_sha;
    state.engine_commit = engine_manifest.wine_engine_commit;
    state.wine_version = wine_version_string(paths);
    paths.write_state(&state)?;
    Ok(true)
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
        fs::copy(&amd_src, &amd_dst)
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
    stop_wineserver(paths);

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
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    stop_wineserver(paths);
                    return Err(format!("sign-in timed out after {timeout_secs} s"));
                }
                thread::sleep(Duration::from_millis(250));
            }
            Err(e) => {
                stop_wineserver(paths);
                return Err(format!("error waiting for amd.exe signin: {e}"));
            }
        }
    };

    stop_wineserver(paths);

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
    stop_wineserver(paths);
    clear_startup_status(paths);
    let status = collect_status(paths);
    if reporter.is_json() {
        let val = serde_json::to_value(&status).unwrap_or(serde_json::Value::Null);
        reporter.done(&val);
    }
    Ok(status)
}
