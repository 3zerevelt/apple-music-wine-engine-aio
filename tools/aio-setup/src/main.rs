// SPDX-License-Identifier: LGPL-2.1-or-later
//! Compiled zero-dependency setup helper for Apple Music Wine Engine AIO (`aio-setup`).

mod audio;
mod authenticode;
mod config;
mod fe3;
mod http;
mod msix;
mod pe;
mod prefix;
mod progress;
mod settings;
mod vcredist;

use config::AppPaths;
use progress::Reporter;
use std::env;
use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

fn print_usage() {
    eprintln!(
        "Usage: aio-setup <command> [options]

Commands:
  status [--json]                          Inspect prefix, shims, audio, settings, and readiness
  audio-probe [--json]                     Detect PipeWire clock.allowed-rates / PulseAudio backend
  runtime-env [--json]                     Resolve runtime audio env vars for bin/amd
  settings [get|set ...] [--json]          Read or update persistent user settings
  clean-session [--json-progress]          Stop lingering wineserver and clear startup failure state
  record-startup [--clear | --state ...]   Atomically record sanitized engine startup status
  bootstrap [--msix PATH] [--allow-untested] [--json-progress]
                                           Download/verify Apple Music + VC++ 2022 + CA and init prefix
  refresh-shims [--force] [--wait SECS] [--json-progress]
                                           Update bundled LGPL shims in an existing prefix
  signin [--timeout SECS] [--json-progress]
                                           Run interactive AuthKitWin Apple ID sign-in
  verify-msix <PATH> [--allow-untested]    Validate an .msix/.msixbundle without touching the prefix
  tool <installapp|addimport|codehash|genagentreg|patch-ndr|extract-vcredist> ...
                                           Low-level parity & testing helpers
  --version                                Print helper version"
    );
}

struct CmdError {
    code: u8,
    stage: String,
    msg: String,
}

impl CmdError {
    fn fail(stage: &str, msg: String) -> Self {
        Self {
            code: 1,
            stage: stage.to_string(),
            msg,
        }
    }

    fn with_code(code: u8, stage: &str, msg: String) -> Self {
        Self {
            code,
            stage: stage.to_string(),
            msg,
        }
    }
}

fn os_as_str<'a>(arg: &'a OsString, context: &str) -> Result<&'a str, String> {
    arg.to_str()
        .ok_or_else(|| format!("non-UTF-8 argument for {context}"))
}

fn has_os_flag(args: &[OsString], flag: &str) -> bool {
    args.iter().any(|a| a.to_str() == Some(flag))
}

fn run() -> Result<(), CmdError> {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    if args.is_empty()
        || args[0].to_str() == Some("-h")
        || args[0].to_str() == Some("--help")
    {
        print_usage();
        return Ok(());
    }
    if args[0].to_str() == Some("--version") {
        println!("aio-setup {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    let cmd = os_as_str(&args[0], "command").map_err(|e| CmdError::fail("args", e))?;
    let rest = &args[1..];
    let json_progress = has_os_flag(rest, "--json-progress");
    let reporter = Reporter::new(json_progress);

    let paths = AppPaths::resolve().map_err(|e| CmdError::fail("init", e))?;

    match cmd {
        "status" => {
            let as_json = has_os_flag(rest, "--json") || json_progress;
            let st = prefix::collect_status(&paths);
            if as_json {
                let s = serde_json::to_string_pretty(&st)
                    .map_err(|e| CmdError::fail("status", e.to_string()))?;
                println!("{s}");
            } else {
                println!("prefix={}", st.prefix);
                println!("prefix_exists={}", st.prefix_exists);
                println!("app_installed={}", st.app_installed);
                println!("shims_up_to_date={}", st.shims_up_to_date);
                println!("signed_in={}", st.signed_in);
                println!("ready={}", st.ready);
                println!("needs_setup={}", st.needs_setup);
                println!("needs_signin={}", st.needs_signin);
                println!("version_mismatch={}", st.version_mismatch);
                println!("mismatch_accepted={}", st.mismatch_accepted);
                println!("audio_backend={}", st.audio.backend);
                println!("dynamic_rate_enabled={}", st.runtime_env.dynamic_rate_enabled);
                println!("wine_version={}", st.bundled_wine_version);
                if let Some(v) = st.apple_music_version {
                    println!("apple_music_version={v}");
                }
                if let Some(v) = st.expected_apple_music_version {
                    println!("expected_apple_music_version={v}");
                }
            }
            Ok(())
        }
        "audio-probe" => {
            let as_json = has_os_flag(rest, "--json") || json_progress;
            let report = audio::probe_audio();
            if as_json {
                let s = serde_json::to_string_pretty(&report)
                    .map_err(|e| CmdError::fail("audio_probe", e.to_string()))?;
                println!("{s}");
            } else {
                println!("backend={}", report.backend);
                println!("supports_dynamic_rates={}", report.supports_dynamic_rates);
                println!(
                    "supported_allowed_rates={}",
                    report
                        .supported_allowed_rates
                        .iter()
                        .map(u32::to_string)
                        .collect::<Vec<_>>()
                        .join(",")
                );
                println!("summary={}", report.summary);
                if !report.conflicting_pulse_rules.is_empty() {
                    println!(
                        "conflicting_pulse_rules={}",
                        report.conflicting_pulse_rules.join(",")
                    );
                }
            }
            Ok(())
        }
        "runtime-env" => {
            let as_json = has_os_flag(rest, "--json") || json_progress;
            let cfg = settings::read_settings(&paths);
            let probe = audio::probe_audio();
            let env_switch = env::var("AM_MIX_RATE_SWITCH").ok();
            let env_allowed = env::var("AM_ALLOWED_RATES").ok();
            let resolved = audio::resolve_runtime_env(
                &probe,
                &cfg,
                env_switch.as_deref(),
                env_allowed.as_deref(),
            );
            if as_json {
                let s = serde_json::to_string_pretty(&resolved)
                    .map_err(|e| CmdError::fail("runtime_env", e.to_string()))?;
                println!("{s}");
            } else {
                let rates_csv = resolved
                    .allowed_rates
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(",");
                println!(
                    "AM_RESOLVED_MIX_RATE_SWITCH={}",
                    if resolved.dynamic_rate_enabled { 1 } else { 0 }
                );
                println!("AM_RESOLVED_ALLOWED_RATES={rates_csv}");
                println!("AM_RESOLVED_MIX_RATE_REASON={}", resolved.dynamic_rate_reason);
            }
            Ok(())
        }
        "settings" => run_settings(&paths, rest).map_err(|e| CmdError::fail("settings", e)),
        "clean-session" => {
            prefix::run_clean_session(&paths, reporter)
                .map_err(|e| CmdError::fail("clean_session", e))?;
            Ok(())
        }
        "record-startup" => {
            run_record_startup(&paths, rest).map_err(|e| CmdError::fail("record_startup", e))
        }
        "bootstrap" => {
            let mut local_msix: Option<PathBuf> = None;
            let mut allow_untested = false;
            let mut i = 0;
            while i < rest.len() {
                let flag = os_as_str(&rest[i], "bootstrap option")
                    .map_err(|e| CmdError::fail("args", e))?;
                match flag {
                    "--msix" => {
                        i += 1;
                        let p = rest
                            .get(i)
                            .ok_or_else(|| CmdError::fail("args", "--msix requires a path".to_string()))?;
                        local_msix = Some(PathBuf::from(p));
                    }
                    "--allow-untested" => allow_untested = true,
                    "--json-progress" => {}
                    other => {
                        return Err(CmdError::fail(
                            "args",
                            format!("unknown bootstrap option: {other}"),
                        ));
                    }
                }
                i += 1;
            }
            prefix::run_bootstrap(&paths, local_msix.as_deref(), allow_untested, reporter)
                .map_err(|e| CmdError::fail("bootstrap", e))?;
            Ok(())
        }
        "refresh-shims" => {
            let mut force = false;
            let mut wait_secs_opt: Option<u64> = None;
            let mut i = 0;
            while i < rest.len() {
                let flag = os_as_str(&rest[i], "refresh-shims option")
                    .map_err(|e| CmdError::fail("args", e))?;
                match flag {
                    "--force" => force = true,
                    "--wait" => {
                        i += 1;
                        let raw_os = rest.get(i).ok_or_else(|| {
                            CmdError::fail("args", "--wait requires seconds".to_string())
                        })?;
                        let raw = os_as_str(raw_os, "--wait")
                            .map_err(|e| CmdError::fail("args", e))?;
                        wait_secs_opt = Some(raw.parse().map_err(|_| {
                            CmdError::fail("args", format!("invalid --wait value: {raw}"))
                        })?);
                    }
                    "--json-progress" => {}
                    other => {
                        return Err(CmdError::fail(
                            "args",
                            format!("unknown refresh-shims option: {other}"),
                        ));
                    }
                }
                i += 1;
            }
            let wait_secs = wait_secs_opt.unwrap_or(if force { 0 } else { 10 });
            match prefix::run_refresh_shims(&paths, force, wait_secs, reporter)
                .map_err(|e| CmdError::fail("refresh_shims", e))?
            {
                prefix::RefreshOutcome::Refreshed | prefix::RefreshOutcome::UpToDate => Ok(()),
                prefix::RefreshOutcome::Busy(msg) => {
                    Err(CmdError::with_code(2, "refresh_shims", msg))
                }
                prefix::RefreshOutcome::NotInitialized(msg) => {
                    Err(CmdError::with_code(3, "refresh_shims", msg))
                }
            }
        }
        "signin" => {
            let mut timeout_secs: u64 = 900;
            let mut i = 0;
            while i < rest.len() {
                let flag = os_as_str(&rest[i], "signin option")
                    .map_err(|e| CmdError::fail("args", e))?;
                match flag {
                    "--timeout" => {
                        i += 1;
                        let raw_os = rest.get(i).ok_or_else(|| {
                            CmdError::fail("args", "--timeout requires seconds".to_string())
                        })?;
                        let raw = os_as_str(raw_os, "--timeout")
                            .map_err(|e| CmdError::fail("args", e))?;
                        timeout_secs = raw.parse().map_err(|_| {
                            CmdError::fail("args", format!("invalid --timeout value: {raw}"))
                        })?;
                    }
                    "--json-progress" => {}
                    other => {
                        return Err(CmdError::fail(
                            "args",
                            format!("unknown signin option: {other}"),
                        ));
                    }
                }
                i += 1;
            }
            prefix::run_signin(&paths, timeout_secs, reporter)
                .map_err(|e| CmdError::fail("signin", e))?;
            Ok(())
        }
        "verify-msix" => {
            let target = rest
                .first()
                .ok_or_else(|| CmdError::fail("args", "verify-msix requires a file path".to_string()))?;
            let allow_untested = has_os_flag(rest, "--allow-untested");
            let versions = paths
                .load_versions()
                .map_err(|e| CmdError::fail("verify_msix", e))?;
            let ms_ca_path = paths.cache_dir.join("certs/MicRooCerAut2011_2011_03_22.crt");
            let ms_root_ca_der = http::fetch_verified_cached(
                &versions.runtime_deps.apple_music.fe3.root_ca_url,
                &versions.runtime_deps.apple_music.fe3.root_ca_sha256,
                &ms_ca_path,
                "Microsoft Root CA 2011",
                reporter,
            )
            .map_err(|e| CmdError::fail("verify_msix", e))?;

            let staged = msix::stage_and_verify_msix(
                &PathBuf::from(target),
                &versions.runtime_deps.apple_music,
                paths.known_build_file.as_deref(),
                &ms_root_ca_der,
                &paths.cache_dir,
                allow_untested,
                "verify_msix",
                reporter,
            )
            .map_err(|e| CmdError::fail("verify_msix", e))?;

            println!(
                "{}",
                serde_json::json!({
                    "version": staged.version,
                    "sha256": staged.sha256,
                    "publisher": staged.publisher,
                    "accept_reason": staged.accept_reason,
                    "authenticode": staged.authenticode_note,
                })
            );
            Ok(())
        }
        "tool" => run_tool(rest).map_err(|e| CmdError::fail("tool", e)),
        other => Err(CmdError::fail("args", format!("unknown command: {other}"))),
    }
}

fn run_settings(paths: &AppPaths, args: &[OsString]) -> Result<(), String> {
    let as_json = has_os_flag(args, "--json");
    let first_str = args.first().and_then(|s| s.to_str());
    let sub = first_str.filter(|s| !s.starts_with('-')).unwrap_or("get");
    let rest = if first_str == Some(sub) && !sub.starts_with('-') {
        &args[1..]
    } else {
        args
    };

    let mut cfg = match sub {
        "set" => settings::read_settings_strict(paths)?,
        _ => settings::read_settings(paths),
    };
    match sub {
        "get" => {}
        "set" => {
            let mut explicit_expected = false;
            let mut set_accept = false;
            let mut i = 0;
            while i < rest.len() {
                match os_as_str(&rest[i], "settings option")? {
                    "--dynamic-rate" => {
                        i += 1;
                        let v_os = rest
                            .get(i)
                            .ok_or_else(|| "--dynamic-rate requires auto|on|off".to_string())?;
                        let v = os_as_str(v_os, "--dynamic-rate")?;
                        cfg.dynamic_sample_rate = settings::DynamicSampleRateMode::parse(v)?;
                    }
                    "--accept-version" => {
                        i += 1;
                        let v_os = rest
                            .get(i)
                            .ok_or_else(|| "--accept-version requires a version string".to_string())?;
                        let v = os_as_str(v_os, "--accept-version")?;
                        cfg.accepted_apple_music_version = Some(v.to_string());
                        set_accept = true;
                    }
                    "--accept-expected-version" => {
                        i += 1;
                        let v_os = rest.get(i).ok_or_else(|| {
                            "--accept-expected-version requires a version string".to_string()
                        })?;
                        let v = os_as_str(v_os, "--accept-expected-version")?;
                        cfg.accepted_for_expected_version = Some(v.to_string());
                        explicit_expected = true;
                    }
                    "--clear-accept-version" => {
                        cfg.accepted_apple_music_version = None;
                        cfg.accepted_for_expected_version = None;
                        set_accept = false;
                        explicit_expected = true;
                    }
                    "--json" => {}
                    other => return Err(format!("unknown settings option: {other}")),
                }
                i += 1;
            }
            if set_accept && !explicit_expected {
                cfg.accepted_for_expected_version = paths
                    .load_versions()
                    .ok()
                    .map(|v| v.runtime_deps.apple_music.version);
            }
            settings::write_settings(paths, &cfg)?;
        }
        other => return Err(format!("unknown settings subcommand: {other} (expected get or set)")),
    }

    if as_json {
        let s = serde_json::to_string_pretty(&cfg).map_err(|e| e.to_string())?;
        println!("{s}");
    } else {
        println!("dynamic_sample_rate={}", cfg.dynamic_sample_rate.as_str());
        if let Some(ref v) = cfg.accepted_apple_music_version {
            println!("accepted_apple_music_version={v}");
        }
        if let Some(ref v) = cfg.accepted_for_expected_version {
            println!("accepted_for_expected_version={v}");
        }
    }
    Ok(())
}

fn run_record_startup(paths: &AppPaths, args: &[OsString]) -> Result<(), String> {
    if has_os_flag(args, "--clear") {
        settings::clear_startup_status(paths);
        return Ok(());
    }
    let mut state = "failed".to_string();
    let mut attempt: u32 = 1;
    let mut max_attempts: u32 = 3;
    let mut exit_code: i32 = 1;
    let mut reason = String::new();
    let mut detail = String::new();
    let mut log_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match os_as_str(&args[i], "record-startup option")? {
            "--state" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| "--state requires a value".to_string())?;
                state = v.to_string_lossy().into_owned();
            }
            "--attempt" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "--attempt requires a number".to_string())?;
                attempt = os_as_str(raw, "--attempt")?
                    .parse()
                    .map_err(|_| "invalid --attempt".to_string())?;
            }
            "--max-attempts" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "--max-attempts requires a number".to_string())?;
                max_attempts = os_as_str(raw, "--max-attempts")?
                    .parse()
                    .map_err(|_| "invalid --max-attempts".to_string())?;
            }
            "--exit-code" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "--exit-code requires an integer".to_string())?;
                exit_code = os_as_str(raw, "--exit-code")?
                    .parse()
                    .map_err(|_| "invalid --exit-code".to_string())?;
            }
            "--reason" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| "--reason requires a value".to_string())?;
                reason = v.to_string_lossy().into_owned();
            }
            "--detail" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| "--detail requires a value".to_string())?;
                detail = v.to_string_lossy().into_owned();
            }
            "--log" => {
                i += 1;
                let p = args
                    .get(i)
                    .ok_or_else(|| "--log requires a file path".to_string())?;
                log_path = Some(PathBuf::from(p));
            }
            other => return Err(format!("unknown record-startup option: {other}")),
        }
        i += 1;
    }

    settings::write_startup_status(
        paths,
        &state,
        attempt,
        max_attempts,
        exit_code,
        &reason,
        &detail,
        log_path.as_deref(),
    )
}

fn run_tool(args: &[OsString]) -> Result<(), String> {
    let sub_os = args
        .first()
        .ok_or_else(|| "tool requires a subcommand".to_string())?;
    let sub = os_as_str(sub_os, "tool subcommand")?;
    match sub {
        "installapp" => {
            if args.len() != 3 {
                return Err("usage: aio-setup tool installapp <stage> <out>".to_string());
            }
            let out_p = PathBuf::from(&args[2]);
            let n = msix::install_app(&PathBuf::from(&args[1]), &out_p)?;
            eprintln!("{}: {n} files", out_p.display());
            Ok(())
        }
        "addimport" => {
            if args.len() != 5 {
                return Err("usage: aio-setup tool addimport <in.exe> <out.exe> <dll> <func>".to_string());
            }
            let out_p = PathBuf::from(&args[2]);
            let dll = os_as_str(&args[3], "dll")?;
            let func = os_as_str(&args[4], "func")?;
            let n = pe::add_import(&PathBuf::from(&args[1]), &out_p, dll, func)?;
            eprintln!("{}: added {dll}!{func} ({n} existing imports)", out_p.display());
            Ok(())
        }
        "codehash" => {
            if args.len() != 2 {
                return Err("usage: aio-setup tool codehash <stage_dir>".to_string());
            }
            let out = pe::codehash_dir(&PathBuf::from(&args[1]))?;
            print!("{out}");
            Ok(())
        }
        "genagentreg" => {
            if args.len() != 3 && args.len() != 4 {
                return Err("usage: aio-setup tool genagentreg <AppxManifest.xml> <out.reg> [win_appdir]".to_string());
            }
            let out_p = PathBuf::from(&args[2]);
            let appdir = match args.get(3) {
                Some(a) => os_as_str(a, "win_appdir")?,
                None => r"C:\Program Files\AppleMusic",
            };
            let (s, p) = msix::generate_agent_reg(&PathBuf::from(&args[1]), &out_p, appdir)?;
            eprintln!("genagentreg: {s} class(es), {p} interface(s) -> {}", out_p.display());
            Ok(())
        }
        "patch-ndr" => {
            if args.len() != 3 {
                return Err("usage: aio-setup tool patch-ndr <in.dll> <out.dll>".to_string());
            }
            pe::patch_ndr_stub_call(&PathBuf::from(&args[1]), &PathBuf::from(&args[2]))
        }
        "verify-stage" => {
            if args.len() != 4 {
                return Err(
                    "usage: aio-setup tool verify-stage <stage_dir> <publisher> <ms_root_ca_der>"
                        .to_string(),
                );
            }
            let pub_dn = os_as_str(&args[2], "publisher")?;
            let ca_path = PathBuf::from(&args[3]);
            let ca = std::fs::read(&ca_path)
                .map_err(|e| format!("cannot read {}: {e}", ca_path.display()))?;
            let msg = authenticode::verify_unpacked_msix(&PathBuf::from(&args[1]), pub_dn, &ca)?;
            println!("{msg}");
            Ok(())
        }
        "extract-vcredist" => {
            if args.len() != 3 {
                return Err("usage: aio-setup tool extract-vcredist <VC_redist.x64.exe> <out_dir>".to_string());
            }
            let dlls =
                vcredist::extract_vcredist_x64(&PathBuf::from(&args[1]), None, &PathBuf::from(&args[2]))?;
            println!("extracted {} DLLs: {}", dlls.len(), dlls.join(", "));
            Ok(())
        }
        other => Err(format!("unknown tool subcommand: {other}")),
    }
}

fn main() -> ExitCode {
    config::install_signal_handlers();
    let json_progress = env::args_os().any(|a| a.to_str() == Some("--json-progress"));
    let reporter = Reporter::new(json_progress);
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            reporter.error(&err.stage, &err.msg);
            ExitCode::from(err.code)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = env::temp_dir().join(format!("aio-setup-unit-{tag}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn embedded_versions_json_parses() {
        let paths = AppPaths {
            prefix: PathBuf::from("/nonexistent"),
            config_dir: PathBuf::from("/nonexistent"),
            cache_dir: PathBuf::from("/nonexistent"),
            log_dir: PathBuf::from("/nonexistent"),
            engine_dir: None,
            wine_dir: None,
            versions_file: None,
            known_build_file: None,
        };
        let v = paths.load_versions().expect("embedded versions.json must parse");
        assert_eq!(v.runtime_deps.apple_music.store_product_id, "9PFHDD62MXS1");
        assert_eq!(v.runtime_deps.apple_music.identity_name, "AppleInc.AppleMusicWin");
        assert_eq!(
            v.runtime_deps.apple_music.publisher,
            "CN=5BD5593D-A41B-4F89-884E-B4F3E0FBAA75"
        );
        assert_eq!(v.runtime_deps.apple_music.sha256.len(), 64);
        assert_eq!(
            v.runtime_deps.apple_music.fe3.bundle_sha256.as_deref().map(str::len),
            Some(64)
        );
        assert_eq!(v.runtime_deps.apple_root_ca.sha256.len(), 64);
        assert_eq!(v.runtime_deps.vcrun2022.sha256.len(), 64);
    }

    #[test]
    fn audio_probe_parses_dynamic_fixed_and_forced_pipewire() {
        let dyn_out = "\
Found \"settings\" metadata 31
update: id:0 key:'clock.rate' value:'48000' type:''
update: id:0 key:'clock.allowed-rates' value:'[ 44100, 48000, 88200, 96000, 176400, 192000 ]' type:''
update: id:0 key:'clock.force-rate' value:'0' type:''
";
        let pw = audio::parse_pw_metadata(dyn_out);
        let rep = audio::classify_audio(Some(pw), Some("PulseAudio (on PipeWire 1.6.9)".into()), Some(48000), vec![]);
        assert_eq!(rep.backend, "pipewire-dynamic");
        assert!(rep.supports_dynamic_rates);
        assert_eq!(rep.supported_allowed_rates, vec![44100, 48000, 88200, 96000, 176400, 192000]);

        let fixed_out = "\
update: id:0 key:'clock.rate' value:'48000' type:''
update: id:0 key:'clock.allowed-rates' value:'[ 48000 ]' type:''
update: id:0 key:'clock.force-rate' value:'0' type:''
";
        let rep_fixed = audio::classify_audio(
            Some(audio::parse_pw_metadata(fixed_out)),
            Some("PulseAudio (on PipeWire 1.6.9)".into()),
            Some(48000),
            vec![],
        );
        assert_eq!(rep_fixed.backend, "pipewire-fixed");
        assert!(!rep_fixed.supports_dynamic_rates);

        let forced_out = "\
update: id:0 key:'clock.rate' value:'48000' type:''
update: id:0 key:'clock.allowed-rates' value:'[ 44100, 48000, 96000 ]' type:''
update: id:0 key:'clock.force-rate' value:'48000' type:''
";
        let rep_forced = audio::classify_audio(
            Some(audio::parse_pw_metadata(forced_out)),
            Some("PulseAudio (on PipeWire 1.6.9)".into()),
            Some(48000),
            vec![],
        );
        assert_eq!(rep_forced.backend, "pipewire-fixed");
        assert!(!rep_forced.supports_dynamic_rates);

        let rep_pa = audio::classify_audio(None, Some("pulseaudio".into()), Some(48000), vec![]);
        assert_eq!(rep_pa.backend, "pulseaudio");
        assert!(!rep_pa.supports_dynamic_rates);
    }

    #[test]
    fn runtime_env_resolution_respects_auto_settings_and_env_overrides() {
        let dyn_audio = audio::classify_audio(
            Some(audio::PwMetadataInfo {
                clock_rate: Some(48000),
                force_rate: Some(0),
                allowed_rates: vec![44100, 48000, 96000],
            }),
            Some("PulseAudio (on PipeWire 1.6.9)".into()),
            Some(48000),
            vec![],
        );
        let fixed_audio = audio::classify_audio(None, Some("pulseaudio".into()), Some(48000), vec![]);

        let mut cfg = settings::UserSettings::default();
        let r1 = audio::resolve_runtime_env(&dyn_audio, &cfg, None, None);
        assert!(r1.dynamic_rate_enabled);
        assert_eq!(r1.allowed_rates, vec![44100, 48000, 96000]);

        let r2 = audio::resolve_runtime_env(&fixed_audio, &cfg, None, None);
        assert!(!r2.dynamic_rate_enabled);
        assert!(r2.allowed_rates.is_empty());

        // Settings "on" overrides fixed auto-disable; env "0" overrides settings "on".
        cfg.dynamic_sample_rate = settings::DynamicSampleRateMode::On;
        let r3 = audio::resolve_runtime_env(&fixed_audio, &cfg, None, None);
        assert!(r3.dynamic_rate_enabled);
        assert_eq!(r3.allowed_rates, audio::STANDARD_RATES);

        let r4 = audio::resolve_runtime_env(&dyn_audio, &cfg, Some("0"), None);
        assert!(!r4.dynamic_rate_enabled);
    }

    #[test]
    fn settings_round_trip_and_conflict_scan() {
        let d = tmp_dir("settings");
        let paths = AppPaths {
            prefix: d.join("prefix"),
            config_dir: d.join("config"),
            cache_dir: d.join("cache"),
            log_dir: d.join("logs"),
            engine_dir: None,
            wine_dir: None,
            versions_file: None,
            known_build_file: None,
        };
        assert_eq!(settings::read_settings(&paths), settings::UserSettings::default());
        let custom = settings::UserSettings {
            schema_version: 1,
            dynamic_sample_rate: settings::DynamicSampleRateMode::Off,
            accepted_apple_music_version: Some("1.1792.39941.0".into()),
            accepted_for_expected_version: Some("1.1792.39942.0".into()),
        };
        settings::write_settings(&paths, &custom).unwrap();
        assert_eq!(settings::read_settings(&paths), custom);

        let rules_dir = d.join("pipewire-pulse.conf.d");
        fs::create_dir_all(&rules_dir).unwrap();
        fs::write(rules_dir.join("10-comment.conf"), "# pulse.fix.rate = 48000\n").unwrap();
        fs::write(rules_dir.join("20-bad.conf"), "pulse.fix.rate = 44100\n").unwrap();
        let conflicts = audio::find_conflicting_pulse_rules(&[rules_dir]);
        assert_eq!(conflicts.len(), 1);
        assert!(conflicts[0].ends_with("20-bad.conf"));

        let sample_log = "\
12:00:00.100 ampkg: per-track output rate on (AM_AUDIO_RATE=track)
12:00:00.200 HTTP GET https://amp-api.music.apple.com/v1/me Cookie: secret=abc
12:00:00.300 ampulse: stream 1 connected: float32le 44100 Hz 2 ch
12:00:00.400 wrapper: SERVE ready on http://127.0.0.1:7654 (token in C:\\\\users\\\\u\\\\token)
";
        let safe = settings::filter_safe_log_tail(sample_log, 16);
        assert_eq!(safe.len(), 3);
        assert!(safe.iter().all(|l| !l.contains("Cookie") && !l.contains("apple.com") && !l.contains("token in")));
        assert!(safe.iter().any(|l| l.contains("ampkg: per-track output rate on")));
        assert!(safe.iter().any(|l| l.contains("wrapper: SERVE ready on http://127.0.0.1:7654")));

        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn utc_iso8601_format_valid() {
        let s = config::format_utc_iso8601(0);
        assert_eq!(s.len(), 20);
        assert!(s.ends_with('Z'));
        assert_eq!(&s[4..5], "-");
        assert_eq!(&s[10..11], "T");
    }

    #[test]
    fn patch_ndr_replaces_single_occurrence() {
        let d = tmp_dir("ndr");
        let src = d.join("in.dll");
        let dst = d.join("out.dll");
        fs::write(&src, b"prefixNdrStubCall3\0suffix").unwrap();
        pe::patch_ndr_stub_call(&src, &dst).unwrap();
        assert_eq!(fs::read(&dst).unwrap(), b"prefixNdrStubCall2\0suffix");

        // Must fail when count != 1
        fs::write(&src, b"NdrStubCall3\0NdrStubCall3\0").unwrap();
        assert!(pe::patch_ndr_stub_call(&src, &dst).is_err());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn installapp_decodes_and_skips_content_types() {
        let d = tmp_dir("install");
        let stage = d.join("stage");
        let out = d.join("out");
        fs::create_dir_all(stage.join("Profiles")).unwrap();
        fs::write(stage.join("[Content_Types].xml"), b"<Types/>").unwrap();
        fs::write(stage.join("Profiles/Black%20&%20White%2B.icc"), b"iccdata").unwrap();

        let count = msix::install_app(&stage, &out).unwrap();
        assert_eq!(count, 1);
        assert!(!out.join("[Content_Types].xml").exists());
        assert_eq!(fs::read(out.join("Profiles/Black & White+.icc")).unwrap(), b"iccdata");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn genagentreg_generates_expected_keys() {
        let d = tmp_dir("reg");
        let man = d.join("AppxManifest.xml");
        let out = d.join("agent.reg");
        fs::write(
            &man,
            r#"<Package xmlns:com="http://schemas.microsoft.com/appx/manifest/com/windows10">
  <com:ExeServer Executable="AMPLibraryAgent.exe">
    <com:Class Id="11111111-2222-3333-4444-555555555555" DisplayName="Agent" />
  </com:ExeServer>
  <com:ProxyStub ClassId="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee">
    <com:Path>AMPLibraryAgent.Proxies.dll</com:Path>
    <com:Interface InterfaceId="99999999-8888-7777-6666-555555555555" Name="ITest" />
  </com:ProxyStub>
</Package>"#,
        )
        .unwrap();
        let (s, p) = msix::generate_agent_reg(&man, &out, r"C:\Program Files\AppleMusic").unwrap();
        assert_eq!((s, p), (1, 1));
        let txt = fs::read_to_string(&out).unwrap();
        assert!(txt.contains("[HKEY_CLASSES_ROOT\\CLSID\\{11111111-2222-3333-4444-555555555555}\\LocalServer32]"));
        assert!(txt.contains("\"\\\"C:\\\\Program Files\\\\AppleMusic\\\\AMPLibraryAgent.exe\\\" -Embedding\""));
        assert!(txt.contains("\"ThreadingModel\"=\"Both\""));
        assert!(txt.contains("[HKEY_CLASSES_ROOT\\Interface\\{99999999-8888-7777-6666-555555555555}\\ProxyStubClsid32]"));
        let _ = fs::remove_dir_all(&d);
    }
}
