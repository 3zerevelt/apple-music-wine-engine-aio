// SPDX-License-Identifier: LGPL-2.1-or-later
//! Integration tests exercising the compiled `aio-setup` binary for signals (F5) and exit codes (F6).

use std::fs::{self, OpenOptions};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn tmp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let d = std::env::temp_dir().join(format!(
        "aio-integ-{tag}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&d).unwrap();
    d
}

fn aio_setup_bin() -> &'static str {
    env!("CARGO_BIN_EXE_aio-setup")
}

#[test]
fn f5_sigterm_during_signin_kills_wine_child_and_runs_wineserver_k() {
    let d = tmp_dir("f5-sigterm");
    let prefix = d.join("prefix");
    let engine = d.join("engine");
    let wine = d.join("wine");
    let app_dir = prefix.join("drive_c/Program Files/AppleMusic");
    fs::create_dir_all(&app_dir).unwrap();
    fs::create_dir_all(engine.join("bin")).unwrap();
    fs::create_dir_all(wine.join("bin")).unwrap();
    fs::write(app_dir.join("AMPLibraryAgent.exe"), b"agent").unwrap();
    fs::write(engine.join("bin/amd.exe"), b"amd").unwrap();

    let child_pid_file = d.join("wine-child.pid");
    let ws_log = d.join("wineserver.log");

    // Fake wine writes its PID and sleeps until killed.
    let wine_script = format!(
        "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo wine-11.23-test; exit 0; fi\n\
         echo $$ > '{}'\nexec sleep 30\n",
        child_pid_file.display()
    );
    let ws_script = format!(
        "#!/bin/sh\necho \"$*\" >> '{}'\nexit 0\n",
        ws_log.display()
    );
    fs::write(wine.join("bin/wine"), wine_script).unwrap();
    fs::write(wine.join("bin/wineserver"), ws_script).unwrap();
    fs::set_permissions(wine.join("bin/wine"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(wine.join("bin/wineserver"), fs::Permissions::from_mode(0o755)).unwrap();

    let mut proc = Command::new(aio_setup_bin())
        .args(["signin", "--timeout", "30"])
        .env("AM_PREFIX", &prefix)
        .env("AM_CONFIG_DIR", d.join("config"))
        .env("AM_CACHE_DIR", d.join("cache"))
        .env("AM_LOG_DIR", d.join("cache/logs"))
        .env("AM_ENGINE_DIR", &engine)
        .env("AM_WINE_DIR", &wine)
        .env_remove("WINE")
        .env_remove("WINESERVER")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn aio-setup signin");

    // Wait for fake wine to start and record its PID.
    let wait_start = Instant::now();
    while !child_pid_file.is_file() && wait_start.elapsed() < Duration::from_secs(5) {
        thread::sleep(Duration::from_millis(50));
    }
    assert!(child_pid_file.is_file(), "fake wine never started");
    let wine_pid: i32 = fs::read_to_string(&child_pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();

    // Send SIGTERM to aio-setup (simulating wizard Cancel/Close).
    unsafe {
        libc::kill(proc.id() as i32, libc::SIGTERM);
    }

    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(st) = proc.try_wait().unwrap() {
            break st;
        }
        assert!(Instant::now() < deadline, "aio-setup did not exit promptly after SIGTERM");
        thread::sleep(Duration::from_millis(50));
    };
    assert!(!status.success(), "cancelled signin should exit non-zero");

    // Verify fake wine child is dead (not orphaned) and wineserver -k ran.
    thread::sleep(Duration::from_millis(100));
    let still_alive = unsafe { libc::kill(wine_pid, 0) == 0 };
    assert!(!still_alive, "fake wine child (pid {wine_pid}) was left orphaned after SIGTERM");

    let ws_calls = fs::read_to_string(&ws_log).unwrap_or_default();
    assert!(
        ws_calls.lines().filter(|l| l.trim() == "-k").count() >= 2,
        "expected wineserver -k before launch AND on SIGTERM cleanup, got:\n{ws_calls}"
    );
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn f6_refresh_shims_cli_exit_codes_for_not_initialized_and_busy() {
    let d = tmp_dir("f6-cli");
    let prefix = d.join("prefix");
    let engine = d.join("engine");
    let wine = d.join("wine");
    fs::create_dir_all(&prefix).unwrap();
    fs::create_dir_all(&engine).unwrap();
    fs::create_dir_all(wine.join("bin")).unwrap();
    fs::write(
        engine.join("manifest.json"),
        r#"{"complete":true,"wine_engine_commit":"5c9742b00c7420a87ea95b2db39281544ec22c8d"}"#,
    )
    .unwrap();
    fs::write(wine.join("bin/wine"), "#!/bin/sh\necho wine-11.23-test\n").unwrap();
    fs::set_permissions(wine.join("bin/wine"), fs::Permissions::from_mode(0o755)).unwrap();

    // Case 1: uninitialized prefix -> exit code 3 (NotInitialized).
    let out_not_init = Command::new(aio_setup_bin())
        .args(["refresh-shims", "--wait", "0"])
        .env("AM_PREFIX", &prefix)
        .env("AM_CONFIG_DIR", d.join("config"))
        .env("AM_CACHE_DIR", d.join("cache"))
        .env("AM_ENGINE_DIR", &engine)
        .env("AM_WINE_DIR", &wine)
        .env_remove("WINE")
        .env_remove("WINESERVER")
        .output()
        .unwrap();
    assert_eq!(out_not_init.status.code(), Some(3));

    // Case 2: outdated state + held amd.lock -> exit code 2 (Busy).
    fs::write(
        prefix.join(".aio-state.json"),
        r#"{"schema_version":1,"apple_music_version":"1.1792.39942.0","apple_music_msix_sha256":"0","vcrun2022_version":"14.52.37029.0","vcrun2022_sha256":"0","engine_manifest_sha256":"stale","engine_commit":"old","wine_version":"wine-11.23-test","bootstrapped_at":"2026-01-01T00:00:00Z"}"#,
    )
    .unwrap();
    let lock_file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(prefix.join("amd.lock"))
        .unwrap();
    assert_eq!(
        unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );

    let out_busy = Command::new(aio_setup_bin())
        .args(["refresh-shims", "--wait", "0"])
        .env("AM_PREFIX", &prefix)
        .env("AM_CONFIG_DIR", d.join("config"))
        .env("AM_CACHE_DIR", d.join("cache"))
        .env("AM_ENGINE_DIR", &engine)
        .env("AM_WINE_DIR", &wine)
        .env_remove("WINE")
        .env_remove("WINESERVER")
        .output()
        .unwrap();
    assert_eq!(out_busy.status.code(), Some(2));
    drop(lock_file);
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn f12_bare_wine_env_resolves_via_path() {
    let d = tmp_dir("f12-wine-path");
    let fake_bin = d.join("bin");
    fs::create_dir_all(&fake_bin).unwrap();
    let fake_wine = fake_bin.join("wine");
    fs::write(&fake_wine, "#!/bin/sh\necho wine-11.23-from-path\n").unwrap();
    fs::set_permissions(&fake_wine, fs::Permissions::from_mode(0o755)).unwrap();

    let path_env = format!(
        "{}:{}",
        fake_bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let out = Command::new(aio_setup_bin())
        .arg("status")
        .env("PATH", path_env)
        .env("WINE", "wine")
        .env("WINESERVER", "wineserver")
        .env("AM_PREFIX", d.join("prefix"))
        .env("AM_CONFIG_DIR", d.join("config"))
        .env("AM_CACHE_DIR", d.join("cache"))
        .env_remove("AM_WINE_DIR")
        .env_remove("AM_BUNDLE_DIR")
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("wine_version=wine-11.23-from-path"),
        "expected WINE=wine to resolve on PATH, got:\n{stdout}"
    );
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn nit3_non_utf8_cli_argument_does_not_panic() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let d = tmp_dir("nit3-nonutf8");
    let bad_path = OsStr::from_bytes(b"/tmp/nonexistent-\xff-pkg.msix");
    let out = Command::new(aio_setup_bin())
        .arg("tool")
        .arg("codehash")
        .arg(bad_path)
        .env("AM_PREFIX", d.join("prefix"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("panicked"),
        "must not panic on non-UTF-8 arg, stderr: {stderr}"
    );
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn nit4_settings_set_refuses_to_clobber_corrupt_settings_json() {
    let d = tmp_dir("nit4-cli");
    let cfg_dir = d.join("config");
    fs::create_dir_all(&cfg_dir).unwrap();
    let cfg_file = cfg_dir.join("settings.json");
    let corrupt = b"{ \"dynamic_sample_rate\": broken";
    fs::write(&cfg_file, corrupt).unwrap();

    let out = Command::new(aio_setup_bin())
        .args(["settings", "set", "--dynamic-rate", "off"])
        .env("AM_PREFIX", d.join("prefix"))
        .env("AM_CONFIG_DIR", &cfg_dir)
        .env("AM_CACHE_DIR", d.join("cache"))
        .output()
        .unwrap();
    assert!(!out.status.success(), "corrupt settings.json must fail settings set");
    assert_eq!(
        fs::read(&cfg_file).unwrap(),
        corrupt,
        "corrupt settings.json must not be overwritten"
    );
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn f11_cli_honors_all_proxy_socks5_env() {
    use std::io::Read;
    use std::net::TcpListener;

    let d = tmp_dir("f11-all-proxy");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = thread::spawn(move || -> Vec<u8> {
        let (mut s, _) = listener.accept().unwrap();
        let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
        let mut buf = [0u8; 16];
        let n = s.read(&mut buf).unwrap_or(0);
        buf[..n].to_vec()
    });

    // verify-msix fetches Microsoft Root CA when cache is empty, routing through ALL_PROXY.
    let dummy_msix = d.join("dummy.msix");
    fs::write(&dummy_msix, b"not-a-zip").unwrap();
    let _ = Command::new(aio_setup_bin())
        .arg("verify-msix")
        .arg(&dummy_msix)
        .env("ALL_PROXY", format!("socks5h://{addr}"))
        .env("AM_PREFIX", d.join("prefix"))
        .env("AM_CONFIG_DIR", d.join("config"))
        .env("AM_CACHE_DIR", d.join("cache"))
        .output()
        .unwrap();

    let greeting = srv.join().unwrap();
    assert!(
        greeting.len() >= 2 && greeting[0] == 0x05,
        "expected aio-setup to route ALL_PROXY through SOCKS5, got {greeting:?}"
    );
    let _ = fs::remove_dir_all(&d);
}
