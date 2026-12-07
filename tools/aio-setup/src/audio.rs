// SPDX-License-Identifier: LGPL-2.1-or-later
//! Host audio stack probing (PipeWire `clock.allowed-rates`, `pactl info`, and
//! conflicting `pipewire-pulse` `pulse.fix.rate` rules) plus runtime env resolution.

use crate::settings::{DynamicSampleRateMode, UserSettings};
use serde::Serialize;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub const STANDARD_RATES: &[u32] = &[44100, 48000, 88200, 96000, 176400, 192000];

#[derive(Debug, Clone, Default)]
pub struct PwMetadataInfo {
    pub clock_rate: Option<u32>,
    pub force_rate: Option<u32>,
    pub allowed_rates: Vec<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AudioProbeReport {
    pub backend: String,
    pub server_name: Option<String>,
    pub default_rate: Option<u32>,
    pub force_rate: Option<u32>,
    pub allowed_rates: Vec<u32>,
    pub supported_allowed_rates: Vec<u32>,
    pub supports_dynamic_rates: bool,
    pub conflicting_pulse_rules: Vec<String>,
    pub summary: String,
    pub hint: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResolvedRuntimeEnv {
    pub dynamic_rate_enabled: bool,
    pub dynamic_rate_reason: String,
    pub allowed_rates: Vec<u32>,
}

fn is_standard_rate(rate: u32) -> bool {
    STANDARD_RATES.contains(&rate)
}

fn extract_quoted_field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let marker = format!("{key}:'");
    let start = line.find(&marker)? + marker.len();
    let rest = &line[start..];
    let end = rest.find('\'')?;
    Some(&rest[..end])
}

pub fn parse_rate_list(raw: &str) -> Vec<u32> {
    let mut rates = Vec::new();
    for tok in raw.split(|c: char| !c.is_ascii_digit()) {
        if tok.is_empty() {
            continue;
        }
        if let Ok(v) = tok.parse::<u32>() {
            if v > 0 && !rates.contains(&v) {
                rates.push(v);
            }
        }
    }
    rates.sort_unstable();
    rates
}

pub fn parse_pw_metadata(stdout: &str) -> PwMetadataInfo {
    let mut info = PwMetadataInfo::default();
    for line in stdout.lines() {
        let Some(key) = extract_quoted_field(line, "key") else {
            continue;
        };
        let Some(val) = extract_quoted_field(line, "value") else {
            continue;
        };
        match key {
            "clock.rate" => {
                if let Ok(r) = val.trim().parse::<u32>() {
                    if r > 0 {
                        info.clock_rate = Some(r);
                    }
                }
            }
            "clock.force-rate" => {
                if let Ok(r) = val.trim().parse::<u32>() {
                    info.force_rate = Some(r);
                }
            }
            "clock.allowed-rates" => {
                info.allowed_rates = parse_rate_list(val);
            }
            _ => {}
        }
    }
    info
}

pub fn parse_pactl_info(stdout: &str) -> (Option<String>, Option<u32>) {
    let mut server_name = None;
    let mut default_rate = None;
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Server Name:") {
            let v = rest.trim();
            if !v.is_empty() {
                server_name = Some(v.to_string());
            }
        } else if let Some(rest) = trimmed.strip_prefix("Default Sample Specification:") {
            for tok in rest.split_whitespace() {
                if let Some(num) = tok.strip_suffix("Hz") {
                    if let Ok(r) = num.parse::<u32>() {
                        default_rate = Some(r);
                        break;
                    }
                }
            }
        }
    }
    (server_name, default_rate)
}

pub fn find_conflicting_pulse_rules(dirs: &[PathBuf]) -> Vec<String> {
    let mut found = Vec::new();
    for dir in dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("conf") {
                continue;
            }
            let Ok(text) = fs::read_to_string(&path) else {
                continue;
            };
            let has_fix_rate = text.lines().any(|line| {
                let code = line.split('#').next().unwrap_or("");
                code.contains("pulse.fix.rate")
            });
            if has_fix_rate {
                found.push(path.display().to_string());
            }
        }
    }
    found.sort();
    found
}

fn format_khz_list(rates: &[u32]) -> String {
    rates
        .iter()
        .map(|&r| {
            if r % 1000 == 0 {
                format!("{}", r / 1000)
            } else {
                format!("{:.1}", f64::from(r) / 1000.0)
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
        + " kHz"
}

pub fn classify_audio(
    pw: Option<PwMetadataInfo>,
    server_name: Option<String>,
    pactl_rate: Option<u32>,
    conflicting_pulse_rules: Vec<String>,
) -> AudioProbeReport {
    let server_is_pw = server_name
        .as_deref()
        .map(|s| s.to_ascii_lowercase().contains("pipewire"))
        .unwrap_or(false);

    if pw.is_some() || server_is_pw {
        let pw_info = pw.unwrap_or_default();
        let default_rate = pw_info.clock_rate.or(pactl_rate);
        let force_rate = pw_info.force_rate;
        let allowed_rates = if pw_info.allowed_rates.is_empty() {
            default_rate.map(|r| vec![r]).unwrap_or_default()
        } else {
            pw_info.allowed_rates
        };
        let supported_allowed_rates: Vec<u32> = allowed_rates
            .iter()
            .copied()
            .filter(|&r| is_standard_rate(r))
            .collect();
        let forced = force_rate.unwrap_or(0) > 0;

        if !forced && supported_allowed_rates.len() >= 2 {
            let summary = format!(
                "PipeWire dynamic rates ({})",
                format_khz_list(&supported_allowed_rates)
            );
            let hint = if conflicting_pulse_rules.is_empty() {
                None
            } else {
                Some(format!(
                    "Conflicting pipewire-pulse pulse.fix.rate rule found in {}; remove it so per-track switching can take effect.",
                    conflicting_pulse_rules.join(", ")
                ))
            };
            return AudioProbeReport {
                backend: "pipewire-dynamic".to_string(),
                server_name,
                default_rate,
                force_rate,
                allowed_rates,
                supported_allowed_rates,
                supports_dynamic_rates: true,
                conflicting_pulse_rules,
                summary,
                hint,
            };
        }

        let fixed_hz = force_rate
            .filter(|&r| r > 0)
            .or(default_rate)
            .unwrap_or(48000);
        let summary = if forced {
            format!("PipeWire fixed ({fixed_hz} Hz forced)")
        } else {
            format!("PipeWire fixed ({fixed_hz} Hz)")
        };
        let hint = Some(
            "Dynamic sample-rate switching is off in Auto mode because PipeWire currently exposes a single clock rate. To enable native DAC rate switching, set default.clock.allowed-rates = [ 44100 48000 88200 96000 176400 192000 ] in ~/.config/pipewire/pipewire.conf.d/."
                .to_string(),
        );
        return AudioProbeReport {
            backend: "pipewire-fixed".to_string(),
            server_name,
            default_rate,
            force_rate,
            allowed_rates,
            supported_allowed_rates,
            supports_dynamic_rates: false,
            conflicting_pulse_rules,
            summary,
            hint,
        };
    }

    if let Some(ref srv) = server_name {
        let rate_str = pactl_rate
            .map(|r| format!(" ({r} Hz)"))
            .unwrap_or_default();
        return AudioProbeReport {
            backend: "pulseaudio".to_string(),
            server_name: Some(srv.clone()),
            default_rate: pactl_rate,
            force_rate: None,
            allowed_rates: pactl_rate.map(|r| vec![r]).unwrap_or_default(),
            supported_allowed_rates: pactl_rate
                .filter(|&r| is_standard_rate(r))
                .map(|r| vec![r])
                .unwrap_or_default(),
            supports_dynamic_rates: false,
            conflicting_pulse_rules,
            summary: format!("PulseAudio{rate_str}"),
            hint: Some(
                "Dynamic sample-rate switching requires PipeWire with multiple clock.allowed-rates."
                    .to_string(),
            ),
        };
    }

    AudioProbeReport {
        backend: "unknown".to_string(),
        server_name: None,
        default_rate: None,
        force_rate: None,
        allowed_rates: Vec::new(),
        supported_allowed_rates: Vec::new(),
        supports_dynamic_rates: false,
        conflicting_pulse_rules,
        summary: "Audio server not detected (pw-metadata / pactl unavailable)".to_string(),
        hint: Some(
            "Dynamic sample-rate switching stays off in Auto mode when PipeWire metadata cannot be queried."
                .to_string(),
        ),
    }
}

fn run_capture(cmd: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(cmd)
        .args(args)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

pub fn probe_audio() -> AudioProbeReport {
    let pw = run_capture("pw-metadata", &["-n", "settings"]).map(|s| parse_pw_metadata(&s));
    let (server_name, pactl_rate) = run_capture("pactl", &["info"])
        .map(|s| parse_pactl_info(&s))
        .unwrap_or((None, None));

    let mut rule_dirs = vec![PathBuf::from("/etc/pipewire/pipewire-pulse.conf.d")];
    if let Some(cfg) = env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| env::var_os("HOME").map(|h| Path::new(&h).join(".config")))
    {
        rule_dirs.push(cfg.join("pipewire/pipewire-pulse.conf.d"));
    }
    let conflicts = find_conflicting_pulse_rules(&rule_dirs);

    classify_audio(pw, server_name, pactl_rate, conflicts)
}

pub fn resolve_runtime_env(
    audio: &AudioProbeReport,
    settings: &UserSettings,
    env_switch: Option<&str>,
    env_allowed: Option<&str>,
) -> ResolvedRuntimeEnv {
    let explicit_rates: Vec<u32> = env_allowed
        .map(parse_rate_list)
        .unwrap_or_default()
        .into_iter()
        .filter(|&r| is_standard_rate(r))
        .collect();

    let (enabled, reason) = match env_switch.map(str::trim) {
        Some("0") => (false, "disabled by AM_MIX_RATE_SWITCH=0".to_string()),
        Some("1") => (true, "enabled by AM_MIX_RATE_SWITCH=1".to_string()),
        _ => match settings.dynamic_sample_rate {
            DynamicSampleRateMode::Off => (false, "disabled in settings".to_string()),
            DynamicSampleRateMode::On => (true, "forced on in settings".to_string()),
            DynamicSampleRateMode::Auto => {
                if audio.supports_dynamic_rates {
                    (true, "auto-enabled (PipeWire dynamic rates)".to_string())
                } else {
                    (false, format!("auto-disabled ({})", audio.backend))
                }
            }
        },
    };

    let allowed_rates = if !enabled {
        Vec::new()
    } else if !explicit_rates.is_empty() {
        explicit_rates
    } else if audio.supported_allowed_rates.len() >= 2 {
        audio.supported_allowed_rates.clone()
    } else {
        STANDARD_RATES.to_vec()
    };

    ResolvedRuntimeEnv {
        dynamic_rate_enabled: enabled,
        dynamic_rate_reason: reason,
        allowed_rates,
    }
}
