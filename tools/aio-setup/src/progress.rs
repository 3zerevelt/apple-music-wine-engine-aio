// SPDX-License-Identifier: LGPL-2.1-or-later
//! Structured progress reporting (human stderr or NDJSON stdout for the wizard UI).

use serde::Serialize;
use std::io::{self, Write};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug)]
pub struct Reporter {
    json: bool,
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Event<'a> {
    Stage {
        id: &'a str,
        label: &'a str,
        step: u32,
        total: u32,
    },
    Progress {
        id: &'a str,
        done: u64,
        total: Option<u64>,
        percent: Option<f64>,
    },
    Info {
        message: &'a str,
    },
    Warn {
        message: &'a str,
    },
    Error {
        stage: &'a str,
        message: &'a str,
    },
    Done {
        status: &'a serde_json::Value,
    },
}

impl Reporter {
    pub fn new(json: bool) -> Self {
        Self { json }
    }

    pub fn is_json(&self) -> bool {
        self.json
    }

    fn emit(&self, ev: &Event<'_>) {
        if self.json {
            if let Ok(line) = serde_json::to_string(ev) {
                let mut out = io::stdout().lock();
                let _ = writeln!(out, "{line}");
                let _ = out.flush();
            }
        }
    }

    pub fn stage(&self, id: &str, label: &str, step: u32, total: u32) {
        if self.json {
            self.emit(&Event::Stage {
                id,
                label,
                step,
                total,
            });
        } else {
            eprintln!("==> [{step}/{total}] {label}");
        }
    }

    pub fn progress(&self, id: &str, done: u64, total: Option<u64>) {
        let percent = total.and_then(|t| {
            if t > 0 {
                Some(((done as f64) * 100.0 / (t as f64)).min(100.0))
            } else {
                None
            }
        });
        if self.json {
            self.emit(&Event::Progress {
                id,
                done,
                total,
                percent,
            });
        } else if let (Some(t), Some(pct)) = (total, percent) {
            eprint!(
                "\r    {:.1}% ({:.1} / {:.1} MiB)   ",
                pct,
                done as f64 / (1024.0 * 1024.0),
                t as f64 / (1024.0 * 1024.0)
            );
            let _ = io::stderr().flush();
            if done >= t {
                eprintln!();
            }
        }
    }

    pub fn info(&self, message: &str) {
        if self.json {
            self.emit(&Event::Info { message });
        } else {
            eprintln!("    {message}");
        }
    }

    pub fn warn(&self, message: &str) {
        if self.json {
            self.emit(&Event::Warn { message });
        } else {
            eprintln!("warning: {message}");
        }
    }

    pub fn error(&self, stage: &str, message: &str) {
        if self.json {
            self.emit(&Event::Error { stage, message });
        } else {
            eprintln!("error ({stage}): {message}");
        }
    }

    pub fn done(&self, status: &serde_json::Value) {
        if self.json {
            self.emit(&Event::Done { status });
        }
    }
}

pub struct ProgressThrottle {
    last: Instant,
    interval: Duration,
}

impl ProgressThrottle {
    pub fn new(interval_ms: u64) -> Self {
        Self {
            last: Instant::now() - Duration::from_millis(interval_ms),
            interval: Duration::from_millis(interval_ms),
        }
    }

    pub fn should_emit(&mut self, force: bool) -> bool {
        if force || self.last.elapsed() >= self.interval {
            self.last = Instant::now();
            true
        } else {
            false
        }
    }
}
