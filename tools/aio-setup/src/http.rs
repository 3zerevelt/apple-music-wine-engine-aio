// SPDX-License-Identifier: LGPL-2.1-or-later
//! HTTP & strict TLS helpers (WebPKI default + SHA-256-pinned Microsoft Root CA 2011 for FE3).

use crate::config::sha256_hex;
use crate::progress::{ProgressThrottle, Reporter};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::time::Duration;
use ureq::tls::{Certificate, RootCerts, TlsConfig, TlsProvider};
use ureq::Agent;

pub const USER_AGENT: &str = "apple-music-wine-engine-aio-setup/0.1";

#[allow(deprecated)]
fn ensure_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

pub fn webpki_agent() -> Agent {
    ensure_crypto_provider();
    let tls = TlsConfig::builder()
        .provider(TlsProvider::Rustls)
        .root_certs(RootCerts::WebPki)
        .build();
    Agent::config_builder()
        .tls_config(tls)
        .timeout_global(Some(Duration::from_secs(60)))
        .user_agent(USER_AGENT)
        .build()
        .into()
}

pub fn download_agent() -> Agent {
    ensure_crypto_provider();
    let tls = TlsConfig::builder()
        .provider(TlsProvider::Rustls)
        .root_certs(RootCerts::WebPki)
        .build();
    Agent::config_builder()
        .tls_config(tls)
        .timeout_connect(Some(Duration::from_secs(30)))
        .timeout_recv_response(Some(Duration::from_secs(60)))
        .timeout_per_read(Some(Duration::from_secs(60)))
        .user_agent(USER_AGENT)
        .build()
        .into()
}

pub fn pinned_ca_agent(root_der: &[u8]) -> Result<Agent, String> {
    ensure_crypto_provider();
    let cert = Certificate::from_der(root_der).to_owned();
    let tls = TlsConfig::builder()
        .provider(TlsProvider::Rustls)
        .root_certs(RootCerts::new_with_certs(&[cert]))
        .build();
    Ok(Agent::config_builder()
        .tls_config(tls)
        .timeout_global(Some(Duration::from_secs(60)))
        .user_agent("Windows-Update-Agent/10.0.10011.16384 Client-Protocol/1.40")
        .build()
        .into())
}

/// Fetch (or load from cache) a small pinned certificate/blob over WebPKI HTTPS and verify SHA-256.
pub fn fetch_verified_cached(
    url: &str,
    expected_sha256: &str,
    dest: &Path,
    label: &str,
    reporter: Reporter,
) -> Result<Vec<u8>, String> {
    let expected = expected_sha256.to_ascii_lowercase();
    if dest.is_file() {
        if let Ok(bytes) = fs::read(dest) {
            if sha256_hex(&bytes) == expected {
                reporter.info(&format!("using cached verified {label}"));
                return Ok(bytes);
            }
        }
    }

    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }

    reporter.info(&format!("downloading {label}"));
    let agent = webpki_agent();
    let mut resp = agent
        .get(url)
        .call()
        .map_err(|e| format!("failed to download {label} from {url}: {e}"))?;
    let bytes = resp
        .body_mut()
        .with_config()
        .limit(16 * 1024 * 1024)
        .read_to_vec()
        .map_err(|e| format!("failed to read {label}: {e}"))?;

    let got = sha256_hex(&bytes);
    if got != expected {
        return Err(format!(
            "{label} SHA-256 mismatch: got {got}, expected {expected}"
        ));
    }

    let tmp = dest.with_extension("part");
    fs::write(&tmp, &bytes).map_err(|e| format!("failed to write {}: {e}", tmp.display()))?;
    fs::rename(&tmp, dest).map_err(|e| format!("failed to commit {}: {e}", dest.display()))?;
    Ok(bytes)
}

pub struct DownloadResult {
    pub bytes: u64,
    pub sha256_hex: String,
    pub sha1_bytes: [u8; 20],
}

/// Stream a large file to `dest` (via `.part` atomic rename), hashing SHA-256 + SHA-1 on the fly.
pub fn download_streaming(
    url: &str,
    dest: &Path,
    expected_size: Option<u64>,
    stage_id: &str,
    reporter: Reporter,
) -> Result<DownloadResult, String> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }

    let agent = download_agent();
    let mut resp = agent
        .get(url)
        .call()
        .map_err(|e| format!("download failed ({url}): {e}"))?;

    let content_len = resp
        .headers()
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
        .or(expected_size);

    let tmp = dest.with_extension("part");
    let mut out =
        fs::File::create(&tmp).map_err(|e| format!("cannot create {}: {e}", tmp.display()))?;

    let mut reader = resp.body_mut().as_reader();
    let mut buf = vec![0u8; 128 * 1024];
    let mut h256 = Sha256::new();
    let mut h1 = Sha1::new();
    let mut total_read: u64 = 0;
    let mut throttle = ProgressThrottle::new(150);

    loop {
        let n = reader.read(&mut buf).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("read error during download: {e}")
        })?;
        if n == 0 {
            break;
        }
        out.write_all(&buf[..n]).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("write error to {}: {e}", tmp.display())
        })?;
        h256.update(&buf[..n]);
        h1.update(&buf[..n]);
        total_read += n as u64;
        if throttle.should_emit(false) {
            reporter.progress(stage_id, total_read, content_len);
        }
    }
    out.flush()
        .map_err(|e| format!("flush error on {}: {e}", tmp.display()))?;
    drop(out);
    reporter.progress(stage_id, total_read, content_len.or(Some(total_read)));

    fs::rename(&tmp, dest).map_err(|e| format!("failed to rename {}: {e}", tmp.display()))?;

    let mut sha1_bytes = [0u8; 20];
    sha1_bytes.copy_from_slice(&h1.finalize());
    Ok(DownloadResult {
        bytes: total_read,
        sha256_hex: hex::encode(h256.finalize()),
        sha1_bytes,
    })
}
