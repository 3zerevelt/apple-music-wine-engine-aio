// SPDX-License-Identifier: LGPL-2.1-or-later
//! HTTP & strict TLS helpers (WebPKI default + SHA-256-pinned Microsoft Root CA 2011 for FE3).

use crate::config::{check_cancelled, sha256_hex};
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

pub const DEFAULT_MAX_DOWNLOAD_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Stream a large file to `dest` (via `.part` atomic rename), hashing SHA-256 + SHA-1 on the fly.
/// Enforces a hard byte cap (`expected_size` when known, otherwise 2 GiB).
pub fn download_streaming(
    url: &str,
    dest: &Path,
    expected_size: Option<u64>,
    stage_id: &str,
    reporter: Reporter,
) -> Result<DownloadResult, String> {
    let max_bytes = expected_size.unwrap_or(DEFAULT_MAX_DOWNLOAD_BYTES);
    download_streaming_capped(url, dest, expected_size, max_bytes, stage_id, reporter)
}

pub fn download_streaming_capped(
    url: &str,
    dest: &Path,
    expected_size: Option<u64>,
    max_bytes: u64,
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

    let header_len = resp
        .headers()
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok());
    if let Some(cl) = header_len {
        if cl > max_bytes {
            return Err(format!(
                "download Content-Length ({cl} bytes) exceeds maximum allowed size ({max_bytes} bytes)"
            ));
        }
    }
    let content_len = header_len.or(expected_size);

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
        if let Err(e) = check_cancelled() {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        let n = reader.read(&mut buf).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("read error during download: {e}")
        })?;
        if n == 0 {
            break;
        }
        let next_total = total_read.saturating_add(n as u64);
        if next_total > max_bytes {
            drop(out);
            let _ = fs::remove_file(&tmp);
            return Err(format!(
                "download exceeded maximum allowed size ({max_bytes} bytes)"
            ));
        }
        out.write_all(&buf[..n]).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("write error to {}: {e}", tmp.display())
        })?;
        h256.update(&buf[..n]);
        h1.update(&buf[..n]);
        total_read = next_total;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::path::PathBuf;
    use std::thread;

    fn tmp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let d = std::env::temp_dir().join(format!(
            "aio-http-test-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn nit5_download_streaming_enforces_size_cap_with_and_without_content_length() {
        let d = tmp_dir("nit5-cap");
        let payload = vec![b'X'; 4096];

        // Case 1: Content-Length header exceeds cap -> rejected before writing dest.
        let l1 = TcpListener::bind("127.0.0.1:0").unwrap();
        let a1 = l1.local_addr().unwrap();
        let p1 = payload.clone();
        thread::spawn(move || {
            if let Ok((mut s, _)) = l1.accept() {
                let mut req = [0u8; 512];
                let _ = s.read(&mut req);
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    p1.len()
                );
                let _ = s.write_all(hdr.as_bytes());
                let _ = s.write_all(&p1);
            }
        });
        let dest1 = d.join("f1.bin");
        let err1 = download_streaming_capped(
            &format!("http://{a1}/big"),
            &dest1,
            None,
            1024,
            "dl",
            Reporter::new(false),
        )
        .err()
        .expect("Content-Length exceeding cap must fail");
        assert!(err1.contains("exceeds maximum allowed size"), "err1={err1}");
        assert!(!dest1.exists());
        assert!(!dest1.with_extension("part").exists());

        // Case 2: No Content-Length (EOF-delimited stream) exceeds cap mid-stream -> aborts & cleans .part.
        let l2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let a2 = l2.local_addr().unwrap();
        thread::spawn(move || {
            if let Ok((mut s, _)) = l2.accept() {
                let mut req = [0u8; 512];
                let _ = s.read(&mut req);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n");
                let _ = s.write_all(&payload);
            }
        });
        let dest2 = d.join("f2.bin");
        let err2 = download_streaming_capped(
            &format!("http://{a2}/stream"),
            &dest2,
            None,
            1024,
            "dl",
            Reporter::new(false),
        )
        .err()
        .expect("stream exceeding cap must fail");
        assert!(err2.contains("exceeded maximum allowed size"), "err2={err2}");
        assert!(!dest2.exists());
        assert!(!dest2.with_extension("part").exists());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn f11_ureq_socks_proxy_feature_sends_socks5_greeting() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || -> Vec<u8> {
            let (mut s, _) = listener.accept().unwrap();
            let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
            let mut buf = [0u8; 16];
            let n = s.read(&mut buf).unwrap_or(0);
            // Close immediately after reading greeting; we only verify SOCKS5 handshake starts.
            buf[..n].to_vec()
        });

        let proxy = ureq::Proxy::new(&format!("socks5h://{addr}")).unwrap();
        let agent: Agent = Agent::config_builder()
            .proxy(Some(proxy))
            .timeout_global(Some(Duration::from_secs(3)))
            .build()
            .into();
        let _ = agent.get("http://example.invalid/").call();

        let greeting = server.join().unwrap();
        assert!(
            greeting.len() >= 2 && greeting[0] == 0x05,
            "expected SOCKS5 greeting starting with 0x05, got {greeting:?}"
        );
    }
}
