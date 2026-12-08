// SPDX-License-Identifier: LGPL-2.1-or-later
//! Pure-Rust Authenticode verification for MSIX packages (`AppxSignature.p7x` + `AppxBlockMap.xml`).
//!
//! Verifies:
//! 1. PKCS#7 SignedData structure inside `AppxSignature.p7x` (`PKCX` header + DER).
//! 2. `SignerInfo` signature over DER-encoded `authenticatedAttributes` (re-tagged as SET `0x31`)
//!    and `messageDigest` matching the digest of `SpcIndirectDataContent` inner octets.
//! 3. Full X.509 certificate chain from signer leaf cert to the SHA-256-pinned
//!    `Microsoft Root Certificate Authority 2011` (RSA PKCS#1 v1.5 / ECDSA P-256 & P-384),
//!    enforcing RFC 5280 CA constraints (`BasicConstraints` `cA=true` + `pathLenConstraint`),
//!    `KeyUsage` (`keyCertSign` on CAs, `digitalSignature` on leaf when present), and
//!    `ExtendedKeyUsage` (`id-kp-codeSigning` on leaf, compatible EKU on intermediates).
//!    Wall-clock `notAfter` expiry is intentionally not enforced here because `versions.json`
//!    pins historical Microsoft Store releases whose signing certificates expire over time
//!    while the Authenticode signature remains valid via timestamping; structural validity
//!    ordering (`notBefore <= notAfter`) is still checked on every certificate.
//! 4. Leaf certificate Subject matching the required non-empty pinned `expected_publisher`.
//! 5. AppX SIP `APPX` digest blob (`AXCT`, `AXBM`, `AXCI`) matching SHA-256 of
//!    `[Content_Types].xml`, `AppxBlockMap.xml`, and `AppxMetadata/CodeIntegrity.cat`.
//! 6. Every file listed in `AppxBlockMap.xml` matching its 64 KiB block SHA-256 hashes,
//!    and no extra/unsigned files or symlinks present anywhere in the staged directory.

use base64::Engine;
use der::{Decode, Encode};
use rsa::pkcs1v15::{Signature as RsaSig, VerifyingKey as RsaVerifyingKey};
use rsa::pkcs8::DecodePublicKey;
use rsa::signature::Verifier;
use rsa::RsaPublicKey;
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use x509_cert::ext::pkix::{BasicConstraints, ExtendedKeyUsage, KeyUsage};
use x509_cert::Certificate;

const OID_PKCS7_SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
const OID_SPC_INDIRECT_DATA: &str = "1.3.6.1.4.1.311.2.1.4";
const OID_MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";

const OID_SHA256: &str = "2.16.840.1.101.3.4.2.1";
const OID_SHA384: &str = "2.16.840.1.101.3.4.2.2";
const OID_SHA512: &str = "2.16.840.1.101.3.4.2.3";

const OID_RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
const OID_SHA256_WITH_RSA: &str = "1.2.840.113549.1.1.11";
const OID_SHA384_WITH_RSA: &str = "1.2.840.113549.1.1.12";
const OID_SHA512_WITH_RSA: &str = "1.2.840.113549.1.1.13";
const OID_ECDSA_WITH_SHA256: &str = "1.2.840.10045.4.3.2";
const OID_ECDSA_WITH_SHA384: &str = "1.2.840.10045.4.3.3";

const OID_KP_CODE_SIGNING: &str = "1.3.6.1.5.5.7.3.3";
const OID_ANY_EXTENDED_KEY_USAGE: &str = "2.5.29.37.0";

#[derive(Clone, Copy)]
struct Tlv<'a> {
    tag: u8,
    full: &'a [u8],
    value: &'a [u8],
}

fn read_tlv(input: &[u8]) -> Result<(Tlv<'_>, &[u8]), String> {
    if input.len() < 2 {
        return Err("truncated DER TLV".to_string());
    }
    let tag = input[0];
    let len_byte = input[1];
    let (len, hdr_len) = if len_byte < 0x80 {
        (len_byte as usize, 2usize)
    } else {
        let n = (len_byte & 0x7f) as usize;
        if n == 0 || n > 4 || input.len() < 2 + n {
            return Err("invalid DER length encoding".to_string());
        }
        let mut v = 0usize;
        for &b in &input[2..2 + n] {
            v = (v << 8) | (b as usize);
        }
        (v, 2 + n)
    };
    let end = hdr_len
        .checked_add(len)
        .ok_or_else(|| "DER length overflow".to_string())?;
    if end > input.len() {
        return Err("DER value extends past input".to_string());
    }
    Ok((
        Tlv {
            tag,
            full: &input[..end],
            value: &input[hdr_len..end],
        },
        &input[end..],
    ))
}

fn decode_oid(bytes: &[u8]) -> Result<String, String> {
    if bytes.is_empty() {
        return Err("empty OID".to_string());
    }
    let first = bytes[0];
    let mut parts = vec![(first / 40) as u64, (first % 40) as u64];
    let mut val: u64 = 0;
    let mut in_arc = false;
    for &b in &bytes[1..] {
        in_arc = true;
        val = val
            .checked_shl(7)
            .ok_or_else(|| "OID arc overflow".to_string())?
            | u64::from(b & 0x7f);
        if b & 0x80 == 0 {
            parts.push(val);
            val = 0;
            in_arc = false;
        }
    }
    if in_arc {
        return Err("truncated OID arc".to_string());
    }
    Ok(parts
        .into_iter()
        .map(|n| n.to_string())
        .collect::<Vec<_>>()
        .join("."))
}

fn parse_alg_oid(seq_tlv: Tlv<'_>) -> Result<String, String> {
    if seq_tlv.tag != 0x30 {
        return Err("expected AlgorithmIdentifier SEQUENCE".to_string());
    }
    let (oid_tlv, _) = read_tlv(seq_tlv.value)?;
    if oid_tlv.tag != 0x06 {
        return Err("expected OID in AlgorithmIdentifier".to_string());
    }
    decode_oid(oid_tlv.value)
}

fn hash_bytes(alg_oid: &str, data: &[u8]) -> Result<Vec<u8>, String> {
    match alg_oid {
        OID_SHA256 => Ok(Sha256::digest(data).to_vec()),
        OID_SHA384 => Ok(Sha384::digest(data).to_vec()),
        OID_SHA512 => Ok(Sha512::digest(data).to_vec()),
        other => Err(format!("unsupported digest algorithm OID: {other}")),
    }
}

fn verify_signature_with_cert(
    cert: &Certificate,
    sig_alg_oid: &str,
    digest_alg_oid: Option<&str>,
    msg: &[u8],
    sig_bytes: &[u8],
) -> Result<(), String> {
    let spki_der = cert
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .map_err(|e| format!("failed to encode cert SPKI: {e}"))?;

    let effective_alg = match sig_alg_oid {
        OID_RSA_ENCRYPTION => match digest_alg_oid {
            Some(OID_SHA256) => OID_SHA256_WITH_RSA,
            Some(OID_SHA384) => OID_SHA384_WITH_RSA,
            Some(OID_SHA512) => OID_SHA512_WITH_RSA,
            other => {
                return Err(format!(
                    "unsupported RSA digest combination: {other:?}"
                ))
            }
        },
        other => other,
    };

    match effective_alg {
        OID_SHA256_WITH_RSA => {
            let pk = RsaPublicKey::from_public_key_der(&spki_der)
                .map_err(|e| format!("invalid RSA public key: {e}"))?;
            let vk = RsaVerifyingKey::<Sha256>::new(pk);
            let sig = RsaSig::try_from(sig_bytes)
                .map_err(|e| format!("invalid RSA signature bytes: {e}"))?;
            vk.verify(msg, &sig)
                .map_err(|e| format!("RSA-SHA256 signature verification failed: {e}"))
        }
        OID_SHA384_WITH_RSA => {
            let pk = RsaPublicKey::from_public_key_der(&spki_der)
                .map_err(|e| format!("invalid RSA public key: {e}"))?;
            let vk = RsaVerifyingKey::<Sha384>::new(pk);
            let sig = RsaSig::try_from(sig_bytes)
                .map_err(|e| format!("invalid RSA signature bytes: {e}"))?;
            vk.verify(msg, &sig)
                .map_err(|e| format!("RSA-SHA384 signature verification failed: {e}"))
        }
        OID_SHA512_WITH_RSA => {
            let pk = RsaPublicKey::from_public_key_der(&spki_der)
                .map_err(|e| format!("invalid RSA public key: {e}"))?;
            let vk = RsaVerifyingKey::<Sha512>::new(pk);
            let sig = RsaSig::try_from(sig_bytes)
                .map_err(|e| format!("invalid RSA signature bytes: {e}"))?;
            vk.verify(msg, &sig)
                .map_err(|e| format!("RSA-SHA512 signature verification failed: {e}"))
        }
        OID_ECDSA_WITH_SHA256 => {
            let vk = p256::ecdsa::VerifyingKey::from_public_key_der(&spki_der)
                .map_err(|e| format!("invalid P-256 public key: {e}"))?;
            let sig = p256::ecdsa::DerSignature::try_from(sig_bytes)
                .map_err(|e| format!("invalid P-256 DER signature: {e}"))?;
            vk.verify(msg, &sig)
                .map_err(|e| format!("ECDSA-P256 signature verification failed: {e}"))
        }
        OID_ECDSA_WITH_SHA384 => {
            let vk = p384::ecdsa::VerifyingKey::from_public_key_der(&spki_der)
                .map_err(|e| format!("invalid P-384 public key: {e}"))?;
            let sig = p384::ecdsa::DerSignature::try_from(sig_bytes)
                .map_err(|e| format!("invalid P-384 DER signature: {e}"))?;
            vk.verify(msg, &sig)
                .map_err(|e| format!("ECDSA-P384 signature verification failed: {e}"))
        }
        other => Err(format!("unsupported signature algorithm OID: {other}")),
    }
}

fn check_cert_validity_order(cert: &Certificate, role: &str) -> Result<(), String> {
    let nb = cert.tbs_certificate.validity.not_before.to_unix_duration();
    let na = cert.tbs_certificate.validity.not_after.to_unix_duration();
    if nb > na {
        return Err(format!(
            "{role} certificate has inverted validity period (notBefore > notAfter)"
        ));
    }
    Ok(())
}

fn validate_leaf_cert(leaf: &Certificate) -> Result<(), String> {
    check_cert_validity_order(leaf, "signer leaf")?;

    if let Some((_, bc)) = leaf
        .tbs_certificate
        .get::<BasicConstraints>()
        .map_err(|e| format!("invalid BasicConstraints on signer leaf cert: {e}"))?
    {
        if bc.ca {
            return Err("signer leaf certificate must not have BasicConstraints cA=true".to_string());
        }
    }

    if let Some((_, ku)) = leaf
        .tbs_certificate
        .get::<KeyUsage>()
        .map_err(|e| format!("invalid KeyUsage on signer leaf cert: {e}"))?
    {
        if !ku.digital_signature() {
            return Err("signer leaf certificate KeyUsage missing digitalSignature".to_string());
        }
    }

    let eku = leaf
        .tbs_certificate
        .get::<ExtendedKeyUsage>()
        .map_err(|e| format!("invalid ExtendedKeyUsage on signer leaf cert: {e}"))?
        .map(|(_, ext)| ext)
        .ok_or_else(|| {
            "signer leaf certificate missing ExtendedKeyUsage (codeSigning required)".to_string()
        })?;
    let has_code_signing = eku
        .0
        .iter()
        .any(|oid| oid.to_string() == OID_KP_CODE_SIGNING);
    if !has_code_signing {
        return Err(
            "signer leaf certificate ExtendedKeyUsage does not include id-kp-codeSigning"
                .to_string(),
        );
    }
    Ok(())
}

fn validate_intermediate_ca(ca: &Certificate, intermediates_below: usize) -> Result<(), String> {
    check_cert_validity_order(ca, "intermediate CA")?;

    let bc = ca
        .tbs_certificate
        .get::<BasicConstraints>()
        .map_err(|e| format!("invalid BasicConstraints on issuer {}: {e}", ca.tbs_certificate.subject))?
        .map(|(_, ext)| ext)
        .ok_or_else(|| {
            format!(
                "issuer {} missing BasicConstraints extension (CA:TRUE required)",
                ca.tbs_certificate.subject
            )
        })?;
    if !bc.ca {
        return Err(format!(
            "issuer {} is not a CA certificate (BasicConstraints cA=false)",
            ca.tbs_certificate.subject
        ));
    }
    if let Some(max_path_len) = bc.path_len_constraint {
        if intermediates_below > usize::from(max_path_len) {
            return Err(format!(
                "issuer {} pathLenConstraint ({max_path_len}) exceeded by {intermediates_below} intermediate CA(s)",
                ca.tbs_certificate.subject
            ));
        }
    }

    let ku = ca
        .tbs_certificate
        .get::<KeyUsage>()
        .map_err(|e| format!("invalid KeyUsage on issuer {}: {e}", ca.tbs_certificate.subject))?
        .map(|(_, ext)| ext)
        .ok_or_else(|| {
            format!(
                "issuer {} missing KeyUsage extension (keyCertSign required)",
                ca.tbs_certificate.subject
            )
        })?;
    if !ku.key_cert_sign() {
        return Err(format!(
            "issuer {} KeyUsage missing keyCertSign",
            ca.tbs_certificate.subject
        ));
    }

    if let Some((_, eku)) = ca
        .tbs_certificate
        .get::<ExtendedKeyUsage>()
        .map_err(|e| format!("invalid ExtendedKeyUsage on issuer {}: {e}", ca.tbs_certificate.subject))?
    {
        let allows_code_signing = eku.0.iter().any(|oid| {
            let s = oid.to_string();
            s == OID_KP_CODE_SIGNING || s == OID_ANY_EXTENDED_KEY_USAGE
        });
        if !allows_code_signing {
            return Err(format!(
                "issuer {} ExtendedKeyUsage does not permit codeSigning",
                ca.tbs_certificate.subject
            ));
        }
    }

    Ok(())
}

fn verify_cert_issued_by(child: &Certificate, issuer: &Certificate) -> Result<(), String> {
    if child.tbs_certificate.issuer != issuer.tbs_certificate.subject {
        return Err("certificate issuer DN does not match parent subject DN".to_string());
    }
    if child.tbs_certificate.signature != child.signature_algorithm {
        return Err(
            "certificate tbsCertificate.signature algorithm differs from outer signatureAlgorithm"
                .to_string(),
        );
    }
    let tbs_der = child
        .tbs_certificate
        .to_der()
        .map_err(|e| format!("failed to encode TBS certificate: {e}"))?;
    let sig_oid = child.signature_algorithm.oid.to_string();
    let sig_bytes = child
        .signature
        .as_bytes()
        .ok_or_else(|| "certificate signature BIT STRING is not byte-aligned".to_string())?;
    verify_signature_with_cert(issuer, &sig_oid, None, &tbs_der, sig_bytes)
}

fn cert_identity_key(cert: &Certificate) -> Result<(Vec<u8>, Vec<u8>), String> {
    let subj = cert
        .tbs_certificate
        .subject
        .to_der()
        .map_err(|e| format!("failed to encode cert subject: {e}"))?;
    let ser = cert
        .tbs_certificate
        .serial_number
        .to_der()
        .map_err(|e| format!("failed to encode cert serial: {e}"))?;
    Ok((subj, ser))
}

fn verify_chain_recursive(
    current: &Certificate,
    pool: &[Certificate],
    pinned_root: &Certificate,
    intermediates_below: usize,
    visited: &mut HashSet<(Vec<u8>, Vec<u8>)>,
) -> Result<(), String> {
    const MAX_INTERMEDIATES: usize = 8;
    if intermediates_below > MAX_INTERMEDIATES {
        return Err("certificate chain exceeded maximum depth (8)".to_string());
    }

    if current.tbs_certificate.issuer == pinned_root.tbs_certificate.subject {
        if let Ok(Some((_, bc))) = pinned_root.tbs_certificate.get::<BasicConstraints>() {
            if let Some(max_len) = bc.path_len_constraint {
                if intermediates_below > usize::from(max_len) {
                    return Err(format!(
                        "pinned root pathLenConstraint ({max_len}) exceeded by {intermediates_below} intermediate CA(s)"
                    ));
                }
            }
        }
        verify_cert_issued_by(current, pinned_root)?;
        return Ok(());
    }

    let mut last_err: Option<String> = None;
    for cand in pool {
        if cand.tbs_certificate.subject != current.tbs_certificate.issuer {
            continue;
        }
        let Ok(key) = cert_identity_key(cand) else {
            continue;
        };
        if visited.contains(&key) {
            continue;
        }
        if let Err(e) = validate_intermediate_ca(cand, intermediates_below) {
            last_err = Some(e);
            continue;
        }
        if let Err(e) = verify_cert_issued_by(current, cand) {
            last_err = Some(e);
            continue;
        }
        visited.insert(key.clone());
        match verify_chain_recursive(cand, pool, pinned_root, intermediates_below + 1, visited) {
            Ok(()) => return Ok(()),
            Err(e) => {
                visited.remove(&key);
                last_err = Some(e);
            }
        }
    }

    Err(last_err.unwrap_or_else(|| {
        format!(
            "certificate chain broken: missing valid CA issuer {}",
            current.tbs_certificate.issuer
        )
    }))
}

fn verify_cert_chain_to_root(
    leaf: &Certificate,
    pool: &[Certificate],
    pinned_root: &Certificate,
) -> Result<(), String> {
    validate_leaf_cert(leaf)?;
    let mut visited = HashSet::new();
    visited.insert(cert_identity_key(leaf)?);
    verify_chain_recursive(leaf, pool, pinned_root, 0, &mut visited)
}

fn parse_appx_digests(blob: &[u8]) -> Result<HashMap<[u8; 4], [u8; 32]>, String> {
    if blob.len() < 4 || &blob[..4] != b"APPX" {
        return Err("SpcIndirectDataContent digest does not start with APPX magic".to_string());
    }
    let rest = &blob[4..];
    if rest.len() % 36 != 0 {
        return Err(format!(
            "unexpected APPX digest blob length ({} bytes)",
            blob.len()
        ));
    }
    let mut map = HashMap::new();
    for chunk in rest.chunks_exact(36) {
        let mut tag = [0u8; 4];
        tag.copy_from_slice(&chunk[..4]);
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&chunk[4..36]);
        map.insert(tag, digest);
    }
    Ok(map)
}

fn percent_encode_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        let keep = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if keep {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn sanitize_rel_path(win_rel: &str) -> Option<PathBuf> {
    let normalized = win_rel.replace('\\', "/");
    let p = Path::new(&normalized);
    if p.is_absolute() {
        return None;
    }
    let mut clean = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::Normal(c) => {
                let s = c.to_string_lossy();
                if s.is_empty() || s.contains('\0') {
                    return None;
                }
                clean.push(c);
            }
            Component::CurDir => {}
            _ => return None,
        }
    }
    if clean.as_os_str().is_empty() {
        return None;
    }
    Some(clean)
}

fn is_regular_non_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_file())
        .unwrap_or(false)
}

fn resolve_blockmap_path(stage_dir: &Path, win_rel: &str) -> Option<(PathBuf, PathBuf)> {
    let clean = sanitize_rel_path(win_rel)?;
    let direct = stage_dir.join(&clean);
    if is_regular_non_symlink(&direct) {
        return Some((direct, clean));
    }
    // MSIX zip entries often keep spaces/plus percent-encoded while AppxBlockMap.xml uses decoded names.
    let normalized = clean.to_string_lossy();
    let encoded: PathBuf = normalized
        .split('/')
        .map(percent_encode_component)
        .collect();
    let cand = stage_dir.join(&encoded);
    if is_regular_non_symlink(&cand) {
        return Some((cand, encoded));
    }
    // Fallback: match case-sensitively with `%20` / `%2B` etc. by checking percent-encoded spaces only.
    let space_enc = PathBuf::from(normalized.replace(' ', "%20").replace('+', "%2B"));
    let cand2 = stage_dir.join(&space_enc);
    if is_regular_non_symlink(&cand2) {
        return Some((cand2, space_enc));
    }
    None
}

fn is_appx_footprint_file(rel: &Path) -> bool {
    let s = rel.to_string_lossy();
    matches!(
        s.as_ref(),
        "[Content_Types].xml"
            | "AppxBlockMap.xml"
            | "AppxSignature.p7x"
            | "AppxMetadata/CodeIntegrity.cat"
    )
}

fn verify_no_extra_staged_files(
    stage_dir: &Path,
    dir: &Path,
    verified_rel: &HashSet<PathBuf>,
) -> Result<(), String> {
    for entry in fs::read_dir(dir).map_err(|e| format!("cannot read {}: {e}", dir.display()))? {
        let entry = entry.map_err(|e| format!("dir entry error in {}: {e}", dir.display()))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("cannot stat {}: {e}", path.display()))?;
        let rel = path
            .strip_prefix(stage_dir)
            .map_err(|e| format!("strip_prefix error on {}: {e}", path.display()))?
            .to_path_buf();
        if meta.file_type().is_symlink() {
            return Err(format!(
                "unexpected symlink in staged MSIX directory: {}",
                rel.display()
            ));
        }
        if meta.file_type().is_dir() {
            verify_no_extra_staged_files(stage_dir, &path, verified_rel)?;
        } else if meta.file_type().is_file() {
            if !verified_rel.contains(&rel) && !is_appx_footprint_file(&rel) {
                return Err(format!(
                    "unsigned extra file in MSIX package not covered by AppxBlockMap.xml: {}",
                    rel.display()
                ));
            }
        } else {
            return Err(format!(
                "unexpected special file in staged MSIX directory: {}",
                rel.display()
            ));
        }
    }
    Ok(())
}

/// Cryptographically verify an unpacked MSIX stage directory against `AppxSignature.p7x`,
/// `AppxBlockMap.xml`, `expected_publisher` (from `AppxManifest.xml`), and the SHA-256-pinned
/// Microsoft Root CA 2011 DER certificate.
pub fn verify_unpacked_msix(
    stage_dir: &Path,
    expected_publisher: &str,
    ms_root_ca_der: &[u8],
) -> Result<String, String> {
    let sig_path = stage_dir.join("AppxSignature.p7x");
    let sig_raw = fs::read(&sig_path)
        .map_err(|e| format!("missing {}: {e}", sig_path.display()))?;
    if sig_raw.len() < 8 || &sig_raw[..4] != b"PKCX" {
        return Err("AppxSignature.p7x missing PKCX header".to_string());
    }
    let der_root = &sig_raw[4..];

    let pinned_root = Certificate::from_der(ms_root_ca_der)
        .map_err(|e| format!("invalid pinned Microsoft Root CA DER: {e}"))?;

    // ContentInfo ::= SEQUENCE { contentType OID, content [0] EXPLICIT SignedData }
    let (ci, _) = read_tlv(der_root)?;
    if ci.tag != 0x30 {
        return Err("AppxSignature.p7x: expected ContentInfo SEQUENCE".to_string());
    }
    let (ct_oid_tlv, rest) = read_tlv(ci.value)?;
    if ct_oid_tlv.tag != 0x06 || decode_oid(ct_oid_tlv.value)? != OID_PKCS7_SIGNED_DATA {
        return Err("AppxSignature.p7x: ContentInfo is not pkcs7-signedData".to_string());
    }
    let (ci_content_wrap, _) = read_tlv(rest)?;
    if ci_content_wrap.tag != 0xA0 {
        return Err("AppxSignature.p7x: missing [0] EXPLICIT SignedData".to_string());
    }

    // SignedData ::= SEQUENCE { version, digestAlgorithms, contentInfo, [0] certs?, [1] crls?, signerInfos }
    let (sd, _) = read_tlv(ci_content_wrap.value)?;
    if sd.tag != 0x30 {
        return Err("AppxSignature.p7x: expected SignedData SEQUENCE".to_string());
    }
    let (_ver, rest) = read_tlv(sd.value)?;
    let (_digest_algs, rest) = read_tlv(rest)?;
    let (encap_ci, mut rest) = read_tlv(rest)?;

    // Parse encapContentInfo (SpcIndirectDataContent).
    if encap_ci.tag != 0x30 {
        return Err("AppxSignature.p7x: expected encapContentInfo SEQUENCE".to_string());
    }
    let (eci_oid, eci_rest) = read_tlv(encap_ci.value)?;
    if eci_oid.tag != 0x06 || decode_oid(eci_oid.value)? != OID_SPC_INDIRECT_DATA {
        return Err("AppxSignature.p7x: encapContentInfo is not SpcIndirectDataContent".to_string());
    }
    let (eci_wrap, _) = read_tlv(eci_rest)?;
    if eci_wrap.tag != 0xA0 {
        return Err("AppxSignature.p7x: missing [0] SpcIndirectDataContent".to_string());
    }
    let (spc_seq, _) = read_tlv(eci_wrap.value)?;
    if spc_seq.tag != 0x30 {
        return Err("AppxSignature.p7x: expected SpcIndirectDataContent SEQUENCE".to_string());
    }
    let spc_content_octets = spc_seq.value; // Authenticode hashes value octets (without SEQUENCE tag+len).

    // Inside SpcIndirectDataContent: [SpcAttributeTypeAndOptionalValue, DigestInfo]
    let (_spc_attr, spc_rest) = read_tlv(spc_seq.value)?;
    let (digest_info, _) = read_tlv(spc_rest)?;
    if digest_info.tag != 0x30 {
        return Err("AppxSignature.p7x: expected DigestInfo SEQUENCE".to_string());
    }
    let (di_alg, di_rest) = read_tlv(digest_info.value)?;
    let di_alg_oid = parse_alg_oid(di_alg)?;
    if di_alg_oid != OID_SHA256 {
        return Err(format!(
            "AppxSignature.p7x: expected SHA-256 in DigestInfo, got {di_alg_oid}"
        ));
    }
    let (di_octet, _) = read_tlv(di_rest)?;
    if di_octet.tag != 0x04 {
        return Err("AppxSignature.p7x: expected DigestInfo OCTET STRING".to_string());
    }
    let appx_digests = parse_appx_digests(di_octet.value)?;

    // Optional [0] IMPLICIT certificates
    let mut certs: Vec<Certificate> = Vec::new();
    let (mut next_tlv, after) = read_tlv(rest)?;
    rest = after;
    if next_tlv.tag == 0xA0 {
        let mut cbytes = next_tlv.value;
        while !cbytes.is_empty() {
            let (ct, crem) = read_tlv(cbytes)?;
            let cert = Certificate::from_der(ct.full)
                .map_err(|e| format!("failed to parse X.509 cert in AppxSignature.p7x: {e}"))?;
            certs.push(cert);
            cbytes = crem;
        }
        let (n, a) = read_tlv(rest)?;
        next_tlv = n;
        rest = a;
    }
    // Optional [1] IMPLICIT crls
    if next_tlv.tag == 0xA1 {
        let (n, _a) = read_tlv(rest)?;
        next_tlv = n;
    }
    // signerInfos SET OF SignerInfo
    if next_tlv.tag != 0x31 {
        return Err("AppxSignature.p7x: expected signerInfos SET".to_string());
    }
    let (signer_info, _) = read_tlv(next_tlv.value)?;
    if signer_info.tag != 0x30 {
        return Err("AppxSignature.p7x: expected SignerInfo SEQUENCE".to_string());
    }

    // SignerInfo ::= SEQUENCE {
    //   version, issuerAndSerialNumber, digestAlgorithm,
    //   [0] IMPLICIT authenticatedAttributes, digestEncryptionAlgorithm, encryptedDigest, ...
    // }
    let (_si_ver, srest) = read_tlv(signer_info.value)?;
    let (ias, srest) = read_tlv(srest)?;
    if ias.tag != 0x30 {
        return Err("AppxSignature.p7x: expected issuerAndSerialNumber SEQUENCE".to_string());
    }
    let (si_issuer, ias_rest) = read_tlv(ias.value)?;
    let (si_serial, _) = read_tlv(ias_rest)?;

    let (si_digest_alg, srest) = read_tlv(srest)?;
    let si_digest_oid = parse_alg_oid(si_digest_alg)?;

    let (auth_attrs_tlv, srest) = read_tlv(srest)?;
    if auth_attrs_tlv.tag != 0xA0 {
        return Err("AppxSignature.p7x: SignerInfo missing authenticatedAttributes".to_string());
    }
    let (si_sig_alg, srest) = read_tlv(srest)?;
    let si_sig_oid = parse_alg_oid(si_sig_alg)?;
    let (enc_digest, _) = read_tlv(srest)?;
    if enc_digest.tag != 0x04 {
        return Err("AppxSignature.p7x: expected encryptedDigest OCTET STRING".to_string());
    }

    // Check messageDigest attribute inside authenticatedAttributes against SpcIndirectDataContent.
    let mut found_msg_digest: Option<&[u8]> = None;
    let mut arest = auth_attrs_tlv.value;
    while !arest.is_empty() {
        let (attr, rem) = read_tlv(arest)?;
        arest = rem;
        if attr.tag != 0x30 {
            continue;
        }
        let (aoid, aval_rest) = read_tlv(attr.value)?;
        if aoid.tag == 0x06 && decode_oid(aoid.value)? == OID_MESSAGE_DIGEST {
            let (aset, _) = read_tlv(aval_rest)?;
            let (aoct, _) = read_tlv(aset.value)?;
            if aoct.tag == 0x04 {
                found_msg_digest = Some(aoct.value);
            }
        }
    }
    let msg_digest = found_msg_digest
        .ok_or_else(|| "AppxSignature.p7x: SignerInfo missing messageDigest attribute".to_string())?;
    let actual_spc_digest = hash_bytes(&si_digest_oid, spc_content_octets)?;
    if msg_digest != actual_spc_digest.as_slice() {
        return Err("AppxSignature.p7x: SignerInfo messageDigest does not match SpcIndirectDataContent".to_string());
    }

    // Locate signer certificate matching issuerAndSerialNumber.
    let leaf = certs
        .iter()
        .find(|c| {
            let iss = c.tbs_certificate.issuer.to_der().ok();
            let ser = c.tbs_certificate.serial_number.to_der().ok();
            iss.as_deref() == Some(si_issuer.full) && ser.as_deref() == Some(si_serial.full)
        })
        .ok_or_else(|| "AppxSignature.p7x: signer certificate not found in SignedData".to_string())?;

    // Re-encode authenticatedAttributes with tag 0x31 (SET OF) for signature verification.
    let mut signed_attrs_der = Vec::with_capacity(auth_attrs_tlv.full.len());
    signed_attrs_der.push(0x31);
    signed_attrs_der.extend_from_slice(&auth_attrs_tlv.full[1..]);

    verify_signature_with_cert(
        leaf,
        &si_sig_oid,
        Some(&si_digest_oid),
        &signed_attrs_der,
        enc_digest.value,
    )?;

    // Verify full certificate chain to our SHA-256-pinned Microsoft Root CA 2011.
    verify_cert_chain_to_root(leaf, &certs, &pinned_root)?;

    // Check signer Subject matches required pinned expected_publisher.
    let expected_pub = expected_publisher.trim();
    if expected_pub.is_empty() {
        return Err("AppxSignature.p7x: expected publisher must not be empty".to_string());
    }
    let leaf_subject = leaf.tbs_certificate.subject.to_string();
    if !leaf_subject.eq_ignore_ascii_case(expected_pub) {
        return Err(format!(
            "AppxSignature.p7x publisher mismatch: cert subject '{leaf_subject}' != expected publisher '{expected_pub}'"
        ));
    }

    // Verify AXCT, AXBM, AXCI file hashes.
    for (tag, rel) in [
        (*b"AXCT", "[Content_Types].xml"),
        (*b"AXBM", "AppxBlockMap.xml"),
        (*b"AXCI", "AppxMetadata/CodeIntegrity.cat"),
    ] {
        let expected = appx_digests.get(&tag).ok_or_else(|| {
            format!(
                "AppxSignature.p7x missing {} digest",
                String::from_utf8_lossy(&tag)
            )
        })?;
        let path = stage_dir.join(rel);
        let data = fs::read(&path)
            .map_err(|e| format!("missing signed package file {}: {e}", path.display()))?;
        let got = Sha256::digest(&data);
        if &got[..] != expected {
            return Err(format!(
                "Authenticode digest mismatch for {rel}: got {}, expected {}",
                hex::encode(got),
                hex::encode(expected)
            ));
        }
    }

    // Verify every file's 64 KiB block hashes declared in the signed AppxBlockMap.xml.
    let blockmap_xml = fs::read_to_string(stage_dir.join("AppxBlockMap.xml"))
        .map_err(|e| format!("failed to read AppxBlockMap.xml: {e}"))?;
    let doc = roxmltree::Document::parse(&blockmap_xml)
        .map_err(|e| format!("invalid AppxBlockMap.xml: {e}"))?;
    let mut verified_files = 0usize;
    let mut verified_rel: HashSet<PathBuf> = HashSet::new();
    let mut buf = vec![0u8; 64 * 1024];
    for file_node in doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "File")
    {
        let name = file_node.attribute("Name").unwrap_or("");
        let expected_size: u64 = file_node
            .attribute("Size")
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| format!("AppxBlockMap.xml File '{name}' missing valid Size"))?;
        let (path, rel_path) = resolve_blockmap_path(stage_dir, name)
            .ok_or_else(|| format!("AppxBlockMap.xml file missing on disk: {name}"))?;
        let mut f = fs::File::open(&path)
            .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
        let actual_size = f
            .metadata()
            .map_err(|e| format!("cannot stat {}: {e}", path.display()))?
            .len();
        if actual_size != expected_size {
            return Err(format!(
                "AppxBlockMap.xml size mismatch for {name}: got {actual_size}, expected {expected_size}"
            ));
        }
        let mut remaining = actual_size;
        for block_node in file_node
            .children()
            .filter(|c| c.is_element() && c.tag_name().name() == "Block")
        {
            let hash_b64 = block_node
                .attribute("Hash")
                .ok_or_else(|| format!("AppxBlockMap.xml Block missing Hash for {name}"))?;
            let expected_hash = base64::engine::general_purpose::STANDARD
                .decode(hash_b64)
                .map_err(|e| format!("invalid base64 hash in AppxBlockMap.xml for {name}: {e}"))?;
            let chunk_len = remaining.min(64 * 1024) as usize;
            f.read_exact(&mut buf[..chunk_len])
                .map_err(|e| format!("short read verifying {name}: {e}"))?;
            remaining -= chunk_len as u64;
            let got = Sha256::digest(&buf[..chunk_len]);
            if &got[..] != expected_hash.as_slice() {
                return Err(format!(
                    "AppxBlockMap.xml block SHA-256 mismatch in {name}"
                ));
            }
        }
        if remaining != 0 {
            return Err(format!(
                "AppxBlockMap.xml did not cover all bytes of {name} ({remaining} remaining)"
            ));
        }
        verified_rel.insert(rel_path);
        verified_files += 1;
    }

    // Reject any extra/unsigned files or symlinks present in stage_dir outside AppxBlockMap.xml
    // and the 4 AppX footprint files.
    verify_no_extra_staged_files(stage_dir, stage_dir, &verified_rel)?;

    Ok(format!(
        "Authenticode OK ({leaf_subject} -> Microsoft Root CA 2011; {verified_files} block-verified files)"
    ))
}

#[cfg(test)]
pub(crate) mod test_helpers {
    use super::*;
    use p256::ecdsa::signature::Signer;
    use p256::ecdsa::{DerSignature, SigningKey};
    use p256::pkcs8::EncodePublicKey;
    use std::io::Write;
    use x509_cert::ext::pkix::KeyUsages;
    use zip::write::SimpleFileOptions;
    use zip::ZipWriter;

    fn der_len(len: usize) -> Vec<u8> {
        if len < 0x80 {
            vec![len as u8]
        } else if len <= 0xff {
            vec![0x81, len as u8]
        } else if len <= 0xffff {
            vec![0x82, (len >> 8) as u8, (len & 0xff) as u8]
        } else {
            vec![
                0x83,
                ((len >> 16) & 0xff) as u8,
                ((len >> 8) & 0xff) as u8,
                (len & 0xff) as u8,
            ]
        }
    }

    pub(crate) fn tlv(tag: u8, val: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + 4 + val.len());
        out.push(tag);
        out.extend_from_slice(&der_len(val.len()));
        out.extend_from_slice(val);
        out
    }

    pub(crate) fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
        let mut body = Vec::new();
        for p in parts {
            body.extend_from_slice(p);
        }
        tlv(0x30, &body)
    }

    pub(crate) fn set(parts: &[Vec<u8>]) -> Vec<u8> {
        let mut body = Vec::new();
        for p in parts {
            body.extend_from_slice(p);
        }
        tlv(0x31, &body)
    }

    pub(crate) fn encode_oid(oid_str: &str) -> Vec<u8> {
        let nums: Vec<u64> = oid_str.split('.').map(|p| p.parse().unwrap()).collect();
        let mut body = vec![(nums[0] * 40 + nums[1]) as u8];
        for &arc in &nums[2..] {
            if arc == 0 {
                body.push(0);
                continue;
            }
            let mut tmp = Vec::new();
            let mut v = arc;
            while v > 0 {
                tmp.push((v & 0x7f) as u8);
                v >>= 7;
            }
            tmp.reverse();
            for (i, b) in tmp.iter().enumerate() {
                if i + 1 < tmp.len() {
                    body.push(b | 0x80);
                } else {
                    body.push(*b);
                }
            }
        }
        tlv(0x06, &body)
    }

    pub(crate) fn encode_int(val: u64) -> Vec<u8> {
        let bytes = val.to_be_bytes();
        let first_nz = bytes.iter().position(|&b| b != 0).unwrap_or(7);
        let mut slice = bytes[first_nz..].to_vec();
        if slice[0] & 0x80 != 0 {
            slice.insert(0, 0);
        }
        tlv(0x02, &slice)
    }

    fn bit_string(bytes: &[u8]) -> Vec<u8> {
        let mut body = Vec::with_capacity(1 + bytes.len());
        body.push(0u8);
        body.extend_from_slice(bytes);
        tlv(0x03, &body)
    }

    fn cn_name(cn: &str) -> Vec<u8> {
        let atv = seq(&[encode_oid("2.5.4.3"), tlv(0x0c, cn.as_bytes())]);
        let rdn = set(&[atv]);
        seq(&[rdn])
    }

    fn alg_id(oid: &str) -> Vec<u8> {
        seq(&[encode_oid(oid)])
    }

    fn ext_der(oid: &str, critical: bool, value_der: &[u8]) -> Vec<u8> {
        let mut parts = vec![encode_oid(oid)];
        if critical {
            parts.push(tlv(0x01, &[0xff]));
        }
        parts.push(tlv(0x04, value_der));
        seq(&parts)
    }

    pub(crate) struct CertOpts<'a> {
        pub serial: u64,
        pub subject_cn: &'a str,
        pub issuer_cn: &'a str,
        pub not_before: &'a str,
        pub not_after: &'a str,
        pub basic_constraints: Option<(bool, Option<u8>)>,
        pub key_usages: Option<Vec<KeyUsages>>,
        pub eku_oids: Option<&'a [&'a str]>,
    }

    pub(crate) fn key_from_byte(seed: u8) -> SigningKey {
        let mut bytes = [0u8; 32];
        bytes[31] = seed.max(1);
        bytes[0] = seed.wrapping_mul(37).max(1);
        SigningKey::from_bytes((&bytes).into()).unwrap()
    }

    pub(crate) fn make_cert(
        opts: &CertOpts<'_>,
        subject_key: &SigningKey,
        issuer_key: &SigningKey,
    ) -> Vec<u8> {
        let version = tlv(0xA0, &encode_int(2)); // v3
        let serial = encode_int(opts.serial);
        let sig_alg = alg_id(OID_ECDSA_WITH_SHA256);
        let issuer = cn_name(opts.issuer_cn);
        let validity = seq(&[
            tlv(0x17, opts.not_before.as_bytes()),
            tlv(0x17, opts.not_after.as_bytes()),
        ]);
        let subject = cn_name(opts.subject_cn);
        let spki = subject_key
            .verifying_key()
            .to_public_key_der()
            .unwrap()
            .as_bytes()
            .to_vec();

        let mut exts = Vec::new();
        if let Some((ca, path_len)) = opts.basic_constraints {
            let bc = BasicConstraints {
                ca,
                path_len_constraint: path_len,
            };
            exts.push(ext_der("2.5.29.19", true, &bc.to_der().unwrap()));
        }
        if let Some(ref usages) = opts.key_usages {
            let mut flags = der::flagset::FlagSet::default();
            for &u in usages {
                flags |= u;
            }
            let ku = KeyUsage(flags);
            exts.push(ext_der("2.5.29.15", true, &ku.to_der().unwrap()));
        }
        if let Some(oids) = opts.eku_oids {
            let oid_tlvs: Vec<Vec<u8>> = oids.iter().map(|o| encode_oid(o)).collect();
            exts.push(ext_der("2.5.29.37", false, &seq(&oid_tlvs)));
        }

        let mut tbs_parts = vec![version, serial, sig_alg.clone(), issuer, validity, subject, spki];
        if !exts.is_empty() {
            tbs_parts.push(tlv(0xA3, &seq(&exts)));
        }
        let tbs = seq(&tbs_parts);
        let sig: DerSignature = issuer_key.sign(&tbs);
        seq(&[tbs, sig_alg, bit_string(sig.as_bytes())])
    }

    #[allow(dead_code)]
    pub(crate) struct TestPki {
        pub root_key: SigningKey,
        pub root_der: Vec<u8>,
        pub ica_key: SigningKey,
        pub ica_der: Vec<u8>,
        pub leaf_key: SigningKey,
        pub leaf_der: Vec<u8>,
    }

    pub(crate) fn make_valid_pki(leaf_cn: &str) -> TestPki {
        let root_key = key_from_byte(1);
        let ica_key = key_from_byte(2);
        let leaf_key = key_from_byte(3);
        let root_der = make_cert(
            &CertOpts {
                serial: 1,
                subject_cn: "Test Root CA",
                issuer_cn: "Test Root CA",
                not_before: "200101000000Z",
                not_after: "400101000000Z",
                basic_constraints: Some((true, None)),
                key_usages: Some(vec![KeyUsages::KeyCertSign, KeyUsages::CRLSign]),
                eku_oids: None,
            },
            &root_key,
            &root_key,
        );
        let ica_der = make_cert(
            &CertOpts {
                serial: 2,
                subject_cn: "Test Store PCA",
                issuer_cn: "Test Root CA",
                not_before: "200101000000Z",
                not_after: "350101000000Z",
                basic_constraints: Some((true, Some(0))),
                key_usages: Some(vec![KeyUsages::KeyCertSign, KeyUsages::DigitalSignature]),
                eku_oids: Some(&[OID_KP_CODE_SIGNING]),
            },
            &ica_key,
            &root_key,
        );
        let leaf_der = make_cert(
            &CertOpts {
                serial: 3,
                subject_cn: leaf_cn,
                issuer_cn: "Test Store PCA",
                not_before: "240101000000Z",
                not_after: "280101000000Z",
                basic_constraints: Some((false, None)),
                key_usages: Some(vec![KeyUsages::DigitalSignature]),
                eku_oids: Some(&[OID_KP_CODE_SIGNING]),
            },
            &leaf_key,
            &ica_key,
        );
        TestPki {
            root_key,
            root_der,
            ica_key,
            ica_der,
            leaf_key,
            leaf_der,
        }
    }

    pub(crate) fn build_p7x(
        digests: &[([u8; 4], [u8; 32])],
        leaf_der: &[u8],
        leaf_key: &SigningKey,
        extra_certs: &[&[u8]],
    ) -> Vec<u8> {
        let leaf_cert = Certificate::from_der(leaf_der).unwrap();
        let si_issuer = leaf_cert.tbs_certificate.issuer.to_der().unwrap();
        let si_serial = leaf_cert.tbs_certificate.serial_number.to_der().unwrap();

        let mut appx_blob = Vec::from(&b"APPX"[..]);
        for (tag, d) in digests {
            appx_blob.extend_from_slice(tag);
            appx_blob.extend_from_slice(d);
        }
        let spc_attr = seq(&[encode_oid("1.3.6.1.4.1.311.2.1.15")]);
        let digest_info = seq(&[alg_id(OID_SHA256), tlv(0x04, &appx_blob)]);
        let spc_seq = seq(&[spc_attr, digest_info]);
        let (_, _) = read_tlv(&spc_seq).unwrap();
        let (spc_tlv, _) = read_tlv(&spc_seq).unwrap();
        let spc_digest = Sha256::digest(spc_tlv.value);

        let encap_ci = seq(&[encode_oid(OID_SPC_INDIRECT_DATA), tlv(0xA0, &spc_seq)]);

        let msg_digest_attr = seq(&[
            encode_oid(OID_MESSAGE_DIGEST),
            set(&[tlv(0x04, &spc_digest)]),
        ]);
        let signed_attrs_set = set(&[msg_digest_attr.clone()]);
        let sig: DerSignature = leaf_key.sign(&signed_attrs_set);
        let auth_attrs_a0 = tlv(0xA0, &msg_digest_attr);

        let signer_info = seq(&[
            encode_int(1),
            seq(&[si_issuer, si_serial]),
            alg_id(OID_SHA256),
            auth_attrs_a0,
            alg_id(OID_ECDSA_WITH_SHA256),
            tlv(0x04, sig.as_bytes()),
        ]);

        let mut cert_bag = Vec::new();
        cert_bag.extend_from_slice(leaf_der);
        for c in extra_certs {
            cert_bag.extend_from_slice(c);
        }

        let signed_data = seq(&[
            encode_int(1),
            set(&[alg_id(OID_SHA256)]),
            encap_ci,
            tlv(0xA0, &cert_bag),
            set(&[signer_info]),
        ]);
        let content_info = seq(&[encode_oid(OID_PKCS7_SIGNED_DATA), tlv(0xA0, &signed_data)]);

        let mut p7x = Vec::from(&b"PKCX"[..]);
        p7x.extend_from_slice(&content_info);
        p7x
    }

    pub(crate) fn build_signed_stage_dir(
        stage_dir: &Path,
        version: &str,
        identity_name: &str,
        publisher: &str,
        leaf_der: &[u8],
        leaf_key: &SigningKey,
        extra_certs: &[&[u8]],
        signed_files: &[(&str, &[u8])],
    ) {
        fs::create_dir_all(stage_dir.join("AppxMetadata")).unwrap();
        let manifest = format!(
            r#"<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10">
  <Identity Name="{identity_name}" Publisher="{publisher}" Version="{version}" ProcessorArchitecture="x64" />
</Package>"#
        );
        let content_types = b"<Types/>";
        let code_integrity = b"synthetic-cat";

        let mut all_signed: Vec<(&str, Vec<u8>)> = vec![("AppxManifest.xml", manifest.into_bytes())];
        for (name, data) in signed_files {
            all_signed.push((name, data.to_vec()));
        }

        let mut bm = String::from(
            r#"<?xml version="1.0" encoding="UTF-8"?><BlockMap xmlns="http://schemas.microsoft.com/appx/2010/blockmap" HashMethod="http://www.w3.org/2001/04/xmlenc#sha256">"#,
        );
        for (name, data) in &all_signed {
            let p = stage_dir.join(name);
            if let Some(par) = p.parent() {
                fs::create_dir_all(par).unwrap();
            }
            fs::write(&p, data).unwrap();
            bm.push_str(&format!(r#"<File Name="{name}" Size="{}">"#, data.len()));
            for chunk in data.chunks(64 * 1024) {
                let h = base64::engine::general_purpose::STANDARD.encode(Sha256::digest(chunk));
                bm.push_str(&format!(r#"<Block Hash="{h}"/>"#));
            }
            bm.push_str("</File>");
        }
        bm.push_str("</BlockMap>");

        fs::write(stage_dir.join("[Content_Types].xml"), content_types).unwrap();
        fs::write(stage_dir.join("AppxBlockMap.xml"), bm.as_bytes()).unwrap();
        fs::write(stage_dir.join("AppxMetadata/CodeIntegrity.cat"), code_integrity).unwrap();

        let mut axct = [0u8; 32];
        axct.copy_from_slice(&Sha256::digest(content_types));
        let mut axbm = [0u8; 32];
        axbm.copy_from_slice(&Sha256::digest(bm.as_bytes()));
        let mut axci = [0u8; 32];
        axci.copy_from_slice(&Sha256::digest(code_integrity));

        let p7x = build_p7x(
            &[(*b"AXCT", axct), (*b"AXBM", axbm), (*b"AXCI", axci)],
            leaf_der,
            leaf_key,
            extra_certs,
        );
        fs::write(stage_dir.join("AppxSignature.p7x"), p7x).unwrap();
    }

    pub(crate) fn zip_dir(src_dir: &Path, zip_path: &Path, extra_entries: &[(&str, &[u8])]) {
        let f = fs::File::create(zip_path).unwrap();
        let mut zw = ZipWriter::new(f);
        let opts = SimpleFileOptions::default();

        fn add_rec(root: &Path, dir: &Path, zw: &mut ZipWriter<fs::File>, opts: SimpleFileOptions) {
            let mut entries: Vec<_> = fs::read_dir(dir).unwrap().map(|e| e.unwrap()).collect();
            entries.sort_by_key(|e| e.file_name());
            for entry in entries {
                let p = entry.path();
                if p.is_dir() {
                    add_rec(root, &p, zw, opts);
                } else {
                    let rel = p.strip_prefix(root).unwrap().to_string_lossy().replace('\\', "/");
                    zw.start_file(rel, opts).unwrap();
                    zw.write_all(&fs::read(&p).unwrap()).unwrap();
                }
            }
        }
        add_rec(src_dir, src_dir, &mut zw, opts);
        for (name, data) in extra_entries {
            zw.start_file(*name, opts).unwrap();
            zw.write_all(data).unwrap();
        }
        zw.finish().unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::test_helpers::*;
    use super::*;
    use x509_cert::ext::pkix::KeyUsages;

    fn tmp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let d = std::env::temp_dir().join(format!(
            "aio-auth-test-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn valid_chain_and_signed_stage_pass() {
        let d = tmp_dir("valid");
        let pki = make_valid_pki("5BD5593D-A41B-4F89-884E-B4F3E0FBAA75");
        let pub_dn = "CN=5BD5593D-A41B-4F89-884E-B4F3E0FBAA75";
        build_signed_stage_dir(
            &d,
            "1.1792.39942.0",
            "AppleInc.AppleMusicWin",
            pub_dn,
            &pki.leaf_der,
            &pki.leaf_key,
            &[&pki.ica_der],
            &[("AMPLibraryAgent.exe", b"stub-agent-exe")],
        );
        let msg = verify_unpacked_msix(&d, pub_dn, &pki.root_der).expect("valid package must pass");
        assert!(msg.contains("Authenticode OK"));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn f1_rejects_extra_unsigned_and_percent_encoded_files() {
        let d = tmp_dir("f1-extra");
        let pki = make_valid_pki("5BD5593D-A41B-4F89-884E-B4F3E0FBAA75");
        let pub_dn = "CN=5BD5593D-A41B-4F89-884E-B4F3E0FBAA75";
        build_signed_stage_dir(
            &d,
            "1.1792.39942.0",
            "AppleInc.AppleMusicWin",
            pub_dn,
            &pki.leaf_der,
            &pki.leaf_key,
            &[&pki.ica_der],
            &[("AMPLibraryAgent.exe", b"stub-agent-exe")],
        );
        // Drop an unsigned percent-encoded DLL not listed in AppxBlockMap.xml.
        fs::write(d.join("evil.%64ll"), b"rogue-dll").unwrap();
        let err = verify_unpacked_msix(&d, pub_dn, &pki.root_der).unwrap_err();
        assert!(err.contains("unsigned extra file"), "unexpected err: {err}");

        // Also verify codehash_dir catches the percent-encoded DLL (cannot match known-build.txt).
        let ch = crate::pe::codehash_dir(&d).unwrap();
        assert!(ch.contains("evil.%64ll"), "codehash_dir must include percent-encoded DLL: {ch}");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn f3_rejects_empty_or_mismatched_expected_publisher() {
        let d = tmp_dir("f3-pub");
        let pki = make_valid_pki("OTHER-PUBLISHER");
        build_signed_stage_dir(
            &d,
            "1.1792.39942.0",
            "AppleInc.AppleMusicWin",
            "CN=OTHER-PUBLISHER",
            &pki.leaf_der,
            &pki.leaf_key,
            &[&pki.ica_der],
            &[("AMPLibraryAgent.exe", b"stub")],
        );
        let err_empty = verify_unpacked_msix(&d, "", &pki.root_der).unwrap_err();
        assert!(err_empty.contains("must not be empty"), "unexpected err: {err_empty}");

        let err_wrong = verify_unpacked_msix(
            &d,
            "CN=5BD5593D-A41B-4F89-884E-B4F3E0FBAA75",
            &pki.root_der,
        )
        .unwrap_err();
        assert!(err_wrong.contains("publisher mismatch"), "unexpected err: {err_wrong}");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn f4_rejects_non_ca_issuer_missing_key_cert_sign_pathlen_and_wrong_eku() {
        let root_key = key_from_byte(10);
        let root_der = make_cert(
            &CertOpts {
                serial: 1,
                subject_cn: "Test Root CA",
                issuer_cn: "Test Root CA",
                not_before: "200101000000Z",
                not_after: "400101000000Z",
                basic_constraints: Some((true, None)),
                key_usages: Some(vec![KeyUsages::KeyCertSign]),
                eku_oids: None,
            },
            &root_key,
            &root_key,
        );
        let pub_dn = "CN=5BD5593D-A41B-4F89-884E-B4F3E0FBAA75";
        let leaf_cn = "5BD5593D-A41B-4F89-884E-B4F3E0FBAA75";

        // Case 1: End-entity CA:FALSE serverAuth cert acts as rogue issuer.
        let rogue_ee_key = key_from_byte(11);
        let rogue_ee_der = make_cert(
            &CertOpts {
                serial: 2,
                subject_cn: "fe3.example.com",
                issuer_cn: "Test Root CA",
                not_before: "200101000000Z",
                not_after: "300101000000Z",
                basic_constraints: Some((false, None)),
                key_usages: Some(vec![KeyUsages::DigitalSignature]),
                eku_oids: Some(&["1.3.6.1.5.5.7.3.1"]), // serverAuth
            },
            &rogue_ee_key,
            &root_key,
        );
        let forged_leaf_key = key_from_byte(12);
        let forged_leaf_der = make_cert(
            &CertOpts {
                serial: 3,
                subject_cn: leaf_cn,
                issuer_cn: "fe3.example.com",
                not_before: "240101000000Z",
                not_after: "280101000000Z",
                basic_constraints: Some((false, None)),
                key_usages: Some(vec![KeyUsages::DigitalSignature]),
                eku_oids: Some(&[OID_KP_CODE_SIGNING]),
            },
            &forged_leaf_key,
            &rogue_ee_key,
        );
        let d1 = tmp_dir("f4-cafalse");
        build_signed_stage_dir(
            &d1,
            "1.1792.39942.0",
            "AppleInc.AppleMusicWin",
            pub_dn,
            &forged_leaf_der,
            &forged_leaf_key,
            &[&rogue_ee_der],
            &[("AMPLibraryAgent.exe", b"stub")],
        );
        let err1 = verify_unpacked_msix(&d1, pub_dn, &root_der).unwrap_err();
        assert!(err1.contains("cA=false"), "expected cA=false error, got: {err1}");
        let _ = fs::remove_dir_all(&d1);

        // Case 2: CA:TRUE issuer missing keyCertSign.
        let noks_key = key_from_byte(13);
        let noks_der = make_cert(
            &CertOpts {
                serial: 4,
                subject_cn: "NoKeyCertSign CA",
                issuer_cn: "Test Root CA",
                not_before: "200101000000Z",
                not_after: "300101000000Z",
                basic_constraints: Some((true, None)),
                key_usages: Some(vec![KeyUsages::DigitalSignature]),
                eku_oids: None,
            },
            &noks_key,
            &root_key,
        );
        let leaf2_key = key_from_byte(14);
        let leaf2_der = make_cert(
            &CertOpts {
                serial: 5,
                subject_cn: leaf_cn,
                issuer_cn: "NoKeyCertSign CA",
                not_before: "240101000000Z",
                not_after: "280101000000Z",
                basic_constraints: Some((false, None)),
                key_usages: Some(vec![KeyUsages::DigitalSignature]),
                eku_oids: Some(&[OID_KP_CODE_SIGNING]),
            },
            &leaf2_key,
            &noks_key,
        );
        let d2 = tmp_dir("f4-noks");
        build_signed_stage_dir(
            &d2,
            "1.1792.39942.0",
            "AppleInc.AppleMusicWin",
            pub_dn,
            &leaf2_der,
            &leaf2_key,
            &[&noks_der],
            &[("AMPLibraryAgent.exe", b"stub")],
        );
        let err2 = verify_unpacked_msix(&d2, pub_dn, &root_der).unwrap_err();
        assert!(err2.contains("keyCertSign"), "expected keyCertSign error, got: {err2}");
        let _ = fs::remove_dir_all(&d2);

        // Case 3: pathLenConstraint=0 violated by a sub-CA.
        let top_ica_key = key_from_byte(15);
        let top_ica_der = make_cert(
            &CertOpts {
                serial: 6,
                subject_cn: "PathLen0 CA",
                issuer_cn: "Test Root CA",
                not_before: "200101000000Z",
                not_after: "300101000000Z",
                basic_constraints: Some((true, Some(0))),
                key_usages: Some(vec![KeyUsages::KeyCertSign]),
                eku_oids: None,
            },
            &top_ica_key,
            &root_key,
        );
        let sub_ica_key = key_from_byte(16);
        let sub_ica_der = make_cert(
            &CertOpts {
                serial: 7,
                subject_cn: "Sub CA",
                issuer_cn: "PathLen0 CA",
                not_before: "200101000000Z",
                not_after: "300101000000Z",
                basic_constraints: Some((true, Some(0))),
                key_usages: Some(vec![KeyUsages::KeyCertSign]),
                eku_oids: None,
            },
            &sub_ica_key,
            &top_ica_key,
        );
        let leaf3_key = key_from_byte(17);
        let leaf3_der = make_cert(
            &CertOpts {
                serial: 8,
                subject_cn: leaf_cn,
                issuer_cn: "Sub CA",
                not_before: "240101000000Z",
                not_after: "280101000000Z",
                basic_constraints: Some((false, None)),
                key_usages: Some(vec![KeyUsages::DigitalSignature]),
                eku_oids: Some(&[OID_KP_CODE_SIGNING]),
            },
            &leaf3_key,
            &sub_ica_key,
        );
        let d3 = tmp_dir("f4-pathlen");
        build_signed_stage_dir(
            &d3,
            "1.1792.39942.0",
            "AppleInc.AppleMusicWin",
            pub_dn,
            &leaf3_der,
            &leaf3_key,
            &[&sub_ica_der, &top_ica_der],
            &[("AMPLibraryAgent.exe", b"stub")],
        );
        let err3 = verify_unpacked_msix(&d3, pub_dn, &root_der).unwrap_err();
        assert!(err3.contains("pathLenConstraint"), "expected pathLenConstraint error, got: {err3}");
        let _ = fs::remove_dir_all(&d3);

        // Case 4: Leaf has serverAuth EKU instead of codeSigning.
        let pki = make_valid_pki(leaf_cn);
        let tls_leaf_key = key_from_byte(18);
        let tls_leaf_der = make_cert(
            &CertOpts {
                serial: 9,
                subject_cn: leaf_cn,
                issuer_cn: "Test Store PCA",
                not_before: "240101000000Z",
                not_after: "280101000000Z",
                basic_constraints: Some((false, None)),
                key_usages: Some(vec![KeyUsages::DigitalSignature]),
                eku_oids: Some(&["1.3.6.1.5.5.7.3.1"]),
            },
            &tls_leaf_key,
            &pki.ica_key,
        );
        let d4 = tmp_dir("f4-eku");
        build_signed_stage_dir(
            &d4,
            "1.1792.39942.0",
            "AppleInc.AppleMusicWin",
            pub_dn,
            &tls_leaf_der,
            &tls_leaf_key,
            &[&pki.ica_der],
            &[("AMPLibraryAgent.exe", b"stub")],
        );
        let err4 = verify_unpacked_msix(&d4, pub_dn, &pki.root_der).unwrap_err();
        assert!(err4.contains("codeSigning"), "expected codeSigning EKU error, got: {err4}");
        let _ = fs::remove_dir_all(&d4);
    }
}
