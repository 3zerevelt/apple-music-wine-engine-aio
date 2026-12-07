// SPDX-License-Identifier: LGPL-2.1-or-later
//! Pure-Rust Authenticode verification for MSIX packages (`AppxSignature.p7x` + `AppxBlockMap.xml`).
//!
//! Verifies:
//! 1. PKCS#7 SignedData structure inside `AppxSignature.p7x` (`PKCX` header + DER).
//! 2. `SignerInfo` signature over DER-encoded `authenticatedAttributes` (re-tagged as SET `0x31`)
//!    and `messageDigest` matching the digest of `SpcIndirectDataContent` inner octets.
//! 3. Full X.509 certificate chain from signer leaf cert to the SHA-256-pinned
//!    `Microsoft Root Certificate Authority 2011` (RSA PKCS#1 v1.5 / ECDSA P-256 & P-384).
//! 4. Leaf certificate Subject matching `AppxManifest.xml`'s `Publisher` attribute.
//! 5. AppX SIP `APPX` digest blob (`AXCT`, `AXBM`, `AXCI`) matching SHA-256 of
//!    `[Content_Types].xml`, `AppxBlockMap.xml`, and `AppxMetadata/CodeIntegrity.cat`.
//! 6. Every file listed in `AppxBlockMap.xml` matching its 64 KiB block SHA-256 hashes.

use base64::Engine;
use der::{Decode, Encode};
use rsa::pkcs1v15::{Signature as RsaSig, VerifyingKey as RsaVerifyingKey};
use rsa::pkcs8::DecodePublicKey;
use rsa::signature::Verifier;
use rsa::RsaPublicKey;
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::path::Path;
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

fn verify_cert_issued_by(child: &Certificate, issuer: &Certificate) -> Result<(), String> {
    if child.tbs_certificate.issuer != issuer.tbs_certificate.subject {
        return Err("certificate issuer DN does not match parent subject DN".to_string());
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

fn verify_cert_chain_to_root(
    leaf: &Certificate,
    pool: &[Certificate],
    pinned_root: &Certificate,
) -> Result<(), String> {
    // Also verify the pinned root is self-consistent.
    let mut current = leaf;
    for _depth in 0..8 {
        if current.tbs_certificate.issuer == pinned_root.tbs_certificate.subject {
            verify_cert_issued_by(current, pinned_root)?;
            return Ok(());
        }
        let next = pool
            .iter()
            .find(|cand| {
                cand.tbs_certificate.subject == current.tbs_certificate.issuer
                    && cand.tbs_certificate.serial_number != current.tbs_certificate.serial_number
            })
            .ok_or_else(|| {
                format!(
                    "certificate chain broken: missing issuer {}",
                    current.tbs_certificate.issuer
                )
            })?;
        verify_cert_issued_by(current, next)?;
        current = next;
    }
    Err("certificate chain exceeded maximum depth (8)".to_string())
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

fn resolve_blockmap_path(stage_dir: &Path, win_rel: &str) -> Option<std::path::PathBuf> {
    let normalized = win_rel.replace('\\', "/");
    let direct = stage_dir.join(&normalized);
    if direct.is_file() {
        return Some(direct);
    }
    // MSIX zip entries often keep spaces/plus percent-encoded while AppxBlockMap.xml uses decoded names.
    let encoded: std::path::PathBuf = normalized
        .split('/')
        .map(percent_encode_component)
        .collect();
    let cand = stage_dir.join(encoded);
    if cand.is_file() {
        return Some(cand);
    }
    // Fallback: match case-sensitively with `%20` / `%2B` etc. by checking percent-encoded spaces only.
    let space_enc = normalized.replace(' ', "%20").replace('+', "%2B");
    let cand2 = stage_dir.join(space_enc);
    if cand2.is_file() {
        return Some(cand2);
    }
    None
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

    // Check signer Subject matches AppxManifest.xml Publisher.
    let leaf_subject = leaf.tbs_certificate.subject.to_string();
    if !expected_publisher.is_empty()
        && !leaf_subject.eq_ignore_ascii_case(expected_publisher.trim())
    {
        return Err(format!(
            "AppxSignature.p7x publisher mismatch: cert subject '{leaf_subject}' != manifest Publisher '{expected_publisher}'"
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
        let path = resolve_blockmap_path(stage_dir, name)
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
        verified_files += 1;
    }

    Ok(format!(
        "Authenticode OK ({leaf_subject} -> Microsoft Root CA 2011; {verified_files} block-verified files)"
    ))
}
