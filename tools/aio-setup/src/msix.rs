// SPDX-License-Identifier: LGPL-2.1-or-later
//! MSIX / Msixbundle inspection, safe unpacking, Authenticode + hash/codehash verification,
//! percent-decoded app install (`installapp`), and COM `.reg` generation (`genagentreg`).

use crate::authenticode::verify_unpacked_msix;
use crate::config::{check_cancelled, sha256_file, AppleMusicDep};
use crate::pe::codehash_dir;
use crate::progress::{ProgressThrottle, Reporter};
use roxmltree::Document;
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use zip::ZipArchive;

#[derive(Debug, Clone)]
pub struct StagedMsix {
    pub version: String,
    pub sha256: String,
    pub publisher: String,
    pub stage_dir: PathBuf,
    pub accept_reason: String,
    pub authenticode_note: String,
}

fn validate_safe_rel_path(name: &str) -> Result<PathBuf, String> {
    let normalized = name.replace('\\', "/");
    let p = Path::new(&normalized);
    if p.is_absolute() {
        return Err(format!("unsafe absolute ZIP entry path: {name}"));
    }
    let mut clean = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::Normal(c) => {
                let s = c.to_string_lossy();
                if s.is_empty() || s.contains('\0') {
                    return Err(format!("invalid ZIP path component in {name}"));
                }
                clean.push(c);
            }
            Component::CurDir => {}
            _ => return Err(format!("unsafe traversal in ZIP entry path: {name}")),
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(format!("empty ZIP entry path: {name}"));
    }
    Ok(clean)
}

struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = fs::remove_file(p);
        }
    }
}

struct TempDirGuard {
    path: Option<PathBuf>,
}

impl TempDirGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = fs::remove_dir_all(p);
        }
    }
}

#[derive(Debug, Clone)]
struct ManifestIdentity {
    name: String,
    version: String,
    arch: String,
    publisher: String,
}

/// Validate an MSIX package version string as a strict 4-part numeric quad (`A.B.C.D`)
/// before ever interpolating it into cache paths.
pub(crate) fn validate_msix_version(version: &str) -> Result<(), String> {
    let parts: Vec<&str> = version.split('.').collect();
    let ok = parts.len() == 4
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u32>().is_ok());
    if !ok {
        return Err(format!("invalid MSIX package version: '{version}'"));
    }
    Ok(())
}

fn parse_manifest_identity(xml: &str) -> Result<ManifestIdentity, String> {
    let doc = Document::parse(xml).map_err(|e| format!("invalid AppxManifest.xml: {e}"))?;
    let ident = doc
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "Identity")
        .ok_or_else(|| "AppxManifest.xml missing <Identity> element".to_string())?;
    let name = ident
        .attribute("Name")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "AppxManifest.xml <Identity> missing Name".to_string())?
        .to_string();
    let version = ident
        .attribute("Version")
        .ok_or_else(|| "AppxManifest.xml <Identity> missing Version".to_string())?
        .to_string();
    let arch = ident
        .attribute("ProcessorArchitecture")
        .unwrap_or("")
        .to_string();
    let publisher = ident
        .attribute("Publisher")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "AppxManifest.xml <Identity> missing Publisher".to_string())?
        .to_string();
    validate_msix_version(&version)?;
    Ok(ManifestIdentity {
        name,
        version,
        arch,
        publisher,
    })
}

fn find_x64_inner_msix(bundle_manifest_xml: &str) -> Result<(String, String), String> {
    let doc = Document::parse(bundle_manifest_xml)
        .map_err(|e| format!("invalid AppxBundleManifest.xml: {e}"))?;
    for pkg in doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "Package")
    {
        if pkg.attribute("Architecture") == Some("x64")
            && pkg.attribute("Type") == Some("application")
        {
            let file_name = pkg
                .attribute("FileName")
                .ok_or_else(|| "x64 Package missing FileName".to_string())?
                .to_string();
            let version = pkg
                .attribute("Version")
                .ok_or_else(|| "x64 Package missing Version".to_string())?
                .to_string();
            validate_msix_version(&version)?;
            return Ok((file_name, version));
        }
    }
    Err("bundle contains no x64 application package".to_string())
}

fn extract_zip_all(zip_path: &Path, out_dir: &Path, stage_id: &str, reporter: Reporter) -> Result<(), String> {
    let file =
        fs::File::open(zip_path).map_err(|e| format!("cannot open {}: {e}", zip_path.display()))?;
    let mut archive =
        ZipArchive::new(file).map_err(|e| format!("invalid ZIP {}: {e}", zip_path.display()))?;
    let total_len = archive.len();
    let total = total_len as u64;
    let mut throttle = ProgressThrottle::new(150);

    fs::create_dir_all(out_dir)
        .map_err(|e| format!("cannot create {}: {e}", out_dir.display()))?;

    for idx in 0..total_len {
        check_cancelled()?;
        let mut entry = archive
            .by_index(idx)
            .map_err(|e| format!("ZIP entry {idx} error: {e}"))?;
        let raw_name = entry.name().to_string();
        if raw_name.ends_with('/') || raw_name.ends_with('\\') {
            continue;
        }
        let rel = validate_safe_rel_path(&raw_name)?;
        let dst = out_dir.join(rel);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
        }
        let mut out =
            fs::File::create(&dst).map_err(|e| format!("cannot create {}: {e}", dst.display()))?;
        io::copy(&mut entry, &mut out)
            .map_err(|e| format!("failed to extract {raw_name}: {e}"))?;
        drop(entry);

        if throttle.should_emit(idx + 1 == total_len) {
            reporter.progress(stage_id, (idx + 1) as u64, Some(total));
        }
    }
    Ok(())
}

fn verify_stage_integrity(
    check_dir: &Path,
    expected_version: &str,
    cfg: &AppleMusicDep,
    ms_root_ca_der: &[u8],
    reporter: Reporter,
) -> Result<(ManifestIdentity, String), String> {
    let manifest_xml = fs::read_to_string(check_dir.join("AppxManifest.xml"))
        .map_err(|e| format!("missing AppxManifest.xml: {e}"))?;
    let ident = parse_manifest_identity(&manifest_xml)?;
    if ident.name != cfg.identity_name {
        return Err(format!(
            "unexpected MSIX package Identity Name '{}', expected '{}'",
            ident.name, cfg.identity_name
        ));
    }
    if !ident.publisher.eq_ignore_ascii_case(&cfg.publisher) {
        return Err(format!(
            "unexpected MSIX package Publisher '{}', expected '{}'",
            ident.publisher, cfg.publisher
        ));
    }
    if ident.arch != "x64" {
        return Err(format!("expected x64 MSIX package, got '{}'", ident.arch));
    }
    if ident.version != expected_version {
        return Err(format!(
            "manifest version mismatch: {} != {expected_version}",
            ident.version
        ));
    }
    if !check_dir.join("AMPLibraryAgent.exe").is_file() {
        return Err("MSIX package does not contain AMPLibraryAgent.exe".to_string());
    }

    // Always verify Authenticode signature + AppxBlockMap hashes against Microsoft Root CA 2011
    // and the pinned Apple Music publisher DN.
    reporter.info("verifying MSIX Authenticode signature & AppxBlockMap");
    let authenticode_note = verify_unpacked_msix(check_dir, &cfg.publisher, ms_root_ca_der)?;
    reporter.info(&authenticode_note);
    Ok((ident, authenticode_note))
}

/// Inspect, extract, Authenticode-verify, and hash/codehash-verify an `.msix` or `.msixbundle`
/// into `$cache_dir/msix/<version>`.
pub fn stage_and_verify_msix(
    input_path: &Path,
    cfg: &AppleMusicDep,
    known_build_path: Option<&Path>,
    ms_root_ca_der: &[u8],
    cache_dir: &Path,
    allow_untested: bool,
    stage_id: &str,
    reporter: Reporter,
) -> Result<StagedMsix, String> {
    check_cancelled()?;
    if !input_path.is_file() {
        return Err(format!("{}: no such file", input_path.display()));
    }
    let file = fs::File::open(input_path)
        .map_err(|e| format!("cannot open {}: {e}", input_path.display()))?;
    let mut archive = ZipArchive::new(file)
        .map_err(|e| format!("{} is not a valid .msix/.msixbundle ZIP: {e}", input_path.display()))?;

    let mut _temp_inner_guard: Option<TempFileGuard> = None;
    let bundle_xml: Option<String> = match archive.by_name("AppxMetadata/AppxBundleManifest.xml") {
        Ok(mut bman) => {
            let mut xml = String::new();
            bman.read_to_string(&mut xml)
                .map_err(|e| format!("failed to read AppxBundleManifest.xml: {e}"))?;
            Some(xml)
        }
        Err(_) => None,
    };

    let (msix_path, expected_version) = if let Some(xml) = bundle_xml {
        let (inner_name, ver) = find_x64_inner_msix(&xml)?;
        reporter.info(&format!("extracting {inner_name} from bundle"));

        let msix_cache = cache_dir.join("msix");
        fs::create_dir_all(&msix_cache)
            .map_err(|e| format!("cannot create {}: {e}", msix_cache.display()))?;
        let tmp = msix_cache.join(format!(".inner-{}.msix", std::process::id()));
        // Arm cleanup guard before creating the temp file so copy failures never leak it.
        _temp_inner_guard = Some(TempFileGuard::new(tmp.clone()));
        let mut inner_entry = archive
            .by_name(&inner_name)
            .map_err(|e| format!("cannot extract {inner_name} from bundle: {e}"))?;
        let mut out =
            fs::File::create(&tmp).map_err(|e| format!("cannot create {}: {e}", tmp.display()))?;
        io::copy(&mut inner_entry, &mut out)
            .map_err(|e| format!("failed writing {inner_name}: {e}"))?;
        (tmp, ver)
    } else if let Ok(mut man) = archive.by_name("AppxManifest.xml") {
        let mut xml = String::new();
        man.read_to_string(&mut xml)
            .map_err(|e| format!("failed to read AppxManifest.xml: {e}"))?;
        let ident = parse_manifest_identity(&xml)?;
        (input_path.to_path_buf(), ident.version)
    } else {
        return Err(format!(
            "{} is neither an .msix nor an .msixbundle",
            input_path.display()
        ));
    };
    drop(archive);

    validate_msix_version(&expected_version)?;
    check_cancelled()?;

    let pkg_sha256 = sha256_file(&msix_path)?;
    reporter.info(&format!(
        "x64 MSIX version {expected_version}, SHA-256 {pkg_sha256}"
    ));

    let msix_cache = cache_dir.join("msix");
    let stage_dir = msix_cache.join(&expected_version);
    let stage_complete = msix_cache.join(format!("{expected_version}.complete"));
    let stage_tmp = msix_cache.join(format!("{expected_version}.tmp"));

    let mut already_unpacked = fs::read_to_string(&stage_complete)
        .map(|s| s.trim().eq_ignore_ascii_case(&pkg_sha256))
        .unwrap_or(false)
        && stage_dir.join("AppxManifest.xml").is_file();

    let mut stage_tmp_guard: Option<TempDirGuard> = None;
    let (check_dir, ident, authenticode_note) = if already_unpacked {
        reporter.info(&format!("reusing staged unpack in {}", stage_dir.display()));
        match verify_stage_integrity(&stage_dir, &expected_version, cfg, ms_root_ca_der, reporter) {
            Ok((ident, note)) => (stage_dir.clone(), ident, note),
            Err(e) => {
                reporter.warn(&format!(
                    "cached staged unpack failed verification ({e}); removing damaged cache and re-extracting"
                ));
                let _ = fs::remove_file(&stage_complete);
                let _ = fs::remove_dir_all(&stage_dir);
                already_unpacked = false;
                if stage_tmp.exists() {
                    let _ = fs::remove_dir_all(&stage_tmp);
                }
                reporter.info(&format!("unpacking MSIX into {}", stage_tmp.display()));
                stage_tmp_guard = Some(TempDirGuard::new(stage_tmp.clone()));
                extract_zip_all(&msix_path, &stage_tmp, stage_id, reporter)?;
                let (ident, note) = verify_stage_integrity(
                    &stage_tmp,
                    &expected_version,
                    cfg,
                    ms_root_ca_der,
                    reporter,
                )?;
                (stage_tmp.clone(), ident, note)
            }
        }
    } else {
        if stage_tmp.exists() {
            let _ = fs::remove_dir_all(&stage_tmp);
        }
        let _ = fs::remove_file(&stage_complete);
        reporter.info(&format!("unpacking MSIX into {}", stage_tmp.display()));
        stage_tmp_guard = Some(TempDirGuard::new(stage_tmp.clone()));
        extract_zip_all(&msix_path, &stage_tmp, stage_id, reporter)?;
        let (ident, note) = verify_stage_integrity(
            &stage_tmp,
            &expected_version,
            cfg,
            ms_root_ca_der,
            reporter,
        )?;
        (stage_tmp.clone(), ident, note)
    };

    let ver = ident.version;
    let publisher = ident.publisher;

    // Verify package compatibility: pinned SHA-256 -> known-build.txt codehash -> allow_untested.
    let accept_reason = if pkg_sha256.eq_ignore_ascii_case(&cfg.sha256) && ver == cfg.version {
        "pinned tested package (exact SHA-256 match)".to_string()
    } else {
        let mut matched_known = false;
        if let Some(kb) = known_build_path {
            if kb.is_file() {
                let expected_list = fs::read_to_string(kb)
                    .map_err(|e| format!("cannot read {}: {e}", kb.display()))?;
                let actual_list = codehash_dir(&check_dir)?;
                if actual_list == expected_list {
                    matched_known = true;
                }
            }
        }
        if matched_known {
            format!("verified build with identical engine code (known-build.txt), version {ver}")
        } else if allow_untested {
            reporter.warn(&format!(
                "continuing with untested Apple Music build {ver} (--allow-untested)"
            ));
            format!("untested build {ver} (--allow-untested)")
        } else {
            return Err(format!(
                "untested Apple Music package (version {ver}, SHA-256 {pkg_sha256}; tested is {} / {}) and engine code differs from known-build.txt",
                cfg.version, cfg.sha256
            ));
        }
    };

    if !already_unpacked {
        if stage_dir.exists() {
            fs::remove_dir_all(&stage_dir)
                .map_err(|e| format!("cannot replace {}: {e}", stage_dir.display()))?;
        }
        fs::rename(&stage_tmp, &stage_dir)
            .map_err(|e| format!("cannot commit {}: {e}", stage_dir.display()))?;
        if let Some(ref mut g) = stage_tmp_guard {
            g.disarm();
        }
        fs::write(&stage_complete, format!("{pkg_sha256}\n"))
            .map_err(|e| format!("cannot write {}: {e}", stage_complete.display()))?;
    }

    Ok(StagedMsix {
        version: ver,
        sha256: pkg_sha256,
        publisher,
        stage_dir,
        accept_reason,
        authenticode_note,
    })
}

pub(crate) fn percent_decode(s: &str) -> Result<String, String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let h1 = (bytes[i + 1] as char).to_digit(16);
            let h2 = (bytes[i + 2] as char).to_digit(16);
            if let (Some(a), Some(b)) = (h1, h2) {
                out.push(((a << 4) | b) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).map_err(|e| format!("invalid UTF-8 in decoded filename '{s}': {e}"))
}

/// Exact Rust equivalent of `upstream/wine-engine/tools/installapp.py`:
/// copies `stage_dir` into `out_dir` with every path component percent-decoded,
/// skipping `[Content_Types].xml`, validating decoded components and collisions.
pub fn install_app(stage_dir: &Path, out_dir: &Path) -> Result<usize, String> {
    if !stage_dir.is_dir() {
        return Err(format!("{}: not a directory", stage_dir.display()));
    }
    if out_dir.exists() || out_dir.symlink_metadata().is_ok() {
        return Err(format!("{}: already exists", out_dir.display()));
    }

    let mut plan: BTreeMap<PathBuf, (PathBuf, bool)> = BTreeMap::new();
    walk_install_plan(stage_dir, stage_dir, &mut plan)?;

    fs::create_dir_all(out_dir)
        .map_err(|e| format!("cannot create {}: {e}", out_dir.display()))?;

    let copy_res = (|| -> Result<usize, String> {
        let mut files = 0usize;
        for (dst_rel, (src, is_dir)) in &plan {
            let target = out_dir.join(dst_rel);
            if *is_dir {
                fs::create_dir_all(&target)
                    .map_err(|e| format!("cannot create {}: {e}", target.display()))?;
            } else {
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent)
                        .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
                }
                fs::copy(src, &target).map_err(|e| {
                    format!("failed to copy {} -> {}: {e}", src.display(), target.display())
                })?;
                files += 1;
            }
        }
        Ok(files)
    })();

    if copy_res.is_err() {
        let _ = fs::remove_dir_all(out_dir);
    }
    copy_res
}

fn walk_install_plan(
    root: &Path,
    dir: &Path,
    plan: &mut BTreeMap<PathBuf, (PathBuf, bool)>,
) -> Result<(), String> {
    for entry in fs::read_dir(dir).map_err(|e| format!("cannot read {}: {e}", dir.display()))? {
        let entry = entry.map_err(|e| format!("dir entry error: {e}"))?;
        let src = entry.path();
        let meta = fs::symlink_metadata(&src)
            .map_err(|e| format!("stat failed on {}: {e}", src.display()))?;
        let is_dir = meta.is_dir() && !meta.file_type().is_symlink();
        let rel = src
            .strip_prefix(root)
            .map_err(|e| format!("strip_prefix error: {e}"))?;
        let rel_str = rel.to_string_lossy();
        if rel_str == "[Content_Types].xml" {
            continue;
        }
        let mut decoded = PathBuf::new();
        for comp in rel.components() {
            let s = comp.as_os_str().to_string_lossy();
            let part = percent_decode(&s)?;
            if part.is_empty()
                || part == "."
                || part == ".."
                || part.contains('/')
                || part.contains('\\')
                || part.contains('\0')
            {
                return Err(format!("{rel_str}: unusable decoded filename"));
            }
            decoded.push(part);
        }
        if let Some((prev, _)) = plan.get(&decoded) {
            return Err(format!(
                "{rel_str}: decodes to same path as {}",
                prev.display()
            ));
        }
        plan.insert(decoded, (src.clone(), is_dir));
        if is_dir {
            walk_install_plan(root, &src, plan)?;
        }
    }
    Ok(())
}

fn reg_str(s: &str) -> String {
    let escaped = s.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

/// Exact Rust equivalent of `upstream/wine-engine/tools/genagentreg.py`.
pub fn generate_agent_reg(
    manifest_path: &Path,
    out_reg_path: &Path,
    win_appdir: &str,
) -> Result<(usize, usize), String> {
    let xml = fs::read_to_string(manifest_path)
        .map_err(|e| format!("cannot read {}: {e}", manifest_path.display()))?;
    let doc = Document::parse(&xml)
        .map_err(|e| format!("invalid XML in {}: {e}", manifest_path.display()))?;

    let mut lines: Vec<String> = vec![
        "Windows Registry Editor Version 5.00".to_string(),
        String::new(),
    ];

    let mut push_key = |path: String, values: Vec<(Option<&str>, String)>| {
        lines.push(format!("[HKEY_CLASSES_ROOT\\{path}]"));
        for (name, val) in values {
            match name {
                None => lines.push(format!("@={}", reg_str(&val))),
                Some(n) => lines.push(format!("{}={}", reg_str(n), reg_str(&val))),
            }
        }
        lines.push(String::new());
    };

    let mut servers = 0usize;
    let mut proxies = 0usize;

    for exe in doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "ExeServer")
    {
        let executable = exe
            .attribute("Executable")
            .ok_or_else(|| "ExeServer missing Executable attribute".to_string())?;
        let full_path = format!("{win_appdir}\\{executable}");
        for cls in exe
            .children()
            .filter(|c| c.is_element() && c.tag_name().name() == "Class")
        {
            let id = cls
                .attribute("Id")
                .ok_or_else(|| "Class missing Id attribute".to_string())?;
            let clsid = format!("{{{}}}", id.to_ascii_uppercase());
            let disp = cls.attribute("DisplayName").unwrap_or("").to_string();
            push_key(format!("CLSID\\{clsid}"), vec![(None, disp)]);
            push_key(
                format!("CLSID\\{clsid}\\LocalServer32"),
                vec![(None, format!("\"{full_path}\" -Embedding"))],
            );
            servers += 1;
        }
    }

    for ps in doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "ProxyStub")
    {
        let id = ps
            .attribute("ClassId")
            .ok_or_else(|| "ProxyStub missing ClassId attribute".to_string())?;
        let clsid = format!("{{{}}}", id.to_ascii_uppercase());
        let dll = ps
            .children()
            .find(|c| c.is_element() && c.tag_name().name() == "Path")
            .and_then(|c| c.text())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("genagentreg: ProxyStub {clsid} has no Path"))?;

        let name = if dll.to_ascii_lowercase().ends_with(".proxies.dll") {
            &dll[..dll.len() - ".proxies.dll".len()]
        } else {
            dll
        };
        push_key(
            format!("CLSID\\{clsid}"),
            vec![(None, format!("{name} PSFactory"))],
        );
        push_key(
            format!("CLSID\\{clsid}\\InprocServer32"),
            vec![
                (None, format!("{win_appdir}\\{dll}")),
                (Some("ThreadingModel"), "Both".to_string()),
            ],
        );

        for itf in ps
            .children()
            .filter(|c| c.is_element() && c.tag_name().name() == "Interface")
        {
            let iid_raw = itf
                .attribute("InterfaceId")
                .ok_or_else(|| "Interface missing InterfaceId attribute".to_string())?;
            let iid = format!("{{{}}}", iid_raw.to_ascii_uppercase());
            let iname = itf.attribute("Name").unwrap_or("").to_string();
            push_key(format!("Interface\\{iid}"), vec![(None, iname)]);
            push_key(
                format!("Interface\\{iid}\\ProxyStubClsid32"),
                vec![(None, clsid.clone())],
            );
            proxies += 1;
        }
    }

    if servers == 0 || proxies == 0 {
        return Err(format!(
            "genagentreg: {} declares no COM server or no proxy/stub interfaces",
            manifest_path.display()
        ));
    }

    if let Some(parent) = out_reg_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    fs::write(out_reg_path, lines.join("\n"))
        .map_err(|e| format!("cannot write {}: {e}", out_reg_path.display()))?;
    Ok((servers, proxies))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authenticode::test_helpers::{build_signed_stage_dir, make_valid_pki, zip_dir};
    use crate::config::Fe3Pin;
    use std::io::Write;
    use zip::write::SimpleFileOptions;
    use zip::ZipWriter;

    fn tmp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let d = std::env::temp_dir().join(format!(
            "aio-msix-test-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn test_cfg(version: &str, sha256: &str) -> AppleMusicDep {
        AppleMusicDep {
            store_product_id: "9PFHDD62MXS1".to_string(),
            identity_name: "AppleInc.AppleMusicWin".to_string(),
            publisher: "CN=5BD5593D-A41B-4F89-884E-B4F3E0FBAA75".to_string(),
            wu_category_id: "cf497837-70f4-4c2a-9b9d-3d5767379bb1".to_string(),
            version: version.to_string(),
            sha256: sha256.to_string(),
            fe3: Fe3Pin {
                update_id: "test".to_string(),
                revision: 1,
                bundle_size: 0,
                bundle_sha1_b64: String::new(),
                bundle_sha256: None,
                root_ca_url: String::new(),
                root_ca_sha256: String::new(),
            },
        }
    }

    fn write_bundle(path: &Path, version_attr: &str, inner_name: &str, inner_bytes: &[u8]) {
        let f = fs::File::create(path).unwrap();
        let mut zw = ZipWriter::new(f);
        let opts = SimpleFileOptions::default();
        let bman = format!(
            r#"<?xml version="1.0" encoding="utf-8"?>
<Bundle xmlns="http://schemas.microsoft.com/appx/2013/bundle">
  <Packages>
    <Package Type="application" Version="{version_attr}" Architecture="x64" FileName="{inner_name}" />
  </Packages>
</Bundle>"#
        );
        zw.start_file("AppxMetadata/AppxBundleManifest.xml", opts)
            .unwrap();
        zw.write_all(bman.as_bytes()).unwrap();
        zw.start_file(inner_name, opts).unwrap();
        zw.write_all(inner_bytes).unwrap();
        zw.finish().unwrap();
    }

    #[test]
    fn f2_rejects_traversal_and_absolute_bundle_version_without_touching_victim() {
        let d = tmp_dir("f2-traversal");
        let cache = d.join("cache");
        let victim_tmp = d.join("victim.tmp");
        fs::create_dir_all(&victim_tmp).unwrap();
        fs::write(victim_tmp.join("sentinel.txt"), b"must-survive").unwrap();
        let victim_complete = d.join("victim.complete");
        fs::write(&victim_complete, b"keep-me").unwrap();

        let pki = make_valid_pki("5BD5593D-A41B-4F89-884E-B4F3E0FBAA75");
        let cfg = test_cfg("1.1792.39942.0", &"0".repeat(64));

        for bad_ver in [
            "../../victim".to_string(),
            d.join("victim").display().to_string(),
            "1.2.3".to_string(),
            "1.2.3.4/evil".to_string(),
        ] {
            let bundle = d.join("bad.msixbundle");
            write_bundle(&bundle, &bad_ver, "inner.msix", b"not-a-zip");
            let err = stage_and_verify_msix(
                &bundle,
                &cfg,
                None,
                &pki.root_der,
                &cache,
                true,
                "verify_msix",
                Reporter::new(false),
            )
            .unwrap_err();
            assert!(err.contains("invalid MSIX package version"), "bad_ver={bad_ver}, err={err}");
        }

        assert!(victim_tmp.join("sentinel.txt").is_file());
        assert!(victim_complete.is_file());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn f3_and_f1_stage_verify_rejects_wrong_identity_and_extra_zip_entry_and_cleans_stage_tmp() {
        let d = tmp_dir("f3-f1-stage");
        let cache = d.join("cache");
        let pub_dn = "CN=5BD5593D-A41B-4F89-884E-B4F3E0FBAA75";
        let pki = make_valid_pki("5BD5593D-A41B-4F89-884E-B4F3E0FBAA75");

        // Wrong Identity Name signed under trusted root -> rejected even with allow_untested=true.
        let wrong_src = d.join("wrong-name-src");
        build_signed_stage_dir(
            &wrong_src,
            "1.1792.39942.0",
            "Evil.OtherApp",
            pub_dn,
            &pki.leaf_der,
            &pki.leaf_key,
            &[&pki.ica_der],
            &[("AMPLibraryAgent.exe", b"stub")],
        );
        let wrong_zip = d.join("wrong.msix");
        zip_dir(&wrong_src, &wrong_zip, &[]);
        let cfg = test_cfg("1.1792.39942.0", &"0".repeat(64));
        let err = stage_and_verify_msix(
            &wrong_zip,
            &cfg,
            None,
            &pki.root_der,
            &cache,
            true,
            "verify_msix",
            Reporter::new(false),
        )
        .unwrap_err();
        assert!(err.contains("Identity Name"), "unexpected err: {err}");
        assert!(!cache.join("msix/1.1792.39942.0.tmp").exists(), "stage_tmp leaked on error");

        // Valid signed package + extra percent-encoded DLL appended to ZIP -> rejected by F1 check.
        let good_src = d.join("good-src");
        build_signed_stage_dir(
            &good_src,
            "1.1792.39942.0",
            "AppleInc.AppleMusicWin",
            pub_dn,
            &pki.leaf_der,
            &pki.leaf_key,
            &[&pki.ica_der],
            &[("AMPLibraryAgent.exe", b"stub")],
        );
        let poisoned_zip = d.join("poisoned.msix");
        zip_dir(&good_src, &poisoned_zip, &[("injected.%64ll", b"evil")]);
        let err_extra = stage_and_verify_msix(
            &poisoned_zip,
            &cfg,
            None,
            &pki.root_der,
            &cache,
            true,
            "verify_msix",
            Reporter::new(false),
        )
        .unwrap_err();
        assert!(err_extra.contains("unsigned extra file"), "unexpected err: {err_extra}");
        assert!(!cache.join("msix/1.1792.39942.0.tmp").exists(), "stage_tmp leaked on F1 error");

        // Clean valid package with UPPERCASE pinned SHA-256 passes (Refuted 1 case-insensitivity).
        let clean_zip = d.join("clean.msix");
        zip_dir(&good_src, &clean_zip, &[]);
        let upper_sha = sha256_file(&clean_zip).unwrap().to_ascii_uppercase();
        let cfg_upper = test_cfg("1.1792.39942.0", &upper_sha);
        let staged = stage_and_verify_msix(
            &clean_zip,
            &cfg_upper,
            None,
            &pki.root_der,
            &cache,
            false,
            "verify_msix",
            Reporter::new(false),
        )
        .expect("valid package with uppercase pin sha256 must pass");
        assert!(staged.accept_reason.contains("exact SHA-256 match"));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn cut4_cleans_temp_inner_msix_when_bundle_extract_fails() {
        let d = tmp_dir("cut4-inner-leak");
        let cache = d.join("cache");
        let bundle = d.join("corrupt.msixbundle");
        // Write a bundle whose inner entry has valid manifest pointing to a missing inner file.
        let f = fs::File::create(&bundle).unwrap();
        let mut zw = ZipWriter::new(f);
        let opts = SimpleFileOptions::default();
        let bman = r#"<?xml version="1.0" encoding="utf-8"?>
<Bundle xmlns="http://schemas.microsoft.com/appx/2013/bundle">
  <Packages>
    <Package Type="application" Version="1.1792.39942.0" Architecture="x64" FileName="missing.msix" />
  </Packages>
</Bundle>"#;
        zw.start_file("AppxMetadata/AppxBundleManifest.xml", opts)
            .unwrap();
        zw.write_all(bman.as_bytes()).unwrap();
        zw.finish().unwrap();

        let pki = make_valid_pki("5BD5593D-A41B-4F89-884E-B4F3E0FBAA75");
        let cfg = test_cfg("1.1792.39942.0", &"0".repeat(64));
        let _ = stage_and_verify_msix(
            &bundle,
            &cfg,
            None,
            &pki.root_der,
            &cache,
            true,
            "verify_msix",
            Reporter::new(false),
        )
        .unwrap_err();

        let msix_cache = cache.join("msix");
        if msix_cache.is_dir() {
            let leaked: Vec<_> = fs::read_dir(&msix_cache)
                .unwrap()
                .flatten()
                .filter(|e| e.file_name().to_string_lossy().starts_with(".inner-"))
                .collect();
            assert!(leaked.is_empty(), "leaked temp inner files: {leaked:?}");
        }
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn f9_damaged_cached_stage_is_dropped_and_reextracted_once() {
        let d = tmp_dir("f9-damaged-cache");
        let cache = d.join("cache");
        let pub_dn = "CN=5BD5593D-A41B-4F89-884E-B4F3E0FBAA75";
        let pki = make_valid_pki("5BD5593D-A41B-4F89-884E-B4F3E0FBAA75");

        let good_src = d.join("good-src");
        build_signed_stage_dir(
            &good_src,
            "1.1792.39942.0",
            "AppleInc.AppleMusicWin",
            pub_dn,
            &pki.leaf_der,
            &pki.leaf_key,
            &[&pki.ica_der],
            &[("AMPLibraryAgent.exe", b"intact-agent-bytes")],
        );
        let zip_path = d.join("clean.msix");
        zip_dir(&good_src, &zip_path, &[]);
        let pkg_sha = sha256_file(&zip_path).unwrap();
        let cfg = test_cfg("1.1792.39942.0", &pkg_sha);

        // First call populates the cache.
        let staged1 = stage_and_verify_msix(
            &zip_path,
            &cfg,
            None,
            &pki.root_der,
            &cache,
            false,
            "verify_msix",
            Reporter::new(false),
        )
        .expect("initial stage must succeed");
        assert!(staged1.stage_dir.join("AMPLibraryAgent.exe").is_file());

        // Damage a cached file while leaving .complete and AppxManifest.xml intact.
        fs::write(staged1.stage_dir.join("AMPLibraryAgent.exe"), b"corrupted").unwrap();

        // Retry must detect the damaged stage, drop it, re-extract from the MSIX, and succeed.
        let staged2 = stage_and_verify_msix(
            &zip_path,
            &cfg,
            None,
            &pki.root_der,
            &cache,
            false,
            "verify_msix",
            Reporter::new(false),
        )
        .expect("damaged cached stage must self-heal via re-extraction");
        assert_eq!(
            fs::read(staged2.stage_dir.join("AMPLibraryAgent.exe")).unwrap(),
            b"intact-agent-bytes"
        );
        let _ = fs::remove_dir_all(&d);
    }
}
