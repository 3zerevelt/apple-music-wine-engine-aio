// SPDX-License-Identifier: LGPL-2.1-or-later
//! Native pure-Rust VC++ 2022 x64 runtime DLL extraction from Microsoft's `VC_redist.x64.exe`
//! (WiX Burn container with nested MS-CAB archives) - zero `winetricks`, zero `cabextract`,
//! zero 32-bit installer execution, and immune to Wine Bug 57518.

use crate::config::{sha256_file, write_writable_atomic};
use std::collections::HashSet;
use std::fs;
use std::io::{Cursor, Read};
use std::path::Path;

/// x64 VC++ 2022 runtime DLLs required in `C:\windows\system32` + `native,builtin` DllOverrides.
pub const VCPP_X64_DLLS: &[&str] = &[
    "concrt140",
    "msvcp140",
    "msvcp140_1",
    "msvcp140_2",
    "msvcp140_atomic_wait",
    "msvcp140_codecvt_ids",
    "vcamp140",
    "vccorlib140",
    "vcomp140",
    "vcruntime140",
    "vcruntime140_1",
    "vcruntime140_threads",
];

enum ExtractErr {
    Cab(String),
    Io(String),
}

fn find_mscf_cabinets(data: &[u8]) -> Vec<&[u8]> {
    let magic = b"MSCF\x00\x00\x00\x00";
    let mut slices = Vec::new();
    let mut pos = 0usize;
    while pos + 36 <= data.len() {
        let Some(rel) = data[pos..].windows(magic.len()).position(|w| w == magic) else {
            break;
        };
        let off = pos + rel;
        if off + 36 > data.len() {
            break;
        }
        let cab_size = u32::from_le_bytes([
            data[off + 8],
            data[off + 9],
            data[off + 10],
            data[off + 11],
        ]) as usize;
        if cab_size >= 36 && off.checked_add(cab_size).is_some_and(|end| end <= data.len()) {
            slices.push(&data[off..off + cab_size]);
            pos = off + cab_size;
        } else {
            pos = off + magic.len();
        }
    }
    slices
}

fn extract_matching_dlls_from_cab(
    cab_bytes: &[u8],
    wanted: &HashSet<&str>,
    dest_dir: &Path,
    extracted: &mut HashSet<String>,
) -> Result<(), ExtractErr> {
    let mut cabinet = cab::Cabinet::new(Cursor::new(cab_bytes))
        .map_err(|e| ExtractErr::Cab(format!("failed to parse embedded CAB: {e}")))?;

    let names: Vec<String> = cabinet
        .folder_entries()
        .flat_map(|f| f.file_entries().map(|e| e.name().to_string()))
        .collect();

    for name in names {
        let lower = name.to_ascii_lowercase();
        if let Some(stem) = lower.strip_suffix(".dll_amd64") {
            if wanted.contains(stem) {
                let mut reader = cabinet
                    .read_file(&name)
                    .map_err(|e| ExtractErr::Cab(format!("failed to read {name} from CAB: {e}")))?;
                let mut dll_bytes = Vec::new();
                reader
                    .read_to_end(&mut dll_bytes)
                    .map_err(|e| ExtractErr::Cab(format!("failed to decompress {name}: {e}")))?;
                let out_path = dest_dir.join(format!("{stem}.dll"));
                write_writable_atomic(&out_path, &dll_bytes, 0o644)
                    .map_err(|e| ExtractErr::Io(format!("failed to write {}: {e}", out_path.display())))?;
                extracted.insert(stem.to_string());
            }
        }
    }
    Ok(())
}

/// Verify `VC_redist.x64.exe` (when `expected_sha256` is provided) and extract all x64 VC++ 2022
/// runtime DLLs directly into `system32_dir`.
pub fn extract_vcredist_x64(
    exe_path: &Path,
    expected_sha256: Option<&str>,
    system32_dir: &Path,
) -> Result<Vec<String>, String> {
    if let Some(want) = expected_sha256 {
        let got = sha256_file(exe_path)?;
        if got != want.to_ascii_lowercase() {
            return Err(format!(
                "VC_redist.x64.exe SHA-256 mismatch: got {got}, expected {want}"
            ));
        }
    }

    let exe_bytes =
        fs::read(exe_path).map_err(|e| format!("cannot read {}: {e}", exe_path.display()))?;
    fs::create_dir_all(system32_dir)
        .map_err(|e| format!("cannot create {}: {e}", system32_dir.display()))?;

    let wanted: HashSet<&str> = VCPP_X64_DLLS.iter().copied().collect();
    let mut extracted: HashSet<String> = HashSet::new();
    let mut last_cab_err: Option<String> = None;

    for outer_slice in find_mscf_cabinets(&exe_bytes) {
        let Ok(mut outer_cab) = cab::Cabinet::new(Cursor::new(outer_slice)) else {
            continue;
        };
        let outer_names: Vec<String> = outer_cab
            .folder_entries()
            .flat_map(|f| f.file_entries().map(|e| e.name().to_string()))
            .collect();

        for name in outer_names {
            let Ok(mut r) = outer_cab.read_file(&name) else {
                continue;
            };
            let mut buf = Vec::new();
            if r.read_to_end(&mut buf).is_err() {
                continue;
            }
            if buf.len() >= 36 && &buf[..8] == b"MSCF\x00\x00\x00\x00" {
                let cab_size =
                    u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]) as usize;
                let inner_slice = if cab_size >= 36 && cab_size <= buf.len() {
                    &buf[..cab_size]
                } else {
                    &buf[..]
                };
                match extract_matching_dlls_from_cab(inner_slice, &wanted, system32_dir, &mut extracted)
                {
                    Ok(()) => {}
                    Err(ExtractErr::Io(e)) => return Err(e),
                    Err(ExtractErr::Cab(e)) => last_cab_err = Some(e),
                }
            }
        }
    }

    let missing: Vec<&str> = VCPP_X64_DLLS
        .iter()
        .copied()
        .filter(|dll| !extracted.contains(*dll))
        .collect();
    if !missing.is_empty() {
        let detail = last_cab_err
            .map(|e| format!(" (last CAB error: {e})"))
            .unwrap_or_default();
        return Err(format!(
            "VC_redist.x64.exe missing expected x64 runtime DLL(s): {}{detail}",
            missing.join(", ")
        ));
    }

    let mut list: Vec<String> = extracted.into_iter().collect();
    list.sort();
    Ok(list)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    fn tmp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let d = std::env::temp_dir().join(format!(
            "aio-vcredist-test-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn nit3_trailing_mscf_magic_does_not_panic() {
        // Put MSCF\0\0\0\0 in the last 8..11 bytes of a >= 36-byte buffer.
        for pad in 0..=4 {
            let mut buf = vec![0xAAu8; 40];
            buf.extend_from_slice(b"MSCF\x00\x00\x00\x00");
            buf.extend(std::iter::repeat_n(0u8, pad));
            assert!(find_mscf_cabinets(&buf).is_empty());
        }
    }

    /// Build a minimal valid uncompressed MS-CAB containing one named file.
    fn make_uncompressed_cab(entry_name: &str, payload: &[u8]) -> Vec<u8> {
        let header_len: u32 = 36;
        let folder_len: u32 = 8;
        let file_entry_len: u32 = 16 + (entry_name.len() as u32) + 1;
        let coff_files = header_len + folder_len;
        let coff_cab_start = coff_files + file_entry_len;
        let cdata_len: u32 = 8 + (payload.len() as u32);
        let total_size = coff_cab_start + cdata_len;

        let mut out = Vec::with_capacity(total_size as usize);
        // CFHEADER (36 bytes)
        out.extend_from_slice(b"MSCF");
        out.extend_from_slice(&0u32.to_le_bytes()); // reserved1
        out.extend_from_slice(&total_size.to_le_bytes()); // cbCabinet
        out.extend_from_slice(&0u32.to_le_bytes()); // reserved2
        out.extend_from_slice(&coff_files.to_le_bytes()); // coffFiles
        out.extend_from_slice(&0u32.to_le_bytes()); // reserved3
        out.push(3); // versionMinor
        out.push(1); // versionMajor
        out.extend_from_slice(&1u16.to_le_bytes()); // cFolders
        out.extend_from_slice(&1u16.to_le_bytes()); // cFiles
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0u16.to_le_bytes()); // setID
        out.extend_from_slice(&0u16.to_le_bytes()); // iCabinet

        // CFFOLDER (8 bytes)
        out.extend_from_slice(&coff_cab_start.to_le_bytes()); // coffCabStart
        out.extend_from_slice(&1u16.to_le_bytes()); // cCFData
        out.extend_from_slice(&0u16.to_le_bytes()); // typeCompress = NONE

        // CFFILE (16 + name + NUL)
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes()); // cbFile
        out.extend_from_slice(&0u32.to_le_bytes()); // uoffFolderStart
        out.extend_from_slice(&0u16.to_le_bytes()); // iFolder
        out.extend_from_slice(&0u16.to_le_bytes()); // date
        out.extend_from_slice(&0u16.to_le_bytes()); // time
        out.extend_from_slice(&0u16.to_le_bytes()); // attribs
        out.extend_from_slice(entry_name.as_bytes());
        out.push(0);

        // CFDATA (8 + payload)
        out.extend_from_slice(&0u32.to_le_bytes()); // csum (0 = unchecked)
        out.extend_from_slice(&(payload.len() as u16).to_le_bytes()); // cbData
        out.extend_from_slice(&(payload.len() as u16).to_le_bytes()); // cbUncomp
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn nit6_propagates_io_write_error_instead_of_blaming_installer() {
        let d = tmp_dir("nit6-io-err");
        let inner = make_uncompressed_cab("msvcp140.dll_amd64", b"fake-dll");
        let outer = make_uncompressed_cab("inner.cab", &inner);
        let exe_path = d.join("VC_redist.x64.exe");
        fs::write(&exe_path, &outer).unwrap();

        // Make destination directory read-only so writing msvcp140.dll fails with EACCES.
        let ro_dest = d.join("ro_sys32");
        fs::create_dir_all(&ro_dest).unwrap();
        fs::set_permissions(&ro_dest, fs::Permissions::from_mode(0o555)).unwrap();

        let err = extract_vcredist_x64(&exe_path, None, &ro_dest).unwrap_err();
        let _ = fs::set_permissions(&ro_dest, fs::Permissions::from_mode(0o755));
        assert!(
            err.contains("failed to write") && !err.contains("missing expected"),
            "expected write I/O error instead of missing-DLL error, got: {err}"
        );
        let _ = fs::remove_dir_all(&d);
    }
}
