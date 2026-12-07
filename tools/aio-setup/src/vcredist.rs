// SPDX-License-Identifier: LGPL-2.1-or-later
//! Native pure-Rust VC++ 2022 x64 runtime DLL extraction from Microsoft's `VC_redist.x64.exe`
//! (WiX Burn container with nested MS-CAB archives) - zero `winetricks`, zero `cabextract`,
//! zero 32-bit installer execution, and immune to Wine Bug 57518.

use crate::config::sha256_file;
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

fn find_mscf_cabinets(data: &[u8]) -> Vec<&[u8]> {
    let magic = b"MSCF\x00\x00\x00\x00";
    let mut slices = Vec::new();
    let mut pos = 0usize;
    while pos + 36 <= data.len() {
        let Some(rel) = data[pos..].windows(magic.len()).position(|w| w == magic) else {
            break;
        };
        let off = pos + rel;
        let cab_size = u32::from_le_bytes([
            data[off + 8],
            data[off + 9],
            data[off + 10],
            data[off + 11],
        ]) as usize;
        if cab_size >= 36 && off + cab_size <= data.len() {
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
) -> Result<(), String> {
    let mut cabinet = cab::Cabinet::new(Cursor::new(cab_bytes))
        .map_err(|e| format!("failed to parse embedded CAB: {e}"))?;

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
                    .map_err(|e| format!("failed to read {name} from CAB: {e}"))?;
                let mut dll_bytes = Vec::new();
                reader
                    .read_to_end(&mut dll_bytes)
                    .map_err(|e| format!("failed to decompress {name}: {e}"))?;
                let out_path = dest_dir.join(format!("{stem}.dll"));
                fs::write(&out_path, &dll_bytes)
                    .map_err(|e| format!("failed to write {}: {e}", out_path.display()))?;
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
                let _ =
                    extract_matching_dlls_from_cab(inner_slice, &wanted, system32_dir, &mut extracted);
            }
        }
    }

    let missing: Vec<&str> = VCPP_X64_DLLS
        .iter()
        .copied()
        .filter(|dll| !extracted.contains(*dll))
        .collect();
    if !missing.is_empty() {
        return Err(format!(
            "VC_redist.x64.exe missing expected x64 runtime DLL(s): {}",
            missing.join(", ")
        ));
    }

    let mut list: Vec<String> = extracted.into_iter().collect();
    list.sort();
    Ok(list)
}
