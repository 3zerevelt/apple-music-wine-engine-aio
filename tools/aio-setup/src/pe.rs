// SPDX-License-Identifier: LGPL-2.1-or-later
//! Pure-Rust PE32+ utilities matching upstream `codehash.py`, `addimport.py`, and `NdrStubCall3` patch.

use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;

fn read_u16_le(b: &[u8], off: usize) -> Result<u16, String> {
    let s = b
        .get(off..off + 2)
        .ok_or_else(|| format!("PE out-of-bounds u16 at 0x{off:x}"))?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(b: &[u8], off: usize) -> Result<u32, String> {
    let s = b
        .get(off..off + 4)
        .ok_or_else(|| format!("PE out-of-bounds u32 at 0x{off:x}"))?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn write_u16_le(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn write_u32_le(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn write_u64_le(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn align_up(x: usize, a: usize) -> usize {
    if a == 0 {
        return x;
    }
    (x + a - 1) / a * a
}

#[derive(Clone, Debug)]
struct PeSection {
    header_offset: usize,
    name: [u8; 8],
    virtual_size: u32,
    virtual_address: u32,
    size_of_raw_data: u32,
    pointer_to_raw_data: u32,
}

struct ParsedPe {
    pe_offset: usize,
    coff_offset: usize,
    opt_offset: usize,
    is_pe32_plus: bool,
    file_alignment: u32,
    section_alignment: u32,
    size_of_headers: u32,
    data_dir_offset: usize,
    num_rva_and_sizes: u32,
    sections: Vec<PeSection>,
}

fn parse_pe(data: &[u8]) -> Result<ParsedPe, String> {
    if data.len() < 0x40 || &data[0..2] != b"MZ" {
        return Err("missing MZ DOS signature".to_string());
    }
    let pe_offset = read_u32_le(data, 0x3c)? as usize;
    if data.get(pe_offset..pe_offset + 4) != Some(b"PE\0\0") {
        return Err("missing PE\\0\\0 signature".to_string());
    }
    let coff_offset = pe_offset + 4;
    let num_sections = read_u16_le(data, coff_offset + 2)? as usize;
    let opt_size = read_u16_le(data, coff_offset + 16)? as usize;
    let opt_offset = coff_offset + 20;
    if opt_offset + opt_size > data.len() {
        return Err("optional header truncated".to_string());
    }

    let magic = read_u16_le(data, opt_offset)?;
    let (is_pe32_plus, data_dir_rel, num_rva_rel) = match magic {
        0x10b => (false, 96usize, 92usize),
        0x20b => (true, 112usize, 108usize),
        other => return Err(format!("unsupported PE optional header magic 0x{other:x}")),
    };

    let section_alignment = read_u32_le(data, opt_offset + 32)?;
    let file_alignment = read_u32_le(data, opt_offset + 36)?;
    let size_of_headers = read_u32_le(data, opt_offset + 60)?;
    let num_rva_and_sizes = read_u32_le(data, opt_offset + num_rva_rel)?;
    let data_dir_offset = opt_offset + data_dir_rel;

    let sec_table_off = opt_offset + opt_size;
    let mut sections = Vec::with_capacity(num_sections);
    for i in 0..num_sections {
        let off = sec_table_off + i * 40;
        if off + 40 > data.len() {
            return Err("section header table truncated".to_string());
        }
        let mut name = [0u8; 8];
        name.copy_from_slice(&data[off..off + 8]);
        sections.push(PeSection {
            header_offset: off,
            name,
            virtual_size: read_u32_le(data, off + 8)?,
            virtual_address: read_u32_le(data, off + 12)?,
            size_of_raw_data: read_u32_le(data, off + 16)?,
            pointer_to_raw_data: read_u32_le(data, off + 20)?,
        });
    }

    Ok(ParsedPe {
        pe_offset,
        coff_offset,
        opt_offset,
        is_pe32_plus,
        file_alignment,
        section_alignment,
        size_of_headers,
        data_dir_offset,
        num_rva_and_sizes,
        sections,
    })
}

fn adjust_file_alignment(ptr: u32, file_alignment: u32) -> usize {
    if file_alignment > 0x200 && ptr % 0x200 != 0 {
        ((ptr / 0x200) * 0x200) as usize
    } else {
        ptr as usize
    }
}

/// Match `upstream/wine-engine/tools/codehash.py`'s `pe_hash` exactly.
pub fn pe_section_hash(data: &[u8]) -> Result<String, String> {
    let pe = parse_pe(data)?;
    let mut h = Sha256::new();
    for s in &pe.sections {
        let mut name_end = 8;
        while name_end > 0 && s.name[name_end - 1] == 0 {
            name_end -= 1;
        }
        h.update(&s.name[..name_end]);
        h.update([0u8]);

        let raw_ptr = s.pointer_to_raw_data as usize;
        let raw_size = s.size_of_raw_data as usize;
        let adj_ptr = adjust_file_alignment(s.pointer_to_raw_data, pe.file_alignment);
        let end = adj_ptr
            .saturating_add(raw_size)
            .min(raw_ptr.saturating_add(raw_size))
            .min(data.len());
        if adj_ptr < end {
            h.update(&data[adj_ptr..end]);
        }
    }
    Ok(hex::encode(h.finalize()))
}

/// Generate the exact `known-build.txt` listing for an unpacked MSIX stage directory.
pub fn codehash_dir(stage_dir: &Path) -> Result<String, String> {
    let mut entries: Vec<(String, std::path::PathBuf)> = Vec::new();
    collect_codehash_files(stage_dir, stage_dir, &mut entries)?;
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut out = String::new();
    for (rel, path) in entries {
        let low = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let data =
            fs::read(&path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        let digest = if low.ends_with(".winmd") {
            hex::encode(Sha256::digest(&data))
        } else {
            match pe_section_hash(&data) {
                Ok(d) => d,
                Err(_) => format!("not-a-pe-{}", hex::encode(Sha256::digest(&data))),
            }
        };
        out.push_str(&digest);
        out.push(' ');
        out.push_str(&rel);
        out.push('\n');
    }
    Ok(out)
}

fn collect_codehash_files(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, std::path::PathBuf)>,
) -> Result<(), String> {
    for entry in fs::read_dir(dir).map_err(|e| format!("cannot read {}: {e}", dir.display()))? {
        let entry = entry.map_err(|e| format!("dir entry error: {e}"))?;
        let path = entry.path();
        let ft = entry
            .file_type()
            .map_err(|e| format!("file_type error on {}: {e}", path.display()))?;
        if ft.is_dir() {
            collect_codehash_files(root, &path, out)?;
        } else if ft.is_file() {
            let fname = entry.file_name();
            let low = fname.to_string_lossy().to_ascii_lowercase();
            if low == "applemusic.exe"
                || !(low.ends_with(".dll") || low.ends_with(".exe") || low.ends_with(".winmd"))
            {
                continue;
            }
            let rel = path
                .strip_prefix(root)
                .map_err(|e| format!("strip_prefix error: {e}"))?
                .to_string_lossy()
                .replace('\\', "/");
            out.push((rel, path));
        }
    }
    Ok(())
}

fn rva_to_file_offset(pe: &ParsedPe, rva: u32) -> Option<usize> {
    for s in &pe.sections {
        let span = s.virtual_size.max(s.size_of_raw_data);
        if rva >= s.virtual_address && rva < s.virtual_address.saturating_add(span) {
            let delta = (rva - s.virtual_address) as usize;
            return Some(s.pointer_to_raw_data as usize + delta);
        }
    }
    None
}

/// Match `upstream/wine-engine/tools/addimport.py` byte-for-byte:
/// prepend `<dll>!<func>` to a PE32+ image's import directory in a new `.ampkg` section.
pub fn add_import(src: &Path, dst: &Path, dll: &str, func: &str) -> Result<usize, String> {
    let mut buf = fs::read(src).map_err(|e| format!("cannot read {}: {e}", src.display()))?;
    let pe = parse_pe(&buf)?;
    let _ = pe.pe_offset;
    if !pe.is_pe32_plus {
        return Err(format!("{} is not a PE32+ (64-bit) image", src.display()));
    }
    if pe.sections.is_empty() {
        return Err("PE has no sections".to_string());
    }
    if pe.num_rva_and_sizes <= 11 {
        return Err("PE has too few data directories".to_string());
    }

    let fa = pe.file_alignment as usize;
    let sa = pe.section_alignment as usize;

    // IMAGE_DIRECTORY_ENTRY_IMPORT = index 1
    let imp_off = pe.data_dir_offset + 1 * 8;
    let imp_rva = read_u32_le(&buf, imp_off)?;
    let imp_size = read_u32_le(&buf, imp_off + 4)? as usize;

    let old_off = rva_to_file_offset(&pe, imp_rva)
        .ok_or_else(|| format!("cannot map import directory RVA 0x{imp_rva:x}"))?;
    let old_end = (old_off + imp_size).min(buf.len());
    let old = &buf[old_off..old_end];

    let mut descs: Vec<[u8; 20]> = Vec::new();
    let mut i = 0usize;
    while i + 20 <= old.len() {
        let chunk = &old[i..i + 20];
        if chunk.iter().all(|&b| b == 0) {
            break;
        }
        let mut d = [0u8; 20];
        d.copy_from_slice(chunk);
        descs.push(d);
        i += 20;
    }

    let last = pe.sections.last().unwrap();
    let new_rva = align_up(
        last.virtual_address as usize + last.virtual_size.max(last.size_of_raw_data) as usize,
        sa,
    );
    let new_raw = align_up(
        last.pointer_to_raw_data as usize + last.size_of_raw_data as usize,
        fa,
    );

    // layout: [descs (n+2)*20][ILT 16][IAT 16][hint/name][dllname]
    let n = descs.len() + 1;
    let off_ilt = align_up((n + 1) * 20, 8);
    let off_iat = off_ilt + 16;
    let off_hn = off_iat + 16;

    let mut hn = Vec::with_capacity(2 + func.len() + 2);
    hn.extend_from_slice(&0u16.to_le_bytes());
    hn.extend_from_slice(func.as_bytes());
    hn.push(0);
    if hn.len() % 2 == 1 {
        hn.push(0);
    }
    let off_name = off_hn + hn.len();
    let blob_len = off_name + dll.len() + 1;

    let mut sec_data = vec![0u8; align_up(blob_len, fa)];
    let mut newdesc = [0u8; 20];
    write_u32_le(&mut newdesc, 0, (new_rva + off_ilt) as u32);
    write_u32_le(&mut newdesc, 12, (new_rva + off_name) as u32);
    write_u32_le(&mut newdesc, 16, (new_rva + off_iat) as u32);

    sec_data[0..20].copy_from_slice(&newdesc);
    for (idx, d) in descs.iter().enumerate() {
        let pos = (idx + 1) * 20;
        sec_data[pos..pos + 20].copy_from_slice(d);
    }
    write_u64_le(&mut sec_data, off_ilt, (new_rva + off_hn) as u64);
    write_u64_le(&mut sec_data, off_iat, (new_rva + off_hn) as u64);
    sec_data[off_hn..off_hn + hn.len()].copy_from_slice(&hn);
    sec_data[off_name..off_name + dll.len()].copy_from_slice(dll.as_bytes());

    let sh_off = last.header_offset + 40;
    let first_raw = pe.sections[0].pointer_to_raw_data as usize;
    if sh_off + 40 > pe.size_of_headers as usize || sh_off + 40 > first_raw {
        return Err("no room for another PE section header".to_string());
    }

    let mut hdr = [0u8; 40];
    hdr[0..8].copy_from_slice(b".ampkg\0\0");
    write_u32_le(&mut hdr, 8, blob_len as u32);
    write_u32_le(&mut hdr, 12, new_rva as u32);
    write_u32_le(&mut hdr, 16, sec_data.len() as u32);
    write_u32_le(&mut hdr, 20, new_raw as u32);
    write_u32_le(&mut hdr, 36, 0xC000_0040); // initialized data | read | write
    buf[sh_off..sh_off + 40].copy_from_slice(&hdr);

    // Update COFF NumberOfSections
    let old_nsec = read_u16_le(&buf, pe.coff_offset + 2)?;
    write_u16_le(&mut buf, pe.coff_offset + 2, old_nsec + 1);
    // Update SizeOfImage (+56 in optional header)
    write_u32_le(
        &mut buf,
        pe.opt_offset + 56,
        align_up(new_rva + blob_len, sa) as u32,
    );
    // Update CheckSum (+64 in optional header) = 0
    write_u32_le(&mut buf, pe.opt_offset + 64, 0);
    // Update IMPORT directory
    write_u32_le(&mut buf, imp_off, new_rva as u32);
    write_u32_le(&mut buf, imp_off + 4, ((n + 1) * 20) as u32);
    // Clear BOUND_IMPORT (index 11)
    let bound_off = pe.data_dir_offset + 11 * 8;
    write_u32_le(&mut buf, bound_off, 0);
    write_u32_le(&mut buf, bound_off + 4, 0);
    // Clear SECURITY (index 4) and strip trailing signature if it sits at EOF
    let sec_off = pe.data_dir_offset + 4 * 8;
    let sig_off = read_u32_le(&buf, sec_off)? as usize;
    let sig_len = read_u32_le(&buf, sec_off + 4)? as usize;
    write_u32_le(&mut buf, sec_off, 0);
    write_u32_le(&mut buf, sec_off + 4, 0);

    if sig_len > 0 && sig_off + sig_len == buf.len() && sig_off >= new_raw {
        buf.truncate(sig_off);
    }
    if buf.len() > new_raw {
        buf.truncate(new_raw);
    } else if buf.len() < new_raw {
        buf.resize(new_raw, 0);
    }
    buf.extend_from_slice(&sec_data);

    fs::write(dst, &buf).map_err(|e| format!("cannot write {}: {e}", dst.display()))?;
    Ok(descs.len())
}

/// Patch `NdrStubCall3\0` -> `NdrStubCall2\0` on `AMPLibraryAgent.Proxies.dll` (must appear once).
pub fn patch_ndr_stub_call(src: &Path, dst: &Path) -> Result<(), String> {
    let mut data = fs::read(src).map_err(|e| format!("cannot read {}: {e}", src.display()))?;
    let needle = b"NdrStubCall3\0";
    let repl = b"NdrStubCall2\0";

    let mut hits = Vec::new();
    for i in 0..=data.len().saturating_sub(needle.len()) {
        if &data[i..i + needle.len()] == needle {
            hits.push(i);
        }
    }
    if hits.len() != 1 {
        return Err(format!(
            "expected exactly 1 occurrence of NdrStubCall3\\0 in {}, found {}",
            src.display(),
            hits.len()
        ));
    }
    let pos = hits[0];
    data[pos..pos + repl.len()].copy_from_slice(repl);
    fs::write(dst, &data).map_err(|e| format!("cannot write {}: {e}", dst.display()))
}
