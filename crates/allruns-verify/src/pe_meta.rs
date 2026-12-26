// Copyright (C) 2026 HrshD1eux <hrshd1eux@proton.me>
// SPDX-License-Identifier: GPL-3.0-only

use allruns_core::{PeMachine, PeMetadata};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// Parses the PE COFF `IMAGE_FILE_HEADER.Machine` field directly from disk.
pub fn parse_pe_machine(path: &Path) -> Option<PeMachine> {
    let mut f = File::open(path).ok()?;
    let mut dos = [0u8; 64];
    f.read_exact(&mut dos).ok()?;
    if &dos[0..2] != b"MZ" {
        return None;
    }
    let e_lfanew = u32::from_le_bytes([dos[60], dos[61], dos[62], dos[63]]) as u64;
    if !(64..=1024 * 1024).contains(&e_lfanew) {
        return None;
    }
    f.seek(SeekFrom::Start(e_lfanew)).ok()?;
    let mut pe_hdr = [0u8; 6];
    f.read_exact(&mut pe_hdr).ok()?;
    if &pe_hdr[0..4] != b"PE\0\0" {
        return None;
    }
    let machine = u16::from_le_bytes([pe_hdr[4], pe_hdr[5]]);
    Some(match machine {
        0x014c => PeMachine::X86,
        0x8664 => PeMachine::X64,
        0xAA64 => PeMachine::Arm64,
        other => PeMachine::Other(other),
    })
}

/// Extracts PE version resource strings (`CompanyName`, `FileDescription`, `FileVersion`,
/// `ProductName`, `OriginalFilename`) and COFF `Machine` architecture.
pub fn extract_pe_metadata(path: &Path) -> PeMetadata {
    if !path.is_file() {
        return PeMetadata::default();
    }

    let pe_arch = parse_pe_machine(path);

    #[cfg(windows)]
    {
        let mut meta = extract_windows(path);
        meta.pe_arch = pe_arch;
        meta
    }

    #[cfg(not(windows))]
    {
        PeMetadata {
            pe_arch,
            ..Default::default()
        }
    }
}

#[cfg(windows)]
fn extract_windows(path: &Path) -> PeMetadata {
    use std::ffi::c_void;
    use windows::Win32::Storage::FileSystem::{
        GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
    };
    use windows::core::PCWSTR;

    let wide_path: Vec<u16> = path
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    unsafe {
        let mut handle: u32 = 0;
        let size = GetFileVersionInfoSizeW(PCWSTR(wide_path.as_ptr()), Some(&mut handle));
        if size == 0 {
            return PeMetadata::default();
        }
        let mut buf = vec![0u8; size as usize];
        if GetFileVersionInfoW(
            PCWSTR(wide_path.as_ptr()),
            Some(0),
            size,
            buf.as_mut_ptr().cast(),
        )
        .is_err()
        {
            return PeMetadata::default();
        }

        #[repr(C)]
        #[derive(Clone, Copy)]
        struct LangAndCodePage {
            language: u16,
            code_page: u16,
        }

        let mut trans_ptr: *mut c_void = std::ptr::null_mut();
        let mut trans_len: u32 = 0;
        let trans_query: Vec<u16> = "\\VarFileInfo\\Translation\0".encode_utf16().collect();

        let mut pairs: Vec<(u16, u16)> = Vec::new();
        if VerQueryValueW(
            buf.as_ptr().cast(),
            PCWSTR(trans_query.as_ptr()),
            &mut trans_ptr,
            &mut trans_len,
        )
        .as_bool()
            && !trans_ptr.is_null()
            && trans_len as usize >= std::mem::size_of::<LangAndCodePage>()
        {
            let count = (trans_len as usize) / std::mem::size_of::<LangAndCodePage>();
            let slice = std::slice::from_raw_parts(trans_ptr.cast::<LangAndCodePage>(), count);
            for item in slice {
                pairs.push((item.language, item.code_page));
            }
        }
        pairs.push((0x0409, 0x04B0));
        pairs.push((0x0409, 0x04E4));
        pairs.push((0x0000, 0x04B0));

        let query_field = |field: &str| -> Option<String> {
            for &(lang, cp) in &pairs {
                let sub = format!("\\StringFileInfo\\{lang:04x}{cp:04x}\\{field}\0");
                let wide_sub: Vec<u16> = sub.encode_utf16().collect();
                let mut val_ptr: *mut c_void = std::ptr::null_mut();
                let mut val_len: u32 = 0;
                if VerQueryValueW(
                    buf.as_ptr().cast(),
                    PCWSTR(wide_sub.as_ptr()),
                    &mut val_ptr,
                    &mut val_len,
                )
                .as_bool()
                    && !val_ptr.is_null()
                    && val_len > 0
                {
                    let slice = std::slice::from_raw_parts(val_ptr.cast::<u16>(), val_len as usize);
                    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
                    let s = String::from_utf16_lossy(&slice[..end]).trim().to_string();
                    if !s.is_empty() {
                        return Some(s);
                    }
                }
            }
            None
        };

        PeMetadata {
            company_name: query_field("CompanyName"),
            file_description: query_field("FileDescription"),
            file_version: query_field("FileVersion"),
            product_name: query_field("ProductName"),
            original_filename: query_field("OriginalFilename"),
            pe_arch: None,
        }
    }
}

/// Computes the PE Import Hash (`imphash`, compatible with Mandiant/pefile) by parsing
/// `IMAGE_DIRECTORY_ENTRY_IMPORT`, normalizing `<dll_stem>.<func_or_ordN>`, and MD5-hashing.
pub fn compute_pe_imphash(path: &Path) -> Option<String> {
    const MAX_PE_BYTES: u64 = 64 * 1024 * 1024;
    let meta = std::fs::metadata(path).ok()?;
    if meta.len() < 128 || meta.len() > MAX_PE_BYTES {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    compute_pe_imphash_from_bytes(&bytes)
}

pub fn compute_pe_imphash_from_bytes(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 64 || &bytes[0..2] != b"MZ" {
        return None;
    }
    let e_lfanew = u32::from_le_bytes(bytes[60..64].try_into().ok()?) as usize;
    if e_lfanew + 24 > bytes.len() || &bytes[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return None;
    }

    let coff = &bytes[e_lfanew + 4..e_lfanew + 24];
    let num_sections = u16::from_le_bytes([coff[2], coff[3]]) as usize;
    let size_opt = u16::from_le_bytes([coff[16], coff[17]]) as usize;
    let opt_start = e_lfanew + 24;
    let opt_end = opt_start.checked_add(size_opt)?;
    if opt_end > bytes.len() || size_opt < 2 {
        return None;
    }

    let magic = u16::from_le_bytes([bytes[opt_start], bytes[opt_start + 1]]);
    let (is_pe32_plus, dd_offset, nrva_offset) = match magic {
        0x010b => (false, 96usize, 92usize),
        0x020b => (true, 112usize, 108usize),
        _ => return None,
    };
    if opt_start + dd_offset + 16 > opt_end {
        return None;
    }
    let num_rva = u32::from_le_bytes(
        bytes[opt_start + nrva_offset..opt_start + nrva_offset + 4]
            .try_into()
            .ok()?,
    );
    if num_rva < 2 {
        return None;
    }
    // DataDirectory[1] = IMAGE_DIRECTORY_ENTRY_IMPORT (8 bytes after DataDirectory[0])
    let imp_dir = &bytes[opt_start + dd_offset + 8..opt_start + dd_offset + 16];
    let imp_rva = u32::from_le_bytes(imp_dir[0..4].try_into().ok()?);
    if imp_rva == 0 {
        return None;
    }

    #[derive(Clone, Copy)]
    struct SectionRange {
        va: u32,
        vsize: u32,
        raw_ptr: u32,
        raw_size: u32,
    }
    let mut sections = Vec::with_capacity(num_sections.min(96));
    let sec_base = opt_end;
    for i in 0..num_sections.min(96) {
        let off = sec_base + i * 40;
        if off + 40 > bytes.len() {
            break;
        }
        let s = &bytes[off..off + 40];
        let vsize = u32::from_le_bytes(s[8..12].try_into().ok()?);
        let va = u32::from_le_bytes(s[12..16].try_into().ok()?);
        let raw_size = u32::from_le_bytes(s[16..20].try_into().ok()?);
        let raw_ptr = u32::from_le_bytes(s[20..24].try_into().ok()?);
        sections.push(SectionRange {
            va,
            vsize,
            raw_ptr,
            raw_size,
        });
    }

    let rva_to_off = |rva: u32| -> Option<usize> {
        for sec in &sections {
            let span = sec.vsize.max(sec.raw_size);
            if rva >= sec.va && rva < sec.va.saturating_add(span) {
                let delta = rva - sec.va;
                return sec.raw_ptr.checked_add(delta).map(|v| v as usize);
            }
        }
        if (rva as usize) < bytes.len() {
            Some(rva as usize)
        } else {
            None
        }
    };

    let read_cstr = |off: usize| -> Option<String> {
        if off >= bytes.len() {
            return None;
        }
        let end = bytes[off..bytes.len().min(off + 260)]
            .iter()
            .position(|&b| b == 0)?;
        Some(String::from_utf8_lossy(&bytes[off..off + end]).to_string())
    };

    let mut desc_off = rva_to_off(imp_rva)?;
    let mut tokens: Vec<String> = Vec::new();
    let mut desc_count = 0usize;

    while desc_off + 20 <= bytes.len() && desc_count < 1024 {
        desc_count += 1;
        let d = &bytes[desc_off..desc_off + 20];
        let orig_first_thunk = u32::from_le_bytes(d[0..4].try_into().ok()?);
        let name_rva = u32::from_le_bytes(d[12..16].try_into().ok()?);
        let first_thunk = u32::from_le_bytes(d[16..20].try_into().ok()?);
        desc_off += 20;

        if name_rva == 0 && first_thunk == 0 && orig_first_thunk == 0 {
            break;
        }
        let Some(dll_off) = rva_to_off(name_rva) else {
            continue;
        };
        let Some(dll_name) = read_cstr(dll_off) else {
            continue;
        };
        let lower_dll = dll_name.to_ascii_lowercase();
        let dll_stem = lower_dll
            .strip_suffix(".dll")
            .or_else(|| lower_dll.strip_suffix(".ocx"))
            .or_else(|| lower_dll.strip_suffix(".sys"))
            .unwrap_or(&lower_dll);

        let thunk_rva = if orig_first_thunk != 0 {
            orig_first_thunk
        } else {
            first_thunk
        };
        let Some(mut t_off) = rva_to_off(thunk_rva) else {
            continue;
        };
        let step = if is_pe32_plus { 8 } else { 4 };
        let mut func_guard = 0usize;
        while t_off + step <= bytes.len() && func_guard < 8192 {
            func_guard += 1;
            let raw = if is_pe32_plus {
                u64::from_le_bytes(bytes[t_off..t_off + 8].try_into().ok()?)
            } else {
                u64::from(u32::from_le_bytes(bytes[t_off..t_off + 4].try_into().ok()?))
            };
            t_off += step;
            if raw == 0 {
                break;
            }
            let is_ord = if is_pe32_plus {
                (raw & 0x8000_0000_0000_0000) != 0
            } else {
                (raw & 0x8000_0000) != 0
            };
            if is_ord {
                let ord = (raw & 0xFFFF) as u16;
                tokens.push(format!("{dll_stem}.ord{ord}"));
            } else {
                let hint_rva = (raw & 0x7FFF_FFFF) as u32;
                if let Some(hint_off) = rva_to_off(hint_rva)
                    && hint_off + 2 < bytes.len()
                    && let Some(func) = read_cstr(hint_off + 2)
                {
                    tokens.push(format!("{dll_stem}.{}", func.to_ascii_lowercase()));
                }
            }
        }
    }

    if tokens.is_empty() {
        return None;
    }
    Some(md5_hex(tokens.join(",").as_bytes()))
}

/// Compact pure-Rust RFC 1321 MD5 digest returning lowercase hex (for cross-platform ImpHash).
pub fn md5_hex(data: &[u8]) -> String {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let (mut a0, mut b0, mut c0, mut d0) = (
        0x6745_2301u32,
        0xefcd_ab89u32,
        0x98ba_dcfeu32,
        0x1032_5476u32,
    );
    for chunk in msg.chunks_exact(64) {
        let mut m = [0u32; 16];
        for (i, w) in chunk.chunks_exact(4).enumerate() {
            m[i] = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(S[i]));
            a = temp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    hex::encode(out)
}
