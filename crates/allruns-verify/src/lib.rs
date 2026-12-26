// Copyright (C) 2026 HrshD1eux <hrshd1eux@proton.me>
// SPDX-License-Identifier: GPL-3.0-only

pub mod heuristics;
pub mod pe_meta;
pub mod trust;
pub mod vt;

use allruns_core::{AsepEntry, EntryStatus, PeMetadata, SignatureInfo};
use chrono::{DateTime, Utc};
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};

pub use heuristics::evaluate_risk_flags;
pub use pe_meta::{
    compute_pe_imphash, compute_pe_imphash_from_bytes, extract_pe_metadata, md5_hex,
    parse_pe_machine,
};
pub use trust::{
    OfflineCatalogIndex, verify_file_signature, verify_file_signature_with_catalog,
    verify_file_signature_with_options,
};
pub use vt::{VirusTotalClient, VtError};

/// Options controlling what verification work is executed per target binary.
#[derive(Debug, Clone)]
pub struct VerifyOptions {
    pub verify_signatures: bool,
    pub compute_sha256: bool,
    pub compute_extended_hashes: bool,
    pub extract_pe_metadata: bool,
    pub online_revocation: bool,
    pub offline_windows_dir: Option<PathBuf>,
}

impl Default for VerifyOptions {
    fn default() -> Self {
        Self {
            verify_signatures: true,
            compute_sha256: true,
            compute_extended_hashes: false,
            extract_pe_metadata: true,
            online_revocation: false,
            offline_windows_dir: None,
        }
    }
}

/// Cached per-unique-binary verification result.
#[derive(Debug, Clone)]
pub struct VerifiedBinaryData {
    pub exists: bool,
    pub file_size: Option<u64>,
    pub file_modified: Option<DateTime<Utc>>,
    pub sha256: Option<String>,
    pub md5: Option<String>,
    pub sha1: Option<String>,
    pub imphash: Option<String>,
    pub signature: SignatureInfo,
    pub pe_metadata: PeMetadata,
}

/// Verifies all unique image paths in `entries` in parallel using `rayon` and populates each entry
/// (including live process correlation when verifying the live OS).
pub fn verify_entries_parallel(entries: &mut [AsepEntry], opts: &VerifyOptions) {
    let offline_cat = opts
        .offline_windows_dir
        .as_deref()
        .map(OfflineCatalogIndex::build);

    let running_map = if opts.offline_windows_dir.is_none() {
        collect_running_image_pids()
    } else {
        HashMap::new()
    };

    let unique_paths: Vec<String> = {
        let mut map: HashMap<String, String> = HashMap::new();
        for e in entries.iter() {
            if let Some(p) = &e.image_path
                && !p.is_empty()
            {
                map.entry(p.to_ascii_lowercase())
                    .or_insert_with(|| p.clone());
            }
        }
        map.into_values().collect()
    };

    let verified_map: HashMap<String, VerifiedBinaryData> = unique_paths
        .into_par_iter()
        .map(|path_str| {
            let data =
                verify_single_path_with_catalog(Path::new(&path_str), opts, offline_cat.as_ref());
            (path_str.to_ascii_lowercase(), data)
        })
        .collect();

    for entry in entries.iter_mut() {
        if let Some(p) = &entry.image_path {
            let lower = p.to_ascii_lowercase();
            if let Some(data) = verified_map.get(&lower) {
                apply_verified_data(entry, data);
            }
            if let Some(pids) = running_map.get(&lower) {
                entry.running_pids = pids.clone();
            }
        }
        entry.risk_flags = evaluate_risk_flags(entry);
    }
}

/// Applies `VerifiedBinaryData` onto an `AsepEntry`.
pub fn apply_verified_data(entry: &mut AsepEntry, data: &VerifiedBinaryData) {
    entry.file_size = data.file_size;
    entry.file_modified = data.file_modified;
    entry.sha256 = data.sha256.clone();
    if data.md5.is_some() {
        entry.md5 = data.md5.clone();
    }
    if data.sha1.is_some() {
        entry.sha1 = data.sha1.clone();
    }
    if data.imphash.is_some() {
        entry.imphash = data.imphash.clone();
    }
    entry.signature = data.signature.clone();
    entry.pe_metadata = data.pe_metadata.clone();
    if entry.enabled && !data.exists && entry.status != EntryStatus::Orphaned {
        entry.status = EntryStatus::MissingFile;
    }
    entry.risk_flags = evaluate_risk_flags(entry);
}

/// Verifies a single binary path (metadata + hashes + Authenticode/Catalog + PE resources).
pub fn verify_single_path(path: &Path, opts: &VerifyOptions) -> VerifiedBinaryData {
    verify_single_path_with_catalog(path, opts, None)
}

pub fn verify_single_path_with_catalog(
    path: &Path,
    opts: &VerifyOptions,
    offline_cat: Option<&OfflineCatalogIndex>,
) -> VerifiedBinaryData {
    let Ok(meta) = std::fs::metadata(path) else {
        return VerifiedBinaryData {
            exists: false,
            file_size: None,
            file_modified: None,
            sha256: None,
            md5: None,
            sha1: None,
            imphash: None,
            signature: SignatureInfo::default(),
            pe_metadata: PeMetadata::default(),
        };
    };

    if !meta.is_file() {
        return VerifiedBinaryData {
            exists: false,
            file_size: None,
            file_modified: None,
            sha256: None,
            md5: None,
            sha1: None,
            imphash: None,
            signature: SignatureInfo::default(),
            pe_metadata: PeMetadata::default(),
        };
    }

    let file_size = Some(meta.len());
    let file_modified = meta.modified().ok().map(DateTime::<Utc>::from);
    let is_cloud_placeholder = is_recall_on_data_access(&meta);

    let (sha256, md5, sha1) =
        if (opts.compute_sha256 || opts.compute_extended_hashes) && !is_cloud_placeholder {
            compute_file_hashes_single_pass(path, opts.compute_extended_hashes).unwrap_or_default()
        } else {
            (None, None, None)
        };

    let imphash = if opts.compute_extended_hashes && !is_cloud_placeholder {
        compute_pe_imphash(path)
    } else {
        None
    };

    let signature = if opts.verify_signatures && !is_cloud_placeholder {
        verify_file_signature_with_options(path, offline_cat, opts.online_revocation)
    } else {
        SignatureInfo::default()
    };

    let pe_metadata = if opts.extract_pe_metadata && !is_cloud_placeholder {
        extract_pe_metadata(path)
    } else {
        PeMetadata::default()
    };

    VerifiedBinaryData {
        exists: true,
        file_size,
        file_modified,
        sha256,
        md5,
        sha1,
        imphash,
        signature,
        pe_metadata,
    }
}

/// Collects lowercase image path -> running PIDs via `CreateToolhelp32Snapshot` + `QueryFullProcessImageNameW`.
pub fn collect_running_image_pids() -> HashMap<String, Vec<u32>> {
    #[cfg(windows)]
    {
        use std::collections::HashSet;
        use windows::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
            TH32CS_SNAPPROCESS,
        };
        use windows::Win32::System::Threading::{
            OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
            QueryFullProcessImageNameW,
        };
        use windows::core::PWSTR;

        let mut map: HashMap<String, Vec<u32>> = HashMap::new();
        let mut seen_pids = HashSet::new();

        unsafe {
            let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
                return map;
            };
            if snap == INVALID_HANDLE_VALUE {
                return map;
            }
            let mut pe = PROCESSENTRY32W {
                dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
                ..Default::default()
            };
            if Process32FirstW(snap, &mut pe).is_ok() {
                loop {
                    let pid = pe.th32ProcessID;
                    if pid > 4
                        && seen_pids.insert(pid)
                        && let Ok(hproc) =
                            OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
                    {
                        let mut buf = [0u16; 1024];
                        let mut len = buf.len() as u32;
                        if QueryFullProcessImageNameW(
                            hproc,
                            PROCESS_NAME_WIN32,
                            PWSTR(buf.as_mut_ptr()),
                            &mut len,
                        )
                        .is_ok()
                            && len > 0
                        {
                            let path =
                                String::from_utf16_lossy(&buf[..len as usize]).to_ascii_lowercase();
                            map.entry(path).or_default().push(pid);
                        }
                        let _ = CloseHandle(hproc);
                    }
                    if Process32NextW(snap, &mut pe).is_err() {
                        break;
                    }
                }
            }
            let _ = CloseHandle(snap);
        }
        map
    }
    #[cfg(not(windows))]
    {
        HashMap::new()
    }
}

fn is_recall_on_data_access(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;
        const FILE_ATTRIBUTE_OFFLINE: u32 = 0x0000_1000;
        let attrs = meta.file_attributes();
        (attrs & (FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | FILE_ATTRIBUTE_OFFLINE)) != 0
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        false
    }
}

/// Computes streaming SHA-256 hex digest of a file.
pub fn compute_file_sha256(path: &Path) -> std::io::Result<String> {
    let (sha256, _, _) = compute_file_hashes_single_pass(path, false)?;
    Ok(sha256.unwrap_or_default())
}

/// Computes SHA-256 (and optionally MD5 + SHA-1 via Windows BCrypt) in a single 64 KB I/O pass.
pub fn compute_file_hashes_single_pass(
    path: &Path,
    extended: bool,
) -> std::io::Result<(Option<String>, Option<String>, Option<String>)> {
    let file = File::open(path)?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut sha256_hasher = Sha256::new();

    #[cfg(windows)]
    let mut bcrypt_pair = if extended {
        BcryptHashPair::new()
    } else {
        None
    };

    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        sha256_hasher.update(&buf[..n]);
        #[cfg(windows)]
        if let Some(pair) = &mut bcrypt_pair {
            pair.update(&buf[..n]);
        }
    }

    let sha256 = Some(hex::encode(sha256_hasher.finalize()));
    #[cfg(windows)]
    let (md5, sha1) = match bcrypt_pair {
        Some(pair) => pair.finish(),
        None => (None, None),
    };
    #[cfg(not(windows))]
    let (md5, sha1) = {
        let _ = extended;
        (None, None)
    };

    Ok((sha256, md5, sha1))
}

#[cfg(windows)]
struct BcryptAlgAndHash {
    alg: windows::Win32::Security::Cryptography::BCRYPT_ALG_HANDLE,
    hash: windows::Win32::Security::Cryptography::BCRYPT_HASH_HANDLE,
    digest_len: usize,
}

#[cfg(windows)]
impl BcryptAlgAndHash {
    fn open(alg_id: windows::core::PCWSTR, digest_len: usize) -> Option<Self> {
        use windows::Win32::Security::Cryptography::{
            BCRYPT_ALG_HANDLE, BCRYPT_HASH_HANDLE, BCRYPT_OPEN_ALGORITHM_PROVIDER_FLAGS,
            BCryptCloseAlgorithmProvider, BCryptCreateHash, BCryptOpenAlgorithmProvider,
        };
        let mut alg = BCRYPT_ALG_HANDLE::default();
        let mut hash = BCRYPT_HASH_HANDLE::default();
        unsafe {
            if BCryptOpenAlgorithmProvider(
                &mut alg,
                alg_id,
                None,
                BCRYPT_OPEN_ALGORITHM_PROVIDER_FLAGS(0),
            )
            .is_err()
            {
                return None;
            }
            if BCryptCreateHash(alg, &mut hash, None, None, 0).is_err() {
                let _ = BCryptCloseAlgorithmProvider(alg, 0);
                return None;
            }
        }
        Some(Self {
            alg,
            hash,
            digest_len,
        })
    }

    fn update(&self, data: &[u8]) {
        use windows::Win32::Security::Cryptography::BCryptHashData;
        unsafe {
            let _ = BCryptHashData(self.hash, data, 0);
        }
    }

    fn finish(self) -> Option<String> {
        use windows::Win32::Security::Cryptography::BCryptFinishHash;
        let mut out = vec![0u8; self.digest_len];
        let ok = unsafe { BCryptFinishHash(self.hash, &mut out, 0).is_ok() };
        ok.then(|| hex::encode(out))
    }
}

#[cfg(windows)]
impl Drop for BcryptAlgAndHash {
    fn drop(&mut self) {
        use windows::Win32::Security::Cryptography::{
            BCryptCloseAlgorithmProvider, BCryptDestroyHash,
        };
        unsafe {
            let _ = BCryptDestroyHash(self.hash);
            let _ = BCryptCloseAlgorithmProvider(self.alg, 0);
        }
    }
}

#[cfg(windows)]
struct BcryptHashPair {
    md5: Option<BcryptAlgAndHash>,
    sha1: Option<BcryptAlgAndHash>,
}

#[cfg(windows)]
impl BcryptHashPair {
    fn new() -> Option<Self> {
        use windows::Win32::Security::Cryptography::{BCRYPT_MD5_ALGORITHM, BCRYPT_SHA1_ALGORITHM};
        Some(Self {
            md5: BcryptAlgAndHash::open(BCRYPT_MD5_ALGORITHM, 16),
            sha1: BcryptAlgAndHash::open(BCRYPT_SHA1_ALGORITHM, 20),
        })
    }

    fn update(&mut self, data: &[u8]) {
        if let Some(m) = &self.md5 {
            m.update(data);
        }
        if let Some(s) = &self.sha1 {
            s.update(data);
        }
    }

    fn finish(mut self) -> (Option<String>, Option<String>) {
        let md5 = self.md5.take().and_then(BcryptAlgAndHash::finish);
        let sha1 = self.sha1.take().and_then(BcryptAlgAndHash::finish);
        (md5, sha1)
    }
}
