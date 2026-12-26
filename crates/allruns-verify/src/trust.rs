// Copyright (C) 2026 HrshD1eux <hrshd1eux@proton.me>
// SPDX-License-Identifier: GPL-3.0-only

use allruns_core::{SignatureInfo, SignatureStatus, TrustSource};
#[cfg(windows)]
use chrono::{DateTime, TimeZone, Utc};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Pre-indexed map of member hash (lowercase hex) -> `.cat` file path from an offline Windows
/// `System32\CatRoot\{F750E6C3-38EE-11D1-85E5-00C04FC295EE}` directory.
#[derive(Debug, Default, Clone)]
pub struct OfflineCatalogIndex {
    /// Maps uppercase member tag (Authenticode flat/PE hash) -> catalog `.cat` path.
    member_to_cat: HashMap<String, PathBuf>,
}

impl OfflineCatalogIndex {
    /// Scans an offline Windows folder's `CatRoot` `.cat` files once so catalog verification
    /// validates offline binaries against the offline image's own catalogs.
    pub fn build(offline_windows_dir: &Path) -> Self {
        #[cfg(windows)]
        {
            build_offline_catalog_index_windows(offline_windows_dir)
        }
        #[cfg(not(windows))]
        {
            let _ = offline_windows_dir;
            Self::default()
        }
    }

    pub fn is_empty(&self) -> bool {
        self.member_to_cat.is_empty()
    }
}

/// Verifies a file's embedded PE Authenticode signature and falls back to Windows Catalog
/// verification (`CryptCATAdmin*`, or `OfflineCatalogIndex` when scanning an offline OS).
/// Always uses offline/cache-only flags (`WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE`).
pub fn verify_file_signature(path: &Path) -> SignatureInfo {
    verify_file_signature_with_catalog(path, None)
}

pub fn verify_file_signature_with_catalog(
    path: &Path,
    offline_cat: Option<&OfflineCatalogIndex>,
) -> SignatureInfo {
    verify_file_signature_with_options(path, offline_cat, false)
}

/// Signature check with explicit opt-in online CRL/OCSP revocation checking (`online_revocation = false`
/// enforces strict `WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE`).
pub fn verify_file_signature_with_options(
    path: &Path,
    offline_cat: Option<&OfflineCatalogIndex>,
    online_revocation: bool,
) -> SignatureInfo {
    if !path.is_file() {
        return SignatureInfo {
            status: SignatureStatus::Unknown,
            trust_source: TrustSource::None,
            error_detail: Some("File not found on disk".to_string()),
            ..Default::default()
        };
    }

    #[cfg(windows)]
    {
        verify_windows(path, offline_cat, online_revocation)
    }

    #[cfg(not(windows))]
    {
        let _ = (path, offline_cat, online_revocation);
        SignatureInfo::default()
    }
}

#[cfg(windows)]
fn build_offline_catalog_index_windows(offline_windows_dir: &Path) -> OfflineCatalogIndex {
    use windows::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows::Win32::Security::Cryptography::Catalog::{
        CRYPTCAT_OPEN_EXISTING, CRYPTCAT_VERSION_1, CryptCATClose, CryptCATEnumerateMember,
        CryptCATOpen,
    };
    use windows::core::PCWSTR;

    let cat_root =
        offline_windows_dir.join(r"System32\CatRoot\{F750E6C3-38EE-11D1-85E5-00C04FC295EE}");
    let mut member_to_cat = HashMap::new();
    let Ok(rd) = std::fs::read_dir(&cat_root) else {
        return OfflineCatalogIndex { member_to_cat };
    };

    for entry in rd.flatten() {
        let p = entry.path();
        if !p
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("cat"))
        {
            continue;
        }
        let wide_cat: Vec<u16> = p
            .to_string_lossy()
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        unsafe {
            let hcat = CryptCATOpen(
                PCWSTR(wide_cat.as_ptr()),
                CRYPTCAT_OPEN_EXISTING,
                0,
                CRYPTCAT_VERSION_1,
                0,
            );
            if hcat.is_invalid() || hcat == INVALID_HANDLE_VALUE {
                continue;
            }
            let mut prev = std::ptr::null_mut();
            loop {
                let member = CryptCATEnumerateMember(hcat, prev);
                if member.is_null() {
                    break;
                }
                let tag_pwstr = (*member).pwszReferenceTag;
                if !tag_pwstr.is_null()
                    && let Ok(tag) = tag_pwstr.to_string()
                {
                    let upper = tag.trim().to_ascii_uppercase();
                    if !upper.is_empty() {
                        member_to_cat.entry(upper).or_insert_with(|| p.clone());
                    }
                }
                prev = member;
            }
            let _ = CryptCATClose(hcat);
        }
    }

    OfflineCatalogIndex { member_to_cat }
}

#[cfg(windows)]
fn verify_windows(
    path: &Path,
    offline_cat: Option<&OfflineCatalogIndex>,
    online_revocation: bool,
) -> SignatureInfo {
    use windows::Win32::Foundation::{ERROR_SUCCESS, HANDLE, HWND, INVALID_HANDLE_VALUE};
    use windows::Win32::Security::Cryptography::Catalog::{
        CATALOG_INFO, CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
        CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
        CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext,
    };
    use windows::Win32::Security::WinTrust::{
        WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
        WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_DISABLE_MD2_MD4,
        WTD_REVOCATION_CHECK_CHAIN, WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE,
        WTD_REVOKE_WHOLECHAIN, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
        WinVerifyTrust,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows::core::{GUID, PCWSTR, PWSTR};

    const TRUST_E_NOSIGNATURE_U32: u32 = 0x800B_0100;
    const TRUST_E_EXPLICIT_DISTRUST_U32: u32 = 0x800B_0111;
    const CERT_E_REVOKED_U32: u32 = 0x800B_010C;
    const DRIVER_ACTION_VERIFY: GUID = GUID::from_u128(0xf750e6c3_38ee_11d1_85e5_00c04fc295ee);

    let wide_path: Vec<u16> = path
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    // Step 1: Embedded PE Authenticode verification via WinVerifyTrust (strictly offline).
    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(wide_path.as_ptr()),
        hFile: HANDLE::default(),
        pgKnownSubject: std::ptr::null_mut(),
    };

    let (fdw_revocation, prov_flags) = if online_revocation {
        (
            WTD_REVOKE_WHOLECHAIN,
            WTD_DISABLE_MD2_MD4 | WTD_REVOCATION_CHECK_CHAIN,
        )
    } else {
        (
            WTD_REVOKE_NONE,
            WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_DISABLE_MD2_MD4 | WTD_REVOCATION_CHECK_NONE,
        )
    };

    let mut wtd = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        pPolicyCallbackData: std::ptr::null_mut(),
        pSIPClientData: std::ptr::null_mut(),
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: fdw_revocation,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 {
            pFile: &mut file_info,
        },
        dwStateAction: WTD_STATEACTION_VERIFY,
        hWVTStateData: HANDLE::default(),
        pwszURLReference: PWSTR::null(),
        dwProvFlags: prov_flags,
        dwUIContext: windows::Win32::Security::WinTrust::WINTRUST_DATA_UICONTEXT(0),
        pSignatureSettings: std::ptr::null_mut(),
    };

    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let status = unsafe {
        WinVerifyTrust(
            HWND::default(),
            &mut action,
            (&mut wtd as *mut WINTRUST_DATA).cast(),
        )
    };
    let (subject_cn, issuer_cn, timestamp) = unsafe { extract_signer_details(wtd.hWVTStateData) };

    wtd.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe {
        let _ = WinVerifyTrust(
            HWND::default(),
            &mut action,
            (&mut wtd as *mut WINTRUST_DATA).cast(),
        );
    }

    let status_u32 = status as u32;
    if status == ERROR_SUCCESS.0 as i32 {
        let is_ms = is_microsoft_signer(subject_cn.as_deref(), issuer_cn.as_deref());
        return SignatureInfo {
            status: SignatureStatus::Verified,
            trust_source: TrustSource::EmbeddedAuthenticode,
            subject_cn,
            issuer_cn,
            is_microsoft: is_ms,
            is_os_component: is_ms && is_under_windows_dir(path),
            timestamp,
            error_detail: None,
        };
    }

    if status_u32 != TRUST_E_NOSIGNATURE_U32 {
        let sig_status = match status_u32 {
            CERT_E_REVOKED_U32 | TRUST_E_EXPLICIT_DISTRUST_U32 => SignatureStatus::Revoked,
            _ => SignatureStatus::InvalidSignature,
        };
        let is_ms = is_microsoft_signer(subject_cn.as_deref(), issuer_cn.as_deref());
        return SignatureInfo {
            status: sig_status,
            trust_source: TrustSource::EmbeddedAuthenticode,
            subject_cn,
            issuer_cn,
            is_microsoft: is_ms,
            is_os_component: false,
            timestamp,
            error_detail: Some(format!("WinVerifyTrust failed: 0x{status_u32:08X}")),
        };
    }

    // Step 2: Windows Catalog Signature Lookup (offline CatRoot index when provided, else host CatAdmin).
    unsafe {
        let hfile = match CreateFileW(
            PCWSTR(wide_path.as_ptr()),
            FILE_GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        ) {
            Ok(h) if h != INVALID_HANDLE_VALUE => h,
            _ => {
                return SignatureInfo {
                    status: SignatureStatus::Unsigned,
                    trust_source: TrustSource::None,
                    error_detail: Some(
                        "No embedded signature; could not open file for catalog check".into(),
                    ),
                    ..Default::default()
                };
            }
        };

        let mut hcat_admin: isize = 0;
        let acquired = CryptCATAdminAcquireContext2(
            &mut hcat_admin,
            Some(&DRIVER_ACTION_VERIFY),
            PCWSTR::null(),
            None,
            Some(0),
        );

        let mut cat_result: Option<SignatureInfo> = None;

        if acquired.is_ok() && hcat_admin != 0 {
            let mut hash_len: u32 = 0;
            let _ =
                CryptCATAdminCalcHashFromFileHandle2(hcat_admin, hfile, &mut hash_len, None, None);
            if hash_len > 0 && hash_len <= 128 {
                let mut hash_buf = vec![0u8; hash_len as usize];
                if CryptCATAdminCalcHashFromFileHandle2(
                    hcat_admin,
                    hfile,
                    &mut hash_len,
                    Some(hash_buf.as_mut_ptr()),
                    None,
                )
                .is_ok()
                {
                    let member_tag = hex_upper(&hash_buf[..hash_len as usize]);

                    // 2a: If scanning an offline Windows system, check its own CatRoot index first!
                    if let Some(off_idx) = offline_cat
                        && let Some(cat_path) = off_idx.member_to_cat.get(&member_tag)
                    {
                        cat_result = verify_against_catalog_file(
                            cat_path,
                            &member_tag,
                            &wide_path,
                            hfile,
                            &mut hash_buf,
                            hash_len,
                            hcat_admin,
                            path,
                            online_revocation,
                        );
                    }

                    // 2b: Host CatRoot fallback (when live system, or when offline index wasn't built).
                    if cat_result.is_none() && offline_cat.is_none() {
                        let mut prev_cat = 0isize;
                        let hcat_info = CryptCATAdminEnumCatalogFromHash(
                            hcat_admin,
                            &hash_buf[..hash_len as usize],
                            Some(0),
                            Some(&mut prev_cat),
                        );
                        if hcat_info != 0 {
                            let mut cat_info = CATALOG_INFO {
                                cbStruct: std::mem::size_of::<CATALOG_INFO>() as u32,
                                wszCatalogFile: [0u16; 260],
                            };
                            if CryptCATCatalogInfoFromContext(hcat_info, &mut cat_info, 0).is_ok() {
                                let end = cat_info
                                    .wszCatalogFile
                                    .iter()
                                    .position(|&c| c == 0)
                                    .unwrap_or(cat_info.wszCatalogFile.len());
                                let cat_path = PathBuf::from(String::from_utf16_lossy(
                                    &cat_info.wszCatalogFile[..end],
                                ));
                                cat_result = verify_against_catalog_file(
                                    &cat_path,
                                    &member_tag,
                                    &wide_path,
                                    hfile,
                                    &mut hash_buf,
                                    hash_len,
                                    hcat_admin,
                                    path,
                                    online_revocation,
                                );
                            }
                            let _ = CryptCATAdminReleaseCatalogContext(hcat_admin, hcat_info, 0);
                        }
                    }
                }
            }
            let _ = CryptCATAdminReleaseContext(hcat_admin, 0);
        }

        let _ = windows::Win32::Foundation::CloseHandle(hfile);

        if let Some(info) = cat_result {
            return info;
        }
    }

    SignatureInfo {
        status: SignatureStatus::Unsigned,
        trust_source: TrustSource::None,
        subject_cn: None,
        issuer_cn: None,
        is_microsoft: false,
        is_os_component: false,
        timestamp: None,
        error_detail: None,
    }
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
unsafe fn verify_against_catalog_file(
    cat_path: &Path,
    member_tag: &str,
    wide_member_path: &[u16],
    hfile: windows::Win32::Foundation::HANDLE,
    hash_buf: &mut [u8],
    hash_len: u32,
    hcat_admin: isize,
    orig_path: &Path,
    online_revocation: bool,
) -> Option<SignatureInfo> {
    use windows::Win32::Foundation::{ERROR_SUCCESS, HANDLE, HWND};
    use windows::Win32::Security::WinTrust::{
        WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA, WINTRUST_DATA_0,
        WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG, WTD_DISABLE_MD2_MD4,
        WTD_REVOCATION_CHECK_CHAIN, WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE,
        WTD_REVOKE_WHOLECHAIN, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
        WinVerifyTrust,
    };
    use windows::core::{PCWSTR, PWSTR};

    let wide_cat: Vec<u16> = cat_path
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let wide_tag: Vec<u16> = member_tag
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    let mut wci = WINTRUST_CATALOG_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_CATALOG_INFO>() as u32,
        dwCatalogVersion: 0,
        pcwszCatalogFilePath: PCWSTR(wide_cat.as_ptr()),
        pcwszMemberTag: PCWSTR(wide_tag.as_ptr()),
        pcwszMemberFilePath: PCWSTR(wide_member_path.as_ptr()),
        hMemberFile: hfile,
        pbCalculatedFileHash: hash_buf.as_mut_ptr(),
        cbCalculatedFileHash: hash_len,
        pcCatalogContext: std::ptr::null_mut(),
        hCatAdmin: hcat_admin,
    };

    let (fdw_revocation, prov_flags) = if online_revocation {
        (
            WTD_REVOKE_WHOLECHAIN,
            WTD_DISABLE_MD2_MD4 | WTD_REVOCATION_CHECK_CHAIN,
        )
    } else {
        (
            WTD_REVOKE_NONE,
            WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_DISABLE_MD2_MD4 | WTD_REVOCATION_CHECK_NONE,
        )
    };

    let mut cat_wtd = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        pPolicyCallbackData: std::ptr::null_mut(),
        pSIPClientData: std::ptr::null_mut(),
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: fdw_revocation,
        dwUnionChoice: WTD_CHOICE_CATALOG,
        Anonymous: WINTRUST_DATA_0 { pCatalog: &mut wci },
        dwStateAction: WTD_STATEACTION_VERIFY,
        hWVTStateData: HANDLE::default(),
        pwszURLReference: PWSTR::null(),
        dwProvFlags: prov_flags,
        dwUIContext: windows::Win32::Security::WinTrust::WINTRUST_DATA_UICONTEXT(0),
        pSignatureSettings: std::ptr::null_mut(),
    };

    let mut cat_action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let cat_status = unsafe {
        WinVerifyTrust(
            HWND::default(),
            &mut cat_action,
            (&mut cat_wtd as *mut WINTRUST_DATA).cast(),
        )
    };
    let (c_sub, c_iss, c_ts) = unsafe { extract_signer_details(cat_wtd.hWVTStateData) };
    cat_wtd.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe {
        let _ = WinVerifyTrust(
            HWND::default(),
            &mut cat_action,
            (&mut cat_wtd as *mut WINTRUST_DATA).cast(),
        );
    }

    if cat_status == ERROR_SUCCESS.0 as i32 {
        let is_ms = is_microsoft_signer(c_sub.as_deref(), c_iss.as_deref());
        Some(SignatureInfo {
            status: SignatureStatus::CatalogVerified,
            trust_source: TrustSource::WindowsCatalog,
            subject_cn: c_sub,
            issuer_cn: c_iss,
            is_microsoft: is_ms,
            is_os_component: is_ms && is_under_windows_dir(orig_path),
            timestamp: c_ts,
            error_detail: None,
        })
    } else {
        None
    }
}

#[cfg(windows)]
unsafe fn extract_signer_details(
    state_data: windows::Win32::Foundation::HANDLE,
) -> (Option<String>, Option<String>, Option<String>) {
    use windows::Win32::Security::Cryptography::{
        CERT_NAME_ISSUER_FLAG, CERT_NAME_SIMPLE_DISPLAY_TYPE, CertGetNameStringW,
    };
    use windows::Win32::Security::WinTrust::{
        WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData,
    };

    if state_data.is_invalid() || state_data.0.is_null() {
        return (None, None, None);
    }
    let prov_data = unsafe { WTHelperProvDataFromStateData(state_data) };
    if prov_data.is_null() {
        return (None, None, None);
    }
    let signer = unsafe { WTHelperGetProvSignerFromChain(prov_data, 0, false, 0) };
    if signer.is_null() {
        return (None, None, None);
    }
    let s_ref = unsafe { &*signer };

    // Extract Authenticode countersigner / verification timestamp from FILETIME.
    let timestamp = if s_ref.csCounterSigners > 0 && !s_ref.pasCounterSigners.is_null() {
        filetime_to_utc_string(unsafe { (*s_ref.pasCounterSigners).sftVerifyAsOf })
    } else {
        None
    }
    .or_else(|| filetime_to_utc_string(s_ref.sftVerifyAsOf));

    if s_ref.csCertChain == 0 || s_ref.pasCertChain.is_null() {
        return (None, None, timestamp);
    }
    let cert_ctx = unsafe { (*s_ref.pasCertChain).pCert };
    if cert_ctx.is_null() {
        return (None, None, timestamp);
    }

    let get_name = |flags: u32| -> Option<String> {
        let mut buf = [0u16; 256];
        let len = unsafe {
            CertGetNameStringW(
                cert_ctx,
                CERT_NAME_SIMPLE_DISPLAY_TYPE,
                flags,
                None,
                Some(&mut buf),
            )
        };
        if len <= 1 {
            None
        } else {
            let s = String::from_utf16_lossy(&buf[..(len - 1) as usize]);
            (!s.trim().is_empty()).then_some(s)
        }
    };

    (get_name(0), get_name(CERT_NAME_ISSUER_FLAG), timestamp)
}

#[cfg(windows)]
fn filetime_to_utc_string(ft: windows::Win32::Foundation::FILETIME) -> Option<String> {
    let ticks = ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64);
    // Windows FILETIME epoch = 1601-01-01; Unix epoch = 1970-01-01 (11644473600 seconds apart).
    const EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;
    if ticks <= EPOCH_DIFF_100NS {
        return None;
    }
    let unix_100ns = ticks - EPOCH_DIFF_100NS;
    let secs = (unix_100ns / 10_000_000) as i64;
    let nsecs = ((unix_100ns % 10_000_000) * 100) as u32;
    let dt: DateTime<Utc> = Utc.timestamp_opt(secs, nsecs).single()?;
    // Sanity check: ignore placeholder dates before 2000 or far in the future.
    if dt.year() < 2000 || dt.year() > 2100 {
        return None;
    }
    Some(dt.format("%Y-%m-%d %H:%M UTC").to_string())
}

#[cfg(windows)]
use chrono::Datelike;

#[cfg(windows)]
fn hex_upper(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(windows)]
fn is_microsoft_signer(subject: Option<&str>, issuer: Option<&str>) -> bool {
    let sub_ms = subject.is_some_and(|s| s.to_ascii_lowercase().contains("microsoft"));
    let iss_ms = issuer.is_some_and(|s| s.to_ascii_lowercase().contains("microsoft"));
    sub_ms || iss_ms
}

#[cfg(windows)]
fn is_under_windows_dir(path: &Path) -> bool {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    lower.contains(r"\windows\")
}
