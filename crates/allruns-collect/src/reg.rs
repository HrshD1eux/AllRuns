// Copyright (C) 2026 HrshD1eux <hrshd1eux@proton.me>
// SPDX-License-Identifier: GPL-3.0-only

use allruns_core::{RegistryHive, ValueListKind, Wow64Arch};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[cfg(windows)]
use windows::Win32::System::Registry::{
    HKEY, HKEY_CLASSES_ROOT, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS,
    KEY_ENUMERATE_SUB_KEYS, KEY_QUERY_VALUE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY,
    REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_QWORD, REG_SZ, REG_VALUE_TYPE,
    RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, RegQueryInfoKeyW,
};
#[cfg(windows)]
use windows::core::{PCWSTR, PWSTR};

#[derive(Debug, Error)]
pub enum RegContextError {
    #[error("Offline Windows directory does not exist: {0}")]
    InvalidWindowsDir(String),
    #[error(
        "Failed to load offline hive '{hive_path}': Win32 error {code} (note: live OS hives under C:\\Windows are locked by the kernel; point to an offline/copied Windows folder)"
    )]
    HiveLoadFailed { hive_path: String, code: u32 },
    #[error("Offline hive loading is only supported on Windows")]
    UnsupportedOs,
}

/// Discovered local Windows user profile under `HKEY_LOCAL_MACHINE\...\ProfileList` and `HKEY_USERS`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserProfileInfo {
    pub sid: String,
    pub account_label: String,
    pub profile_path: Option<String>,
    pub hive_loaded: bool,
}

/// Target system for collection (live current user, live alternate `HKU\<SID>`, or offline Windows folder).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum ScanTarget {
    #[default]
    LiveCurrentUser,
    LiveUserSid(String),
    OfflineWindowsDir {
        windows_dir: PathBuf,
        user_ntuser_dat: Option<PathBuf>,
    },
}

/// Registry view selection for WOW64 dual-view enumeration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegView {
    X64,
    X86,
    Neutral,
}

impl RegView {
    pub const fn to_wow_arch(self) -> Wow64Arch {
        match self {
            Self::X64 => Wow64Arch::X64,
            Self::X86 => Wow64Arch::X86,
            Self::Neutral => Wow64Arch::Neutral,
        }
    }

    pub const fn is_wow64_64(self) -> bool {
        !matches!(self, Self::X86)
    }
}

/// Decoded registry value returned by `enum_values`.
#[derive(Debug, Clone)]
pub struct RegValueItem {
    pub name: String,
    pub value_type: u32,
    pub raw_bytes: Vec<u8>,
}

impl RegValueItem {
    pub fn as_string(&self) -> Option<String> {
        #[cfg(windows)]
        let is_str = self.value_type == REG_SZ.0 || self.value_type == REG_EXPAND_SZ.0;
        #[cfg(not(windows))]
        let is_str = self.value_type == 1 || self.value_type == 2;
        if !is_str {
            return None;
        }
        Some(utf16_bytes_to_string(&self.raw_bytes))
    }

    pub fn as_multi_string(&self) -> Vec<String> {
        #[cfg(windows)]
        let is_multi = self.value_type == REG_MULTI_SZ.0;
        #[cfg(not(windows))]
        let is_multi = self.value_type == 7;
        if !is_multi {
            return self
                .as_string()
                .into_iter()
                .filter(|s| !s.is_empty())
                .collect();
        }
        let u16_len = self.raw_bytes.len() / 2;
        let mut units = Vec::with_capacity(u16_len);
        for chunk in self.raw_bytes[..u16_len * 2].as_chunks::<2>().0 {
            units.push(u16::from_le_bytes(*chunk));
        }
        let mut out = Vec::new();
        for slice in units.split(|&c| c == 0) {
            if !slice.is_empty() {
                let s = String::from_utf16_lossy(slice).trim().to_string();
                if !s.is_empty() {
                    out.push(s);
                }
            }
        }
        out
    }

    pub fn as_u32(&self) -> Option<u32> {
        #[cfg(windows)]
        let is_dword = self.value_type == REG_DWORD.0;
        #[cfg(not(windows))]
        let is_dword = self.value_type == 4;
        if is_dword && self.raw_bytes.len() >= 4 {
            Some(u32::from_le_bytes([
                self.raw_bytes[0],
                self.raw_bytes[1],
                self.raw_bytes[2],
                self.raw_bytes[3],
            ]))
        } else {
            None
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        #[cfg(windows)]
        let is_qword = self.value_type == REG_QWORD.0;
        #[cfg(not(windows))]
        let is_qword = self.value_type == 11;
        if is_qword && self.raw_bytes.len() >= 8 {
            Some(u64::from_le_bytes([
                self.raw_bytes[0],
                self.raw_bytes[1],
                self.raw_bytes[2],
                self.raw_bytes[3],
                self.raw_bytes[4],
                self.raw_bytes[5],
                self.raw_bytes[6],
                self.raw_bytes[7],
            ]))
        } else {
            self.as_u32().map(u64::from)
        }
    }

    pub fn is_binary(&self) -> bool {
        #[cfg(windows)]
        {
            self.value_type == REG_BINARY.0
        }
        #[cfg(not(windows))]
        {
            self.value_type == 3
        }
    }
}

pub fn utf16_bytes_to_string(bytes: &[u8]) -> String {
    let u16_len = bytes.len() / 2;
    let mut units = Vec::with_capacity(u16_len);
    for chunk in bytes[..u16_len * 2].as_chunks::<2>().0 {
        units.push(u16::from_le_bytes(*chunk));
    }
    let end = units.iter().position(|&c| c == 0).unwrap_or(units.len());
    String::from_utf16_lossy(&units[..end]).trim().to_string()
}

/// Pure-Rust parser for delimited list values (`REG_MULTI_SZ`, comma-separated, or space/comma).
pub fn parse_list_items(item: &RegValueItem, kind: ValueListKind) -> Vec<String> {
    match kind {
        ValueListKind::MultiSz => item.as_multi_string(),
        ValueListKind::CommaSeparated => item
            .as_string()
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect(),
        ValueListKind::SpaceOrCommaSeparated => item
            .as_string()
            .unwrap_or_default()
            .split([',', ' '])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect(),
    }
}

/// Removes a single item (case-insensitive) from a list and returns `(remaining_items, removed_index)`.
pub fn remove_list_item(items: &[String], target: &str) -> (Vec<String>, Option<usize>) {
    let needle = target.trim();
    let mut out = Vec::with_capacity(items.len());
    let mut removed_idx = None;
    for (idx, item) in items.iter().enumerate() {
        if removed_idx.is_none() && item.trim().eq_ignore_ascii_case(needle) {
            removed_idx = Some(idx);
            continue;
        }
        out.push(item.clone());
    }
    (out, removed_idx)
}

/// Inserts an item back into a list at `index` if not already present (case-insensitive).
pub fn insert_list_item(items: &[String], target: &str, index: usize) -> Vec<String> {
    let needle = target.trim();
    if items.iter().any(|i| i.trim().eq_ignore_ascii_case(needle)) {
        return items.to_vec();
    }
    let mut out = items.to_vec();
    let pos = index.min(out.len());
    out.insert(pos, needle.to_string());
    out
}

/// Encodes a list of strings as UTF-16LE `REG_MULTI_SZ` bytes (double-null terminated).
pub fn encode_multi_sz_utf16(items: &[String]) -> Vec<u8> {
    let mut units: Vec<u16> = Vec::new();
    for item in items {
        let trimmed = item.trim();
        if !trimmed.is_empty() {
            units.extend(trimmed.encode_utf16());
            units.push(0);
        }
    }
    units.push(0);
    if units.len() == 1 {
        // Empty REG_MULTI_SZ is a single UTF-16 NUL (or double NUL)
        units.push(0);
    }
    let mut bytes = Vec::with_capacity(units.len() * 2);
    for u in units {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    bytes
}

/// Encodes a string as UTF-16LE `REG_SZ` bytes (null-terminated).
pub fn encode_sz_utf16(s: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity((s.len() + 1) * 2);
    for u in s.encode_utf16().chain(std::iter::once(0)) {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    bytes
}

/// Formats a list back to `REG_SZ` or `REG_MULTI_SZ` raw bytes.
pub fn encode_list_bytes(items: &[String], kind: ValueListKind) -> (u32, Vec<u8>) {
    match kind {
        ValueListKind::MultiSz => (7, encode_multi_sz_utf16(items)),
        ValueListKind::CommaSeparated => (1, encode_sz_utf16(&items.join(","))),
        ValueListKind::SpaceOrCommaSeparated => (1, encode_sz_utf16(&items.join(" "))),
    }
}

/// Live or Offline registry context passed to collectors.
pub struct RegContext {
    pub target: ScanTarget,
    pub offline_env: HashMap<String, String>,
    #[cfg(windows)]
    offline_software: Option<HKEY>,
    #[cfg(windows)]
    offline_system: Option<HKEY>,
    #[cfg(windows)]
    offline_control_set: String,
    #[cfg(windows)]
    offline_default_user: Option<HKEY>,
    #[cfg(windows)]
    mounted_sid_user: Option<HKEY>,
}

// Windows HKEY handles are kernel handles safe for concurrent read queries across rayon threads.
unsafe impl Send for RegContext {}
unsafe impl Sync for RegContext {}

impl Default for RegContext {
    fn default() -> Self {
        Self::live()
    }
}

impl Drop for RegContext {
    fn drop(&mut self) {
        #[cfg(windows)]
        unsafe {
            if let Some(h) = self.offline_software.take() {
                let _ = RegCloseKey(h);
            }
            if let Some(h) = self.offline_system.take() {
                let _ = RegCloseKey(h);
            }
            if let Some(h) = self.offline_default_user.take() {
                let _ = RegCloseKey(h);
            }
            if let Some(h) = self.mounted_sid_user.take() {
                let _ = RegCloseKey(h);
            }
        }
    }
}

impl RegContext {
    pub fn live() -> Self {
        Self {
            target: ScanTarget::LiveCurrentUser,
            offline_env: HashMap::new(),
            #[cfg(windows)]
            offline_software: None,
            #[cfg(windows)]
            offline_system: None,
            #[cfg(windows)]
            offline_control_set: "ControlSet001".to_string(),
            #[cfg(windows)]
            offline_default_user: None,
            #[cfg(windows)]
            mounted_sid_user: None,
        }
    }

    pub fn live_user_sid(sid: String) -> Self {
        #[cfg(windows)]
        let mounted_sid_user = {
            let loaded = enum_subkeys(RegistryHive::Hku, "", RegView::Neutral)
                .into_iter()
                .any(|s| s.eq_ignore_ascii_case(&sid));
            if loaded {
                None
            } else {
                let prof_key =
                    format!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}");
                read_string(
                    RegistryHive::Hklm,
                    &prof_key,
                    "ProfileImagePath",
                    RegView::X64,
                )
                .map(|p| PathBuf::from(p).join("NTUSER.DAT"))
                .filter(|p| p.is_file())
                .and_then(|p| load_app_hive(&p).ok())
            }
        };

        Self {
            target: ScanTarget::LiveUserSid(sid),
            offline_env: HashMap::new(),
            #[cfg(windows)]
            offline_software: None,
            #[cfg(windows)]
            offline_system: None,
            #[cfg(windows)]
            offline_control_set: "ControlSet001".to_string(),
            #[cfg(windows)]
            offline_default_user: None,
            #[cfg(windows)]
            mounted_sid_user,
        }
    }

    /// Opens offline `SOFTWARE`, `SYSTEM`, and optional `NTUSER.DAT` (or `DEFAULT`) registry hives
    /// using `RegLoadAppKeyW` (process-isolated, zero global registry pollution).
    pub fn open_offline(
        windows_dir: &Path,
        user_ntuser_dat: Option<&Path>,
    ) -> Result<Self, RegContextError> {
        if !windows_dir.is_dir() {
            return Err(RegContextError::InvalidWindowsDir(
                windows_dir.display().to_string(),
            ));
        }
        #[cfg(not(windows))]
        {
            let _ = user_ntuser_dat;
            Err(RegContextError::UnsupportedOs)
        }
        #[cfg(windows)]
        {
            let config_dir = windows_dir.join(r"System32\config");
            let sw_path = config_dir.join("SOFTWARE");
            let sys_path = config_dir.join("SYSTEM");
            let def_path = config_dir.join("DEFAULT");

            let offline_software = Some(load_app_hive(&sw_path)?);
            let offline_system = Some(load_app_hive(&sys_path)?);
            let offline_default_user = if let Some(ntuser) = user_ntuser_dat {
                Some(load_app_hive(ntuser)?)
            } else {
                def_path
                    .is_file()
                    .then(|| load_app_hive(&def_path).ok())
                    .flatten()
            };

            let mut ctx = Self {
                target: ScanTarget::OfflineWindowsDir {
                    windows_dir: windows_dir.to_path_buf(),
                    user_ntuser_dat: user_ntuser_dat.map(Path::to_path_buf),
                },
                offline_env: HashMap::new(),
                offline_software,
                offline_system,
                offline_control_set: "ControlSet001".to_string(),
                offline_default_user,
                mounted_sid_user: None,
            };

            if let Some(sys_hkey) = ctx.offline_system
                && let Some(cur) =
                    read_u32_from_hkey(sys_hkey, "Select", "Current", RegView::Neutral)
            {
                ctx.offline_control_set = format!("ControlSet{cur:03}");
            }

            ctx.populate_offline_env(windows_dir, user_ntuser_dat);

            Ok(ctx)
        }
    }

    #[cfg(windows)]
    fn populate_offline_env(&mut self, windows_dir: &Path, user_ntuser_dat: Option<&Path>) {
        self.offline_env.insert(
            "SYSTEMROOT".to_string(),
            windows_dir.to_string_lossy().to_string(),
        );
        self.offline_env.insert(
            "WINDIR".to_string(),
            windows_dir.to_string_lossy().to_string(),
        );

        let drive_root = windows_dir
            .parent()
            .map(|p| {
                p.to_string_lossy()
                    .trim_end_matches(['\\', '/'])
                    .to_string()
            })
            .unwrap_or_else(|| "C:".to_string());
        self.offline_env
            .insert("SYSTEMDRIVE".to_string(), drive_root.clone());

        let remap_drive = |raw: &str| -> String {
            let trimmed = raw.trim();
            if trimmed.len() >= 2 && trimmed.as_bytes()[1] == b':' {
                format!("{drive_root}{}", &trimmed[2..])
            } else {
                trimmed.to_string()
            }
        };

        // 1. Target machine SYSTEM\<ControlSet>\Control\Session Manager\Environment
        for item in self.enum_values(
            RegistryHive::Hklm,
            r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
            RegView::Neutral,
        ) {
            if let Some(val) = item.as_string()
                && !item.name.is_empty()
                && !val.trim().is_empty()
            {
                self.offline_env
                    .insert(item.name.to_ascii_uppercase(), remap_drive(&val));
            }
        }

        // 2. ProgramFiles / CommonFiles from offline SOFTWARE\Microsoft\Windows\CurrentVersion
        let cv_key = r"SOFTWARE\Microsoft\Windows\CurrentVersion";
        for (reg_val, env_key) in [
            ("ProgramFilesDir", "PROGRAMFILES"),
            ("ProgramFilesDir (x86)", "PROGRAMFILES(X86)"),
            ("ProgramW6432Dir", "PROGRAMW6432"),
            ("CommonFilesDir", "COMMONPROGRAMFILES"),
            ("CommonFilesDir (x86)", "COMMONPROGRAMFILES(X86)"),
        ] {
            if let Some(val) = self.read_string(RegistryHive::Hklm, cv_key, reg_val, RegView::X64) {
                self.offline_env
                    .insert(env_key.to_string(), remap_drive(&val));
            }
        }
        if let Some(common_app) = self.read_string(
            RegistryHive::Hklm,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders",
            "Common AppData",
            RegView::X64,
        ) {
            self.offline_env
                .insert("PROGRAMDATA".to_string(), remap_drive(&common_app));
        } else {
            self.offline_env.insert(
                "PROGRAMDATA".to_string(),
                format!(r"{drive_root}\ProgramData"),
            );
        }

        // 3. Offline user profile + NTUSER.DAT Shell Folders / Volatile Environment
        if let Some(ntuser) = user_ntuser_dat
            && let Some(prof_dir) = ntuser.parent()
        {
            let prof_str = prof_dir.to_string_lossy().to_string();
            self.offline_env
                .insert("USERPROFILE".to_string(), prof_str.clone());
            self.offline_env
                .insert("HOMEDRIVE".to_string(), drive_root.clone());
            if prof_str.len() >= 2 && prof_str.as_bytes()[1] == b':' {
                self.offline_env
                    .insert("HOMEPATH".to_string(), prof_str[2..].to_string());
            }
            if let Some(uname) = prof_dir.file_name().and_then(|n| n.to_str()) {
                self.offline_env
                    .insert("USERNAME".to_string(), uname.to_string());
            }

            let expand_prof = |raw: &str| -> String {
                let with_prof = raw
                    .replace("%USERPROFILE%", &prof_str)
                    .replace("%userprofile%", &prof_str)
                    .replace("%SystemDrive%", &drive_root)
                    .replace("%SYSTEMDRIVE%", &drive_root)
                    .replace("%SystemRoot%", &windows_dir.to_string_lossy());
                remap_drive(&with_prof)
            };

            for item in
                self.enum_values(RegistryHive::Hkcu, "Volatile Environment", RegView::Neutral)
            {
                if let Some(val) = item.as_string()
                    && !item.name.is_empty()
                {
                    self.offline_env
                        .insert(item.name.to_ascii_uppercase(), expand_prof(&val));
                }
            }
            for (sf_name, env_name) in [("AppData", "APPDATA"), ("Local AppData", "LOCALAPPDATA")] {
                if let Some(val) = self.read_string(
                    RegistryHive::Hkcu,
                    r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
                    sf_name,
                    RegView::Neutral,
                ) {
                    self.offline_env
                        .insert(env_name.to_string(), expand_prof(&val));
                }
            }
            self.offline_env
                .entry("APPDATA".to_string())
                .or_insert_with(|| {
                    prof_dir
                        .join(r"AppData\Roaming")
                        .to_string_lossy()
                        .to_string()
                });
            self.offline_env
                .entry("LOCALAPPDATA".to_string())
                .or_insert_with(|| {
                    prof_dir
                        .join(r"AppData\Local")
                        .to_string_lossy()
                        .to_string()
                });
        }
    }

    pub fn is_offline(&self) -> bool {
        matches!(self.target, ScanTarget::OfflineWindowsDir { .. })
    }

    pub fn windows_dir(&self) -> PathBuf {
        match &self.target {
            ScanTarget::OfflineWindowsDir { windows_dir, .. } => windows_dir.clone(),
            _ => PathBuf::from(
                std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string()),
            ),
        }
    }

    /// Returns true if this context has an alternate user SID selected.
    pub fn user_sid(&self) -> Option<&str> {
        match &self.target {
            ScanTarget::LiveUserSid(sid) => Some(sid.as_str()),
            _ => None,
        }
    }

    pub fn enum_values(
        &self,
        hive: RegistryHive,
        subkey: &str,
        view: RegView,
    ) -> Vec<RegValueItem> {
        #[cfg(windows)]
        {
            let Some((root_hkey, mapped_subkey)) = self.map_hive_and_subkey(hive, subkey) else {
                return Vec::new();
            };
            enum_values_from_hkey(root_hkey, &mapped_subkey, view)
        }
        #[cfg(not(windows))]
        {
            let _ = (hive, subkey, view);
            Vec::new()
        }
    }

    pub fn enum_subkeys(&self, hive: RegistryHive, subkey: &str, view: RegView) -> Vec<String> {
        #[cfg(windows)]
        {
            let Some((root_hkey, mapped_subkey)) = self.map_hive_and_subkey(hive, subkey) else {
                return Vec::new();
            };
            enum_subkeys_from_hkey(root_hkey, &mapped_subkey, view)
        }
        #[cfg(not(windows))]
        {
            let _ = (hive, subkey, view);
            Vec::new()
        }
    }

    pub fn read_value(
        &self,
        hive: RegistryHive,
        subkey: &str,
        value_name: &str,
        view: RegView,
    ) -> Option<RegValueItem> {
        #[cfg(windows)]
        {
            let (root_hkey, mapped_subkey) = self.map_hive_and_subkey(hive, subkey)?;
            read_value_from_hkey(root_hkey, &mapped_subkey, value_name, view)
        }
        #[cfg(not(windows))]
        {
            let _ = (hive, subkey, value_name, view);
            None
        }
    }

    pub fn read_string(
        &self,
        hive: RegistryHive,
        subkey: &str,
        value_name: &str,
        view: RegView,
    ) -> Option<String> {
        self.read_value(hive, subkey, value_name, view)
            .and_then(|v| v.as_string())
    }

    pub fn read_u32(
        &self,
        hive: RegistryHive,
        subkey: &str,
        value_name: &str,
        view: RegView,
    ) -> Option<u32> {
        self.read_value(hive, subkey, value_name, view)
            .and_then(|v| v.as_u32())
    }

    /// Maps logical `(hive, subkey)` into actual Windows `(HKEY, subkey)` for live/SID/offline targets.
    #[cfg(windows)]
    fn map_hive_and_subkey(&self, hive: RegistryHive, subkey: &str) -> Option<(HKEY, String)> {
        match &self.target {
            ScanTarget::LiveCurrentUser => Some((hive_to_hkey(hive), subkey.to_string())),
            ScanTarget::LiveUserSid(sid) => {
                if hive == RegistryHive::Hkcu {
                    if let Some(mounted) = self.mounted_sid_user {
                        Some((mounted, subkey.to_string()))
                    } else {
                        Some((HKEY_USERS, format!(r"{sid}\{subkey}")))
                    }
                } else {
                    Some((hive_to_hkey(hive), subkey.to_string()))
                }
            }
            ScanTarget::OfflineWindowsDir { .. } => match hive {
                RegistryHive::Hklm => {
                    let lower = subkey.to_ascii_lowercase();
                    if lower == "software" {
                        Some((self.offline_software?, String::new()))
                    } else if let Some(rest) = lower
                        .strip_prefix(r"software\")
                        .map(|_| &subkey[r"software\".len()..])
                    {
                        Some((self.offline_software?, rest.to_string()))
                    } else if let Some(rest) = lower
                        .strip_prefix(r"system\currentcontrolset\")
                        .map(|_| &subkey[r"system\currentcontrolset\".len()..])
                    {
                        Some((
                            self.offline_system?,
                            format!(r"{}\{rest}", self.offline_control_set),
                        ))
                    } else if lower == r"system\currentcontrolset" {
                        Some((self.offline_system?, self.offline_control_set.clone()))
                    } else if let Some(rest) = lower
                        .strip_prefix(r"system\")
                        .map(|_| &subkey[r"system\".len()..])
                    {
                        Some((self.offline_system?, rest.to_string()))
                    } else {
                        None
                    }
                }
                RegistryHive::Hkcr => Some((self.offline_software?, format!(r"Classes\{subkey}"))),
                RegistryHive::Hkcu => Some((self.offline_default_user?, subkey.to_string())),
                RegistryHive::Hku => None,
            },
        }
    }
}

/// Enumerates loaded/configured local user profiles (`HKEY_USERS` + `ProfileList`) for UI/CLI profile switching.
pub fn enumerate_user_profiles() -> Vec<UserProfileInfo> {
    let mut profiles = Vec::new();
    let loaded_sids: std::collections::HashSet<String> =
        enum_subkeys(RegistryHive::Hku, "", RegView::Neutral)
            .into_iter()
            .map(|s| s.to_ascii_uppercase())
            .collect();

    let prof_root = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
    for sid in enum_subkeys(RegistryHive::Hklm, prof_root, RegView::X64) {
        if !sid.starts_with("S-1-5-21-")
            && !matches!(sid.as_str(), "S-1-5-18" | "S-1-5-19" | "S-1-5-20")
        {
            continue;
        }
        let sub = format!(r"{prof_root}\{sid}");
        let profile_path = read_string(RegistryHive::Hklm, &sub, "ProfileImagePath", RegView::X64);
        let user_hint = profile_path
            .as_deref()
            .and_then(|p| p.rsplit(['\\', '/']).next())
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let account_label = match (sid.as_str(), user_hint) {
            ("S-1-5-18", _) => "SYSTEM (S-1-5-18)".to_string(),
            ("S-1-5-19", _) => "LOCAL SERVICE (S-1-5-19)".to_string(),
            ("S-1-5-20", _) => "NETWORK SERVICE (S-1-5-20)".to_string(),
            (_, Some(name)) => format!("{name} ({sid})"),
            (_, None) => sid.clone(),
        };
        let hive_loaded = loaded_sids.contains(&sid.to_ascii_uppercase());
        profiles.push(UserProfileInfo {
            sid,
            account_label,
            profile_path,
            hive_loaded,
        });
    }
    profiles
}

/// Discovers offline user `NTUSER.DAT` hives under `<drive_root>\Users\*\NTUSER.DAT`.
pub fn enumerate_offline_user_hives(windows_dir: &Path) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let Some(drive_root) = windows_dir.parent() else {
        return out;
    };
    let users_dir = drive_root.join("Users");
    let Ok(rd) = std::fs::read_dir(users_dir) else {
        return out;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_dir() {
            let ntuser = p.join("NTUSER.DAT");
            if ntuser.is_file() {
                let name = entry.file_name().to_string_lossy().to_string();
                out.push((name, ntuser));
            }
        }
    }
    out
}

#[cfg(windows)]
fn load_app_hive(path: &Path) -> Result<HKEY, RegContextError> {
    use windows::Win32::System::Registry::RegLoadAppKeyW;
    const REG_PROCESS_APPKEY: u32 = 0x0000_0001;

    let wide: Vec<u16> = path
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut hkey = HKEY::default();
    let status = unsafe {
        RegLoadAppKeyW(
            PCWSTR(wide.as_ptr()),
            &mut hkey,
            KEY_READ.0,
            REG_PROCESS_APPKEY,
            None,
        )
    };
    if status.is_err() {
        return Err(RegContextError::HiveLoadFailed {
            hive_path: path.display().to_string(),
            code: status.0 as u32,
        });
    }
    Ok(hkey)
}

#[cfg(windows)]
pub fn hive_to_hkey(hive: RegistryHive) -> HKEY {
    match hive {
        RegistryHive::Hklm => HKEY_LOCAL_MACHINE,
        RegistryHive::Hkcu => HKEY_CURRENT_USER,
        RegistryHive::Hkcr => HKEY_CLASSES_ROOT,
        RegistryHive::Hku => HKEY_USERS,
    }
}

#[cfg(windows)]
pub fn view_flags(view: RegView) -> u32 {
    match view {
        RegView::X64 => KEY_WOW64_64KEY.0,
        RegView::X86 => KEY_WOW64_32KEY.0,
        RegView::Neutral => 0,
    }
}

#[cfg(windows)]
pub struct RegKeyGuard(pub HKEY);

#[cfg(windows)]
impl Drop for RegKeyGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = RegCloseKey(self.0);
        }
    }
}

#[cfg(windows)]
pub fn open_hkey_read(root: HKEY, subkey: &str, view: RegView) -> Option<RegKeyGuard> {
    use windows::Win32::System::Registry::REG_SAM_FLAGS;
    let wide: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let mut hkey = HKEY::default();
    let sam =
        REG_SAM_FLAGS(KEY_READ.0 | KEY_QUERY_VALUE.0 | KEY_ENUMERATE_SUB_KEYS.0 | view_flags(view));
    let sub_pcwstr = if subkey.is_empty() {
        PCWSTR::null()
    } else {
        PCWSTR(wide.as_ptr())
    };
    let status = unsafe { RegOpenKeyExW(root, sub_pcwstr, Some(0), sam, &mut hkey) };
    if status.is_ok() {
        Some(RegKeyGuard(hkey))
    } else {
        None
    }
}

#[cfg(windows)]
pub fn open_key_read(hive: RegistryHive, subkey: &str, view: RegView) -> Option<RegKeyGuard> {
    open_hkey_read(hive_to_hkey(hive), subkey, view)
}

/// Formats UTF-16 code units from a registry key/value name without truncating at embedded NULs.
/// If any embedded `\0` exists, renders it visibly as `[NUL]` for DFIR stealth detection.
pub fn sanitize_registry_name(units: &[u16]) -> String {
    let trimmed = match units.iter().rposition(|&u| u != 0) {
        Some(last_non_zero) if units.last() == Some(&0) => &units[..=last_non_zero],
        Some(_) => units,
        None => return String::new(),
    };
    if !trimmed.contains(&0) {
        return String::from_utf16_lossy(trimmed);
    }
    let mut out = String::new();
    let mut chunk_start = 0usize;
    for (idx, &u) in trimmed.iter().enumerate() {
        if u == 0 {
            if idx > chunk_start {
                out.push_str(&String::from_utf16_lossy(&trimmed[chunk_start..idx]));
            }
            out.push_str("[NUL]");
            chunk_start = idx + 1;
        }
    }
    if chunk_start < trimmed.len() {
        out.push_str(&String::from_utf16_lossy(&trimmed[chunk_start..]));
    }
    out
}

#[cfg(windows)]
mod nt_reg {
    use super::{RegValueItem, sanitize_registry_name};
    use std::ffi::c_void;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    use windows::Win32::System::Registry::HKEY;
    use windows::core::{PCSTR, PCWSTR};

    type NtEnumerateKeyFn = unsafe extern "system" fn(
        key_handle: HANDLE,
        index: u32,
        info_class: u32,
        key_info: *mut c_void,
        length: u32,
        result_length: *mut u32,
    ) -> i32;

    type NtEnumerateValueKeyFn = unsafe extern "system" fn(
        key_handle: HANDLE,
        index: u32,
        info_class: u32,
        value_info: *mut c_void,
        length: u32,
        result_length: *mut u32,
    ) -> i32;

    const STATUS_SUCCESS: i32 = 0;
    const STATUS_BUFFER_OVERFLOW: i32 = 0x8000_0005u32 as i32;
    const STATUS_NO_MORE_ENTRIES: i32 = 0x8000_001Au32 as i32;
    const STATUS_BUFFER_TOO_SMALL: i32 = 0xC000_0023u32 as i32;

    pub fn try_enum_subkeys(hkey: HKEY) -> Option<Vec<String>> {
        let wide_mod: Vec<u16> = "ntdll.dll\0".encode_utf16().collect();
        let hmod = unsafe { GetModuleHandleW(PCWSTR(wide_mod.as_ptr())).ok()? };
        let proc = unsafe { GetProcAddress(hmod, PCSTR(c"NtEnumerateKey".as_ptr().cast()))? };
        let nt_enum_key: NtEnumerateKeyFn = unsafe { std::mem::transmute(proc) };

        let mut out = Vec::new();
        let mut buf = vec![0u8; 512];
        let mut idx = 0u32;
        loop {
            let mut res_len = 0u32;
            let st = unsafe {
                nt_enum_key(
                    HANDLE(hkey.0),
                    idx,
                    0, // KeyBasicInformation
                    buf.as_mut_ptr().cast(),
                    buf.len() as u32,
                    &mut res_len,
                )
            };
            if st == STATUS_NO_MORE_ENTRIES {
                break;
            }
            if st == STATUS_BUFFER_OVERFLOW || st == STATUS_BUFFER_TOO_SMALL {
                buf.resize((res_len as usize).max(buf.len() * 2), 0);
                continue;
            }
            if st != STATUS_SUCCESS {
                return if out.is_empty() { None } else { Some(out) };
            }
            if buf.len() >= 16 {
                let name_bytes = u32::from_le_bytes(buf[12..16].try_into().ok()?) as usize;
                if 16 + name_bytes <= buf.len() {
                    let units: Vec<u16> = buf[16..16 + name_bytes]
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|c| u16::from_le_bytes(*c))
                        .collect();
                    out.push(sanitize_registry_name(&units));
                }
            }
            idx += 1;
        }
        Some(out)
    }

    pub fn try_enum_values(hkey: HKEY) -> Option<Vec<RegValueItem>> {
        let wide_mod: Vec<u16> = "ntdll.dll\0".encode_utf16().collect();
        let hmod = unsafe { GetModuleHandleW(PCWSTR(wide_mod.as_ptr())).ok()? };
        let proc = unsafe { GetProcAddress(hmod, PCSTR(c"NtEnumerateValueKey".as_ptr().cast()))? };
        let nt_enum_val: NtEnumerateValueKeyFn = unsafe { std::mem::transmute(proc) };

        let mut items = Vec::new();
        let mut buf = vec![0u8; 2048];
        let mut idx = 0u32;
        loop {
            let mut res_len = 0u32;
            let st = unsafe {
                nt_enum_val(
                    HANDLE(hkey.0),
                    idx,
                    1, // KeyValueFullInformation
                    buf.as_mut_ptr().cast(),
                    buf.len() as u32,
                    &mut res_len,
                )
            };
            if st == STATUS_NO_MORE_ENTRIES {
                break;
            }
            if st == STATUS_BUFFER_OVERFLOW || st == STATUS_BUFFER_TOO_SMALL {
                buf.resize((res_len as usize).max(buf.len() * 2), 0);
                continue;
            }
            if st != STATUS_SUCCESS {
                return if items.is_empty() { None } else { Some(items) };
            }
            if buf.len() >= 20 {
                let val_type = u32::from_le_bytes(buf[4..8].try_into().ok()?);
                let data_offset = u32::from_le_bytes(buf[8..12].try_into().ok()?) as usize;
                let data_len = u32::from_le_bytes(buf[12..16].try_into().ok()?) as usize;
                let name_bytes = u32::from_le_bytes(buf[16..20].try_into().ok()?) as usize;
                let name = if 20 + name_bytes <= buf.len() {
                    let units: Vec<u16> = buf[20..20 + name_bytes]
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|c| u16::from_le_bytes(*c))
                        .collect();
                    sanitize_registry_name(&units)
                } else {
                    String::new()
                };
                let raw_bytes = if data_len > 0 && data_offset + data_len <= buf.len() {
                    buf[data_offset..data_offset + data_len].to_vec()
                } else {
                    Vec::new()
                };
                items.push(RegValueItem {
                    name,
                    value_type: val_type,
                    raw_bytes,
                });
            }
            idx += 1;
        }
        Some(items)
    }
}

#[cfg(windows)]
pub fn enum_values_from_hkey(root: HKEY, subkey: &str, view: RegView) -> Vec<RegValueItem> {
    let Some(guard) = open_hkey_read(root, subkey, view) else {
        return Vec::new();
    };
    if let Some(items) = nt_reg::try_enum_values(guard.0) {
        return items;
    }
    let mut num_values: u32 = 0;
    let mut max_name_len: u32 = 0;
    let mut max_data_len: u32 = 0;
    let info_ok = unsafe {
        RegQueryInfoKeyW(
            guard.0,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(&mut num_values),
            Some(&mut max_name_len),
            Some(&mut max_data_len),
            None,
            None,
        )
    };
    if info_ok.is_err() || num_values == 0 {
        return Vec::new();
    }

    let name_cap = (max_name_len as usize).saturating_add(2);
    let data_cap = (max_data_len as usize).saturating_add(4);
    let mut items = Vec::with_capacity(num_values as usize);

    for idx in 0..num_values {
        let mut name_buf = vec![0u16; name_cap];
        let mut name_len = name_cap as u32;
        let mut val_type: u32 = 0;
        let mut data_buf = vec![0u8; data_cap];
        let mut data_len = data_cap as u32;

        let res = unsafe {
            RegEnumValueW(
                guard.0,
                idx,
                Some(PWSTR(name_buf.as_mut_ptr())),
                &mut name_len,
                None,
                Some(&mut val_type),
                Some(data_buf.as_mut_ptr()),
                Some(&mut data_len),
            )
        };
        if res.is_ok() {
            let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            data_buf.truncate(data_len as usize);
            items.push(RegValueItem {
                name,
                value_type: val_type,
                raw_bytes: data_buf,
            });
        }
    }
    items
}

#[cfg(windows)]
pub fn enum_subkeys_from_hkey(root: HKEY, subkey: &str, view: RegView) -> Vec<String> {
    let Some(guard) = open_hkey_read(root, subkey, view) else {
        return Vec::new();
    };
    if let Some(subkeys) = nt_reg::try_enum_subkeys(guard.0) {
        return subkeys;
    }
    let mut num_subkeys: u32 = 0;
    let mut max_subkey_len: u32 = 0;
    let info_ok = unsafe {
        RegQueryInfoKeyW(
            guard.0,
            None,
            None,
            None,
            Some(&mut num_subkeys),
            Some(&mut max_subkey_len),
            None,
            None,
            None,
            None,
            None,
            None,
        )
    };
    if info_ok.is_err() || num_subkeys == 0 {
        return Vec::new();
    }

    let cap = (max_subkey_len as usize).saturating_add(2);
    let mut out = Vec::with_capacity(num_subkeys as usize);
    for idx in 0..num_subkeys {
        let mut buf = vec![0u16; cap];
        let mut len = cap as u32;
        let res = unsafe {
            RegEnumKeyExW(
                guard.0,
                idx,
                Some(PWSTR(buf.as_mut_ptr())),
                &mut len,
                None,
                None,
                None,
                None,
            )
        };
        if res.is_ok() {
            out.push(String::from_utf16_lossy(&buf[..len as usize]));
        }
    }
    out
}

#[cfg(windows)]
pub fn read_value_from_hkey(
    root: HKEY,
    subkey: &str,
    value_name: &str,
    view: RegView,
) -> Option<RegValueItem> {
    use windows::Win32::System::Registry::RegQueryValueExW;

    let guard = open_hkey_read(root, subkey, view)?;
    let wide_name: Vec<u16> = if value_name.is_empty() {
        vec![0]
    } else {
        value_name
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect()
    };
    let name_pcwstr = if value_name.is_empty() {
        PCWSTR::null()
    } else {
        PCWSTR(wide_name.as_ptr())
    };

    let mut val_type = REG_VALUE_TYPE::default();
    let mut byte_len: u32 = 0;
    let q1 = unsafe {
        RegQueryValueExW(
            guard.0,
            name_pcwstr,
            None,
            Some(&mut val_type),
            None,
            Some(&mut byte_len),
        )
    };
    if q1.is_err() || byte_len == 0 {
        return None;
    }
    let mut buf = vec![0u8; byte_len as usize];
    let q2 = unsafe {
        RegQueryValueExW(
            guard.0,
            name_pcwstr,
            None,
            Some(&mut val_type),
            Some(buf.as_mut_ptr()),
            Some(&mut byte_len),
        )
    };
    if q2.is_err() {
        return None;
    }
    buf.truncate(byte_len as usize);
    Some(RegValueItem {
        name: value_name.to_string(),
        value_type: val_type.0,
        raw_bytes: buf,
    })
}

#[cfg(windows)]
pub fn read_u32_from_hkey(
    root: HKEY,
    subkey: &str,
    value_name: &str,
    view: RegView,
) -> Option<u32> {
    read_value_from_hkey(root, subkey, value_name, view).and_then(|v| v.as_u32())
}

pub fn enum_values(hive: RegistryHive, subkey: &str, view: RegView) -> Vec<RegValueItem> {
    RegContext::live().enum_values(hive, subkey, view)
}

pub fn enum_subkeys(hive: RegistryHive, subkey: &str, view: RegView) -> Vec<String> {
    RegContext::live().enum_subkeys(hive, subkey, view)
}

pub fn read_value(
    hive: RegistryHive,
    subkey: &str,
    value_name: &str,
    view: RegView,
) -> Option<RegValueItem> {
    RegContext::live().read_value(hive, subkey, value_name, view)
}

pub fn read_string(
    hive: RegistryHive,
    subkey: &str,
    value_name: &str,
    view: RegView,
) -> Option<String> {
    RegContext::live().read_string(hive, subkey, value_name, view)
}

pub fn read_u32(hive: RegistryHive, subkey: &str, value_name: &str, view: RegView) -> Option<u32> {
    RegContext::live().read_u32(hive, subkey, value_name, view)
}
