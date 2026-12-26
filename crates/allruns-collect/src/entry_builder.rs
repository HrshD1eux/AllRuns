// Copyright (C) 2026 HrshD1eux <hrshd1eux@proton.me>
// SPDX-License-Identifier: GPL-3.0-only

use crate::reg::{RegContext, RegView, ScanTarget};
use allruns_core::{
    AsepCategory, AsepEntry, ClsidLookup, EntrySource, EntryStatus, EnvProvider, OsEnvProvider,
    OsPathProbe, PathProbe, PeMetadata, SignatureInfo, VirusTotalInfo, Wow64Arch, compute_entry_id,
    resolve_command_line,
};
use std::path::PathBuf;

#[cfg(windows)]
use allruns_core::resolver::WindowsClsidLookup;

pub fn get_clsid_lookup() -> Option<&'static dyn ClsidLookup> {
    #[cfg(windows)]
    {
        static LOOKUP: WindowsClsidLookup = WindowsClsidLookup;
        Some(&LOOKUP)
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Environment provider that overrides `%SystemRoot%` / `%WINDIR%` / `%ProgramData%`
/// when scanning an offline Windows directory.
struct OfflineAwareEnv<'a> {
    ctx: &'a RegContext,
    os_env: OsEnvProvider,
}

impl EnvProvider for OfflineAwareEnv<'_> {
    fn get_var(&self, name: &str) -> Option<String> {
        if let ScanTarget::OfflineWindowsDir {
            windows_dir: win_dir,
            ..
        } = &self.ctx.target
        {
            let upper = name.to_ascii_uppercase();
            if let Some(val) = self.ctx.offline_env.get(&upper) {
                return Some(val.clone());
            }
            if upper == "SYSTEMROOT" || upper == "WINDIR" {
                return Some(win_dir.to_string_lossy().to_string());
            }
            if let Some(drive_root) = win_dir.parent() {
                if upper == "SYSTEMDRIVE" {
                    return Some(
                        drive_root
                            .to_string_lossy()
                            .trim_end_matches(['\\', '/'])
                            .to_string(),
                    );
                }
                if upper == "PROGRAMFILES" {
                    return Some(
                        drive_root
                            .join("Program Files")
                            .to_string_lossy()
                            .to_string(),
                    );
                }
                if upper == "PROGRAMFILES(X86)" {
                    return Some(
                        drive_root
                            .join("Program Files (x86)")
                            .to_string_lossy()
                            .to_string(),
                    );
                }
                if upper == "PROGRAMDATA" {
                    return Some(drive_root.join("ProgramData").to_string_lossy().to_string());
                }
            }
            // Never leak host analyst OS env vars into an offline Windows scan.
            return None;
        }
        self.os_env.get_var(name)
    }
}

/// CLSID resolver backed by `RegContext` so offline `SOFTWARE\Classes\CLSID` lookups work too.
struct ContextClsidLookup<'a> {
    ctx: &'a RegContext,
}

impl ClsidLookup for ContextClsidLookup<'_> {
    fn resolve_clsid(&self, clsid: &str, arch: Wow64Arch) -> Option<String> {
        let view = match arch {
            Wow64Arch::X86 => RegView::X86,
            Wow64Arch::X64 | Wow64Arch::Neutral => RegView::X64,
        };
        for server_subkey in ["InprocServer32", "LocalServer32"] {
            let subkey = format!(r"CLSID\{clsid}\{server_subkey}");
            if let Some(val) =
                self.ctx
                    .read_string(allruns_core::RegistryHive::Hkcr, &subkey, "", view)
                && !val.trim().is_empty()
            {
                return Some(val);
            }
        }
        None
    }
}

pub struct EntrySpec {
    pub category: AsepCategory,
    pub entry_name: String,
    pub raw_command: String,
    pub launch_location: String,
    pub enabled: bool,
    pub arch: Wow64Arch,
    pub description: Option<String>,
    pub publisher: Option<String>,
    pub clsid_hint: Option<String>,
    pub source: EntrySource,
}

/// Resolves raw command / CLSID / path and constructs a normalized `AsepEntry`.
pub fn build_entry(spec: EntrySpec) -> AsepEntry {
    build_entry_in(&RegContext::live(), spec)
}

/// Context-aware `build_entry` supporting live, alternate-SID, and offline Windows targets.
pub fn build_entry_in(ctx: &RegContext, spec: EntrySpec) -> AsepEntry {
    let probe = OsPathProbe;
    let env = OfflineAwareEnv {
        ctx,
        os_env: OsEnvProvider,
    };

    let clsid_ctx_lookup;
    let clsid_lookup: Option<&dyn ClsidLookup> = if ctx.is_offline() {
        clsid_ctx_lookup = ContextClsidLookup { ctx };
        Some(&clsid_ctx_lookup)
    } else {
        get_clsid_lookup()
    };

    // For offline Windows directories, avoid calling live Windows `ExpandEnvironmentStringsW`
    // by passing pre-expanded offline vars when `%` is present.
    let pre_expanded = if ctx.is_offline() {
        allruns_core::expand_env_portable(&spec.raw_command, &env)
    } else {
        spec.raw_command.clone()
    };

    let mut resolved = resolve_command_line(&pre_expanded, spec.arch, &env, &probe, clsid_lookup);

    // If offline Windows dir is on a different drive (e.g. D:\Windows vs hardcoded C:\Windows),
    // remap drive-letter C:\ paths onto the offline root.
    if let ScanTarget::OfflineWindowsDir {
        windows_dir: win_dir,
        ..
    } = &ctx.target
        && let Some(offline_drive_root) = win_dir.parent()
        && let Some(img) = &resolved.image_path
        && img.len() >= 3
        && img.as_bytes()[1] == b':'
        && !probe.is_file(img)
    {
        let rel = img[3..].trim_start_matches(['\\', '/']);
        let remapped: PathBuf = offline_drive_root.join(rel);
        let remapped_str = remapped.to_string_lossy().to_string();
        if probe.is_file(&remapped_str) {
            resolved.image_path = Some(remapped_str);
            resolved.file_exists = true;
        }
    }

    let clsid = spec.clsid_hint.or(resolved.clsid);
    let status = if !spec.enabled {
        EntryStatus::Disabled
    } else if clsid.is_some() && resolved.image_path.is_none() {
        EntryStatus::Orphaned
    } else if resolved.image_path.is_some() && !resolved.file_exists {
        EntryStatus::MissingFile
    } else {
        EntryStatus::Enabled
    };

    let id = compute_entry_id(
        spec.category,
        &spec.launch_location,
        &spec.entry_name,
        spec.arch,
    );

    AsepEntry {
        id,
        category: spec.category,
        entry_name: spec.entry_name,
        description: spec.description,
        publisher: spec.publisher,
        image_path: resolved.image_path,
        raw_command: spec.raw_command,
        arguments: resolved.arguments,
        launch_location: spec.launch_location,
        status,
        enabled: spec.enabled,
        arch: spec.arch,
        clsid,
        signature: SignatureInfo::default(),
        pe_metadata: PeMetadata::default(),
        file_size: None,
        file_modified: None,
        sha256: None,
        md5: None,
        sha1: None,
        imphash: None,
        vt: VirusTotalInfo::default(),
        risk_flags: Vec::new(),
        running_pids: Vec::new(),
        source: spec.source,
    }
}
