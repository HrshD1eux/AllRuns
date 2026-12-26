// Copyright (C) 2026 HrshD1eux <hrshd1eux@proton.me>
// SPDX-License-Identifier: GPL-3.0-only

use crate::entry_builder::{EntrySpec, build_entry_in};
use crate::reg::{RegContext, RegView, ScanTarget};
use allruns_core::{
    AsepCategory, AsepEntry, EntrySource, RegistryHive, Wow64Arch, resolve_lnk_target,
};
use std::path::{Path, PathBuf};

pub fn collect_reg_value_key(
    out: &mut Vec<AsepEntry>,
    category: AsepCategory,
    hive: RegistryHive,
    key_path: &str,
    view: RegView,
) {
    collect_reg_value_key_with(&RegContext::live(), out, category, hive, key_path, view);
}

/// Helper for collecting REG_SZ / REG_EXPAND_SZ value entries from a registry key
/// and its `AutorunsDisabled` subkey.
pub fn collect_reg_value_key_with(
    ctx: &RegContext,
    out: &mut Vec<AsepEntry>,
    category: AsepCategory,
    hive: RegistryHive,
    key_path: &str,
    view: RegView,
) {
    let arch = view.to_wow_arch();
    let launch_loc = format_launch_loc_with(ctx, hive, key_path, arch);

    for val in ctx.enum_values(hive, key_path, view) {
        if val.name.is_empty() {
            continue;
        }
        if let Some(cmd) = val.as_string()
            && !cmd.trim().is_empty()
        {
            out.push(build_entry_in(
                ctx,
                EntrySpec {
                    category,
                    entry_name: val.name.clone(),
                    raw_command: cmd,
                    launch_location: launch_loc.clone(),
                    enabled: true,
                    arch,
                    description: None,
                    publisher: None,
                    clsid_hint: None,
                    source: EntrySource::RegistryValue {
                        hive,
                        key_path: key_path.to_string(),
                        value_name: val.name,
                        wow64_64: view.is_wow64_64(),
                        disabled_subkey: None,
                    },
                },
            ));
        }
    }

    let disabled_key = format!(r"{key_path}\AutorunsDisabled");
    for val in ctx.enum_values(hive, &disabled_key, view) {
        if val.name.is_empty() {
            continue;
        }
        if let Some(cmd) = val.as_string()
            && !cmd.trim().is_empty()
        {
            out.push(build_entry_in(
                ctx,
                EntrySpec {
                    category,
                    entry_name: val.name.clone(),
                    raw_command: cmd,
                    launch_location: launch_loc.clone(),
                    enabled: false,
                    arch,
                    description: None,
                    publisher: None,
                    clsid_hint: None,
                    source: EntrySource::RegistryValue {
                        hive,
                        key_path: key_path.to_string(),
                        value_name: val.name,
                        wow64_64: view.is_wow64_64(),
                        disabled_subkey: Some("AutorunsDisabled".to_string()),
                    },
                },
            ));
        }
    }
}

pub fn format_launch_loc(hive: RegistryHive, key_path: &str, arch: Wow64Arch) -> String {
    let base = format!(r"{hive}\{key_path}");
    if arch == Wow64Arch::X86 {
        format!("{base} (x86)")
    } else {
        base
    }
}

pub fn format_launch_loc_with(
    ctx: &RegContext,
    hive: RegistryHive,
    key_path: &str,
    arch: Wow64Arch,
) -> String {
    let base = match (&ctx.target, hive) {
        (ScanTarget::LiveUserSid(sid), RegistryHive::Hkcu) => format!(r"HKU\{sid}\{key_path}"),
        (ScanTarget::OfflineWindowsDir { .. }, _) => format!(r"[Offline] {hive}\{key_path}"),
        _ => format!(r"{hive}\{key_path}"),
    };
    if arch == Wow64Arch::X86 {
        format!("{base} (x86)")
    } else {
        base
    }
}

/// Collects Logon and Winlogon persistence vectors.
pub fn collect() -> Vec<AsepEntry> {
    collect_with(&RegContext::live())
}

pub fn collect_with(ctx: &RegContext) -> Vec<AsepEntry> {
    let mut entries = Vec::new();

    // 1. HKLM Run / RunOnce / RunOnceEx / Policies (WOW64 dual view)
    let hklm_dual_keys = [
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Run",
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunOnce",
    ];
    for key in hklm_dual_keys {
        collect_reg_value_key_with(
            ctx,
            &mut entries,
            AsepCategory::Logon,
            RegistryHive::Hklm,
            key,
            RegView::X64,
        );
        collect_reg_value_key_with(
            ctx,
            &mut entries,
            AsepCategory::Logon,
            RegistryHive::Hklm,
            key,
            RegView::X86,
        );
    }

    // 2. HKCU (or HKU\<SID>) Run / RunOnce / Policies
    let hkcu_keys = [
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
    ];
    for key in hkcu_keys {
        collect_reg_value_key_with(
            ctx,
            &mut entries,
            AsepCategory::Logon,
            RegistryHive::Hkcu,
            key,
            RegView::Neutral,
        );
    }

    // 3. Terminal Server StartupPrograms & Windows NT\Windows Load/Run
    let ts_key = r"SYSTEM\CurrentControlSet\Control\Terminal Server\Wds\rdpwd";
    if let Some(val) = ctx.read_string(
        RegistryHive::Hklm,
        ts_key,
        "StartupPrograms",
        RegView::Neutral,
    ) && !val.trim().is_empty()
    {
        for prog in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            entries.push(build_entry_in(
                ctx,
                EntrySpec {
                    category: AsepCategory::Logon,
                    entry_name: "StartupPrograms".to_string(),
                    raw_command: prog.to_string(),
                    launch_location: format_launch_loc_with(
                        ctx,
                        RegistryHive::Hklm,
                        ts_key,
                        Wow64Arch::Neutral,
                    ),
                    enabled: true,
                    arch: Wow64Arch::Neutral,
                    description: Some("Terminal Server Startup Program".to_string()),
                    publisher: None,
                    clsid_hint: None,
                    source: EntrySource::RegistryValue {
                        hive: RegistryHive::Hklm,
                        key_path: ts_key.to_string(),
                        value_name: "StartupPrograms".to_string(),
                        wow64_64: true,
                        disabled_subkey: None,
                    },
                },
            ));
        }
    }

    let win_key = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows";
    for val_name in ["Load", "Run"] {
        for hive in [RegistryHive::Hklm, RegistryHive::Hkcu] {
            if let Some(val) = ctx.read_string(hive, win_key, val_name, RegView::X64)
                && !val.trim().is_empty()
            {
                entries.push(build_entry_in(
                    ctx,
                    EntrySpec {
                        category: AsepCategory::Logon,
                        entry_name: val_name.to_string(),
                        raw_command: val,
                        launch_location: format_launch_loc_with(ctx, hive, win_key, Wow64Arch::X64),
                        enabled: true,
                        arch: Wow64Arch::X64,
                        description: None,
                        publisher: None,
                        clsid_hint: None,
                        source: EntrySource::RegistryValue {
                            hive,
                            key_path: win_key.to_string(),
                            value_name: val_name.to_string(),
                            wow64_64: true,
                            disabled_subkey: None,
                        },
                    },
                ));
            }
        }
    }

    collect_winlogon(ctx, &mut entries);
    collect_startup_folders(ctx, &mut entries);

    entries
}

fn collect_winlogon(ctx: &RegContext, out: &mut Vec<AsepEntry>) {
    let winlogon_key = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
    let hklm_values = [
        "Shell", "Userinit", "Taskman", "AppSetup", "VmApplet", "System",
    ];

    for val_name in hklm_values {
        if let Some(raw) = ctx.read_string(RegistryHive::Hklm, winlogon_key, val_name, RegView::X64)
        {
            for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                out.push(build_entry_in(
                    ctx,
                    EntrySpec {
                        category: AsepCategory::Winlogon,
                        entry_name: val_name.to_string(),
                        raw_command: part.to_string(),
                        launch_location: format_launch_loc_with(
                            ctx,
                            RegistryHive::Hklm,
                            winlogon_key,
                            Wow64Arch::X64,
                        ),
                        enabled: true,
                        arch: Wow64Arch::X64,
                        description: Some("Windows Logon Component".to_string()),
                        publisher: None,
                        clsid_hint: None,
                        source: EntrySource::RegistryValue {
                            hive: RegistryHive::Hklm,
                            key_path: winlogon_key.to_string(),
                            value_name: val_name.to_string(),
                            wow64_64: true,
                            disabled_subkey: None,
                        },
                    },
                ));
            }
        }
    }

    if let Some(raw) = ctx.read_string(RegistryHive::Hkcu, winlogon_key, "Shell", RegView::Neutral)
    {
        for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            out.push(build_entry_in(
                ctx,
                EntrySpec {
                    category: AsepCategory::Winlogon,
                    entry_name: "Shell (User)".to_string(),
                    raw_command: part.to_string(),
                    launch_location: format_launch_loc_with(
                        ctx,
                        RegistryHive::Hkcu,
                        winlogon_key,
                        Wow64Arch::Neutral,
                    ),
                    enabled: true,
                    arch: Wow64Arch::Neutral,
                    description: Some("Per-user Winlogon Shell".to_string()),
                    publisher: None,
                    clsid_hint: None,
                    source: EntrySource::RegistryValue {
                        hive: RegistryHive::Hkcu,
                        key_path: winlogon_key.to_string(),
                        value_name: "Shell".to_string(),
                        wow64_64: true,
                        disabled_subkey: None,
                    },
                },
            ));
        }
    }
}

fn collect_startup_folders(ctx: &RegContext, out: &mut Vec<AsepEntry>) {
    let mut dirs: Vec<(PathBuf, bool)> = Vec::new();

    match &ctx.target {
        ScanTarget::LiveCurrentUser => {
            if let Ok(appdata) = std::env::var("APPDATA") {
                dirs.push((
                    PathBuf::from(appdata).join(r"Microsoft\Windows\Start Menu\Programs\Startup"),
                    false,
                ));
            }
            if let Ok(program_data) = std::env::var("ProgramData") {
                dirs.push((
                    PathBuf::from(program_data)
                        .join(r"Microsoft\Windows\Start Menu\Programs\Startup"),
                    true,
                ));
            }
        }
        ScanTarget::LiveUserSid(sid) => {
            let prof_key =
                format!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}");
            if let Some(prof_dir) = ctx.read_string(
                RegistryHive::Hklm,
                &prof_key,
                "ProfileImagePath",
                RegView::X64,
            ) {
                dirs.push((
                    PathBuf::from(prof_dir)
                        .join(r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"),
                    false,
                ));
            }
            if let Ok(program_data) = std::env::var("ProgramData") {
                dirs.push((
                    PathBuf::from(program_data)
                        .join(r"Microsoft\Windows\Start Menu\Programs\Startup"),
                    true,
                ));
            }
        }
        ScanTarget::OfflineWindowsDir {
            windows_dir: win_dir,
            user_ntuser_dat,
        } => {
            if let Some(ntuser) = user_ntuser_dat
                && let Some(user_dir) = ntuser.parent()
            {
                dirs.push((
                    user_dir.join(r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"),
                    false,
                ));
            }
            if let Some(drive_root) = win_dir.parent() {
                dirs.push((
                    drive_root.join(r"ProgramData\Microsoft\Windows\Start Menu\Programs\Startup"),
                    true,
                ));
            }
        }
    }

    for (dir, is_common) in dirs {
        scan_startup_dir(ctx, out, &dir, is_common, true);
        let disabled_dir = dir.join("AutorunsDisabled");
        scan_startup_dir(ctx, out, &disabled_dir, is_common, false);
    }
}

fn scan_startup_dir(
    ctx: &RegContext,
    out: &mut Vec<AsepEntry>,
    dir: &Path,
    is_common: bool,
    enabled: bool,
) {
    let Ok(read_dir) = std::fs::read_dir(dir) else {
        return;
    };
    let launch_loc = if enabled {
        dir.to_string_lossy().to_string()
    } else {
        dir.parent().unwrap_or(dir).to_string_lossy().to_string()
    };

    for entry in read_dir.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let file_name = entry.file_name().to_string_lossy().to_string();
        if file_name.eq_ignore_ascii_case("desktop.ini") {
            continue;
        }

        let is_lnk = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("lnk"));

        let (raw_command, shortcut_target) = if is_lnk {
            if let Some((target, args)) = resolve_lnk_target(&path) {
                let target_str = target.to_string_lossy().to_string();
                let cmd = match args {
                    Some(a) => format!(r#""{target_str}" {a}"#),
                    None => format!(r#""{target_str}""#),
                };
                (cmd, Some(target_str))
            } else {
                (path.to_string_lossy().to_string(), None)
            }
        } else {
            (path.to_string_lossy().to_string(), None)
        };

        let disabled_backup = (!enabled).then(|| path.to_string_lossy().to_string());

        out.push(build_entry_in(
            ctx,
            EntrySpec {
                category: AsepCategory::Logon,
                entry_name: file_name,
                raw_command,
                launch_location: launch_loc.clone(),
                enabled,
                arch: Wow64Arch::Neutral,
                description: Some(if is_common {
                    "Common Startup Folder Item".to_string()
                } else {
                    "User Startup Folder Item".to_string()
                }),
                publisher: None,
                clsid_hint: None,
                source: EntrySource::StartupFolder {
                    file_path: path.to_string_lossy().to_string(),
                    is_common,
                    shortcut_target,
                    disabled_backup,
                },
            },
        ));
    }
}
