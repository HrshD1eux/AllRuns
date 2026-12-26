// Copyright (C) 2026 HrshD1eux <hrshd1eux@proton.me>
// SPDX-License-Identifier: GPL-3.0-only

use crate::entry_builder::{EntrySpec, build_entry_in};
use crate::logon::{collect_reg_value_key_with, format_launch_loc_with};
use crate::reg::{RegContext, RegView, ScanTarget};
use allruns_core::{AsepCategory, AsepEntry, EntrySource, RegistryHive, Wow64Arch, extract_clsid};
use std::path::PathBuf;

/// Collects Office Add-ins, Font Drivers, Winlogon Notify DLLs, and Sidebar Gadgets.
pub fn collect() -> Vec<AsepEntry> {
    collect_with(&RegContext::live())
}

pub fn collect_with(ctx: &RegContext) -> Vec<AsepEntry> {
    let mut entries = Vec::new();
    collect_office_addins(ctx, &mut entries);
    collect_font_drivers(ctx, &mut entries);
    collect_winlogon_notify(ctx, &mut entries);
    collect_winlogon_gp_extensions(ctx, &mut entries);
    collect_sidebar_gadgets(ctx, &mut entries);
    entries
}

fn collect_office_addins(ctx: &RegContext, out: &mut Vec<AsepEntry>) {
    let apps = [
        "Word",
        "Excel",
        "Outlook",
        "PowerPoint",
        "Access",
        "Publisher",
        "Visio",
        "Project",
        "OneNote",
        "InfoPath",
    ];
    for hive in [RegistryHive::Hkcu, RegistryHive::Hklm] {
        let views: &[RegView] = if hive == RegistryHive::Hklm {
            &[RegView::X64, RegView::X86]
        } else {
            &[RegView::Neutral]
        };

        for &view in views {
            let arch = view.to_wow_arch();
            for app in apps {
                let root = format!(r"SOFTWARE\Microsoft\Office\{app}\Addins");
                let launch_loc = format_launch_loc_with(ctx, hive, &root, arch);
                for addin_progid in ctx.enum_subkeys(hive, &root, view) {
                    if addin_progid.eq_ignore_ascii_case("AutorunsDisabled") {
                        continue;
                    }
                    let sub = format!(r"{root}\{addin_progid}");
                    let friendly = ctx.read_string(hive, &sub, "FriendlyName", view);
                    let desc = ctx
                        .read_string(hive, &sub, "Description", view)
                        .or(friendly.clone());
                    let load_behavior = ctx.read_u32(hive, &sub, "LoadBehavior", view).unwrap_or(3);

                    let clsid = ctx
                        .read_string(
                            RegistryHive::Hkcr,
                            &format!(r"{addin_progid}\CLSID"),
                            "",
                            view,
                        )
                        .and_then(|s| extract_clsid(&s));

                    let raw_cmd = clsid.clone().unwrap_or_else(|| addin_progid.clone());

                    out.push(build_entry_in(
                        ctx,
                        EntrySpec {
                            category: AsepCategory::Office,
                            entry_name: friendly.unwrap_or(addin_progid),
                            raw_command: raw_cmd,
                            launch_location: launch_loc.clone(),
                            enabled: load_behavior != 0,
                            arch,
                            description: desc,
                            publisher: None,
                            clsid_hint: clsid,
                            source: EntrySource::RegistryKey {
                                hive,
                                key_path: sub,
                                wow64_64: view.is_wow64_64(),
                                disabled_subkey: None,
                            },
                        },
                    ));
                }
            }
        }
    }

    // Office version-scoped Excel/Word XLL/WLL Options (`OPEN*`) & Resiliency\DisabledItems
    for ver in ["16.0", "15.0", "14.0"] {
        for app in ["Excel", "Word"] {
            let opt_key = format!(r"SOFTWARE\Microsoft\Office\{ver}\{app}\Options");
            let launch_loc =
                format_launch_loc_with(ctx, RegistryHive::Hkcu, &opt_key, Wow64Arch::Neutral);
            for val in ctx.enum_values(RegistryHive::Hkcu, &opt_key, RegView::Neutral) {
                if val.name.to_ascii_uppercase().starts_with("OPEN")
                    && let Some(raw) = val.as_string()
                {
                    let cleaned = raw.trim_start_matches("/R ").trim().to_string();
                    if !cleaned.is_empty() {
                        out.push(build_entry_in(
                            ctx,
                            EntrySpec {
                                category: AsepCategory::Office,
                                entry_name: format!("{app} {ver} {}", val.name),
                                raw_command: cleaned,
                                launch_location: launch_loc.clone(),
                                enabled: true,
                                arch: Wow64Arch::Neutral,
                                description: Some(format!("Office {app} Startup XLL/Add-in")),
                                publisher: None,
                                clsid_hint: None,
                                source: EntrySource::RegistryValue {
                                    hive: RegistryHive::Hkcu,
                                    key_path: opt_key.clone(),
                                    value_name: val.name,
                                    wow64_64: true,
                                    disabled_subkey: None,
                                },
                            },
                        ));
                    }
                }
            }
        }
    }

    // Office Click-to-Run virtualized HKLM add-ins + VSTO SolutionMetadata
    for app in apps {
        let c2r_root = format!(
            r"SOFTWARE\Microsoft\Office\ClickToRun\REGISTRY\MACHINE\Software\Microsoft\Office\{app}\Addins"
        );
        let launch_loc = format_launch_loc_with(ctx, RegistryHive::Hklm, &c2r_root, Wow64Arch::X64);
        for addin_progid in ctx.enum_subkeys(RegistryHive::Hklm, &c2r_root, RegView::X64) {
            let sub = format!(r"{c2r_root}\{addin_progid}");
            let friendly = ctx.read_string(RegistryHive::Hklm, &sub, "FriendlyName", RegView::X64);
            let desc = ctx
                .read_string(RegistryHive::Hklm, &sub, "Description", RegView::X64)
                .or(friendly.clone());
            let load_behavior = ctx
                .read_u32(RegistryHive::Hklm, &sub, "LoadBehavior", RegView::X64)
                .unwrap_or(3);
            let clsid = ctx
                .read_string(
                    RegistryHive::Hkcr,
                    &format!(r"{addin_progid}\CLSID"),
                    "",
                    RegView::X64,
                )
                .and_then(|s| extract_clsid(&s));
            let raw_cmd = clsid.clone().unwrap_or_else(|| addin_progid.clone());
            out.push(build_entry_in(
                ctx,
                EntrySpec {
                    category: AsepCategory::Office,
                    entry_name: friendly.unwrap_or(addin_progid),
                    raw_command: raw_cmd,
                    launch_location: launch_loc.clone(),
                    enabled: load_behavior != 0,
                    arch: Wow64Arch::X64,
                    description: desc.or_else(|| Some("Office Click-to-Run Add-in".to_string())),
                    publisher: None,
                    clsid_hint: clsid,
                    source: EntrySource::RegistryKey {
                        hive: RegistryHive::Hklm,
                        key_path: sub,
                        wow64_64: true,
                        disabled_subkey: None,
                    },
                },
            ));
        }
    }

    // Office XLSTART / Word STARTUP template & XLL/WLL folders
    let appdata_opt = if ctx.is_offline() {
        ctx.offline_env.get("APPDATA").cloned()
    } else {
        std::env::var("APPDATA").ok()
    };
    if let Some(appdata) = appdata_opt {
        for (rel, label) in [
            (r"Microsoft\Excel\XLSTART", "Excel XLSTART Add-in"),
            (r"Microsoft\Word\STARTUP", "Word STARTUP Add-in/Template"),
        ] {
            let dir = PathBuf::from(&appdata).join(rel);
            let Ok(rd) = std::fs::read_dir(&dir) else {
                continue;
            };
            let loc = dir.to_string_lossy().to_string();
            for item in rd.flatten() {
                let p = item.path();
                if p.is_file() {
                    let name = item.file_name().to_string_lossy().to_string();
                    out.push(build_entry_in(
                        ctx,
                        EntrySpec {
                            category: AsepCategory::Office,
                            entry_name: name,
                            raw_command: p.to_string_lossy().to_string(),
                            launch_location: loc.clone(),
                            enabled: true,
                            arch: Wow64Arch::Neutral,
                            description: Some(label.to_string()),
                            publisher: None,
                            clsid_hint: None,
                            source: EntrySource::StartupFolder {
                                file_path: p.to_string_lossy().to_string(),
                                is_common: false,
                                shortcut_target: None,
                                disabled_backup: None,
                            },
                        },
                    ));
                }
            }
        }
    }
}

fn collect_font_drivers(ctx: &RegContext, out: &mut Vec<AsepEntry>) {
    collect_reg_value_key_with(
        ctx,
        out,
        AsepCategory::FontDrivers,
        RegistryHive::Hklm,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Font Drivers",
        RegView::X64,
    );
}

fn collect_winlogon_notify(ctx: &RegContext, out: &mut Vec<AsepEntry>) {
    let root = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Notify";
    let launch_loc = format_launch_loc_with(ctx, RegistryHive::Hklm, root, Wow64Arch::X64);
    for sub in ctx.enum_subkeys(RegistryHive::Hklm, root, RegView::X64) {
        if sub.eq_ignore_ascii_case("AutorunsDisabled") {
            continue;
        }
        let full = format!(r"{root}\{sub}");
        let Some(dll) = ctx.read_string(RegistryHive::Hklm, &full, "DllName", RegView::X64) else {
            continue;
        };
        if dll.trim().is_empty() {
            continue;
        }
        out.push(build_entry_in(
            ctx,
            EntrySpec {
                category: AsepCategory::Winlogon,
                entry_name: sub,
                raw_command: dll,
                launch_location: launch_loc.clone(),
                enabled: true,
                arch: Wow64Arch::X64,
                description: Some("Winlogon Notify DLL".to_string()),
                publisher: None,
                clsid_hint: None,
                source: EntrySource::RegistryKey {
                    hive: RegistryHive::Hklm,
                    key_path: full,
                    wow64_64: true,
                    disabled_subkey: None,
                },
            },
        ));
    }
}

fn collect_winlogon_gp_extensions(ctx: &RegContext, out: &mut Vec<AsepEntry>) {
    let root = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\GPExtensions";
    let launch_loc = format_launch_loc_with(ctx, RegistryHive::Hklm, root, Wow64Arch::X64);
    for sub in ctx.enum_subkeys(RegistryHive::Hklm, root, RegView::X64) {
        if sub.eq_ignore_ascii_case("AutorunsDisabled") {
            continue;
        }
        let full = format!(r"{root}\{sub}");
        let Some(dll) = ctx.read_string(RegistryHive::Hklm, &full, "DllName", RegView::X64) else {
            continue;
        };
        if dll.trim().is_empty() {
            continue;
        }
        let desc = ctx
            .read_string(RegistryHive::Hklm, &full, "", RegView::X64)
            .filter(|s| !s.is_empty() && !s.starts_with('@'))
            .or_else(|| Some("Group Policy Client-Side Extension".to_string()));
        out.push(build_entry_in(
            ctx,
            EntrySpec {
                category: AsepCategory::Winlogon,
                entry_name: sub,
                raw_command: dll,
                launch_location: launch_loc.clone(),
                enabled: true,
                arch: Wow64Arch::X64,
                description: desc,
                publisher: None,
                clsid_hint: None,
                source: EntrySource::RegistryKey {
                    hive: RegistryHive::Hklm,
                    key_path: full,
                    wow64_64: true,
                    disabled_subkey: None,
                },
            },
        ));
    }
}

fn collect_sidebar_gadgets(ctx: &RegContext, out: &mut Vec<AsepEntry>) {
    if ctx.is_offline() {
        return;
    }
    let dir = match &ctx.target {
        ScanTarget::LiveUserSid(sid) => {
            let prof_key =
                format!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}");
            let Some(prof) = ctx.read_string(
                RegistryHive::Hklm,
                &prof_key,
                "ProfileImagePath",
                RegView::X64,
            ) else {
                return;
            };
            PathBuf::from(prof).join(r"AppData\Local\Microsoft\Windows Sidebar\Gadgets")
        }
        _ => {
            let Ok(local_app) = std::env::var("LOCALAPPDATA") else {
                return;
            };
            PathBuf::from(local_app).join(r"Microsoft\Windows Sidebar\Gadgets")
        }
    };
    let Ok(rd) = std::fs::read_dir(&dir) else {
        return;
    };
    let launch_loc = dir.to_string_lossy().to_string();
    for item in rd.flatten() {
        let p = item.path();
        if p.is_dir() {
            let name = item.file_name().to_string_lossy().to_string();
            let manifest = p.join("gadget.xml");
            let target = if manifest.is_file() {
                manifest
            } else {
                p.clone()
            };
            out.push(build_entry_in(
                ctx,
                EntrySpec {
                    category: AsepCategory::SidebarGadgets,
                    entry_name: name,
                    raw_command: target.to_string_lossy().to_string(),
                    launch_location: launch_loc.clone(),
                    enabled: true,
                    arch: Wow64Arch::Neutral,
                    description: Some("Windows Sidebar Gadget".to_string()),
                    publisher: None,
                    clsid_hint: None,
                    source: EntrySource::StartupFolder {
                        file_path: p.to_string_lossy().to_string(),
                        is_common: false,
                        shortcut_target: None,
                        disabled_backup: None,
                    },
                },
            ));
        }
    }
}
