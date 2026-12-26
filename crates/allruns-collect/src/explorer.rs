// Copyright (C) 2026 HrshD1eux <hrshd1eux@proton.me>
// SPDX-License-Identifier: GPL-3.0-only

use crate::entry_builder::{EntrySpec, build_entry_in};
use crate::logon::{collect_reg_value_key_with, format_launch_loc_with};
use crate::reg::{RegContext, RegView};
use allruns_core::{AsepCategory, AsepEntry, EntrySource, RegistryHive, extract_clsid};

/// Collects Explorer Shell Extensions, BHOs, Context Menu / Property Sheet / DragDrop handlers,
/// ShellIconOverlayIdentifiers, ShellExecuteHooks, and URLSearchHooks.
pub fn collect() -> Vec<AsepEntry> {
    collect_with(&RegContext::live())
}

pub fn collect_with(ctx: &RegContext) -> Vec<AsepEntry> {
    let mut entries = Vec::new();

    // 1. Value-based Explorer keys (ShellExecuteHooks & Approved Shell Extensions)
    let value_keys = [
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellExecuteHooks",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved",
    ];
    for key in value_keys {
        for view in [RegView::X64, RegView::X86] {
            let arch = view.to_wow_arch();
            let launch_loc = format_launch_loc_with(ctx, RegistryHive::Hklm, key, arch);
            for val in ctx.enum_values(RegistryHive::Hklm, key, view) {
                let Some(clsid) = extract_clsid(&val.name) else {
                    continue;
                };
                let desc = val.as_string().filter(|s| !s.is_empty());
                entries.push(build_entry_in(
                    ctx,
                    EntrySpec {
                        category: AsepCategory::Explorer,
                        entry_name: desc.clone().unwrap_or_else(|| clsid.clone()),
                        raw_command: clsid.clone(),
                        launch_location: launch_loc.clone(),
                        enabled: true,
                        arch,
                        description: desc,
                        publisher: None,
                        clsid_hint: Some(clsid),
                        source: EntrySource::RegistryValue {
                            hive: RegistryHive::Hklm,
                            key_path: key.to_string(),
                            value_name: val.name,
                            wow64_64: view.is_wow64_64(),
                            disabled_subkey: None,
                        },
                    },
                ));
            }

            let disabled_key = format!(r"{key}\AutorunsDisabled");
            for val in ctx.enum_values(RegistryHive::Hklm, &disabled_key, view) {
                let Some(clsid) = extract_clsid(&val.name) else {
                    continue;
                };
                let desc = val.as_string().filter(|s| !s.is_empty());
                entries.push(build_entry_in(
                    ctx,
                    EntrySpec {
                        category: AsepCategory::Explorer,
                        entry_name: desc.clone().unwrap_or_else(|| clsid.clone()),
                        raw_command: clsid.clone(),
                        launch_location: launch_loc.clone(),
                        enabled: false,
                        arch,
                        description: desc,
                        publisher: None,
                        clsid_hint: Some(clsid),
                        source: EntrySource::RegistryValue {
                            hive: RegistryHive::Hklm,
                            key_path: key.to_string(),
                            value_name: val.name,
                            wow64_64: view.is_wow64_64(),
                            disabled_subkey: Some("AutorunsDisabled".to_string()),
                        },
                    },
                ));
            }
        }
    }

    // 2. Subkey-based CLSID Explorer extensions
    let subkey_roots = [
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellIconOverlayIdentifiers",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellServiceObjectDelayLoad",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SharedTaskScheduler",
    ];
    for root in subkey_roots {
        for view in [RegView::X64, RegView::X86] {
            collect_clsid_subkeys(ctx, &mut entries, RegistryHive::Hklm, root, view, true);
            let disabled_root = format!(r"{root}\AutorunsDisabled");
            collect_clsid_subkeys(
                ctx,
                &mut entries,
                RegistryHive::Hklm,
                &disabled_root,
                view,
                false,
            );
        }
    }

    // 3. URLSearchHooks (HKCU / HKU\<SID>)
    collect_reg_value_key_with(
        ctx,
        &mut entries,
        AsepCategory::Explorer,
        RegistryHive::Hkcu,
        r"SOFTWARE\Microsoft\Internet Explorer\URLSearchHooks",
        RegView::Neutral,
    );

    // 4. ShellEx ContextMenuHandlers / PropertySheetHandlers / DragDropHandlers / CopyHookHandlers / Protocols (HKCR)
    let shellex_roots = [
        r"*\shellex\ContextMenuHandlers",
        r"*\shellex\PropertySheetHandlers",
        r"*\shellex\DragDropHandlers",
        r"*\shellex\CopyHookHandlers",
        r"AllFilesystemObjects\shellex\ContextMenuHandlers",
        r"Directory\shellex\ContextMenuHandlers",
        r"Directory\shellex\PropertySheetHandlers",
        r"Directory\shellex\DragDropHandlers",
        r"Directory\shellex\CopyHookHandlers",
        r"Directory\Background\shellex\ContextMenuHandlers",
        r"DesktopBackground\shellex\ContextMenuHandlers",
        r"Folder\shellex\ContextMenuHandlers",
        r"Folder\shellex\ColumnHandlers",
        r"Folder\shellex\PropertySheetHandlers",
        r"Folder\shellex\DragDropHandlers",
        r"Drive\shellex\ContextMenuHandlers",
        r"Drive\shellex\PropertySheetHandlers",
        r"Protocols\Filter",
        r"Protocols\Handler",
    ];
    for root in shellex_roots {
        collect_clsid_subkeys(
            ctx,
            &mut entries,
            RegistryHive::Hkcr,
            root,
            RegView::X64,
            true,
        );
        let disabled_root = format!(r"{root}\AutorunsDisabled");
        collect_clsid_subkeys(
            ctx,
            &mut entries,
            RegistryHive::Hkcr,
            &disabled_root,
            RegView::X64,
            false,
        );
    }

    entries
}

fn collect_clsid_subkeys(
    ctx: &RegContext,
    out: &mut Vec<AsepEntry>,
    hive: RegistryHive,
    root: &str,
    view: RegView,
    enabled: bool,
) {
    let arch = view.to_wow_arch();
    let base_root = if enabled {
        root
    } else {
        root.strip_suffix(r"\AutorunsDisabled").unwrap_or(root)
    };
    let launch_loc = format_launch_loc_with(ctx, hive, base_root, arch);

    for sub in ctx.enum_subkeys(hive, root, view) {
        if sub.eq_ignore_ascii_case("AutorunsDisabled") {
            continue;
        }
        let full_sub = format!(r"{root}\{sub}");
        let default_val = ctx.read_string(hive, &full_sub, "", view);

        let clsid = extract_clsid(&sub).or_else(|| default_val.as_deref().and_then(extract_clsid));

        let Some(clsid_str) = clsid else {
            continue;
        };

        out.push(build_entry_in(
            ctx,
            EntrySpec {
                category: AsepCategory::Explorer,
                entry_name: sub.clone(),
                raw_command: clsid_str.clone(),
                launch_location: launch_loc.clone(),
                enabled,
                arch,
                description: default_val,
                publisher: None,
                clsid_hint: Some(clsid_str),
                source: EntrySource::RegistryKey {
                    hive,
                    key_path: format!(r"{base_root}\{sub}"),
                    wow64_64: view.is_wow64_64(),
                    disabled_subkey: (!enabled).then(|| "AutorunsDisabled".to_string()),
                },
            },
        ));
    }
}
