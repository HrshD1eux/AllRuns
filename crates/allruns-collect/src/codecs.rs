// Copyright (C) 2026 HrshD1eux <hrshd1eux@proton.me>
// SPDX-License-Identifier: GPL-3.0-only

use crate::entry_builder::{EntrySpec, build_entry_in};
use crate::logon::{collect_reg_value_key_with, format_launch_loc_with};
use crate::reg::{RegContext, RegView};
use allruns_core::{AsepCategory, AsepEntry, EntrySource, RegistryHive, extract_clsid};

/// Collects Drivers32 codecs, Active Setup Installed Components, and DirectShow filters.
pub fn collect() -> Vec<AsepEntry> {
    collect_with(&RegContext::live())
}

pub fn collect_with(ctx: &RegContext) -> Vec<AsepEntry> {
    let mut entries = Vec::new();

    // 1. Drivers32 (WinMM / ACM / VCM codecs)
    let drivers32_key = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Drivers32";
    for view in [RegView::X64, RegView::X86] {
        collect_reg_value_key_with(
            ctx,
            &mut entries,
            AsepCategory::Codecs,
            RegistryHive::Hklm,
            drivers32_key,
            view,
        );
    }

    // 2. Active Setup Installed Components (`StubPath`)
    let active_setup = r"SOFTWARE\Microsoft\Active Setup\Installed Components";
    for view in [RegView::X64, RegView::X86] {
        collect_active_setup(ctx, &mut entries, active_setup, view, true);
        collect_active_setup(
            ctx,
            &mut entries,
            &format!(r"{active_setup}\AutorunsDisabled"),
            view,
            false,
        );
    }

    // 3. DirectShow Filter CLSIDs
    let ds_filters = r"CLSID\{083863F1-70DE-11d0-BD40-00A0C911CE86}\Instance";
    for view in [RegView::X64, RegView::X86] {
        let arch = view.to_wow_arch();
        let launch_loc = format_launch_loc_with(ctx, RegistryHive::Hkcr, ds_filters, arch);
        for sub in ctx.enum_subkeys(RegistryHive::Hkcr, ds_filters, view) {
            if sub.eq_ignore_ascii_case("AutorunsDisabled") {
                continue;
            }
            let full = format!(r"{ds_filters}\{sub}");
            let clsid = ctx
                .read_string(RegistryHive::Hkcr, &full, "CLSID", view)
                .and_then(|s| extract_clsid(&s))
                .or_else(|| extract_clsid(&sub));
            let Some(clsid_str) = clsid else {
                continue;
            };
            let friendly = ctx.read_string(RegistryHive::Hkcr, &full, "FriendlyName", view);
            entries.push(build_entry_in(
                ctx,
                EntrySpec {
                    category: AsepCategory::Codecs,
                    entry_name: friendly.clone().unwrap_or_else(|| sub.clone()),
                    raw_command: clsid_str.clone(),
                    launch_location: launch_loc.clone(),
                    enabled: true,
                    arch,
                    description: friendly,
                    publisher: None,
                    clsid_hint: Some(clsid_str),
                    source: EntrySource::RegistryKey {
                        hive: RegistryHive::Hkcr,
                        key_path: full,
                        wow64_64: view.is_wow64_64(),
                        disabled_subkey: None,
                    },
                },
            ));
        }
    }

    entries
}

fn collect_active_setup(
    ctx: &RegContext,
    out: &mut Vec<AsepEntry>,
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
    let launch_loc = format_launch_loc_with(ctx, RegistryHive::Hklm, base_root, arch);

    for sub in ctx.enum_subkeys(RegistryHive::Hklm, root, view) {
        if sub.eq_ignore_ascii_case("AutorunsDisabled") {
            continue;
        }
        let full = format!(r"{root}\{sub}");
        let Some(stub_path) = ctx.read_string(RegistryHive::Hklm, &full, "StubPath", view) else {
            continue;
        };
        if stub_path.trim().is_empty() {
            continue;
        }
        let friendly = ctx
            .read_string(RegistryHive::Hklm, &full, "", view)
            .or_else(|| ctx.read_string(RegistryHive::Hklm, &full, "ComponentID", view));

        out.push(build_entry_in(
            ctx,
            EntrySpec {
                category: AsepCategory::Codecs,
                entry_name: friendly.clone().unwrap_or_else(|| sub.clone()),
                raw_command: stub_path,
                launch_location: launch_loc.clone(),
                enabled,
                arch,
                description: friendly,
                publisher: None,
                clsid_hint: extract_clsid(&sub),
                source: EntrySource::RegistryKey {
                    hive: RegistryHive::Hklm,
                    key_path: format!(r"{base_root}\{sub}"),
                    wow64_64: view.is_wow64_64(),
                    disabled_subkey: (!enabled).then(|| "AutorunsDisabled".to_string()),
                },
            },
        ));
    }
}
