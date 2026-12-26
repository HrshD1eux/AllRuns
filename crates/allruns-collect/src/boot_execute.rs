// Copyright (C) 2026 HrshD1eux <hrshd1eux@proton.me>
// SPDX-License-Identifier: GPL-3.0-only

use crate::entry_builder::{EntrySpec, build_entry_in};
use crate::logon::{collect_reg_value_key_with, format_launch_loc};
use crate::reg::{RegContext, RegView, parse_list_items};
use allruns_core::{
    AsepCategory, AsepEntry, EntrySource, RegistryHive, ValueListKind, Wow64Arch, extract_clsid,
};

/// Collects BootExecute, KnownDLLs, AppCertDlls, AppInit_DLLs, IFEO (Debugger, GlobalFlag/VerifierDlls, SilentProcessExit), and .NET COR_PROFILER hooks.
pub fn collect() -> Vec<AsepEntry> {
    collect_with(&RegContext::live())
}

pub fn collect_with(ctx: &RegContext) -> Vec<AsepEntry> {
    let mut entries = Vec::new();
    collect_boot_execute(ctx, &mut entries);
    collect_known_dlls(ctx, &mut entries);
    collect_appcert_dlls(ctx, &mut entries);
    collect_appinit_dlls(ctx, &mut entries);
    collect_ifeo(ctx, &mut entries);
    collect_clr_profilers(ctx, &mut entries);
    entries
}

fn collect_boot_execute(ctx: &RegContext, out: &mut Vec<AsepEntry>) {
    let sm_key = r"SYSTEM\CurrentControlSet\Control\Session Manager";
    let disabled_key = format!(r"{sm_key}\AutorunsDisabled");

    for val_name in ["BootExecute", "SetupExecute", "Execute", "S0InitialCommand"] {
        let launch_loc = format!(r"HKLM\{sm_key}\{val_name}");
        if let Some(item) = ctx.read_value(RegistryHive::Hklm, sm_key, val_name, RegView::Neutral) {
            for cmd in parse_list_items(&item, ValueListKind::MultiSz) {
                out.push(build_entry_in(
                    ctx,
                    EntrySpec {
                        category: AsepCategory::BootExecute,
                        entry_name: cmd.clone(),
                        raw_command: cmd.clone(),
                        launch_location: launch_loc.clone(),
                        enabled: true,
                        arch: Wow64Arch::Neutral,
                        description: Some(format!("Native Boot-Time Executable ({val_name})")),
                        publisher: None,
                        clsid_hint: None,
                        source: EntrySource::RegistryValueItem {
                            hive: RegistryHive::Hklm,
                            key_path: sm_key.to_string(),
                            value_name: val_name.to_string(),
                            item_value: cmd,
                            delimiter: ValueListKind::MultiSz,
                            wow64_64: true,
                            disabled: false,
                        },
                    },
                ));
            }
        }

        // Disabled individual items stored under Session Manager\AutorunsDisabled\<val_name>
        if let Some(dis_item) = ctx.read_value(
            RegistryHive::Hklm,
            &disabled_key,
            val_name,
            RegView::Neutral,
        ) {
            for cmd in parse_list_items(&dis_item, ValueListKind::MultiSz) {
                out.push(build_entry_in(
                    ctx,
                    EntrySpec {
                        category: AsepCategory::BootExecute,
                        entry_name: cmd.clone(),
                        raw_command: cmd.clone(),
                        launch_location: launch_loc.clone(),
                        enabled: false,
                        arch: Wow64Arch::Neutral,
                        description: Some(format!("Native Boot-Time Executable ({val_name})")),
                        publisher: None,
                        clsid_hint: None,
                        source: EntrySource::RegistryValueItem {
                            hive: RegistryHive::Hklm,
                            key_path: sm_key.to_string(),
                            value_name: val_name.to_string(),
                            item_value: cmd,
                            delimiter: ValueListKind::MultiSz,
                            wow64_64: true,
                            disabled: true,
                        },
                    },
                ));
            }
        }
    }
}

fn collect_known_dlls(ctx: &RegContext, out: &mut Vec<AsepEntry>) {
    let key = r"SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs";
    let launch_loc = format!(r"HKLM\{key}");

    for val in ctx.enum_values(RegistryHive::Hklm, key, RegView::Neutral) {
        if val.name.is_empty()
            || val.name.eq_ignore_ascii_case("DllDirectory")
            || val.name.eq_ignore_ascii_case("DllDirectory32")
        {
            continue;
        }
        if let Some(dll) = val.as_string()
            && !dll.is_empty()
        {
            out.push(build_entry_in(
                ctx,
                EntrySpec {
                    category: AsepCategory::KnownDlls,
                    entry_name: val.name.clone(),
                    raw_command: format!(r"%SystemRoot%\System32\{dll}"),
                    launch_location: launch_loc.clone(),
                    enabled: true,
                    arch: Wow64Arch::X64,
                    description: Some("KnownDLL System Mapping".to_string()),
                    publisher: None,
                    clsid_hint: None,
                    source: EntrySource::RegistryValue {
                        hive: RegistryHive::Hklm,
                        key_path: key.to_string(),
                        value_name: val.name,
                        wow64_64: true,
                        disabled_subkey: None,
                    },
                },
            ));
        }
    }
}

fn collect_appinit_dlls(ctx: &RegContext, out: &mut Vec<AsepEntry>) {
    let key = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows";
    let disabled_key = format!(r"{key}\AutorunsDisabled");

    for view in [RegView::X64, RegView::X86] {
        let arch = view.to_wow_arch();
        let launch_loc = format_launch_loc(RegistryHive::Hklm, key, arch);
        let load_flag = ctx
            .read_u32(RegistryHive::Hklm, key, "LoadAppInit_DLLs", view)
            .unwrap_or(0);

        if let Some(item) = ctx.read_value(RegistryHive::Hklm, key, "AppInit_DLLs", view) {
            for dll in parse_list_items(&item, ValueListKind::SpaceOrCommaSeparated) {
                out.push(build_entry_in(
                    ctx,
                    EntrySpec {
                        category: AsepCategory::AppInit,
                        entry_name: dll.clone(),
                        raw_command: dll.clone(),
                        launch_location: launch_loc.clone(),
                        enabled: load_flag != 0,
                        arch,
                        description: Some("AppInit_DLLs Injection".to_string()),
                        publisher: None,
                        clsid_hint: None,
                        source: EntrySource::RegistryValueItem {
                            hive: RegistryHive::Hklm,
                            key_path: key.to_string(),
                            value_name: "AppInit_DLLs".to_string(),
                            item_value: dll,
                            delimiter: ValueListKind::SpaceOrCommaSeparated,
                            wow64_64: view.is_wow64_64(),
                            disabled: false,
                        },
                    },
                ));
            }
        }

        if let Some(dis_item) =
            ctx.read_value(RegistryHive::Hklm, &disabled_key, "AppInit_DLLs", view)
        {
            for dll in parse_list_items(&dis_item, ValueListKind::MultiSz) {
                out.push(build_entry_in(
                    ctx,
                    EntrySpec {
                        category: AsepCategory::AppInit,
                        entry_name: dll.clone(),
                        raw_command: dll.clone(),
                        launch_location: launch_loc.clone(),
                        enabled: false,
                        arch,
                        description: Some("AppInit_DLLs Injection".to_string()),
                        publisher: None,
                        clsid_hint: None,
                        source: EntrySource::RegistryValueItem {
                            hive: RegistryHive::Hklm,
                            key_path: key.to_string(),
                            value_name: "AppInit_DLLs".to_string(),
                            item_value: dll,
                            delimiter: ValueListKind::SpaceOrCommaSeparated,
                            wow64_64: view.is_wow64_64(),
                            disabled: true,
                        },
                    },
                ));
            }
        }
    }
}

fn collect_ifeo(ctx: &RegContext, out: &mut Vec<AsepEntry>) {
    let ifeo_root = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
    for view in [RegView::X64, RegView::X86] {
        let arch = view.to_wow_arch();
        let launch_loc = format_launch_loc(RegistryHive::Hklm, ifeo_root, arch);
        for exe_name in ctx.enum_subkeys(RegistryHive::Hklm, ifeo_root, view) {
            let subkey = format!(r"{ifeo_root}\{exe_name}");
            if let Some(debugger) = ctx.read_string(RegistryHive::Hklm, &subkey, "Debugger", view)
                && !debugger.trim().is_empty()
            {
                out.push(build_entry_in(
                    ctx,
                    EntrySpec {
                        category: AsepCategory::ImageHijacks,
                        entry_name: exe_name.clone(),
                        raw_command: debugger,
                        launch_location: launch_loc.clone(),
                        enabled: true,
                        arch,
                        description: Some("IFEO Debugger Hijack".to_string()),
                        publisher: None,
                        clsid_hint: None,
                        source: EntrySource::RegistryValue {
                            hive: RegistryHive::Hklm,
                            key_path: subkey.clone(),
                            value_name: "Debugger".to_string(),
                            wow64_64: view.is_wow64_64(),
                            disabled_subkey: None,
                        },
                    },
                ));
            }
            if let Some(verifier) =
                ctx.read_string(RegistryHive::Hklm, &subkey, "VerifierDlls", view)
                && !verifier.trim().is_empty()
            {
                out.push(build_entry_in(
                    ctx,
                    EntrySpec {
                        category: AsepCategory::ImageHijacks,
                        entry_name: format!("{exe_name} (VerifierDlls)"),
                        raw_command: verifier,
                        launch_location: launch_loc.clone(),
                        enabled: true,
                        arch,
                        description: Some("IFEO VerifierDlls Injection".to_string()),
                        publisher: None,
                        clsid_hint: None,
                        source: EntrySource::RegistryValue {
                            hive: RegistryHive::Hklm,
                            key_path: subkey.clone(),
                            value_name: "VerifierDlls".to_string(),
                            wow64_64: view.is_wow64_64(),
                            disabled_subkey: None,
                        },
                    },
                ));
            }
            // GlobalFlag with FLG_MONITOR_SILENT_PROCESS_EXIT (0x200) paired with SilentProcessExit\<exe>
            if let Some(gf) = ctx.read_u32(RegistryHive::Hklm, &subkey, "GlobalFlag", view)
                && (gf & 0x0200) != 0
            {
                let spe_sub = format!(
                    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\{exe_name}"
                );
                if let Some(mon) =
                    ctx.read_string(RegistryHive::Hklm, &spe_sub, "MonitorProcess", view)
                    && !mon.trim().is_empty()
                {
                    out.push(build_entry_in(
                        ctx,
                        EntrySpec {
                            category: AsepCategory::ImageHijacks,
                            entry_name: format!("{exe_name} (GlobalFlag SilentExit)"),
                            raw_command: mon,
                            launch_location: launch_loc.clone(),
                            enabled: true,
                            arch,
                            description: Some(format!(
                                "IFEO GlobalFlag=0x{gf:X} -> SilentProcessExit"
                            )),
                            publisher: None,
                            clsid_hint: None,
                            source: EntrySource::RegistryValue {
                                hive: RegistryHive::Hklm,
                                key_path: subkey.clone(),
                                value_name: "GlobalFlag".to_string(),
                                wow64_64: view.is_wow64_64(),
                                disabled_subkey: None,
                            },
                        },
                    ));
                }
            }
        }
    }

    // SilentProcessExit MonitorProcess
    let spe_root = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit";
    for view in [RegView::X64, RegView::X86] {
        let arch = view.to_wow_arch();
        let launch_loc = format_launch_loc(RegistryHive::Hklm, spe_root, arch);
        for exe_name in ctx.enum_subkeys(RegistryHive::Hklm, spe_root, view) {
            let subkey = format!(r"{spe_root}\{exe_name}");
            if let Some(mon) = ctx.read_string(RegistryHive::Hklm, &subkey, "MonitorProcess", view)
                && !mon.trim().is_empty()
            {
                out.push(build_entry_in(
                    ctx,
                    EntrySpec {
                        category: AsepCategory::ImageHijacks,
                        entry_name: format!("{exe_name} (SilentProcessExit)"),
                        raw_command: mon,
                        launch_location: launch_loc.clone(),
                        enabled: true,
                        arch,
                        description: Some("SilentProcessExit MonitorProcess".to_string()),
                        publisher: None,
                        clsid_hint: None,
                        source: EntrySource::RegistryValue {
                            hive: RegistryHive::Hklm,
                            key_path: subkey,
                            value_name: "MonitorProcess".to_string(),
                            wow64_64: view.is_wow64_64(),
                            disabled_subkey: None,
                        },
                    },
                ));
            }
        }
    }
}

fn collect_appcert_dlls(ctx: &RegContext, out: &mut Vec<AsepEntry>) {
    collect_reg_value_key_with(
        ctx,
        out,
        AsepCategory::BootExecute,
        RegistryHive::Hklm,
        r"SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls",
        RegView::Neutral,
    );
}

fn collect_clr_profilers(ctx: &RegContext, out: &mut Vec<AsepEntry>) {
    let env_locs = [
        (RegistryHive::Hkcu, r"Environment"),
        (
            RegistryHive::Hklm,
            r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
        ),
    ];
    for (hive, key_path) in env_locs {
        let enabled = ctx
            .read_string(hive, key_path, "COR_ENABLE_PROFILING", RegView::Neutral)
            .is_some_and(|v| v.trim() == "1");

        if let Some(prof_path) =
            ctx.read_string(hive, key_path, "COR_PROFILER_PATH", RegView::Neutral)
            && !prof_path.trim().is_empty()
        {
            out.push(build_entry_in(
                ctx,
                EntrySpec {
                    category: AsepCategory::ImageHijacks,
                    entry_name: format!("COR_PROFILER_PATH ({hive})"),
                    raw_command: prof_path,
                    launch_location: format!(r"{hive}\{key_path}"),
                    enabled,
                    arch: Wow64Arch::Neutral,
                    description: Some(".NET CLR Profiler Path Hijack".to_string()),
                    publisher: None,
                    clsid_hint: None,
                    source: EntrySource::RegistryValue {
                        hive,
                        key_path: key_path.to_string(),
                        value_name: "COR_PROFILER_PATH".to_string(),
                        wow64_64: true,
                        disabled_subkey: None,
                    },
                },
            ));
        }

        if let Some(prof_clsid) = ctx.read_string(hive, key_path, "COR_PROFILER", RegView::Neutral)
            && let Some(clsid) = extract_clsid(&prof_clsid)
        {
            out.push(build_entry_in(
                ctx,
                EntrySpec {
                    category: AsepCategory::ImageHijacks,
                    entry_name: format!("COR_PROFILER ({hive})"),
                    raw_command: clsid.clone(),
                    launch_location: format!(r"{hive}\{key_path}"),
                    enabled,
                    arch: Wow64Arch::X64,
                    description: Some(".NET CLR Profiler CLSID Hijack".to_string()),
                    publisher: None,
                    clsid_hint: Some(clsid),
                    source: EntrySource::RegistryValue {
                        hive,
                        key_path: key_path.to_string(),
                        value_name: "COR_PROFILER".to_string(),
                        wow64_64: true,
                        disabled_subkey: None,
                    },
                },
            ));
        }
    }
}
