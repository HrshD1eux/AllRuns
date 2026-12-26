// Copyright (C) 2026 HrshD1eux <hrshd1eux@proton.me>
// SPDX-License-Identifier: GPL-3.0-only

use crate::entry_builder::{EntrySpec, build_entry_in};
use crate::logon::{collect_reg_value_key_with, format_launch_loc_with};
use crate::reg::{RegContext, RegView, parse_list_items};
use allruns_core::{AsepCategory, AsepEntry, EntrySource, RegistryHive, ValueListKind, Wow64Arch};

/// Collects LSA Security/Auth/Notification/SubAuth Packages, SecurityProviders,
/// Winsock Layered Service Providers (`Protocol_Catalog9` & `NameSpace_Catalog5`),
/// Network Providers, NetSh Helper DLLs, Print Monitors, and Print Processors.
pub fn collect() -> Vec<AsepEntry> {
    collect_with(&RegContext::live())
}

pub fn collect_with(ctx: &RegContext) -> Vec<AsepEntry> {
    let mut entries = Vec::new();
    collect_lsa_security(ctx, &mut entries);
    collect_winsock(ctx, &mut entries);
    collect_network_providers(ctx, &mut entries);
    collect_netsh_helpers(ctx, &mut entries);
    collect_print_monitors_and_processors(ctx, &mut entries);
    entries
}

fn collect_lsa_security(ctx: &RegContext, out: &mut Vec<AsepEntry>) {
    // 1. SecurityProviders (comma-separated)
    let sp_key = r"SYSTEM\CurrentControlSet\Control\SecurityProviders";
    let sp_disabled = format!(r"{sp_key}\AutorunsDisabled");
    if let Some(item) = ctx.read_value(
        RegistryHive::Hklm,
        sp_key,
        "SecurityProviders",
        RegView::Neutral,
    ) {
        for pkg in parse_list_items(&item, ValueListKind::CommaSeparated) {
            let dll = ensure_dll_ext(&pkg);
            out.push(build_entry_in(
                ctx,
                EntrySpec {
                    category: AsepCategory::LsaSecurity,
                    entry_name: pkg.clone(),
                    raw_command: format!(r"%SystemRoot%\System32\{dll}"),
                    launch_location: format!(r"HKLM\{sp_key}"),
                    enabled: true,
                    arch: Wow64Arch::Neutral,
                    description: Some("Security Provider".to_string()),
                    publisher: None,
                    clsid_hint: None,
                    source: EntrySource::RegistryValueItem {
                        hive: RegistryHive::Hklm,
                        key_path: sp_key.to_string(),
                        value_name: "SecurityProviders".to_string(),
                        item_value: pkg,
                        delimiter: ValueListKind::CommaSeparated,
                        wow64_64: true,
                        disabled: false,
                    },
                },
            ));
        }
    }
    if let Some(dis) = ctx.read_value(
        RegistryHive::Hklm,
        &sp_disabled,
        "SecurityProviders",
        RegView::Neutral,
    ) {
        for pkg in parse_list_items(&dis, ValueListKind::MultiSz) {
            let dll = ensure_dll_ext(&pkg);
            out.push(build_entry_in(
                ctx,
                EntrySpec {
                    category: AsepCategory::LsaSecurity,
                    entry_name: pkg.clone(),
                    raw_command: format!(r"%SystemRoot%\System32\{dll}"),
                    launch_location: format!(r"HKLM\{sp_key}"),
                    enabled: false,
                    arch: Wow64Arch::Neutral,
                    description: Some("Security Provider".to_string()),
                    publisher: None,
                    clsid_hint: None,
                    source: EntrySource::RegistryValueItem {
                        hive: RegistryHive::Hklm,
                        key_path: sp_key.to_string(),
                        value_name: "SecurityProviders".to_string(),
                        item_value: pkg,
                        delimiter: ValueListKind::CommaSeparated,
                        wow64_64: true,
                        disabled: true,
                    },
                },
            ));
        }
    }

    // 2. LSA Multi-String keys
    let lsa_keys = [
        (
            r"SYSTEM\CurrentControlSet\Control\Lsa",
            &[
                "Authentication Packages",
                "Notification Packages",
                "Security Packages",
            ][..],
        ),
        (
            r"SYSTEM\CurrentControlSet\Control\Lsa\OSConfig",
            &["Security Packages"][..],
        ),
    ];

    for (key_path, value_names) in lsa_keys {
        let disabled_key = format!(r"{key_path}\AutorunsDisabled");
        for val_name in value_names {
            if let Some(item) =
                ctx.read_value(RegistryHive::Hklm, key_path, val_name, RegView::Neutral)
            {
                for pkg in parse_list_items(&item, ValueListKind::MultiSz) {
                    if pkg.is_empty() || pkg == "\"\"" {
                        continue;
                    }
                    let dll = ensure_dll_ext(&pkg);
                    let raw_cmd = if dll.contains(['\\', '/']) {
                        dll
                    } else {
                        format!(r"%SystemRoot%\System32\{dll}")
                    };
                    out.push(build_entry_in(
                        ctx,
                        EntrySpec {
                            category: AsepCategory::LsaSecurity,
                            entry_name: pkg.clone(),
                            raw_command: raw_cmd,
                            launch_location: format!(r"HKLM\{key_path}\{val_name}"),
                            enabled: true,
                            arch: Wow64Arch::Neutral,
                            description: Some(format!("LSA {val_name}")),
                            publisher: None,
                            clsid_hint: None,
                            source: EntrySource::RegistryValueItem {
                                hive: RegistryHive::Hklm,
                                key_path: key_path.to_string(),
                                value_name: (*val_name).to_string(),
                                item_value: pkg,
                                delimiter: ValueListKind::MultiSz,
                                wow64_64: true,
                                disabled: false,
                            },
                        },
                    ));
                }
            }

            if let Some(dis) = ctx.read_value(
                RegistryHive::Hklm,
                &disabled_key,
                val_name,
                RegView::Neutral,
            ) {
                for pkg in parse_list_items(&dis, ValueListKind::MultiSz) {
                    let dll = ensure_dll_ext(&pkg);
                    let raw_cmd = if dll.contains(['\\', '/']) {
                        dll
                    } else {
                        format!(r"%SystemRoot%\System32\{dll}")
                    };
                    out.push(build_entry_in(
                        ctx,
                        EntrySpec {
                            category: AsepCategory::LsaSecurity,
                            entry_name: pkg.clone(),
                            raw_command: raw_cmd,
                            launch_location: format!(r"HKLM\{key_path}\{val_name}"),
                            enabled: false,
                            arch: Wow64Arch::Neutral,
                            description: Some(format!("LSA {val_name}")),
                            publisher: None,
                            clsid_hint: None,
                            source: EntrySource::RegistryValueItem {
                                hive: RegistryHive::Hklm,
                                key_path: key_path.to_string(),
                                value_name: (*val_name).to_string(),
                                item_value: pkg,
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

    // 3. LSA SubAuthentication packages (`Control\Lsa\SubAuth`)
    collect_reg_value_key_with(
        ctx,
        out,
        AsepCategory::LsaSecurity,
        RegistryHive::Hklm,
        r"SYSTEM\CurrentControlSet\Control\Lsa\SubAuth",
        RegView::Neutral,
    );
}

fn ensure_dll_ext(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".dll") {
        name.to_string()
    } else {
        format!("{name}.dll")
    }
}

/// Decodes a Winsock `Protocol_Catalog9` `PackedCatalogItem` binary blob into
/// `(dll_path, optional_wsaprotocol_infow_szProtocol)`.
pub fn parse_winsock_packed_item(bytes: &[u8]) -> Option<(String, Option<String>)> {
    if bytes.is_empty() {
        return None;
    }
    let max_len = bytes.len().min(260);
    let end = bytes[..max_len]
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(max_len);
    let dll_path = String::from_utf8_lossy(&bytes[..end]).trim().to_string();
    if dll_path.is_empty() {
        return None;
    }

    // Offset 260 contains WSAPROTOCOL_INFOW (szProtocol UTF-16LE[256] starts at +116 -> byte 376..888).
    let protocol_name = if bytes.len() >= 376 + 2 {
        #[cfg(windows)]
        let decoded = {
            use windows::Win32::Networking::WinSock::WSAPROTOCOL_INFOW;
            let struct_size = std::mem::size_of::<WSAPROTOCOL_INFOW>();
            if bytes.len() >= 260 + struct_size {
                let info = unsafe {
                    std::ptr::read_unaligned(bytes[260..].as_ptr().cast::<WSAPROTOCOL_INFOW>())
                };
                let sz = info.szProtocol;
                let n_end = sz.iter().position(|&c| c == 0).unwrap_or(sz.len());
                let s = String::from_utf16_lossy(&sz[..n_end]).trim().to_string();
                (!s.is_empty()).then_some(s)
            } else {
                decode_utf16_slice_at(&bytes[376..bytes.len().min(376 + 512)])
            }
        };
        #[cfg(not(windows))]
        let decoded = decode_utf16_slice_at(&bytes[376..bytes.len().min(376 + 512)]);
        decoded
    } else {
        None
    };

    Some((dll_path, protocol_name))
}

fn decode_utf16_slice_at(bytes: &[u8]) -> Option<String> {
    let u16_len = bytes.len() / 2;
    let mut units = Vec::with_capacity(u16_len);
    for c in bytes[..u16_len * 2].chunks_exact(2) {
        let u = u16::from_le_bytes([c[0], c[1]]);
        if u == 0 {
            break;
        }
        units.push(u);
    }
    let s = String::from_utf16_lossy(&units).trim().to_string();
    (!s.is_empty()).then_some(s)
}

fn collect_winsock(ctx: &RegContext, out: &mut Vec<AsepEntry>) {
    let catalog_bases = [
        r"SYSTEM\CurrentControlSet\Services\WinSock2\Parameters\Protocol_Catalog9\Catalog_Entries",
        r"SYSTEM\CurrentControlSet\Services\WinSock2\Parameters\Protocol_Catalog9\Catalog_Entries64",
        r"SYSTEM\CurrentControlSet\Services\WinSock2\Parameters\NameSpace_Catalog5\Catalog_Entries",
        r"SYSTEM\CurrentControlSet\Services\WinSock2\Parameters\NameSpace_Catalog5\Catalog_Entries64",
    ];

    for base in catalog_bases {
        let is_64 = base.ends_with("64");
        let arch = if is_64 {
            Wow64Arch::X64
        } else {
            Wow64Arch::X86
        };

        for (scan_root, enabled) in [
            (base.to_string(), true),
            (format!(r"{base}\AutorunsDisabled"), false),
        ] {
            for sub in ctx.enum_subkeys(RegistryHive::Hklm, &scan_root, RegView::Neutral) {
                if sub.eq_ignore_ascii_case("AutorunsDisabled") {
                    continue;
                }
                let entry_key = format!(r"{scan_root}\{sub}");
                if let Some(lib_path) = ctx.read_string(
                    RegistryHive::Hklm,
                    &entry_key,
                    "LibraryPath",
                    RegView::Neutral,
                ) {
                    let disp = ctx
                        .read_string(
                            RegistryHive::Hklm,
                            &entry_key,
                            "DisplayString",
                            RegView::Neutral,
                        )
                        .unwrap_or_else(|| sub.clone());
                    out.push(build_entry_in(
                        ctx,
                        EntrySpec {
                            category: AsepCategory::Winsock,
                            entry_name: disp,
                            raw_command: lib_path,
                            launch_location: format!(r"HKLM\{base}"),
                            enabled,
                            arch,
                            description: Some("Winsock NameSpace Provider".to_string()),
                            publisher: None,
                            clsid_hint: None,
                            source: EntrySource::RegistryKey {
                                hive: RegistryHive::Hklm,
                                key_path: format!(r"{base}\{sub}"),
                                wow64_64: is_64,
                                disabled_subkey: (!enabled).then(|| "AutorunsDisabled".to_string()),
                            },
                        },
                    ));
                } else if let Some(packed) = ctx.read_value(
                    RegistryHive::Hklm,
                    &entry_key,
                    "PackedCatalogItem",
                    RegView::Neutral,
                ) && packed.is_binary()
                    && let Some((dll_path, proto_name)) =
                        parse_winsock_packed_item(&packed.raw_bytes)
                {
                    out.push(build_entry_in(
                        ctx,
                        EntrySpec {
                            category: AsepCategory::Winsock,
                            entry_name: proto_name
                                .unwrap_or_else(|| format!("Protocol Entry {sub}")),
                            raw_command: dll_path,
                            launch_location: format!(r"HKLM\{base}"),
                            enabled,
                            arch,
                            description: Some(format!("Winsock Protocol Provider ({sub})")),
                            publisher: None,
                            clsid_hint: None,
                            source: EntrySource::RegistryKey {
                                hive: RegistryHive::Hklm,
                                key_path: format!(r"{base}\{sub}"),
                                wow64_64: is_64,
                                disabled_subkey: (!enabled).then(|| "AutorunsDisabled".to_string()),
                            },
                        },
                    ));
                }
            }
        }
    }
}

fn collect_network_providers(ctx: &RegContext, out: &mut Vec<AsepEntry>) {
    let order_key = r"SYSTEM\CurrentControlSet\Control\NetworkProvider\Order";
    let Some(order) = ctx.read_string(
        RegistryHive::Hklm,
        order_key,
        "ProviderOrder",
        RegView::Neutral,
    ) else {
        return;
    };
    for provider in order.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let np_key = format!(r"SYSTEM\CurrentControlSet\Services\{provider}\NetworkProvider");
        if let Some(dll) = ctx.read_string(
            RegistryHive::Hklm,
            &np_key,
            "ProviderPath",
            RegView::Neutral,
        ) && !dll.trim().is_empty()
        {
            let disp = ctx
                .read_string(RegistryHive::Hklm, &np_key, "Name", RegView::Neutral)
                .unwrap_or_else(|| provider.to_string());
            out.push(build_entry_in(
                ctx,
                EntrySpec {
                    category: AsepCategory::LsaSecurity,
                    entry_name: disp,
                    raw_command: dll,
                    launch_location: format!(r"HKLM\{order_key}"),
                    enabled: true,
                    arch: Wow64Arch::Neutral,
                    description: Some("Windows Network Provider".to_string()),
                    publisher: None,
                    clsid_hint: None,
                    source: EntrySource::RegistryKey {
                        hive: RegistryHive::Hklm,
                        key_path: np_key,
                        wow64_64: true,
                        disabled_subkey: None,
                    },
                },
            ));
        }
    }
}

fn collect_netsh_helpers(ctx: &RegContext, out: &mut Vec<AsepEntry>) {
    let netsh_key = r"SOFTWARE\Microsoft\NetSh";
    for view in [RegView::X64, RegView::X86] {
        let arch = view.to_wow_arch();
        let launch_loc = format_launch_loc_with(ctx, RegistryHive::Hklm, netsh_key, arch);
        for val in ctx.enum_values(RegistryHive::Hklm, netsh_key, view) {
            if val.name.is_empty() {
                continue;
            }
            if let Some(dll) = val.as_string()
                && !dll.trim().is_empty()
            {
                let raw_cmd = if dll.contains(['\\', '/']) {
                    dll
                } else {
                    format!(r"%SystemRoot%\System32\{dll}")
                };
                out.push(build_entry_in(
                    ctx,
                    EntrySpec {
                        category: AsepCategory::Winsock,
                        entry_name: format!("NetSh: {}", val.name),
                        raw_command: raw_cmd,
                        launch_location: launch_loc.clone(),
                        enabled: true,
                        arch,
                        description: Some("NetSh Helper DLL".to_string()),
                        publisher: None,
                        clsid_hint: None,
                        source: EntrySource::RegistryValue {
                            hive: RegistryHive::Hklm,
                            key_path: netsh_key.to_string(),
                            value_name: val.name,
                            wow64_64: view.is_wow64_64(),
                            disabled_subkey: None,
                        },
                    },
                ));
            }
        }
    }
}

fn collect_print_monitors_and_processors(ctx: &RegContext, out: &mut Vec<AsepEntry>) {
    let root = r"SYSTEM\CurrentControlSet\Control\Print\Monitors";
    let launch_loc = format!(r"HKLM\{root}");

    for monitor_name in ctx.enum_subkeys(RegistryHive::Hklm, root, RegView::Neutral) {
        if monitor_name.eq_ignore_ascii_case("AutorunsDisabled") {
            continue;
        }
        let subkey = format!(r"{root}\{monitor_name}");
        let Some(driver_dll) =
            ctx.read_string(RegistryHive::Hklm, &subkey, "Driver", RegView::Neutral)
        else {
            continue;
        };
        if driver_dll.trim().is_empty() {
            continue;
        }
        let raw_cmd = if driver_dll.contains(['\\', '/']) {
            driver_dll
        } else {
            format!(r"%SystemRoot%\System32\{driver_dll}")
        };
        out.push(build_entry_in(
            ctx,
            EntrySpec {
                category: AsepCategory::PrintMonitors,
                entry_name: monitor_name.clone(),
                raw_command: raw_cmd,
                launch_location: launch_loc.clone(),
                enabled: true,
                arch: Wow64Arch::Neutral,
                description: Some("Windows Print Monitor DLL".to_string()),
                publisher: None,
                clsid_hint: None,
                source: EntrySource::RegistryKey {
                    hive: RegistryHive::Hklm,
                    key_path: subkey,
                    wow64_64: true,
                    disabled_subkey: None,
                },
            },
        ));
    }

    // Print Processors (`Windows x64` / `Windows NT x86`)
    for env_arch in ["Windows x64", "Windows NT x86"] {
        let proc_root = format!(
            r"SYSTEM\CurrentControlSet\Control\Print\Environments\{env_arch}\Print Processors"
        );
        let proc_loc = format!(r"HKLM\{proc_root}");
        let arch = if env_arch.contains("x64") {
            Wow64Arch::X64
        } else {
            Wow64Arch::X86
        };
        for proc_name in ctx.enum_subkeys(RegistryHive::Hklm, &proc_root, RegView::Neutral) {
            let subkey = format!(r"{proc_root}\{proc_name}");
            let Some(dll) =
                ctx.read_string(RegistryHive::Hklm, &subkey, "Driver", RegView::Neutral)
            else {
                continue;
            };
            if dll.trim().is_empty() {
                continue;
            }
            let raw_cmd = if dll.contains(['\\', '/']) {
                dll
            } else {
                format!(r"%SystemRoot%\System32\spool\prtprocs\x64\{dll}")
            };
            out.push(build_entry_in(
                ctx,
                EntrySpec {
                    category: AsepCategory::PrintMonitors,
                    entry_name: proc_name,
                    raw_command: raw_cmd,
                    launch_location: proc_loc.clone(),
                    enabled: true,
                    arch,
                    description: Some(format!("Print Processor ({env_arch})")),
                    publisher: None,
                    clsid_hint: None,
                    source: EntrySource::RegistryKey {
                        hive: RegistryHive::Hklm,
                        key_path: subkey,
                        wow64_64: arch != Wow64Arch::X86,
                        disabled_subkey: None,
                    },
                },
            ));
        }
    }
}
