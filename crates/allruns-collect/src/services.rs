// Copyright (C) 2026 HrshD1eux <hrshd1eux@proton.me>
// SPDX-License-Identifier: GPL-3.0-only

use crate::entry_builder::{EntrySpec, build_entry_in};
use crate::reg::{RegContext, RegView};
use allruns_core::{AsepCategory, AsepEntry, EntrySource, RegistryHive, Wow64Arch};

const SERVICES_ROOT: &str = r"SYSTEM\CurrentControlSet\Services";

/// Collects Win32 Services (types 0x10 OwnProcess and 0x20 ShareProcess) including
/// `Parameters\ServiceDll` resolution for `svchost.exe`-hosted services.
pub fn collect() -> Vec<AsepEntry> {
    collect_with(&RegContext::live())
}

pub fn collect_with(ctx: &RegContext) -> Vec<AsepEntry> {
    let mut entries = Vec::new();
    let subkeys = ctx.enum_subkeys(RegistryHive::Hklm, SERVICES_ROOT, RegView::Neutral);

    for svc_name in subkeys {
        let key_path = format!(r"{SERVICES_ROOT}\{svc_name}");
        let Some(svc_type) = ctx.read_u32(RegistryHive::Hklm, &key_path, "Type", RegView::Neutral)
        else {
            continue;
        };

        let is_win32 = (svc_type & 0x30) != 0;
        if !is_win32 {
            continue;
        }

        let start_type = ctx
            .read_u32(RegistryHive::Hklm, &key_path, "Start", RegView::Neutral)
            .unwrap_or(3);
        let enabled = start_type != 4;

        let image_path_val =
            ctx.read_string(RegistryHive::Hklm, &key_path, "ImagePath", RegView::Neutral);
        let params_key = format!(r"{key_path}\Parameters");
        let service_dll = ctx.read_string(
            RegistryHive::Hklm,
            &params_key,
            "ServiceDll",
            RegView::Neutral,
        );

        let display_name = ctx
            .read_string(
                RegistryHive::Hklm,
                &key_path,
                "DisplayName",
                RegView::Neutral,
            )
            .filter(|s| !s.is_empty() && !s.starts_with('@'));
        let description = ctx
            .read_string(
                RegistryHive::Hklm,
                &key_path,
                "Description",
                RegView::Neutral,
            )
            .filter(|s| !s.is_empty() && !s.starts_with('@'))
            .or(display_name);

        let raw_cmd = if let Some(dll) = &service_dll
            && !dll.trim().is_empty()
        {
            dll.clone()
        } else if let Some(img) = &image_path_val {
            img.clone()
        } else {
            continue;
        };

        entries.push(build_entry_in(
            ctx,
            EntrySpec {
                category: AsepCategory::Services,
                entry_name: svc_name.clone(),
                raw_command: raw_cmd,
                launch_location: format!(r"HKLM\{SERVICES_ROOT}\{svc_name}"),
                enabled,
                arch: Wow64Arch::Neutral,
                description,
                publisher: None,
                clsid_hint: None,
                source: EntrySource::Service {
                    service_name: svc_name,
                    start_type,
                    service_type: svc_type,
                    is_driver: false,
                    service_dll,
                },
            },
        ));
    }

    entries
}
