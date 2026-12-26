// Copyright (C) 2026 HrshD1eux <hrshd1eux@proton.me>
// SPDX-License-Identifier: GPL-3.0-only

use crate::entry_builder::{EntrySpec, build_entry_in};
use crate::reg::{RegContext, RegView};
use allruns_core::{AsepCategory, AsepEntry, EntrySource, RegistryHive, Wow64Arch};

const SERVICES_ROOT: &str = r"SYSTEM\CurrentControlSet\Services";

/// Collects Kernel, File System, and Recognizer Drivers (types 0x01, 0x02, 0x08).
pub fn collect() -> Vec<AsepEntry> {
    collect_with(&RegContext::live())
}

pub fn collect_with(ctx: &RegContext) -> Vec<AsepEntry> {
    let mut entries = Vec::new();
    let subkeys = ctx.enum_subkeys(RegistryHive::Hklm, SERVICES_ROOT, RegView::Neutral);

    for drv_name in subkeys {
        let key_path = format!(r"{SERVICES_ROOT}\{drv_name}");
        let Some(svc_type) = ctx.read_u32(RegistryHive::Hklm, &key_path, "Type", RegView::Neutral)
        else {
            continue;
        };

        let is_driver = (svc_type & 0x0B) != 0;
        if !is_driver {
            continue;
        }

        let start_type = ctx
            .read_u32(RegistryHive::Hklm, &key_path, "Start", RegView::Neutral)
            .unwrap_or(3);
        let enabled = start_type != 4;

        let raw_img = ctx
            .read_string(RegistryHive::Hklm, &key_path, "ImagePath", RegView::Neutral)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!(r"System32\drivers\{drv_name}.sys"));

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

        entries.push(build_entry_in(
            ctx,
            EntrySpec {
                category: AsepCategory::Drivers,
                entry_name: drv_name.clone(),
                raw_command: raw_img,
                launch_location: format!(r"HKLM\{SERVICES_ROOT}\{drv_name}"),
                enabled,
                arch: Wow64Arch::Neutral,
                description,
                publisher: None,
                clsid_hint: None,
                source: EntrySource::Service {
                    service_name: drv_name,
                    start_type,
                    service_type: svc_type,
                    is_driver: true,
                    service_dll: None,
                },
            },
        ));
    }

    entries
}
