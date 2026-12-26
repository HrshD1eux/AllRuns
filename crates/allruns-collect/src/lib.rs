// Copyright (C) 2026 HrshD1eux <hrshd1eux@proton.me>
// SPDX-License-Identifier: GPL-3.0-only

pub mod bits;
pub mod boot_execute;
pub mod codecs;
pub mod cross_platform;
pub mod drivers;
pub mod entry_builder;
pub mod explorer;
pub mod logon;
pub mod lsa_network;
pub mod mutate;
pub mod office_misc;
pub mod reg;
pub mod services;
pub mod tasks;
pub mod wmi;

use allruns_core::{AsepCategory, AsepEntry};
#[cfg(windows)]
use rayon::prelude::*;

pub use mutate::{
    MutateError, delete_entry, export_entry_reg, is_elevated, relaunch_elevated,
    requires_elevation, revert_undo_record, set_entry_enabled,
};
pub use reg::{
    RegContext, RegContextError, ScanTarget, UserProfileInfo, enumerate_offline_user_hives,
    enumerate_user_profiles,
};

/// Options controlling which persistence collectors run and against which target system.
#[derive(Debug, Clone, Default)]
pub struct CollectOptions {
    /// If `Some`, collect only the specified category.
    pub category: Option<AsepCategory>,
    /// Live current user, alternate `HKU\<SID>`, or offline Windows directory.
    pub target: ScanTarget,
}

/// Runs all selected collectors against the configured `ScanTarget`.
pub fn collect_all_for_target(opts: &CollectOptions) -> Result<Vec<AsepEntry>, RegContextError> {
    #[cfg(not(windows))]
    {
        let _ = &opts.target;
        let mut all = cross_platform::collect_unix();
        if let Some(wanted) = opts.category {
            all.retain(|e| e.category == wanted);
        }
        Ok(all)
    }

    #[cfg(windows)]
    {
        let ctx = match &opts.target {
            ScanTarget::LiveCurrentUser => RegContext::live(),
            ScanTarget::LiveUserSid(sid) => RegContext::live_user_sid(sid.clone()),
            ScanTarget::OfflineWindowsDir {
                windows_dir,
                user_ntuser_dat,
            } => RegContext::open_offline(windows_dir, user_ntuser_dat.as_deref())?,
        };

        type CollectorFn = fn(&RegContext) -> Vec<AsepEntry>;

        let collectors: Vec<(CollectorFn, &[AsepCategory])> = vec![
            (
                logon::collect_with,
                &[AsepCategory::Logon, AsepCategory::Winlogon],
            ),
            (explorer::collect_with, &[AsepCategory::Explorer]),
            (services::collect_with, &[AsepCategory::Services]),
            (drivers::collect_with, &[AsepCategory::Drivers]),
            (tasks::collect_with, &[AsepCategory::ScheduledTasks]),
            (codecs::collect_with, &[AsepCategory::Codecs]),
            (
                boot_execute::collect_with,
                &[
                    AsepCategory::BootExecute,
                    AsepCategory::KnownDlls,
                    AsepCategory::AppInit,
                    AsepCategory::ImageHijacks,
                ],
            ),
            (
                lsa_network::collect_with,
                &[
                    AsepCategory::LsaSecurity,
                    AsepCategory::Winsock,
                    AsepCategory::PrintMonitors,
                ],
            ),
            (wmi::collect_with, &[AsepCategory::Wmi]),
            (bits::collect_with, &[AsepCategory::BitsJobs]),
            (
                office_misc::collect_with,
                &[
                    AsepCategory::Office,
                    AsepCategory::FontDrivers,
                    AsepCategory::Winlogon,
                    AsepCategory::SidebarGadgets,
                ],
            ),
        ];

        let active: Vec<CollectorFn> = collectors
            .into_iter()
            .filter(|(_, cats)| match opts.category {
                None => true,
                Some(wanted) => cats.contains(&wanted),
            })
            .map(|(f, _)| f)
            .collect();

        let mut all: Vec<AsepEntry> = active
            .into_par_iter()
            .flat_map(|collector| collector(&ctx))
            .collect();

        if let Some(wanted) = opts.category {
            all.retain(|e| e.category == wanted);
        }

        all.sort_by(|a, b| {
            a.category
                .cmp(&b.category)
                .then_with(|| {
                    a.entry_name
                        .to_ascii_lowercase()
                        .cmp(&b.entry_name.to_ascii_lowercase())
                })
                .then_with(|| a.launch_location.cmp(&b.launch_location))
        });

        Ok(all)
    }
}

/// Convenience wrapper collecting against the current live system.
pub fn collect_all(opts: &CollectOptions) -> Vec<AsepEntry> {
    collect_all_for_target(opts).unwrap_or_default()
}
