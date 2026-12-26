// Copyright (C) 2026 HrshD1eux <hrshd1eux@proton.me>
// SPDX-License-Identifier: GPL-3.0-only

use crate::model::{AsepCategory, AsepEntry, EntrySource};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardSeverity {
    Safe,
    Warning,
    Critical,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootGuardAssessment {
    pub is_guarded: bool,
    pub severity: GuardSeverity,
    pub reason: String,
}

const CRITICAL_BOOT_DRIVERS: &[&str] = &[
    "acpi",
    "ahci",
    "atapi",
    "cldflt",
    "cng",
    "disk",
    "ehstorclass",
    "fileinfo",
    "fltmgr",
    "fvevol",
    "iastor",
    "iorate",
    "ksecdd",
    "ksecpkg",
    "luafv",
    "mountmgr",
    "mup",
    "ndis",
    "ntfs",
    "nvme",
    "partmgr",
    "pci",
    "pcw",
    "pdc",
    "rdyboost",
    "refs",
    "storahci",
    "stornvme",
    "storport",
    "tcpip",
    "vdrvroot",
    "volmgr",
    "volmgrx",
    "volsnap",
    "volume",
    "wdboot",
    "wdfilter",
    "wfplwfs",
    "wof",
];

const CRITICAL_CORE_SERVICES: &[&str] = &[
    "bfe",
    "brokerinfrastructure",
    "cryptsvc",
    "dcomlaunch",
    "dhcp",
    "dnscache",
    "eventlog",
    "gpsvc",
    "lsm",
    "mpssvc",
    "nsi",
    "plugplay",
    "power",
    "profsvc",
    "rpcss",
    "samss",
    "schedule",
    "securityhealthservice",
    "state",
    "systemeventsbroker",
    "trustedinstaller",
    "usermanager",
    "windefend",
    "winmgmt",
];

const CRITICAL_LSA_PACKAGES: &[&str] = &[
    "cloudap", "kerberos", "msv1_0", "negoexts", "pku2u", "rassfm", "scecli", "schannel", "tspkg",
    "wdigest",
];

/// Evaluates whether disabling or deleting `entry` could break Windows boot, logon, or core security.
pub fn assess_boot_guard(entry: &AsepEntry) -> BootGuardAssessment {
    let name_lower = entry.entry_name.to_ascii_lowercase();
    let loc_lower = entry.launch_location.to_ascii_lowercase();

    // 1. Winlogon critical shell / userinit values
    if entry.category == AsepCategory::Winlogon
        && matches!(
            name_lower.as_str(),
            "userinit" | "shell" | "vmapplet" | "mpnotify"
        )
    {
        return BootGuardAssessment {
            is_guarded: true,
            severity: GuardSeverity::Critical,
            reason: format!(
                "Winlogon '{}' controls the Windows interactive logon/desktop shell. Disabling or deleting it can prevent signing into Windows.",
                entry.entry_name
            ),
        };
    }

    // 2. BootExecute / KnownDLLs
    if entry.category == AsepCategory::BootExecute {
        return BootGuardAssessment {
            is_guarded: true,
            severity: GuardSeverity::Critical,
            reason: "Session Manager BootExecute runs native programs before Windows finishes booting (e.g. autocheck). Modifying it may cause boot failure.".to_string(),
        };
    }
    if entry.category == AsepCategory::KnownDlls {
        return BootGuardAssessment {
            is_guarded: true,
            severity: GuardSeverity::Critical,
            reason: "KnownDLLs are core Windows system DLL mappings required by Win32 processes at startup.".to_string(),
        };
    }

    // 3. Boot / System drivers (Start == 0 or 1, or core storage/filesystem drivers)
    if entry.category == AsepCategory::Drivers
        && let EntrySource::Service {
            service_name,
            start_type,
            ..
        } = &entry.source
    {
        let svc_lower = service_name.to_ascii_lowercase();
        if *start_type == 0
            || *start_type == 1
            || CRITICAL_BOOT_DRIVERS.contains(&svc_lower.as_str())
        {
            return BootGuardAssessment {
                is_guarded: true,
                severity: GuardSeverity::Critical,
                reason: format!(
                    "Kernel/filesystem driver '{}' (Start={}) is loaded early during Windows boot. Disabling it can cause an INACCESSIBLE_BOOT_DEVICE BSOD.",
                    service_name, start_type
                ),
            };
        }
    }

    // 4. Core Windows Services
    if entry.category == AsepCategory::Services
        && let EntrySource::Service { service_name, .. } = &entry.source
    {
        let svc_lower = service_name.to_ascii_lowercase();
        if CRITICAL_CORE_SERVICES
            .iter()
            .any(|c| c.eq_ignore_ascii_case(&svc_lower))
        {
            return BootGuardAssessment {
                is_guarded: true,
                severity: GuardSeverity::Critical,
                reason: format!(
                    "Service '{}' is a core Windows system service required for OS stability, RPC, or authentication.",
                    service_name
                ),
            };
        }
    }

    // 5. Microsoft-signed LSA Authentication / Notification / Security packages
    if entry.category == AsepCategory::LsaSecurity {
        let is_core_pkg = CRITICAL_LSA_PACKAGES.iter().any(|p| name_lower == *p);
        if is_core_pkg || (entry.is_microsoft_entry() && loc_lower.contains("\\lsa")) {
            return BootGuardAssessment {
                is_guarded: true,
                severity: GuardSeverity::Critical,
                reason: format!(
                    "LSA Security Package '{}' is loaded by LSASS during authentication. Removing a required package can break Windows logon.",
                    entry.entry_name
                ),
            };
        }
    }

    // 6. Non-critical Microsoft/Windows OS entries still warrant a soft warning when deleting
    if entry.is_microsoft_entry() && entry.is_windows_entry() {
        return BootGuardAssessment {
            is_guarded: false,
            severity: GuardSeverity::Warning,
            reason:
                "This is a Microsoft Windows OS component. Verify before disabling or deleting."
                    .to_string(),
        };
    }

    BootGuardAssessment {
        is_guarded: false,
        severity: GuardSeverity::Safe,
        reason: String::new(),
    }
}
