// Copyright (C) 2026 HrshD1eux <hrshd1eux@proton.me>
// SPDX-License-Identifier: GPL-3.0-only

use allruns_core::{
    AsepCategory, AsepEntry, EntryStatus, PeMachine, RiskFlag, Wow64Arch, assess_boot_guard,
};

const USER_WRITABLE_FRAGMENTS: &[&str] = &[
    r"\appdata\local\temp",
    r"\windows\temp",
    r"\temp\",
    r"\appdata\roaming\",
    r"\appdata\local\",
    r"\users\public\",
    r"\programdata\",
];

const LOLBIN_EXES: &[&str] = &[
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "wscript.exe",
    "cscript.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "msbuild.exe",
    "installutil.exe",
];

/// Evaluates read-only informational security heuristics for an entry.
pub fn evaluate_risk_flags(entry: &AsepEntry) -> Vec<RiskFlag> {
    let mut flags = Vec::new();

    if entry.status == EntryStatus::MissingFile {
        flags.push(RiskFlag::MissingBinary);
    }

    if entry.category == AsepCategory::Wmi {
        flags.push(RiskFlag::WmiPersistence);
    }

    if entry.category == AsepCategory::ImageHijacks {
        flags.push(RiskFlag::ImageHijackDebugger);
    }

    if assess_boot_guard(entry).is_guarded {
        flags.push(RiskFlag::CriticalBootEntry);
    }

    if !entry.signature.status.is_trusted()
        && let Some(img) = &entry.image_path
    {
        let lower = img.to_ascii_lowercase();
        if USER_WRITABLE_FRAGMENTS
            .iter()
            .any(|frag| lower.contains(frag))
        {
            flags.push(RiskFlag::UnsignedInUserWritableDir);
        }
    }

    let img_name = entry
        .image_path
        .as_deref()
        .and_then(|p| p.rsplit(['\\', '/']).next())
        .unwrap_or("")
        .to_ascii_lowercase();
    if LOLBIN_EXES.iter().any(|l| img_name == *l) {
        flags.push(RiskFlag::LolbinCommandLine);
    }

    let raw_lower = entry.raw_command.to_ascii_lowercase();
    if raw_lower.contains(" -enc")
        || raw_lower.contains(" -encodedcommand")
        || raw_lower.contains("frombase64string")
        || raw_lower.contains("invoke-expression")
        || raw_lower.contains("javascript:")
        || raw_lower.contains("vbscript:")
    {
        flags.push(RiskFlag::ObfuscatedScriptHost);
    }

    if let Some(pe_arch) = entry.pe_metadata.pe_arch {
        let mismatch = matches!(
            (entry.arch, pe_arch),
            (Wow64Arch::X64, PeMachine::X86) | (Wow64Arch::X86, PeMachine::X64)
        );
        if mismatch {
            flags.push(RiskFlag::ArchMismatch);
        }
    }

    flags
}
