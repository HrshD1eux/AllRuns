// Copyright (C) 2026 HrshD1eux <hrshd1eux@proton.me>
// SPDX-License-Identifier: GPL-3.0-only

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Persistence (ASEP) categories matching Sysinternals Autoruns coverage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AsepCategory {
    Logon,
    Explorer,
    ScheduledTasks,
    Services,
    Drivers,
    Codecs,
    BootExecute,
    ImageHijacks,
    AppInit,
    KnownDlls,
    Winlogon,
    LsaSecurity,
    Winsock,
    PrintMonitors,
    Wmi,
    Office,
    BitsJobs,
    FontDrivers,
    SidebarGadgets,
}

impl AsepCategory {
    /// Returns all categories in canonical display order.
    pub const fn all() -> &'static [AsepCategory] {
        &[
            Self::Logon,
            Self::Explorer,
            Self::ScheduledTasks,
            Self::Services,
            Self::Drivers,
            Self::Codecs,
            Self::BootExecute,
            Self::ImageHijacks,
            Self::AppInit,
            Self::KnownDlls,
            Self::Winlogon,
            Self::LsaSecurity,
            Self::Winsock,
            Self::PrintMonitors,
            Self::Wmi,
            Self::Office,
            Self::BitsJobs,
            Self::FontDrivers,
            Self::SidebarGadgets,
        ]
    }

    pub const fn slug(self) -> &'static str {
        match self {
            Self::Logon => "logon",
            Self::Explorer => "explorer",
            Self::ScheduledTasks => "tasks",
            Self::Services => "services",
            Self::Drivers => "drivers",
            Self::Codecs => "codecs",
            Self::BootExecute => "boot_execute",
            Self::ImageHijacks => "ifeo",
            Self::AppInit => "appinit",
            Self::KnownDlls => "known_dlls",
            Self::Winlogon => "winlogon",
            Self::LsaSecurity => "lsa",
            Self::Winsock => "winsock",
            Self::PrintMonitors => "print_monitors",
            Self::Wmi => "wmi",
            Self::Office => "office",
            Self::BitsJobs => "bits",
            Self::FontDrivers => "font_drivers",
            Self::SidebarGadgets => "sidebar",
        }
    }

    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Logon => "Logon",
            Self::Explorer => "Explorer",
            Self::ScheduledTasks => "Scheduled Tasks",
            Self::Services => "Services",
            Self::Drivers => "Drivers",
            Self::Codecs => "Codecs",
            Self::BootExecute => "Boot Execute",
            Self::ImageHijacks => "Image Hijacks",
            Self::AppInit => "AppInit",
            Self::KnownDlls => "KnownDLLs",
            Self::Winlogon => "Winlogon",
            Self::LsaSecurity => "LSA/Security",
            Self::Winsock => "Winsock",
            Self::PrintMonitors => "Print Monitors",
            Self::Wmi => "WMI",
            Self::Office => "Office",
            Self::BitsJobs => "BITS Jobs",
            Self::FontDrivers => "Font Drivers",
            Self::SidebarGadgets => "Sidebar Gadgets",
        }
    }

    /// Parses a category from CLI / query aliases (case-insensitive).
    pub fn parse_loose(raw: &str) -> Option<Self> {
        let s = raw.trim().to_ascii_lowercase().replace(['-', ' '], "_");
        match s.as_str() {
            "logon" | "startup" | "run" => Some(Self::Logon),
            "explorer" | "shell" | "bho" => Some(Self::Explorer),
            "task" | "tasks" | "scheduled_tasks" | "scheduledtasks" => Some(Self::ScheduledTasks),
            "service" | "services" | "svc" => Some(Self::Services),
            "driver" | "drivers" | "sys" => Some(Self::Drivers),
            "codec" | "codecs" | "drivers32" | "activesetup" => Some(Self::Codecs),
            "boot" | "boot_execute" | "bootexecute" => Some(Self::BootExecute),
            "ifeo" | "image_hijacks" | "imagehijacks" | "hijacks" => Some(Self::ImageHijacks),
            "appinit" | "appinit_dlls" => Some(Self::AppInit),
            "knowndlls" | "known_dlls" => Some(Self::KnownDlls),
            "winlogon" => Some(Self::Winlogon),
            "lsa" | "lsa_security" | "security" => Some(Self::LsaSecurity),
            "winsock" | "network" => Some(Self::Winsock),
            "print" | "print_monitors" | "printmonitors" => Some(Self::PrintMonitors),
            "wmi" => Some(Self::Wmi),
            "office" | "addins" => Some(Self::Office),
            "bits" | "bits_jobs" => Some(Self::BitsJobs),
            "font" | "fonts" | "font_drivers" => Some(Self::FontDrivers),
            "sidebar" | "gadgets" | "sidebar_gadgets" => Some(Self::SidebarGadgets),
            _ => None,
        }
    }
}

impl fmt::Display for AsepCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.display_name())
    }
}

/// Operational status of an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryStatus {
    Enabled,
    Disabled,
    MissingFile,
    Orphaned,
}

impl fmt::Display for EntryStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Enabled => f.write_str("Enabled"),
            Self::Disabled => f.write_str("Disabled"),
            Self::MissingFile => f.write_str("Missing File"),
            Self::Orphaned => f.write_str("Orphaned"),
        }
    }
}

/// Cryptographic signature verification state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureStatus {
    Verified,
    CatalogVerified,
    Unsigned,
    InvalidSignature,
    Revoked,
    Unknown,
}

impl SignatureStatus {
    pub const fn is_trusted(self) -> bool {
        matches!(self, Self::Verified | Self::CatalogVerified)
    }

    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Verified => "Verified",
            Self::CatalogVerified => "Verified (Catalog)",
            Self::Unsigned => "Not Signed",
            Self::InvalidSignature => "Invalid Signature",
            Self::Revoked => "Revoked",
            Self::Unknown => "Unknown",
        }
    }
}

impl fmt::Display for SignatureStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.display_name())
    }
}

/// How the signature was validated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TrustSource {
    EmbeddedAuthenticode,
    WindowsCatalog,
    #[default]
    Unknown,
    None,
}

/// Detailed Authenticode / Catalog signature metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureInfo {
    pub status: SignatureStatus,
    pub trust_source: TrustSource,
    pub subject_cn: Option<String>,
    pub issuer_cn: Option<String>,
    pub is_microsoft: bool,
    pub is_os_component: bool,
    pub timestamp: Option<String>,
    pub error_detail: Option<String>,
}

impl Default for SignatureInfo {
    fn default() -> Self {
        Self {
            status: SignatureStatus::Unknown,
            trust_source: TrustSource::Unknown,
            subject_cn: None,
            issuer_cn: None,
            is_microsoft: false,
            is_os_component: false,
            timestamp: None,
            error_detail: None,
        }
    }
}

/// PE COFF `IMAGE_FILE_HEADER.Machine` architecture parsed directly from the binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeMachine {
    X86,
    X64,
    Arm64,
    Other(u16),
}

impl fmt::Display for PeMachine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::X86 => f.write_str("x86"),
            Self::X64 => f.write_str("x64"),
            Self::Arm64 => f.write_str("ARM64"),
            Self::Other(m) => write!(f, "0x{m:04x}"),
        }
    }
}

/// Version resource block and COFF header info extracted from PE binary.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeMetadata {
    pub company_name: Option<String>,
    pub file_description: Option<String>,
    pub file_version: Option<String>,
    pub product_name: Option<String>,
    pub original_filename: Option<String>,
    #[serde(default)]
    pub pe_arch: Option<PeMachine>,
}

/// Architecture / WOW64 registry view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Wow64Arch {
    X64,
    X86,
    #[default]
    Neutral,
}

impl fmt::Display for Wow64Arch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::X64 => f.write_str("x64"),
            Self::X86 => f.write_str("x86"),
            Self::Neutral => f.write_str("-"),
        }
    }
}

/// Read-only informational risk heuristics (never alarmist, transparent indicators).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskFlag {
    UnsignedInUserWritableDir,
    LolbinCommandLine,
    MissingBinary,
    ObfuscatedScriptHost,
    WmiPersistence,
    ImageHijackDebugger,
    CriticalBootEntry,
    ArchMismatch,
}

impl RiskFlag {
    pub const fn label(self) -> &'static str {
        match self {
            Self::UnsignedInUserWritableDir => "Unsigned in user-writable path",
            Self::LolbinCommandLine => "LOLBin / script interpreter",
            Self::MissingBinary => "Target binary missing",
            Self::ObfuscatedScriptHost => "Encoded or script-host execution",
            Self::WmiPersistence => "WMI event subscription",
            Self::ImageHijackDebugger => "IFEO debugger/exit hook",
            Self::CriticalBootEntry => "Critical boot/logon entry",
            Self::ArchMismatch => "Registry view / PE arch mismatch",
        }
    }
}

/// Opt-in VirusTotal v3 hash lookup result.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirusTotalInfo {
    pub queried: bool,
    pub malicious: u32,
    pub suspicious: u32,
    pub harmless: u32,
    pub undetected: u32,
    pub permalink: Option<String>,
    pub checked_at: Option<DateTime<Utc>>,
}

impl VirusTotalInfo {
    pub fn total_engines(&self) -> u32 {
        self.malicious + self.suspicious + self.harmless + self.undetected
    }

    pub fn is_clean(&self) -> bool {
        self.queried && self.malicious == 0 && self.suspicious == 0
    }
}

/// Windows Registry hive identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RegistryHive {
    Hklm,
    Hkcu,
    Hkcr,
    Hku,
}

impl RegistryHive {
    pub const fn short_name(self) -> &'static str {
        match self {
            Self::Hklm => "HKLM",
            Self::Hkcu => "HKCU",
            Self::Hkcr => "HKCR",
            Self::Hku => "HKU",
        }
    }

    pub const fn full_name(self) -> &'static str {
        match self {
            Self::Hklm => "HKEY_LOCAL_MACHINE",
            Self::Hkcu => "HKEY_CURRENT_USER",
            Self::Hkcr => "HKEY_CLASSES_ROOT",
            Self::Hku => "HKEY_USERS",
        }
    }
}

impl fmt::Display for RegistryHive {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.short_name())
    }
}

/// Delimiter style for multi-item registry values (`REG_MULTI_SZ` or CSV/space lists).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValueListKind {
    MultiSz,
    CommaSeparated,
    SpaceOrCommaSeparated,
}

/// Exact origin metadata used for inspection, regedit jump, and reversible mutation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EntrySource {
    RegistryValue {
        hive: RegistryHive,
        key_path: String,
        value_name: String,
        wow64_64: bool,
        disabled_subkey: Option<String>,
    },
    /// A single item inside a multi-string (`REG_MULTI_SZ`) or delimited (`REG_SZ`) list value
    /// such as `BootExecute`, `AppInit_DLLs`, `SecurityProviders`, or `LSA` packages.
    RegistryValueItem {
        hive: RegistryHive,
        key_path: String,
        value_name: String,
        item_value: String,
        delimiter: ValueListKind,
        wow64_64: bool,
        #[serde(default)]
        disabled: bool,
    },
    RegistryKey {
        hive: RegistryHive,
        key_path: String,
        wow64_64: bool,
        disabled_subkey: Option<String>,
    },
    Service {
        service_name: String,
        start_type: u32,
        service_type: u32,
        is_driver: bool,
        service_dll: Option<String>,
    },
    ScheduledTask {
        task_path: String,
        triggers: Vec<String>,
        author: Option<String>,
        xml_path: Option<String>,
    },
    StartupFolder {
        file_path: String,
        is_common: bool,
        shortcut_target: Option<String>,
        disabled_backup: Option<String>,
    },
    WmiSubscription {
        namespace: String,
        filter_name: String,
        filter_query: Option<String>,
        consumer_name: String,
        consumer_type: String,
    },
    BitsJob {
        job_id: String,
        display_name: String,
        #[serde(default)]
        notify_cmd: Option<String>,
    },
    SystemdUnit {
        unit_name: String,
        unit_path: String,
        scope: String,
    },
    LaunchdPlist {
        label: String,
        plist_path: String,
        domain: String,
    },
}

/// A single collected Windows Auto-Start Extension Point (ASEP) entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsepEntry {
    /// Deterministic identifier stable across scans for baseline diffing.
    pub id: String,
    pub category: AsepCategory,
    pub entry_name: String,
    pub description: Option<String>,
    pub publisher: Option<String>,
    pub image_path: Option<String>,
    pub raw_command: String,
    pub arguments: Option<String>,
    pub launch_location: String,
    pub status: EntryStatus,
    pub enabled: bool,
    pub arch: Wow64Arch,
    pub clsid: Option<String>,
    pub signature: SignatureInfo,
    pub pe_metadata: PeMetadata,
    pub file_size: Option<u64>,
    pub file_modified: Option<DateTime<Utc>>,
    pub sha256: Option<String>,
    #[serde(default)]
    pub md5: Option<String>,
    #[serde(default)]
    pub sha1: Option<String>,
    #[serde(default)]
    pub imphash: Option<String>,
    pub vt: VirusTotalInfo,
    pub risk_flags: Vec<RiskFlag>,
    #[serde(default)]
    pub running_pids: Vec<u32>,
    pub source: EntrySource,
}

impl AsepEntry {
    /// Returns true if the entry is signed by Microsoft or flagged as an OS component.
    pub fn is_microsoft_entry(&self) -> bool {
        if self.signature.is_microsoft {
            return true;
        }
        if self.signature.status.is_trusted() {
            if let Some(sub) = &self.signature.subject_cn
                && sub.to_ascii_lowercase().contains("microsoft")
            {
                return true;
            }
            if let Some(comp) = &self.pe_metadata.company_name
                && comp.to_ascii_lowercase().contains("microsoft")
            {
                return true;
            }
        }
        false
    }

    /// Returns true if the entry is a core Windows OS file under %SystemRoot%.
    pub fn is_windows_entry(&self) -> bool {
        if self.signature.is_os_component {
            return true;
        }
        if self.is_microsoft_entry()
            && let Some(path) = &self.image_path
        {
            let lower = path.to_ascii_lowercase();
            return lower.contains("\\windows\\") || lower.starts_with("\\systemroot\\");
        }
        false
    }

    /// Best publisher label for display in the table.
    pub fn display_publisher(&self) -> &str {
        if let Some(cn) = &self.signature.subject_cn
            && !cn.is_empty()
        {
            return cn.as_str();
        }
        if let Some(pub_name) = &self.publisher
            && !pub_name.is_empty()
        {
            return pub_name.as_str();
        }
        if let Some(comp) = &self.pe_metadata.company_name
            && !comp.is_empty()
        {
            return comp.as_str();
        }
        ""
    }

    /// Best description label for display in the table.
    pub fn display_description(&self) -> &str {
        if let Some(desc) = &self.pe_metadata.file_description
            && !desc.is_empty()
        {
            return desc.as_str();
        }
        if let Some(desc) = &self.description
            && !desc.is_empty()
        {
            return desc.as_str();
        }
        ""
    }
}

/// Baseline diff classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryDiffState {
    Added,
    Changed,
    Removed,
    Unchanged,
}

impl fmt::Display for EntryDiffState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Added => f.write_str("Added"),
            Self::Changed => f.write_str("Modified"),
            Self::Removed => f.write_str("Removed"),
            Self::Unchanged => f.write_str("Unchanged"),
        }
    }
}

/// Computes a deterministic entry ID from stable persistence coordinates.
pub fn compute_entry_id(
    category: AsepCategory,
    launch_location: &str,
    entry_name: &str,
    arch: Wow64Arch,
) -> String {
    // FNV-1a 64-bit deterministic hash keeps IDs compact, zero-dependency, and identical across runs.
    let mut hash: u64 = 0xcbf29ce484222325;
    let mut feed = |bytes: &[u8]| {
        for &b in bytes {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(0x100000001b3);
        }
        hash ^= 0xff;
        hash = hash.wrapping_mul(0x100000001b3);
    };
    feed(category.slug().as_bytes());
    feed(launch_location.to_ascii_lowercase().as_bytes());
    feed(entry_name.to_ascii_lowercase().as_bytes());
    feed(arch.to_string().as_bytes());
    format!("{}:{:016x}", category.slug(), hash)
}
