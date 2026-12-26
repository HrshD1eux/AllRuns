// Copyright (C) 2026 HrshD1eux <hrshd1eux@proton.me>
// SPDX-License-Identifier: GPL-3.0-only

use allruns_core::{
    AsepCategory, AsepEntry, EntrySource, EntryStatus, PeMetadata, SignatureInfo, VirusTotalInfo,
    Wow64Arch, compute_entry_id,
};
use quick_xml::Reader;
use quick_xml::events::Event;
use std::path::Path;

/// Parses a systemd `.service` unit file into an `AsepEntry` (OS-agnostic for cross-platform unit testing).
pub fn parse_systemd_service(path: &Path, content: &str, scope: &str) -> Option<AsepEntry> {
    let mut exec_start = None;
    let mut description = None;
    let mut in_service = false;
    let mut in_unit = false;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_service = line.eq_ignore_ascii_case("[Service]");
            in_unit = line.eq_ignore_ascii_case("[Unit]");
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            if in_unit && key.eq_ignore_ascii_case("Description") {
                description = Some(val.to_string());
            } else if in_service && key.eq_ignore_ascii_case("ExecStart") && exec_start.is_none() {
                exec_start = Some(
                    val.trim_start_matches(['-', '@', '+', '!'])
                        .trim()
                        .to_string(),
                );
            }
        }
    }

    let raw_command = exec_start?;
    let unit_name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "unknown.service".to_string());
    let unit_path = path.to_string_lossy().to_string();
    let image_path = raw_command.split_whitespace().next().map(str::to_string);
    let id = compute_entry_id(
        AsepCategory::Services,
        &unit_path,
        &unit_name,
        Wow64Arch::Neutral,
    );

    Some(AsepEntry {
        id,
        category: AsepCategory::Services,
        entry_name: unit_name.clone(),
        description,
        publisher: None,
        image_path,
        raw_command,
        arguments: None,
        launch_location: unit_path.clone(),
        status: EntryStatus::Enabled,
        enabled: true,
        arch: Wow64Arch::Neutral,
        clsid: None,
        signature: SignatureInfo::default(),
        pe_metadata: PeMetadata::default(),
        file_size: None,
        file_modified: None,
        sha256: None,
        md5: None,
        sha1: None,
        imphash: None,
        vt: VirusTotalInfo::default(),
        risk_flags: Vec::new(),
        running_pids: Vec::new(),
        source: EntrySource::SystemdUnit {
            unit_name,
            unit_path,
            scope: scope.to_string(),
        },
    })
}

/// Parses an XDG `.desktop` autostart entry (`~/.config/autostart/*.desktop`, `/etc/xdg/autostart/*.desktop`).
pub fn parse_xdg_desktop(path: &Path, content: &str) -> Option<AsepEntry> {
    let mut name = None;
    let mut exec = None;
    let mut hidden = false;
    let mut in_desktop = false;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_desktop = line.eq_ignore_ascii_case("[Desktop Entry]");
            continue;
        }
        if in_desktop && let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            if key == "Name" && name.is_none() {
                name = Some(val.to_string());
            } else if key == "Exec" {
                exec = Some(val.to_string());
            } else if (key == "Hidden" && val.eq_ignore_ascii_case("true"))
                || (key == "X-GNOME-Autostart-enabled" && val.eq_ignore_ascii_case("false"))
            {
                hidden = true;
            }
        }
    }

    let raw_command = exec?;
    let entry_name = name.unwrap_or_else(|| {
        path.file_stem()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "autostart".to_string())
    });
    let launch_location = path.to_string_lossy().to_string();
    let image_path = raw_command.split_whitespace().next().map(str::to_string);
    let id = compute_entry_id(
        AsepCategory::Logon,
        &launch_location,
        &entry_name,
        Wow64Arch::Neutral,
    );

    Some(AsepEntry {
        id,
        category: AsepCategory::Logon,
        entry_name: entry_name.clone(),
        description: Some("XDG Autostart Desktop Entry".to_string()),
        publisher: None,
        image_path,
        raw_command,
        arguments: None,
        launch_location: launch_location.clone(),
        status: if hidden {
            EntryStatus::Disabled
        } else {
            EntryStatus::Enabled
        },
        enabled: !hidden,
        arch: Wow64Arch::Neutral,
        clsid: None,
        signature: SignatureInfo::default(),
        pe_metadata: PeMetadata::default(),
        file_size: None,
        file_modified: None,
        sha256: None,
        md5: None,
        sha1: None,
        imphash: None,
        vt: VirusTotalInfo::default(),
        risk_flags: Vec::new(),
        running_pids: Vec::new(),
        source: EntrySource::SystemdUnit {
            unit_name: entry_name,
            unit_path: launch_location,
            scope: "xdg-autostart".to_string(),
        },
    })
}

/// Parses an XML macOS `launchd` `.plist` (`LaunchAgents` / `LaunchDaemons`).
pub fn parse_launchd_plist(path: &Path, xml: &str, domain: &str) -> Option<AsepEntry> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);

    let mut current_key = String::new();
    let mut expect_key = false;
    let mut in_program_args = false;

    let mut label = None;
    let mut program = None;
    let mut program_args: Vec<String> = Vec::new();
    let mut disabled = false;
    let mut current_tag = String::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let tag = String::from_utf8_lossy(e.name().as_ref()).to_string();
                if tag == "key" {
                    expect_key = true;
                } else if tag == "array" && current_key == "ProgramArguments" {
                    in_program_args = true;
                } else if tag == "true" && current_key == "Disabled" {
                    disabled = true;
                }
                current_tag = tag;
            }
            Ok(Event::Empty(e)) => {
                let tag = String::from_utf8_lossy(e.name().as_ref()).to_string();
                if tag == "true" && current_key == "Disabled" {
                    disabled = true;
                }
            }
            Ok(Event::End(e)) => {
                let tag = String::from_utf8_lossy(e.name().as_ref()).to_string();
                if tag == "key" {
                    expect_key = false;
                } else if tag == "array" && in_program_args {
                    in_program_args = false;
                    current_key.clear();
                } else if tag != "string" && !in_program_args {
                    current_key.clear();
                }
                current_tag.clear();
            }
            Ok(Event::Text(t)) => {
                let val = t.unescape().ok()?.to_string();
                if expect_key {
                    current_key = val;
                } else if current_tag == "string" {
                    if in_program_args {
                        program_args.push(val);
                    } else if current_key == "Label" {
                        label = Some(val);
                    } else if current_key == "Program" {
                        program = Some(val);
                    }
                }
            }
            Ok(Event::Eof) => break,
            Err(_) => return None,
            _ => {}
        }
    }

    let raw_command = if !program_args.is_empty() {
        program_args.join(" ")
    } else {
        program.clone()?
    };
    let image_path = program.or_else(|| program_args.first().cloned());
    let entry_label = label.unwrap_or_else(|| {
        path.file_stem()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "launchd".to_string())
    });
    let plist_path = path.to_string_lossy().to_string();
    let id = compute_entry_id(
        AsepCategory::Services,
        &plist_path,
        &entry_label,
        Wow64Arch::Neutral,
    );

    Some(AsepEntry {
        id,
        category: AsepCategory::Services,
        entry_name: entry_label.clone(),
        description: Some(format!("macOS launchd ({domain})")),
        publisher: None,
        image_path,
        raw_command,
        arguments: None,
        launch_location: plist_path.clone(),
        status: if disabled {
            EntryStatus::Disabled
        } else {
            EntryStatus::Enabled
        },
        enabled: !disabled,
        arch: Wow64Arch::Neutral,
        clsid: None,
        signature: SignatureInfo::default(),
        pe_metadata: PeMetadata::default(),
        file_size: None,
        file_modified: None,
        sha256: None,
        md5: None,
        sha1: None,
        imphash: None,
        vt: VirusTotalInfo::default(),
        risk_flags: Vec::new(),
        running_pids: Vec::new(),
        source: EntrySource::LaunchdPlist {
            label: entry_label,
            plist_path,
            domain: domain.to_string(),
        },
    })
}

/// Collects persistence entries on Linux (`systemd` + XDG autostart) and macOS (`launchd`).
#[cfg(target_os = "linux")]
pub fn collect_unix() -> Vec<AsepEntry> {
    let mut entries = Vec::new();
    let mut systemd_dirs = vec![
        ("/etc/systemd/system", "system"),
        ("/lib/systemd/system", "system-pkg"),
    ];
    let user_systemd = std::env::var("HOME")
        .ok()
        .map(|h| std::path::PathBuf::from(h).join(".config/systemd/user"));
    if let Some(dir) = &user_systemd {
        if let Ok(rd) = std::fs::read_dir(dir) {
            for item in rd.flatten() {
                let p = item.path();
                if p.extension().is_some_and(|e| e == "service")
                    && let Ok(text) = std::fs::read_to_string(&p)
                    && let Some(e) = parse_systemd_service(&p, &text, "user")
                {
                    entries.push(e);
                }
            }
        }
    }
    for (dir, scope) in systemd_dirs {
        if let Ok(rd) = std::fs::read_dir(dir) {
            for item in rd.flatten() {
                let p = item.path();
                if p.extension().is_some_and(|e| e == "service")
                    && let Ok(text) = std::fs::read_to_string(&p)
                    && let Some(e) = parse_systemd_service(&p, &text, scope)
                {
                    entries.push(e);
                }
            }
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let autostart = std::path::PathBuf::from(home).join(".config/autostart");
        if let Ok(rd) = std::fs::read_dir(autostart) {
            for item in rd.flatten() {
                let p = item.path();
                if p.extension().is_some_and(|e| e == "desktop")
                    && let Ok(text) = std::fs::read_to_string(&p)
                    && let Some(e) = parse_xdg_desktop(&p, &text)
                {
                    entries.push(e);
                }
            }
        }
    }
    entries
}

#[cfg(target_os = "macos")]
pub fn collect_unix() -> Vec<AsepEntry> {
    let mut entries = Vec::new();
    let mut domains = vec![
        (
            std::path::PathBuf::from("/Library/LaunchAgents"),
            "SystemAgent",
        ),
        (
            std::path::PathBuf::from("/Library/LaunchDaemons"),
            "SystemDaemon",
        ),
    ];
    if let Ok(home) = std::env::var("HOME") {
        domains.push((
            std::path::PathBuf::from(home).join("Library/LaunchAgents"),
            "UserAgent",
        ));
    }
    for (dir, domain) in domains {
        if let Ok(rd) = std::fs::read_dir(dir) {
            for item in rd.flatten() {
                let p = item.path();
                if p.extension().is_some_and(|e| e == "plist")
                    && let Ok(text) = std::fs::read_to_string(&p)
                    && let Some(e) = parse_launchd_plist(&p, &text, domain)
                {
                    entries.push(e);
                }
            }
        }
    }
    entries
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn collect_unix() -> Vec<AsepEntry> {
    Vec::new()
}
