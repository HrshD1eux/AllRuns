// Copyright (C) 2026 HrshD1eux <hrshd1eux@proton.me>
// SPDX-License-Identifier: GPL-3.0-only

use allruns_core::{
    AsepCategory, AsepEntry, EntrySource, EntryStatus, PeMachine, PeMetadata, RegistryHive,
    RiskFlag, SignatureInfo, SignatureStatus, VirusTotalInfo, Wow64Arch,
};
use allruns_verify::{
    VerifyOptions, collect_running_image_pids, compute_file_sha256, compute_pe_imphash,
    evaluate_risk_flags, extract_pe_metadata, md5_hex, parse_pe_machine, verify_file_signature,
    verify_single_path,
};
use std::path::Path;

#[test]
fn test_verify_windows_system_binary_is_trusted() {
    if !cfg!(windows) {
        return;
    }
    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let notepad = Path::new(&sys_root).join(r"System32\notepad.exe");
    assert!(notepad.is_file(), "notepad.exe should exist on Windows");

    let sig = verify_file_signature(&notepad);
    assert!(
        sig.status.is_trusted(),
        "Windows inbox binary notepad.exe must never be falsely marked Unsigned (got {:?})",
        sig
    );
    assert!(sig.is_microsoft);

    let meta = extract_pe_metadata(&notepad);
    assert!(
        meta.company_name
            .as_deref()
            .is_some_and(|c| c.to_ascii_lowercase().contains("microsoft")),
        "Expected Microsoft CompanyName in PE metadata, got {:?}",
        meta
    );

    let hash = compute_file_sha256(&notepad).unwrap();
    assert_eq!(hash.len(), 64);

    let verified = verify_single_path(&notepad, &VerifyOptions::default());
    assert!(verified.exists);
    assert!(verified.signature.status.is_trusted());
}

#[test]
fn test_verify_nonexistent_file_handled_gracefully() {
    let missing = Path::new(r"C:\__allruns_nonexistent_dir__\fake.exe");
    let sig = verify_file_signature(missing);
    assert_eq!(sig.status, SignatureStatus::Unknown);
    let data = verify_single_path(missing, &VerifyOptions::default());
    assert!(!data.exists);
}

#[test]
fn test_risk_heuristics_flag_suspicious_patterns() {
    let entry = AsepEntry {
        id: "logon:test".to_string(),
        category: AsepCategory::Logon,
        entry_name: "Suspicious".to_string(),
        description: None,
        publisher: None,
        image_path: Some(r"C:\Users\Public\powershell.exe".to_string()),
        raw_command: r"C:\Users\Public\powershell.exe -enc SQBFAFgA".to_string(),
        arguments: Some("-enc SQBFAFgA".to_string()),
        launch_location: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run".to_string(),
        status: EntryStatus::Enabled,
        enabled: true,
        arch: Wow64Arch::X64,
        clsid: None,
        signature: SignatureInfo {
            status: SignatureStatus::Unsigned,
            ..Default::default()
        },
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
        source: EntrySource::RegistryValue {
            hive: RegistryHive::Hkcu,
            key_path: r"Software\Microsoft\Windows\CurrentVersion\Run".to_string(),
            value_name: "Suspicious".to_string(),
            wow64_64: true,
            disabled_subkey: None,
        },
    };

    let flags = evaluate_risk_flags(&entry);
    assert!(flags.contains(&RiskFlag::UnsignedInUserWritableDir));
    assert!(flags.contains(&RiskFlag::LolbinCommandLine));
    assert!(flags.contains(&RiskFlag::ObfuscatedScriptHost));
}

#[test]
fn test_pe_machine_and_running_pids_on_windows() {
    if !cfg!(windows) {
        return;
    }
    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let notepad = Path::new(&sys_root).join(r"System32\notepad.exe");
    let arch = parse_pe_machine(&notepad);
    assert!(
        matches!(
            arch,
            Some(PeMachine::X64 | PeMachine::Arm64 | PeMachine::X86)
        ),
        "Expected valid COFF PE architecture, got {arch:?}"
    );
    let verified = verify_single_path(&notepad, &VerifyOptions::default());
    assert_eq!(verified.pe_metadata.pe_arch, arch);

    let pids = collect_running_image_pids();
    assert!(
        !pids.is_empty(),
        "Live Windows session must report at least one running process image"
    );

    // Verify RFC 1321 MD5 + extended DFIR hashes (MD5, SHA-1, SHA-256, PE ImpHash)
    assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
    assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
    let imphash = compute_pe_imphash(&notepad);
    assert!(
        imphash.as_deref().is_some_and(|h| h.len() == 32),
        "notepad.exe should yield a 32-char hex ImpHash, got {imphash:?}"
    );
    let ext = verify_single_path(
        &notepad,
        &VerifyOptions {
            compute_extended_hashes: true,
            ..Default::default()
        },
    );
    assert_eq!(ext.md5.as_deref().map(str::len), Some(32));
    assert_eq!(ext.sha1.as_deref().map(str::len), Some(40));
    assert_eq!(ext.sha256.as_deref().map(str::len), Some(64));
    assert_eq!(ext.imphash, imphash);
}
