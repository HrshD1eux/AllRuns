// Copyright (C) 2026 HrshD1eux <hrshd1eux@proton.me>
// SPDX-License-Identifier: GPL-3.0-only

use allruns_core::*;
use chrono::Utc;
use std::collections::{HashMap, HashSet};

struct MockProbe {
    files: HashSet<String>,
}

impl MockProbe {
    fn new(paths: &[&str]) -> Self {
        Self {
            files: paths.iter().map(|s| s.to_ascii_lowercase()).collect(),
        }
    }
}

impl PathProbe for MockProbe {
    fn is_file(&self, path: &str) -> bool {
        self.files.contains(&path.to_ascii_lowercase())
    }
}

struct MockClsid {
    map: HashMap<String, String>,
}

impl ClsidLookup for MockClsid {
    fn resolve_clsid(&self, clsid: &str, _arch: Wow64Arch) -> Option<String> {
        self.map.get(&clsid.to_ascii_uppercase()).cloned()
    }
}

fn make_entry(id_name: &str, cat: AsepCategory, image: &str) -> AsepEntry {
    let loc = format!(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\{id_name}");
    AsepEntry {
        id: compute_entry_id(cat, &loc, id_name, Wow64Arch::X64),
        category: cat,
        entry_name: id_name.to_string(),
        description: Some("Test entry".to_string()),
        publisher: Some("Contoso".to_string()),
        image_path: Some(image.to_string()),
        raw_command: image.to_string(),
        arguments: None,
        launch_location: loc,
        status: EntryStatus::Enabled,
        enabled: true,
        arch: Wow64Arch::X64,
        clsid: None,
        signature: SignatureInfo::default(),
        pe_metadata: PeMetadata::default(),
        file_size: Some(1024),
        file_modified: None,
        sha256: Some("deadbeef".to_string()),
        md5: None,
        sha1: None,
        imphash: None,
        vt: VirusTotalInfo::default(),
        risk_flags: Vec::new(),
        running_pids: Vec::new(),
        source: EntrySource::RegistryValue {
            hive: RegistryHive::Hklm,
            key_path: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run".to_string(),
            value_name: id_name.to_string(),
            wow64_64: true,
            disabled_subkey: None,
        },
    }
}

#[test]
fn test_unquoted_create_process_space_splitting() {
    let env = StaticEnvProvider::new(&[("SystemRoot", r"C:\Windows")]);
    let probe = MockProbe::new(&[r"C:\Program Files\Acme Agent\agent.exe"]);

    let res = resolve_command_line(
        r"C:\Program Files\Acme Agent\agent.exe --daemon -port 8080",
        Wow64Arch::X64,
        &env,
        &probe,
        None,
    );

    assert!(res.file_exists);
    assert_eq!(
        res.image_path.as_deref(),
        Some(r"C:\Program Files\Acme Agent\agent.exe")
    );
    assert_eq!(res.arguments.as_deref(), Some("--daemon -port 8080"));
}

#[test]
fn test_quoted_path_and_env_expansion() {
    let env = StaticEnvProvider::new(&[
        ("ProgramFiles", r"C:\Program Files"),
        ("SystemRoot", r"C:\Windows"),
    ]);
    let probe = MockProbe::new(&[r"C:\Program Files\My Tool\helper.exe"]);

    let expanded = expand_env_portable(r#""%ProgramFiles%\My Tool\helper.exe" /silent"#, &env);
    let res = resolve_command_line(&expanded, Wow64Arch::X64, &env, &probe, None);

    assert!(res.file_exists);
    assert_eq!(
        res.image_path.as_deref(),
        Some(r"C:\Program Files\My Tool\helper.exe")
    );
    assert_eq!(res.arguments.as_deref(), Some("/silent"));
}

#[test]
fn test_driver_systemroot_and_native_prefix() {
    let env = StaticEnvProvider::new(&[("SystemRoot", r"C:\Windows")]);
    let probe = MockProbe::new(&[r"C:\Windows\System32\drivers\ntfs.sys"]);

    let r1 = resolve_command_line(
        r"\SystemRoot\System32\drivers\ntfs.sys",
        Wow64Arch::X64,
        &env,
        &probe,
        None,
    );
    assert!(r1.file_exists);
    assert_eq!(
        r1.image_path.as_deref(),
        Some(r"C:\Windows\System32\drivers\ntfs.sys")
    );

    let r2 = resolve_command_line(
        r"\??\C:\Windows\System32\drivers\ntfs.sys",
        Wow64Arch::X64,
        &env,
        &probe,
        None,
    );
    assert!(r2.file_exists);
    assert_eq!(
        r2.image_path.as_deref(),
        Some(r"C:\Windows\System32\drivers\ntfs.sys")
    );
}

#[test]
fn test_wow64_syswow64_resolution_for_x86() {
    let env = StaticEnvProvider::new(&[("SystemRoot", r"C:\Windows")]);
    let probe = MockProbe::new(&[r"C:\Windows\SysWOW64\legacy32.dll"]);

    let res = resolve_command_line(
        r"C:\Windows\System32\legacy32.dll",
        Wow64Arch::X86,
        &env,
        &probe,
        None,
    );
    assert!(res.file_exists);
    assert_eq!(
        res.image_path.as_deref(),
        Some(r"C:\Windows\SysWOW64\legacy32.dll")
    );
}

#[test]
fn test_clsid_resolution() {
    let env = StaticEnvProvider::new(&[("SystemRoot", r"C:\Windows")]);
    let probe = MockProbe::new(&[r"C:\Program Files\ShellExt\ext.dll"]);
    let mut map = HashMap::new();
    map.insert(
        "{12345678-1234-1234-1234-1234567890AB}".to_string(),
        r#""C:\Program Files\ShellExt\ext.dll""#.to_string(),
    );
    let clsid = MockClsid { map };

    let res = resolve_command_line(
        "{12345678-1234-1234-1234-1234567890ab}",
        Wow64Arch::X64,
        &env,
        &probe,
        Some(&clsid),
    );
    assert!(res.file_exists);
    assert_eq!(
        res.clsid.as_deref(),
        Some("{12345678-1234-1234-1234-1234567890AB}")
    );
    assert_eq!(
        res.image_path.as_deref(),
        Some(r"C:\Program Files\ShellExt\ext.dll")
    );
}

#[test]
fn test_snapshot_roundtrip_and_diff() {
    let e_same = make_entry("OneDrive", AsepCategory::Logon, r"C:\Users\A\OneDrive.exe");
    let e_removed = make_entry("OldTool", AsepCategory::Logon, r"C:\Tools\old.exe");
    let mut e_mod_base = make_entry("Updater", AsepCategory::Services, r"C:\App\upd.exe");
    e_mod_base.sha256 = Some("1111".to_string());

    let mut e_mod_curr = e_mod_base.clone();
    e_mod_curr.sha256 = Some("2222".to_string());
    e_mod_curr.arguments = Some("--new-flag".to_string());

    let e_added = make_entry("EvilWmi", AsepCategory::Wmi, r"C:\Windows\Temp\payload.exe");

    let baseline = Snapshot::new(vec![e_same.clone(), e_removed, e_mod_base], true, None);
    let current = Snapshot::new(vec![e_same, e_mod_curr, e_added], true, None);

    let tmp_dir = std::env::temp_dir().join("allruns_core_test_snap");
    let _ = std::fs::create_dir_all(&tmp_dir);
    let snap_path = tmp_dir.join("baseline.json");
    baseline.save_to_file(&snap_path).unwrap();
    let loaded = Snapshot::load_from_file(&snap_path).unwrap();
    let _ = std::fs::remove_dir_all(&tmp_dir);

    let report = diff_snapshots(&loaded, &current);
    assert_eq!(report.added_count, 1);
    assert_eq!(report.changed_count, 1);
    assert_eq!(report.removed_count, 1);
    assert_eq!(report.unchanged_count, 1);

    let changed = report
        .entries
        .iter()
        .find(|d| d.state == EntryDiffState::Changed)
        .unwrap();
    assert!(changed.changed_fields.contains(&DiffChangeField::Sha256));
    assert!(changed.changed_fields.contains(&DiffChangeField::Arguments));
}

#[test]
fn test_undo_ledger_roundtrip() {
    let tmp = std::env::temp_dir().join("allruns_undo_test.json");
    let _ = std::fs::remove_file(&tmp);
    let ledger = UndoLedger::at_path(&tmp);

    let rec = UndoRecord {
        id: "rec-1".to_string(),
        timestamp: Utc::now(),
        entry_id: "logon:abc".to_string(),
        entry_name: "Demo".to_string(),
        category: AsepCategory::Logon,
        launch_location: r"HKCU\Software\...\Run".to_string(),
        action: UndoActionKind::Disable,
        payload: UndoPayload::RegistryValue {
            hive: RegistryHive::Hkcu,
            key_path: r"Software\Microsoft\Windows\CurrentVersion\Run".to_string(),
            value_name: "Demo".to_string(),
            value_type: 1,
            data_hex: encode_hex(b"C:\\demo.exe\0"),
            wow64_64: true,
            disabled_subkey: Some("AutorunsDisabled".to_string()),
        },
        reverted: false,
    };

    ledger.append(rec).unwrap();
    assert_eq!(ledger.active_records().unwrap().len(), 1);
    ledger.mark_reverted("rec-1").unwrap();
    assert_eq!(ledger.active_records().unwrap().len(), 0);
    assert_eq!(decode_hex(&encode_hex(b"hello")).unwrap(), b"hello");

    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn test_query_filter_predicates() {
    let mut e1 = make_entry("MyWmi", AsepCategory::Wmi, r"C:\Temp\evil.exe");
    e1.signature.status = SignatureStatus::Unsigned;
    e1.vt = VirusTotalInfo {
        queried: true,
        malicious: 5,
        suspicious: 1,
        harmless: 60,
        undetected: 0,
        permalink: None,
        checked_at: None,
    };

    let mut e2 = make_entry(
        "MsSvc",
        AsepCategory::Services,
        r"C:\Windows\System32\svchost.exe",
    );
    e2.signature.status = SignatureStatus::CatalogVerified;
    e2.signature.is_microsoft = true;

    let q1 = CompiledQuery::parse("cat:wmi sig:unsigned vt:>0 -microsoft");
    assert!(matches_filters(
        &e1,
        Some(EntryDiffState::Added),
        &FilterOptions::default(),
        &q1
    ));
    assert!(!matches_filters(&e2, None, &FilterOptions::default(), &q1));

    let q2 = CompiledQuery::parse("status:added /evil/");
    assert!(matches_filters(
        &e1,
        Some(EntryDiffState::Added),
        &FilterOptions::default(),
        &q2
    ));
    assert!(!matches_filters(
        &e1,
        Some(EntryDiffState::Unchanged),
        &FilterOptions::default(),
        &q2
    ));
}

#[test]
fn test_boot_guard_protects_critical_paths() {
    let mut userinit = make_entry(
        "Userinit",
        AsepCategory::Winlogon,
        r"C:\Windows\System32\userinit.exe",
    );
    userinit.signature.is_microsoft = true;
    userinit.signature.status = SignatureStatus::CatalogVerified;
    let g1 = assess_boot_guard(&userinit);
    assert!(g1.is_guarded);
    assert_eq!(g1.severity, GuardSeverity::Critical);

    let mut drv = make_entry(
        "ntfs",
        AsepCategory::Drivers,
        r"C:\Windows\System32\drivers\ntfs.sys",
    );
    drv.source = EntrySource::Service {
        service_name: "ntfs".to_string(),
        start_type: 0,
        service_type: 2,
        is_driver: true,
        service_dll: None,
    };
    let g2 = assess_boot_guard(&drv);
    assert!(g2.is_guarded);
    assert_eq!(g2.severity, GuardSeverity::Critical);

    let benign = make_entry(
        "Spotify",
        AsepCategory::Logon,
        r"C:\Users\A\AppData\Roaming\Spotify\Spotify.exe",
    );
    let g3 = assess_boot_guard(&benign);
    assert!(!g3.is_guarded);
    assert_eq!(g3.severity, GuardSeverity::Safe);
}

#[test]
fn test_parse_arn_xml_utf8_and_utf16_and_reject_binary() {
    let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<autoruns>
  <item>
    <itemname>MyHelper</itemname>
    <enabled>enabled</enabled>
    <category>Logon</category>
    <location>HKCU\Software\Microsoft\Windows\CurrentVersion\Run</location>
    <imagepath>C:\Tools\helper.exe</imagepath>
    <launchstring>C:\Tools\helper.exe --tray</launchstring>
    <signer>(Verified) Example Corp</signer>
    <sha256>0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef</sha256>
  </item>
  <item>
    <itemname>DisabledSvc</itemname>
    <enabled>disabled</enabled>
    <category>Services</category>
    <location>HKLM\System\CurrentControlSet\Services</location>
    <imagepath>C:\Tools\svc.exe</imagepath>
    <signer>(Not verified) Unknown</signer>
  </item>
</autoruns>"#;

    let snap_utf8 = parse_arn_xml(xml.as_bytes()).expect("UTF-8 XML .arn should parse");
    assert_eq!(snap_utf8.entries.len(), 2);
    assert_eq!(snap_utf8.entries[0].entry_name, "MyHelper");
    assert_eq!(snap_utf8.entries[0].category, AsepCategory::Logon);
    assert!(snap_utf8.entries[0].enabled);
    assert_eq!(
        snap_utf8.entries[0].signature.status,
        SignatureStatus::Verified
    );
    assert_eq!(
        snap_utf8.entries[1].signature.status,
        SignatureStatus::Unsigned
    );
    assert!(!snap_utf8.entries[1].enabled);

    // Encode same XML as UTF-16LE with BOM (Sysinternals /savearn XML default)
    let mut utf16le = vec![0xFFu8, 0xFEu8];
    for u in xml.encode_utf16() {
        utf16le.extend_from_slice(&u.to_le_bytes());
    }
    let snap_u16 = parse_arn_xml(&utf16le).expect("UTF-16LE XML .arn should parse");
    assert_eq!(snap_u16.entries.len(), 2);
    assert_eq!(snap_u16.entries[1].category, AsepCategory::Services);

    // Binary .arn (non-XML) must produce SnapshotError::UnsupportedArn
    let bin_bytes = b"\x00ARNBINARY\x01\x02\x03\x04";
    let err = parse_arn_xml(bin_bytes).unwrap_err();
    assert!(matches!(err, SnapshotError::UnsupportedArn(_)));
}

#[test]
fn test_query_state_running_predicate() {
    let mut e_live = make_entry("LiveApp", AsepCategory::Logon, r"C:\Apps\live.exe");
    e_live.running_pids = vec![1234, 5678];
    let e_idle = make_entry("IdleApp", AsepCategory::Logon, r"C:\Apps\idle.exe");

    let q = CompiledQuery::parse("state:running");
    assert!(matches_filters(
        &e_live,
        None,
        &FilterOptions::default(),
        &q
    ));
    assert!(!matches_filters(
        &e_idle,
        None,
        &FilterOptions::default(),
        &q
    ));
}

#[test]
fn test_export_arn_xml_roundtrip() {
    let mut e = make_entry("Demo&Co", AsepCategory::Logon, r"C:\Apps\demo.exe");
    e.md5 = Some("d41d8cd98f00b204e9800998ecf8427e".to_string());
    e.sha1 = Some("da39a3ee5e6b4b0d3255bfef95601890afd80709".to_string());
    e.imphash = Some("0123456789abcdef0123456789abcdef".to_string());

    let xml = export_arn_xml(&[e]);
    assert!(xml.contains("<itemname>Demo&amp;Co</itemname>"));
    let parsed = parse_arn_xml(xml.as_bytes()).expect("export_arn_xml should re-parse cleanly");
    assert_eq!(parsed.entries.len(), 1);
    assert_eq!(parsed.entries[0].entry_name, "Demo&Co");
    assert_eq!(
        parsed.entries[0].md5.as_deref(),
        Some("d41d8cd98f00b204e9800998ecf8427e")
    );
    assert_eq!(
        parsed.entries[0].imphash.as_deref(),
        Some("0123456789abcdef0123456789abcdef")
    );
}
