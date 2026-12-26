// Copyright (C) 2026 HrshD1eux <hrshd1eux@proton.me>
// SPDX-License-Identifier: GPL-3.0-only

use allruns_collect::cross_platform::{
    parse_launchd_plist, parse_systemd_service, parse_xdg_desktop,
};
use allruns_collect::lsa_network::parse_winsock_packed_item;
use allruns_collect::reg::{
    RegContext, RegValueItem, encode_list_bytes, encode_multi_sz_utf16, encode_sz_utf16,
    enumerate_user_profiles, insert_list_item, parse_list_items, remove_list_item,
    sanitize_registry_name, utf16_bytes_to_string,
};
use allruns_core::{AsepCategory, EntrySource, ValueListKind};
use std::path::Path;

#[test]
fn test_surgical_multi_sz_boot_execute_edit() {
    let original = vec![
        "autocheck autochk *".to_string(),
        "evil_boot_native.exe".to_string(),
        "chkdsk_helper".to_string(),
    ];
    let raw = encode_multi_sz_utf16(&original);
    let reg_val = RegValueItem {
        name: "BootExecute".to_string(),
        value_type: 7, // REG_MULTI_SZ
        raw_bytes: raw,
    };
    let parsed = parse_list_items(&reg_val, ValueListKind::MultiSz);
    assert_eq!(parsed, original);

    // Surgical removal touches ONLY evil_boot_native.exe
    let (remaining, removed_idx) = remove_list_item(&parsed, "EVIL_BOOT_NATIVE.EXE");
    assert_eq!(removed_idx, Some(1));
    assert_eq!(
        remaining,
        vec![
            "autocheck autochk *".to_string(),
            "chkdsk_helper".to_string()
        ]
    );

    // Re-encode & re-parse
    let (rtype, updated_bytes) = encode_list_bytes(&remaining, ValueListKind::MultiSz);
    assert_eq!(rtype, 7);
    let reparsed = parse_list_items(
        &RegValueItem {
            name: "BootExecute".to_string(),
            value_type: rtype,
            raw_bytes: updated_bytes,
        },
        ValueListKind::MultiSz,
    );
    assert_eq!(reparsed, remaining);

    // Surgical undo restores at original index
    let restored = insert_list_item(&reparsed, "evil_boot_native.exe", removed_idx.unwrap());
    assert_eq!(restored, original);
}

#[test]
fn test_surgical_csv_security_providers_and_appinit_edit() {
    let raw_sp = encode_sz_utf16("credssp.dll, evil_ssp.dll, wdigest.dll");
    let item = RegValueItem {
        name: "SecurityProviders".to_string(),
        value_type: 1,
        raw_bytes: raw_sp,
    };
    let parsed = parse_list_items(&item, ValueListKind::CommaSeparated);
    assert_eq!(parsed, vec!["credssp.dll", "evil_ssp.dll", "wdigest.dll"]);

    let (remaining, idx) = remove_list_item(&parsed, "evil_ssp.dll");
    assert_eq!(idx, Some(1));
    let (_, encoded) = encode_list_bytes(&remaining, ValueListKind::CommaSeparated);
    assert_eq!(utf16_bytes_to_string(&encoded), "credssp.dll,wdigest.dll");

    // Space-or-comma separated AppInit_DLLs
    let appinit = RegValueItem {
        name: "AppInit_DLLs".to_string(),
        value_type: 1,
        raw_bytes: encode_sz_utf16("legit.dll,bad.dll extra.dll"),
    };
    let app_items = parse_list_items(&appinit, ValueListKind::SpaceOrCommaSeparated);
    assert_eq!(app_items, vec!["legit.dll", "bad.dll", "extra.dll"]);
    let (rem_app, _) = remove_list_item(&app_items, "bad.dll");
    assert_eq!(rem_app, vec!["legit.dll", "extra.dll"]);
}

#[test]
fn test_offline_hive_invalid_dir_returns_error() {
    let err = RegContext::open_offline(Path::new(r"C:\__allruns_nonexistent_offline__"), None);
    assert!(err.is_err());
}

#[test]
fn test_enumerate_user_profiles_does_not_panic() {
    let profiles = enumerate_user_profiles();
    if cfg!(windows) {
        assert!(
            !profiles.is_empty(),
            "Expected at least one Windows profile"
        );
    }
}

#[test]
fn test_winsock_packed_catalog_item_decodes_wsaprotocol_infow() {
    let mut blob = vec![0u8; 900];
    let dll = br"%SystemRoot%\system32\mswsock.dll";
    blob[..dll.len()].copy_from_slice(dll);
    // Offset 260 + 116 = 376 holds WSAPROTOCOL_INFOW.szProtocol (UTF-16LE[256])
    let proto: Vec<u16> = "MSAFD Tcpip [TCP/IPv6]".encode_utf16().collect();
    for (i, u) in proto.iter().enumerate() {
        let off = 376 + i * 2;
        blob[off..off + 2].copy_from_slice(&u.to_le_bytes());
    }
    let (parsed_dll, parsed_proto) =
        parse_winsock_packed_item(&blob).expect("PackedCatalogItem should decode");
    assert_eq!(parsed_dll, r"%SystemRoot%\system32\mswsock.dll");
    assert_eq!(parsed_proto.as_deref(), Some("MSAFD Tcpip [TCP/IPv6]"));
}

#[test]
fn test_cross_platform_systemd_xdg_and_launchd_parsers() {
    let unit_txt =
        "[Unit]\nDescription=AllRuns Test Agent\n[Service]\nExecStart=-/usr/bin/agent --daemon\n";
    let sys_entry = parse_systemd_service(
        Path::new("/etc/systemd/system/test.service"),
        unit_txt,
        "system",
    )
    .expect("systemd parser");
    assert_eq!(sys_entry.category, AsepCategory::Services);
    assert_eq!(sys_entry.entry_name, "test.service");
    assert_eq!(sys_entry.image_path.as_deref(), Some("/usr/bin/agent"));
    assert!(matches!(sys_entry.source, EntrySource::SystemdUnit { .. }));

    let desktop_txt = "[Desktop Entry]\nName=ClipTool\nExec=/usr/bin/cliptool --tray\nX-GNOME-Autostart-enabled=false\n";
    let xdg_entry = parse_xdg_desktop(
        Path::new("/home/u/.config/autostart/cliptool.desktop"),
        desktop_txt,
    )
    .expect("xdg parser");
    assert_eq!(xdg_entry.category, AsepCategory::Logon);
    assert!(!xdg_entry.enabled);

    let plist_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>Label</key><string>com.example.sync</string>
  <key>ProgramArguments</key><array><string>/usr/local/bin/syncd</string><string>--fast</string></array>
  <key>Disabled</key><true/>
</dict></plist>"#;
    let mac_entry = parse_launchd_plist(
        Path::new("/Library/LaunchAgents/com.example.sync.plist"),
        plist_xml,
        "LaunchAgents",
    )
    .expect("launchd plist parser");
    assert_eq!(mac_entry.entry_name, "com.example.sync");
    assert_eq!(
        mac_entry.image_path.as_deref(),
        Some("/usr/local/bin/syncd")
    );
    assert!(!mac_entry.enabled);
    assert!(matches!(mac_entry.source, EntrySource::LaunchdPlist { .. }));
}

#[test]
fn test_sanitize_registry_name_preserves_embedded_null() {
    let units: Vec<u16> = [
        0x0000u16,
        b'E' as u16,
        b'v' as u16,
        b'i' as u16,
        b'l' as u16,
    ]
    .to_vec();
    assert_eq!(sanitize_registry_name(&units), "[NUL]Evil");

    let clean: Vec<u16> = [b'R' as u16, b'u' as u16, b'n' as u16, 0].to_vec();
    assert_eq!(sanitize_registry_name(&clean), "Run");
}
