// Copyright (C) 2026 HrshD1eux <hrshd1eux@proton.me>
// SPDX-License-Identifier: GPL-3.0-only

use crate::reg::{
    RegView, encode_list_bytes, encode_multi_sz_utf16, enum_values, insert_list_item,
    parse_list_items, read_u32, read_value, remove_list_item,
};
use allruns_core::{
    AsepEntry, EntrySource, RegistryHive, SerializedRegValue, UndoActionKind, UndoError,
    UndoLedger, UndoPayload, UndoRecord, ValueListKind, decode_hex, encode_hex, new_undo_id,
};
use chrono::Utc;
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum MutateError {
    #[error("Elevation required: {0}")]
    ElevationRequired(String),
    #[error("Undo ledger error: {0}")]
    Undo(#[from] UndoError),
    #[error("Registry operation failed ({code}): {detail}")]
    Registry { code: u32, detail: String },
    #[error("Service Control Manager error: {0}")]
    Service(String),
    #[error("Task Scheduler error: {0}")]
    Task(String),
    #[error("WMI operation error: {0}")]
    Wmi(String),
    #[error("BITS operation error: {0}")]
    Bits(String),
    #[error("Filesystem error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Unsupported mutation for this entry type: {0}")]
    Unsupported(String),
}

/// Checks whether the current process is running with an elevated administrator token.
pub fn is_elevated() -> bool {
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::{CloseHandle, HANDLE};
        use windows::Win32::Security::{
            GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
        };
        use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        unsafe {
            let mut token = HANDLE::default();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
                return false;
            }
            let mut elevation = TOKEN_ELEVATION::default();
            let mut ret_len = 0u32;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                Some((&mut elevation as *mut TOKEN_ELEVATION).cast()),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut ret_len,
            )
            .is_ok();
            let _ = CloseHandle(token);
            ok && elevation.TokenIsElevated != 0
        }
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Returns true if modifying `entry` typically requires Administrator privileges.
pub fn requires_elevation(entry: &AsepEntry) -> bool {
    match &entry.source {
        EntrySource::RegistryValue { hive, .. }
        | EntrySource::RegistryValueItem { hive, .. }
        | EntrySource::RegistryKey { hive, .. } => {
            matches!(hive, RegistryHive::Hklm | RegistryHive::Hkcr)
        }
        EntrySource::Service { .. } => true,
        EntrySource::ScheduledTask { task_path, .. } => {
            task_path.starts_with(r"\Microsoft\") || !is_elevated()
        }
        EntrySource::StartupFolder { is_common, .. } => *is_common,
        EntrySource::WmiSubscription { .. } | EntrySource::BitsJob { .. } => true,
        EntrySource::SystemdUnit { .. } | EntrySource::LaunchdPlist { .. } => false,
    }
}

/// Relaunches the current executable with UAC elevation (`ShellExecuteW("runas")`).
#[cfg(windows)]
pub fn relaunch_elevated(args: &str) -> Result<(), MutateError> {
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    use windows::core::PCWSTR;

    let exe = std::env::current_exe()?;
    let exe_w: Vec<u16> = exe
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let verb_w: Vec<u16> = "runas\0".encode_utf16().collect();
    let args_w: Vec<u16> = args.encode_utf16().chain(std::iter::once(0)).collect();

    let res = unsafe {
        ShellExecuteW(
            None,
            PCWSTR(verb_w.as_ptr()),
            PCWSTR(exe_w.as_ptr()),
            if args.is_empty() {
                PCWSTR::null()
            } else {
                PCWSTR(args_w.as_ptr())
            },
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    if (res.0 as isize) <= 32 {
        return Err(MutateError::ElevationRequired(
            "UAC elevation was cancelled or failed".to_string(),
        ));
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn relaunch_elevated(_args: &str) -> Result<(), MutateError> {
    Err(MutateError::Unsupported(
        "Elevation only supported on Windows".to_string(),
    ))
}

/// Toggles an entry between Enabled and Disabled, recording an atomic undo record first.
pub fn set_entry_enabled(
    entry: &AsepEntry,
    enable: bool,
    ledger: &UndoLedger,
) -> Result<UndoRecord, MutateError> {
    if requires_elevation(entry) && !is_elevated() {
        return Err(MutateError::ElevationRequired(format!(
            "Administrator privileges are required to modify '{}'",
            entry.entry_name
        )));
    }

    let action = if enable {
        UndoActionKind::Enable
    } else {
        UndoActionKind::Disable
    };

    let payload = match &entry.source {
        EntrySource::RegistryValue {
            hive,
            key_path,
            value_name,
            wow64_64,
            disabled_subkey,
        } => toggle_registry_value(
            *hive,
            key_path,
            value_name,
            *wow64_64,
            disabled_subkey.as_deref(),
            enable,
        )?,
        EntrySource::RegistryValueItem {
            hive,
            key_path,
            value_name,
            item_value,
            delimiter,
            wow64_64,
            ..
        } => toggle_registry_value_item(
            *hive, key_path, value_name, item_value, *delimiter, *wow64_64, enable,
        )?,
        EntrySource::RegistryKey {
            hive,
            key_path,
            wow64_64,
            disabled_subkey,
        } => toggle_registry_key(
            *hive,
            key_path,
            *wow64_64,
            disabled_subkey.as_deref(),
            enable,
        )?,
        EntrySource::Service {
            service_name,
            start_type,
            ..
        } => toggle_service(service_name, *start_type, enable, ledger)?,
        EntrySource::ScheduledTask { task_path, .. } => {
            toggle_scheduled_task(task_path, !enable, enable)?
        }
        EntrySource::StartupFolder {
            file_path,
            disabled_backup,
            ..
        } => toggle_startup_file(file_path, disabled_backup.as_deref(), enable)?,
        EntrySource::WmiSubscription { .. }
        | EntrySource::BitsJob { .. }
        | EntrySource::SystemdUnit { .. }
        | EntrySource::LaunchdPlist { .. } => {
            return Err(MutateError::Unsupported(
                "Disabling WMI/BITS/Unix items in-place is not supported; use Delete (with Undo) instead."
                    .to_string(),
            ));
        }
    };

    let record = UndoRecord {
        id: new_undo_id(&entry.id),
        timestamp: Utc::now(),
        entry_id: entry.id.clone(),
        entry_name: entry.entry_name.clone(),
        category: entry.category,
        launch_location: entry.launch_location.clone(),
        action,
        payload,
        reverted: false,
    };
    ledger.append(record.clone())?;
    Ok(record)
}

/// Deletes an entry after serializing a complete undo record.
pub fn delete_entry(entry: &AsepEntry, ledger: &UndoLedger) -> Result<UndoRecord, MutateError> {
    if requires_elevation(entry) && !is_elevated() {
        return Err(MutateError::ElevationRequired(format!(
            "Administrator privileges are required to delete '{}'",
            entry.entry_name
        )));
    }

    let payload = match &entry.source {
        EntrySource::RegistryValue {
            hive,
            key_path,
            value_name,
            wow64_64,
            disabled_subkey,
        } => delete_registry_value(
            *hive,
            key_path,
            value_name,
            *wow64_64,
            disabled_subkey.as_deref(),
        )?,
        EntrySource::RegistryValueItem {
            hive,
            key_path,
            value_name,
            item_value,
            delimiter,
            wow64_64,
            disabled,
        } => delete_registry_value_item(
            *hive, key_path, value_name, item_value, *delimiter, *wow64_64, *disabled,
        )?,
        EntrySource::RegistryKey {
            hive,
            key_path,
            wow64_64,
            disabled_subkey,
        } => delete_registry_key(*hive, key_path, *wow64_64, disabled_subkey.as_deref())?,
        EntrySource::Service {
            service_name,
            start_type,
            service_type,
            ..
        } => delete_service_entry(
            service_name,
            entry.description.clone(),
            entry.image_path.clone(),
            *start_type,
            *service_type,
        )?,
        EntrySource::ScheduledTask {
            task_path,
            xml_path,
            ..
        } => delete_scheduled_task(task_path, xml_path.as_deref(), entry.enabled)?,
        EntrySource::StartupFolder { file_path, .. } => {
            delete_startup_file(file_path, ledger.path())?
        }
        EntrySource::WmiSubscription {
            namespace,
            filter_name,
            consumer_name,
            consumer_type,
            ..
        } => delete_wmi_subscription(namespace, filter_name, consumer_name, consumer_type)?,
        EntrySource::BitsJob {
            job_id,
            display_name,
            ..
        } => delete_bits_job(job_id, display_name)?,
        EntrySource::SystemdUnit { .. } | EntrySource::LaunchdPlist { .. } => {
            return Err(MutateError::Unsupported(
                "Unix unit mutations are not supported on this host.".to_string(),
            ));
        }
    };

    let record = UndoRecord {
        id: new_undo_id(&entry.id),
        timestamp: Utc::now(),
        entry_id: entry.id.clone(),
        entry_name: entry.entry_name.clone(),
        category: entry.category,
        launch_location: entry.launch_location.clone(),
        action: UndoActionKind::Delete,
        payload,
        reverted: false,
    };
    ledger.append(record.clone())?;
    Ok(record)
}

/// Reverts a previously recorded `UndoRecord` and marks it reverted in the ledger.
pub fn revert_undo_record(record: &UndoRecord, ledger: &UndoLedger) -> Result<(), MutateError> {
    match &record.payload {
        UndoPayload::RegistryValue {
            hive,
            key_path,
            value_name,
            value_type,
            data_hex,
            wow64_64,
            disabled_subkey,
        } => {
            let bytes = decode_hex(data_hex).unwrap_or_default();
            match record.action {
                UndoActionKind::Disable => {
                    let disabled_path = format!(
                        r"{key_path}\{}",
                        disabled_subkey.as_deref().unwrap_or("AutorunsDisabled")
                    );
                    reg_set_value(*hive, key_path, value_name, *value_type, &bytes, *wow64_64)?;
                    let _ = reg_delete_value(*hive, &disabled_path, value_name, *wow64_64);
                }
                UndoActionKind::Enable => {
                    let disabled_path = format!(
                        r"{key_path}\{}",
                        disabled_subkey.as_deref().unwrap_or("AutorunsDisabled")
                    );
                    reg_set_value(
                        *hive,
                        &disabled_path,
                        value_name,
                        *value_type,
                        &bytes,
                        *wow64_64,
                    )?;
                    let _ = reg_delete_value(*hive, key_path, value_name, *wow64_64);
                }
                UndoActionKind::Delete => {
                    let target_key = match disabled_subkey {
                        Some(sub) => format!(r"{key_path}\{sub}"),
                        None => key_path.clone(),
                    };
                    reg_set_value(
                        *hive,
                        &target_key,
                        value_name,
                        *value_type,
                        &bytes,
                        *wow64_64,
                    )?;
                }
            }
        }
        UndoPayload::RegistryValueItem {
            hive,
            key_path,
            value_name,
            item_value,
            delimiter,
            wow64_64,
            original_index,
        } => {
            let view = if *wow64_64 {
                RegView::X64
            } else {
                RegView::X86
            };
            let disabled_key = format!(r"{key_path}\AutorunsDisabled");
            match record.action {
                UndoActionKind::Disable => {
                    // Remove from AutorunsDisabled and re-insert into active list
                    if let Some(dis_item) = read_value(*hive, &disabled_key, value_name, view) {
                        let items = parse_list_items(&dis_item, ValueListKind::MultiSz);
                        let (rem, _) = remove_list_item(&items, item_value);
                        if rem.is_empty() {
                            let _ = reg_delete_value(*hive, &disabled_key, value_name, *wow64_64);
                        } else {
                            let bytes = encode_multi_sz_utf16(&rem);
                            reg_set_value(*hive, &disabled_key, value_name, 7, &bytes, *wow64_64)?;
                        }
                    }
                    let existing = read_value(*hive, key_path, value_name, view)
                        .map(|v| parse_list_items(&v, *delimiter))
                        .unwrap_or_default();
                    let updated = insert_list_item(&existing, item_value, *original_index);
                    let (rtype, bytes) = encode_list_bytes(&updated, *delimiter);
                    reg_set_value(*hive, key_path, value_name, rtype, &bytes, *wow64_64)?;
                }
                UndoActionKind::Enable => {
                    // Remove from active list and re-insert into AutorunsDisabled
                    if let Some(act_item) = read_value(*hive, key_path, value_name, view) {
                        let items = parse_list_items(&act_item, *delimiter);
                        let (rem, _) = remove_list_item(&items, item_value);
                        let (rtype, bytes) = encode_list_bytes(&rem, *delimiter);
                        reg_set_value(*hive, key_path, value_name, rtype, &bytes, *wow64_64)?;
                    }
                    let existing_dis = read_value(*hive, &disabled_key, value_name, view)
                        .map(|v| parse_list_items(&v, ValueListKind::MultiSz))
                        .unwrap_or_default();
                    let updated_dis = insert_list_item(&existing_dis, item_value, *original_index);
                    let bytes = encode_multi_sz_utf16(&updated_dis);
                    reg_set_value(*hive, &disabled_key, value_name, 7, &bytes, *wow64_64)?;
                }
                UndoActionKind::Delete => {
                    let existing = read_value(*hive, key_path, value_name, view)
                        .map(|v| parse_list_items(&v, *delimiter))
                        .unwrap_or_default();
                    let updated = insert_list_item(&existing, item_value, *original_index);
                    let (rtype, bytes) = encode_list_bytes(&updated, *delimiter);
                    reg_set_value(*hive, key_path, value_name, rtype, &bytes, *wow64_64)?;
                }
            }
        }
        UndoPayload::RegistryKey {
            hive,
            key_path,
            wow64_64,
            values,
            disabled_subkey,
        } => {
            let target_key = match disabled_subkey {
                Some(sub) => format!(r"{key_path}\{sub}"),
                None => key_path.clone(),
            };
            for v in values {
                let bytes = decode_hex(&v.data_hex).unwrap_or_default();
                reg_set_value(*hive, &target_key, &v.name, v.value_type, &bytes, *wow64_64)?;
            }
        }
        UndoPayload::ServiceStartType {
            service_name,
            previous_start_type,
        } => {
            change_service_start_type(service_name, *previous_start_type)?;
            let disabled_key =
                format!(r"SYSTEM\CurrentControlSet\Services\{service_name}\AutorunsDisabled");
            if *previous_start_type != 4 {
                let _ = reg_delete_value(
                    RegistryHive::Hklm,
                    &disabled_key,
                    "AllRunsOriginalStart",
                    true,
                );
            } else {
                // Re-disabling via revert: store current? Already disabled.
            }
        }
        UndoPayload::ServiceDeleted {
            service_name,
            display_name,
            image_path,
            start_type,
            service_type,
        } => {
            recreate_service(
                service_name,
                display_name.as_deref(),
                image_path.as_deref(),
                *start_type,
                *service_type,
            )?;
        }
        UndoPayload::ScheduledTask {
            task_path,
            previous_enabled,
            exported_xml,
        } => {
            if record.action == UndoActionKind::Delete {
                if let Some(xml) = exported_xml {
                    restore_scheduled_task_xml(task_path, xml)?;
                }
            } else {
                set_scheduled_task_enabled(task_path, *previous_enabled)?;
            }
        }
        UndoPayload::StartupFile {
            original_path,
            backup_path,
        } => {
            let src = Path::new(backup_path);
            let dst = Path::new(original_path);
            if let Some(parent) = dst.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::rename(src, dst)?;
        }
        UndoPayload::WmiSubscription {
            namespace,
            filter_name,
            filter_query,
            filter_event_namespace,
            consumer_name,
            consumer_type,
            consumer_command,
            consumer_script_engine,
            consumer_script_text,
            consumer_script_file,
            was_bound,
        } => {
            restore_wmi_subscription(
                namespace,
                filter_name,
                filter_query.as_deref(),
                filter_event_namespace.as_deref(),
                consumer_name,
                consumer_type,
                consumer_command.as_deref(),
                consumer_script_engine.as_deref(),
                consumer_script_text.as_deref(),
                consumer_script_file.as_deref(),
                *was_bound,
            )?;
        }
        UndoPayload::BitsJob {
            display_name,
            notify_program,
            notify_params,
            files,
            ..
        } => {
            restore_bits_job(
                display_name,
                notify_program.as_deref(),
                notify_params.as_deref(),
                files,
            )?;
        }
    }

    ledger.mark_reverted(&record.id)?;
    Ok(())
}

/// Exports an `AsepEntry` to a standard Windows `.reg` file (when registry-backed) or JSON fallback.
pub fn export_entry_reg(entry: &AsepEntry, path: &Path) -> Result<(), MutateError> {
    let mut out = String::from("Windows Registry Editor Version 5.00\r\n\r\n");
    match &entry.source {
        EntrySource::RegistryValue {
            hive,
            key_path,
            value_name,
            wow64_64,
            disabled_subkey,
        } => {
            let view = if *wow64_64 {
                RegView::X64
            } else {
                RegView::X86
            };
            let actual_key = match disabled_subkey {
                Some(sub) => format!(r"{key_path}\{sub}"),
                None => key_path.clone(),
            };
            out.push_str(&format!("[{}\\{actual_key}]\r\n", hive.full_name()));
            if let Some(val) = read_value(*hive, &actual_key, value_name, view) {
                let escaped = val
                    .as_string()
                    .unwrap_or_else(|| entry.raw_command.clone())
                    .replace('\\', "\\\\")
                    .replace('"', "\\\"");
                out.push_str(&format!("\"{value_name}\"=\"{escaped}\"\r\n"));
            }
        }
        EntrySource::RegistryValueItem {
            hive,
            key_path,
            value_name,
            item_value,
            disabled,
            ..
        } => {
            let actual_key = if *disabled {
                format!(r"{key_path}\AutorunsDisabled")
            } else {
                key_path.clone()
            };
            out.push_str(&format!("[{}\\{actual_key}]\r\n", hive.full_name()));
            let escaped = item_value.replace('\\', "\\\\").replace('"', "\\\"");
            out.push_str(&format!(
                "; Single item from \"{value_name}\"\r\n\"{value_name}\"=\"{escaped}\"\r\n"
            ));
        }
        EntrySource::RegistryKey {
            hive,
            key_path,
            wow64_64,
            disabled_subkey,
        } => {
            let view = if *wow64_64 {
                RegView::X64
            } else {
                RegView::X86
            };
            let actual_key = match disabled_subkey {
                Some(sub) => format!(r"{key_path}\{sub}"),
                None => key_path.clone(),
            };
            out.push_str(&format!("[{}\\{actual_key}]\r\n", hive.full_name()));
            for val in enum_values(*hive, &actual_key, view) {
                let name_part = if val.name.is_empty() {
                    "@".to_string()
                } else {
                    format!("\"{}\"", val.name)
                };
                if let Some(s) = val.as_string() {
                    let esc = s.replace('\\', "\\\\").replace('"', "\\\"");
                    out.push_str(&format!("{name_part}=\"{esc}\"\r\n"));
                } else if let Some(d) = val.as_u32() {
                    out.push_str(&format!("{name_part}=dword:{d:08x}\r\n"));
                }
            }
        }
        _ => {
            let json = serde_json::to_string_pretty(entry).unwrap_or_default();
            std::fs::write(path, json)?;
            return Ok(());
        }
    }
    std::fs::write(path, out)?;
    Ok(())
}

// ---------- Internal OS mutation helpers ----------

fn toggle_registry_value(
    hive: RegistryHive,
    key_path: &str,
    value_name: &str,
    wow64_64: bool,
    disabled_subkey: Option<&str>,
    enable: bool,
) -> Result<UndoPayload, MutateError> {
    let view = if wow64_64 { RegView::X64 } else { RegView::X86 };
    let sub = disabled_subkey.unwrap_or("AutorunsDisabled");
    let disabled_path = format!(r"{key_path}\{sub}");

    let (src_key, dst_key) = if enable {
        (disabled_path.as_str(), key_path)
    } else {
        (key_path, disabled_path.as_str())
    };

    let item =
        read_value(hive, src_key, value_name, view).ok_or_else(|| MutateError::Registry {
            code: 2,
            detail: format!(r"Value '{value_name}' not found under {hive}\{src_key}"),
        })?;

    reg_set_value(
        hive,
        dst_key,
        value_name,
        item.value_type,
        &item.raw_bytes,
        wow64_64,
    )?;
    reg_delete_value(hive, src_key, value_name, wow64_64)?;

    Ok(UndoPayload::RegistryValue {
        hive,
        key_path: key_path.to_string(),
        value_name: value_name.to_string(),
        value_type: item.value_type,
        data_hex: encode_hex(&item.raw_bytes),
        wow64_64,
        disabled_subkey: Some(sub.to_string()),
    })
}

fn toggle_registry_value_item(
    hive: RegistryHive,
    key_path: &str,
    value_name: &str,
    item_value: &str,
    delimiter: ValueListKind,
    wow64_64: bool,
    enable: bool,
) -> Result<UndoPayload, MutateError> {
    let view = if wow64_64 { RegView::X64 } else { RegView::X86 };
    let disabled_key = format!(r"{key_path}\AutorunsDisabled");

    if enable {
        let dis_item = read_value(hive, &disabled_key, value_name, view).ok_or_else(|| {
            MutateError::Registry {
                code: 2,
                detail: format!(
                    r"Disabled value '{value_name}' not found under {hive}\{disabled_key}"
                ),
            }
        })?;
        let dis_list = parse_list_items(&dis_item, ValueListKind::MultiSz);
        let (rem_dis, removed_idx) = remove_list_item(&dis_list, item_value);
        let idx = removed_idx.ok_or_else(|| MutateError::Registry {
            code: 2,
            detail: format!("Item '{item_value}' not found in disabled list"),
        })?;

        if rem_dis.is_empty() {
            let _ = reg_delete_value(hive, &disabled_key, value_name, wow64_64);
        } else {
            let bytes = encode_multi_sz_utf16(&rem_dis);
            reg_set_value(hive, &disabled_key, value_name, 7, &bytes, wow64_64)?;
        }

        let active_list = read_value(hive, key_path, value_name, view)
            .map(|v| parse_list_items(&v, delimiter))
            .unwrap_or_default();
        let new_active = insert_list_item(&active_list, item_value, active_list.len());
        let (rtype, bytes) = encode_list_bytes(&new_active, delimiter);
        reg_set_value(hive, key_path, value_name, rtype, &bytes, wow64_64)?;

        Ok(UndoPayload::RegistryValueItem {
            hive,
            key_path: key_path.to_string(),
            value_name: value_name.to_string(),
            item_value: item_value.to_string(),
            delimiter,
            wow64_64,
            original_index: idx,
        })
    } else {
        let act_item =
            read_value(hive, key_path, value_name, view).ok_or_else(|| MutateError::Registry {
                code: 2,
                detail: format!(r"Value '{value_name}' not found under {hive}\{key_path}"),
            })?;
        let act_list = parse_list_items(&act_item, delimiter);
        let (rem_act, removed_idx) = remove_list_item(&act_list, item_value);
        let idx = removed_idx.ok_or_else(|| MutateError::Registry {
            code: 2,
            detail: format!("Item '{item_value}' not found in {hive}\\{key_path}\\{value_name}"),
        })?;

        let (rtype, bytes) = encode_list_bytes(&rem_act, delimiter);
        reg_set_value(hive, key_path, value_name, rtype, &bytes, wow64_64)?;

        let existing_dis = read_value(hive, &disabled_key, value_name, view)
            .map(|v| parse_list_items(&v, ValueListKind::MultiSz))
            .unwrap_or_default();
        let new_dis = insert_list_item(&existing_dis, item_value, existing_dis.len());
        let dis_bytes = encode_multi_sz_utf16(&new_dis);
        reg_set_value(hive, &disabled_key, value_name, 7, &dis_bytes, wow64_64)?;

        Ok(UndoPayload::RegistryValueItem {
            hive,
            key_path: key_path.to_string(),
            value_name: value_name.to_string(),
            item_value: item_value.to_string(),
            delimiter,
            wow64_64,
            original_index: idx,
        })
    }
}

fn delete_registry_value_item(
    hive: RegistryHive,
    key_path: &str,
    value_name: &str,
    item_value: &str,
    delimiter: ValueListKind,
    wow64_64: bool,
    disabled: bool,
) -> Result<UndoPayload, MutateError> {
    let view = if wow64_64 { RegView::X64 } else { RegView::X86 };
    let actual_key = if disabled {
        format!(r"{key_path}\AutorunsDisabled")
    } else {
        key_path.to_string()
    };
    let actual_delim = if disabled {
        ValueListKind::MultiSz
    } else {
        delimiter
    };

    let item =
        read_value(hive, &actual_key, value_name, view).ok_or_else(|| MutateError::Registry {
            code: 2,
            detail: format!(r"Value '{value_name}' not found under {hive}\{actual_key}"),
        })?;
    let list = parse_list_items(&item, actual_delim);
    let (rem, removed_idx) = remove_list_item(&list, item_value);
    let idx = removed_idx.ok_or_else(|| MutateError::Registry {
        code: 2,
        detail: format!("Item '{item_value}' not found under {hive}\\{actual_key}\\{value_name}"),
    })?;

    if disabled && rem.is_empty() {
        let _ = reg_delete_value(hive, &actual_key, value_name, wow64_64);
    } else {
        let (rtype, bytes) = encode_list_bytes(&rem, actual_delim);
        reg_set_value(hive, &actual_key, value_name, rtype, &bytes, wow64_64)?;
    }

    Ok(UndoPayload::RegistryValueItem {
        hive,
        key_path: key_path.to_string(),
        value_name: value_name.to_string(),
        item_value: item_value.to_string(),
        delimiter,
        wow64_64,
        original_index: idx,
    })
}

fn delete_registry_value(
    hive: RegistryHive,
    key_path: &str,
    value_name: &str,
    wow64_64: bool,
    disabled_subkey: Option<&str>,
) -> Result<UndoPayload, MutateError> {
    let view = if wow64_64 { RegView::X64 } else { RegView::X86 };
    let actual_key = match disabled_subkey {
        Some(sub) => format!(r"{key_path}\{sub}"),
        None => key_path.to_string(),
    };
    let item =
        read_value(hive, &actual_key, value_name, view).ok_or_else(|| MutateError::Registry {
            code: 2,
            detail: format!(r"Value '{value_name}' not found under {hive}\{actual_key}"),
        })?;
    reg_delete_value(hive, &actual_key, value_name, wow64_64)?;

    Ok(UndoPayload::RegistryValue {
        hive,
        key_path: key_path.to_string(),
        value_name: value_name.to_string(),
        value_type: item.value_type,
        data_hex: encode_hex(&item.raw_bytes),
        wow64_64,
        disabled_subkey: disabled_subkey.map(str::to_string),
    })
}

fn toggle_registry_key(
    hive: RegistryHive,
    key_path: &str,
    wow64_64: bool,
    disabled_subkey: Option<&str>,
    enable: bool,
) -> Result<UndoPayload, MutateError> {
    let view = if wow64_64 { RegView::X64 } else { RegView::X86 };
    let (parent, leaf) = key_path.rsplit_once('\\').unwrap_or(("", key_path));
    let sub = disabled_subkey.unwrap_or("AutorunsDisabled");
    let active_full = key_path.to_string();
    let disabled_full = if parent.is_empty() {
        format!(r"{sub}\{leaf}")
    } else {
        format!(r"{parent}\{sub}\{leaf}")
    };

    let (src_key, dst_key) = if enable {
        (disabled_full.as_str(), active_full.as_str())
    } else {
        (active_full.as_str(), disabled_full.as_str())
    };

    let vals = enum_values(hive, src_key, view);
    let mut saved = Vec::with_capacity(vals.len());
    for v in &vals {
        reg_set_value(hive, dst_key, &v.name, v.value_type, &v.raw_bytes, wow64_64)?;
        saved.push(SerializedRegValue {
            name: v.name.clone(),
            value_type: v.value_type,
            data_hex: encode_hex(&v.raw_bytes),
        });
    }
    reg_delete_key_tree(hive, src_key, wow64_64)?;

    Ok(UndoPayload::RegistryKey {
        hive,
        key_path: key_path.to_string(),
        wow64_64,
        values: saved,
        disabled_subkey: Some(sub.to_string()),
    })
}

fn delete_registry_key(
    hive: RegistryHive,
    key_path: &str,
    wow64_64: bool,
    disabled_subkey: Option<&str>,
) -> Result<UndoPayload, MutateError> {
    let view = if wow64_64 { RegView::X64 } else { RegView::X86 };
    let actual_key = if let Some(sub) = disabled_subkey {
        let (parent, leaf) = key_path.rsplit_once('\\').unwrap_or(("", key_path));
        if parent.is_empty() {
            format!(r"{sub}\{leaf}")
        } else {
            format!(r"{parent}\{sub}\{leaf}")
        }
    } else {
        key_path.to_string()
    };

    let vals = enum_values(hive, &actual_key, view);
    let saved: Vec<SerializedRegValue> = vals
        .iter()
        .map(|v| SerializedRegValue {
            name: v.name.clone(),
            value_type: v.value_type,
            data_hex: encode_hex(&v.raw_bytes),
        })
        .collect();
    reg_delete_key_tree(hive, &actual_key, wow64_64)?;

    Ok(UndoPayload::RegistryKey {
        hive,
        key_path: key_path.to_string(),
        wow64_64,
        values: saved,
        disabled_subkey: disabled_subkey.map(str::to_string),
    })
}

fn toggle_service(
    service_name: &str,
    current_start_type: u32,
    enable: bool,
    ledger: &UndoLedger,
) -> Result<UndoPayload, MutateError> {
    let disabled_meta_key =
        format!(r"SYSTEM\CurrentControlSet\Services\{service_name}\AutorunsDisabled");

    let target_start = if enable {
        if current_start_type == 4 {
            // 1. Check saved registry backup (`AllRunsOriginalStart`)
            let from_reg = read_u32(
                RegistryHive::Hklm,
                &disabled_meta_key,
                "AllRunsOriginalStart",
                RegView::Neutral,
            )
            .filter(|&s| s != 4);

            // 2. Fallback to most recent Disable record in UndoLedger for this service
            let from_ledger = if from_reg.is_none() {
                ledger.load().ok().and_then(|log| {
                    log.records.iter().rev().find_map(|r| match &r.payload {
                        UndoPayload::ServiceStartType {
                            service_name: sn,
                            previous_start_type,
                        } if sn.eq_ignore_ascii_case(service_name) && *previous_start_type != 4 => {
                            Some(*previous_start_type)
                        }
                        _ => None,
                    })
                })
            } else {
                None
            };

            from_reg.or(from_ledger).unwrap_or(3)
        } else {
            current_start_type
        }
    } else {
        // Save original start type under Services\<name>\AutorunsDisabled\AllRunsOriginalStart (REG_DWORD = 4)
        if current_start_type != 4 {
            let bytes = current_start_type.to_le_bytes();
            let _ = reg_set_value(
                RegistryHive::Hklm,
                &disabled_meta_key,
                "AllRunsOriginalStart",
                4,
                &bytes,
                true,
            );
        }
        4 // SERVICE_DISABLED
    };

    change_service_start_type(service_name, target_start)?;
    if enable {
        let _ = reg_delete_value(
            RegistryHive::Hklm,
            &disabled_meta_key,
            "AllRunsOriginalStart",
            true,
        );
    }

    Ok(UndoPayload::ServiceStartType {
        service_name: service_name.to_string(),
        previous_start_type: current_start_type,
    })
}

fn toggle_startup_file(
    file_path: &str,
    disabled_backup: Option<&str>,
    enable: bool,
) -> Result<UndoPayload, MutateError> {
    let p = Path::new(file_path);
    let file_name = p
        .file_name()
        .ok_or_else(|| MutateError::Unsupported("Invalid startup file path".to_string()))?;

    let (src, dst) = if enable {
        let src = Path::new(disabled_backup.unwrap_or(file_path)).to_path_buf();
        let parent = src
            .parent()
            .and_then(|d| d.parent())
            .ok_or_else(|| MutateError::Unsupported("Missing startup parent folder".to_string()))?;
        let dst = parent.join(file_name);
        (src, dst)
    } else {
        let parent = p
            .parent()
            .ok_or_else(|| MutateError::Unsupported("Missing startup folder".to_string()))?;
        let disabled_dir = parent.join("AutorunsDisabled");
        std::fs::create_dir_all(&disabled_dir)?;
        (p.to_path_buf(), disabled_dir.join(file_name))
    };

    std::fs::rename(&src, &dst)?;
    Ok(UndoPayload::StartupFile {
        original_path: src.to_string_lossy().to_string(),
        backup_path: dst.to_string_lossy().to_string(),
    })
}

fn delete_startup_file(file_path: &str, ledger_path: &Path) -> Result<UndoPayload, MutateError> {
    let src = Path::new(file_path);
    let quarantine_dir = ledger_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("quarantine");
    std::fs::create_dir_all(&quarantine_dir)?;
    let name = src
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "item".to_string());
    let backup = quarantine_dir.join(format!("{}-{name}", Utc::now().timestamp_millis()));
    std::fs::rename(src, &backup)?;
    Ok(UndoPayload::StartupFile {
        original_path: file_path.to_string(),
        backup_path: backup.to_string_lossy().to_string(),
    })
}

#[cfg(windows)]
fn delete_wmi_subscription(
    namespace: &str,
    filter_name: &str,
    consumer_name: &str,
    consumer_type: &str,
) -> Result<UndoPayload, MutateError> {
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
        CoSetProxyBlanket, CoUninitialize, EOAC_NONE, RPC_C_AUTHN_LEVEL_CALL,
        RPC_C_IMP_LEVEL_IMPERSONATE,
    };
    use windows::Win32::System::Wmi::{IWbemLocator, WBEM_GENERIC_FLAG_TYPE, WbemLocator};
    use windows::core::BSTR;

    let was_bound = filter_name != "(unbound)";

    unsafe {
        let co = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let init = co.is_ok();

        let res = (|| -> Result<UndoPayload, MutateError> {
            let locator: IWbemLocator = CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER)
                .map_err(|e| MutateError::Wmi(e.to_string()))?;
            let services = locator
                .ConnectServer(
                    &BSTR::from(namespace),
                    &BSTR::new(),
                    &BSTR::new(),
                    &BSTR::new(),
                    0,
                    &BSTR::new(),
                    None,
                )
                .map_err(|e| MutateError::Wmi(e.to_string()))?;
            let _ = CoSetProxyBlanket(
                &services,
                10,
                0,
                None,
                RPC_C_AUTHN_LEVEL_CALL,
                RPC_C_IMP_LEVEL_IMPERSONATE,
                None,
                EOAC_NONE,
            );

            let consumer_rel = format!(
                r#"{consumer_type}.Name="{}""#,
                escape_wmi_key(consumer_name)
            );
            let filter_rel = format!(r#"__EventFilter.Name="{}""#, escape_wmi_key(filter_name));

            let mut filter_query = None;
            let mut filter_event_namespace = None;
            if was_bound {
                let mut f_obj = None;
                if services
                    .GetObject(
                        &BSTR::from(&filter_rel),
                        WBEM_GENERIC_FLAG_TYPE(0),
                        None,
                        Some(&mut f_obj),
                        None,
                    )
                    .is_ok()
                    && let Some(obj) = f_obj
                {
                    filter_query = wmi_get_str(&obj, "Query");
                    filter_event_namespace = wmi_get_str(&obj, "EventNamespace");
                }
            }

            let mut consumer_command = None;
            let mut consumer_script_engine = None;
            let mut consumer_script_text = None;
            let mut consumer_script_file = None;
            let mut c_obj = None;
            if services
                .GetObject(
                    &BSTR::from(&consumer_rel),
                    WBEM_GENERIC_FLAG_TYPE(0),
                    None,
                    Some(&mut c_obj),
                    None,
                )
                .is_ok()
                && let Some(obj) = c_obj
            {
                if consumer_type.eq_ignore_ascii_case("CommandLineEventConsumer") {
                    consumer_command = wmi_get_str(&obj, "CommandLineTemplate")
                        .or_else(|| wmi_get_str(&obj, "ExecutablePath"));
                } else {
                    consumer_script_engine = wmi_get_str(&obj, "ScriptingEngine");
                    consumer_script_text = wmi_get_str(&obj, "ScriptText");
                    consumer_script_file = wmi_get_str(&obj, "ScriptFileName");
                }
            }

            if was_bound {
                let bindings = crate::wmi::exec_wql(
                    &services,
                    "SELECT __RELPATH, Filter, Consumer FROM __FilterToConsumerBinding",
                );
                for b in bindings {
                    let f_ref = wmi_get_str(&b, "Filter").unwrap_or_default();
                    let c_ref = wmi_get_str(&b, "Consumer").unwrap_or_default();
                    if f_ref
                        .to_ascii_lowercase()
                        .contains(&filter_name.to_ascii_lowercase())
                        && c_ref
                            .to_ascii_lowercase()
                            .contains(&consumer_name.to_ascii_lowercase())
                        && let Some(rel) = wmi_get_str(&b, "__RELPATH")
                    {
                        services
                            .DeleteInstance(
                                &BSTR::from(&rel),
                                WBEM_GENERIC_FLAG_TYPE(0),
                                None,
                                None,
                            )
                            .map_err(|e| {
                                MutateError::Wmi(format!("DeleteInstance binding failed: {e}"))
                            })?;
                    }
                }
            }

            services
                .DeleteInstance(
                    &BSTR::from(&consumer_rel),
                    WBEM_GENERIC_FLAG_TYPE(0),
                    None,
                    None,
                )
                .map_err(|e| MutateError::Wmi(format!("DeleteInstance consumer failed: {e}")))?;

            if was_bound {
                let remaining =
                    crate::wmi::exec_wql(&services, "SELECT Filter FROM __FilterToConsumerBinding");
                let still_used = remaining.iter().any(|b| {
                    wmi_get_str(b, "Filter").is_some_and(|f| {
                        f.to_ascii_lowercase()
                            .contains(&filter_name.to_ascii_lowercase())
                    })
                });
                if !still_used {
                    let _ = services.DeleteInstance(
                        &BSTR::from(&filter_rel),
                        WBEM_GENERIC_FLAG_TYPE(0),
                        None,
                        None,
                    );
                }
            }

            Ok(UndoPayload::WmiSubscription {
                namespace: namespace.to_string(),
                filter_name: filter_name.to_string(),
                filter_query,
                filter_event_namespace,
                consumer_name: consumer_name.to_string(),
                consumer_type: consumer_type.to_string(),
                consumer_command,
                consumer_script_engine,
                consumer_script_text,
                consumer_script_file,
                was_bound,
            })
        })();

        if init {
            CoUninitialize();
        }
        res
    }
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
fn restore_wmi_subscription(
    namespace: &str,
    filter_name: &str,
    filter_query: Option<&str>,
    filter_event_namespace: Option<&str>,
    consumer_name: &str,
    consumer_type: &str,
    consumer_command: Option<&str>,
    consumer_script_engine: Option<&str>,
    consumer_script_text: Option<&str>,
    consumer_script_file: Option<&str>,
    was_bound: bool,
) -> Result<(), MutateError> {
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
        CoSetProxyBlanket, CoUninitialize, EOAC_NONE, RPC_C_AUTHN_LEVEL_CALL,
        RPC_C_IMP_LEVEL_IMPERSONATE,
    };
    use windows::Win32::System::Wmi::{
        IWbemLocator, WBEM_FLAG_CREATE_OR_UPDATE, WBEM_GENERIC_FLAG_TYPE, WbemLocator,
    };
    use windows::core::BSTR;

    unsafe {
        let co = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let init = co.is_ok();

        let res = (|| -> Result<(), MutateError> {
            let locator: IWbemLocator = CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER)
                .map_err(|e| MutateError::Wmi(e.to_string()))?;
            let services = locator
                .ConnectServer(
                    &BSTR::from(namespace),
                    &BSTR::new(),
                    &BSTR::new(),
                    &BSTR::new(),
                    0,
                    &BSTR::new(),
                    None,
                )
                .map_err(|e| MutateError::Wmi(e.to_string()))?;
            let _ = CoSetProxyBlanket(
                &services,
                10,
                0,
                None,
                RPC_C_AUTHN_LEVEL_CALL,
                RPC_C_IMP_LEVEL_IMPERSONATE,
                None,
                EOAC_NONE,
            );

            // 1. Recreate Consumer
            let mut c_cls = None;
            services
                .GetObject(
                    &BSTR::from(consumer_type),
                    WBEM_GENERIC_FLAG_TYPE(0),
                    None,
                    Some(&mut c_cls),
                    None,
                )
                .map_err(|e| MutateError::Wmi(e.to_string()))?;
            let c_cls = c_cls.ok_or_else(|| MutateError::Wmi("Missing consumer class".into()))?;
            let c_inst = c_cls
                .SpawnInstance(0)
                .map_err(|e| MutateError::Wmi(e.to_string()))?;
            wmi_put_str(&c_inst, "Name", consumer_name)?;
            if let Some(cmd) = consumer_command {
                wmi_put_str(&c_inst, "CommandLineTemplate", cmd)?;
            }
            if let Some(eng) = consumer_script_engine {
                wmi_put_str(&c_inst, "ScriptingEngine", eng)?;
            }
            if let Some(txt) = consumer_script_text {
                wmi_put_str(&c_inst, "ScriptText", txt)?;
            }
            if let Some(file) = consumer_script_file {
                wmi_put_str(&c_inst, "ScriptFileName", file)?;
            }
            services
                .PutInstance(
                    &c_inst,
                    WBEM_GENERIC_FLAG_TYPE(WBEM_FLAG_CREATE_OR_UPDATE.0),
                    None,
                    None,
                )
                .map_err(|e| MutateError::Wmi(e.to_string()))?;

            // 2. Recreate Filter + Binding if bound
            if was_bound && let Some(query) = filter_query {
                let mut f_cls = None;
                services
                    .GetObject(
                        &BSTR::from("__EventFilter"),
                        WBEM_GENERIC_FLAG_TYPE(0),
                        None,
                        Some(&mut f_cls),
                        None,
                    )
                    .map_err(|e| MutateError::Wmi(e.to_string()))?;
                let f_cls =
                    f_cls.ok_or_else(|| MutateError::Wmi("Missing __EventFilter".into()))?;
                let f_inst = f_cls
                    .SpawnInstance(0)
                    .map_err(|e| MutateError::Wmi(e.to_string()))?;
                wmi_put_str(&f_inst, "Name", filter_name)?;
                wmi_put_str(&f_inst, "Query", query)?;
                wmi_put_str(&f_inst, "QueryLanguage", "WQL")?;
                wmi_put_str(
                    &f_inst,
                    "EventNamespace",
                    filter_event_namespace.unwrap_or(r"root\cimv2"),
                )?;
                services
                    .PutInstance(
                        &f_inst,
                        WBEM_GENERIC_FLAG_TYPE(WBEM_FLAG_CREATE_OR_UPDATE.0),
                        None,
                        None,
                    )
                    .map_err(|e| MutateError::Wmi(e.to_string()))?;

                let mut b_cls = None;
                services
                    .GetObject(
                        &BSTR::from("__FilterToConsumerBinding"),
                        WBEM_GENERIC_FLAG_TYPE(0),
                        None,
                        Some(&mut b_cls),
                        None,
                    )
                    .map_err(|e| MutateError::Wmi(e.to_string()))?;
                let b_cls =
                    b_cls.ok_or_else(|| MutateError::Wmi("Missing binding class".into()))?;
                let b_inst = b_cls
                    .SpawnInstance(0)
                    .map_err(|e| MutateError::Wmi(e.to_string()))?;
                wmi_put_str(
                    &b_inst,
                    "Filter",
                    &format!(r#"__EventFilter.Name="{}""#, escape_wmi_key(filter_name)),
                )?;
                wmi_put_str(
                    &b_inst,
                    "Consumer",
                    &format!(
                        r#"{consumer_type}.Name="{}""#,
                        escape_wmi_key(consumer_name)
                    ),
                )?;
                services
                    .PutInstance(
                        &b_inst,
                        WBEM_GENERIC_FLAG_TYPE(WBEM_FLAG_CREATE_OR_UPDATE.0),
                        None,
                        None,
                    )
                    .map_err(|e| MutateError::Wmi(e.to_string()))?;
            }

            Ok(())
        })();

        if init {
            CoUninitialize();
        }
        res
    }
}

#[cfg(windows)]
unsafe fn wmi_get_str(
    obj: &windows::Win32::System::Wmi::IWbemClassObject,
    prop: &str,
) -> Option<String> {
    unsafe { crate::wmi::get_bstr_prop_pub(obj, prop) }
}

#[cfg(windows)]
unsafe fn wmi_put_str(
    obj: &windows::Win32::System::Wmi::IWbemClassObject,
    prop: &str,
    value: &str,
) -> Result<(), MutateError> {
    use windows::Win32::System::Variant::{VARIANT, VariantClear};
    use windows::core::{BSTR, PCWSTR};

    let wide: Vec<u16> = prop.encode_utf16().chain(std::iter::once(0)).collect();
    let mut var = VARIANT::from(BSTR::from(value));
    let res = unsafe { obj.Put(PCWSTR(wide.as_ptr()), 0, &var, 0) };
    unsafe {
        let _ = VariantClear(&mut var);
    }
    res.map_err(|e| MutateError::Wmi(e.to_string()))
}

#[cfg(windows)]
fn escape_wmi_key(s: &str) -> String {
    s.replace('\\', r"\\").replace('"', r#"\""#)
}

#[cfg(windows)]
fn delete_bits_job(job_id: &str, display_name: &str) -> Result<UndoPayload, MutateError> {
    use windows::Win32::Networking::BackgroundIntelligentTransferService::{
        BG_JOB_ENUM_ALL_USERS, BackgroundCopyManager, IBackgroundCopyJob, IBackgroundCopyJob2,
        IBackgroundCopyManager,
    };
    use windows::Win32::System::Com::{
        CLSCTX_LOCAL_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
        CoUninitialize,
    };
    use windows::core::{Interface, PWSTR};

    let target_guid = parse_guid_str(job_id)
        .ok_or_else(|| MutateError::Bits(format!("Invalid BITS job GUID: {job_id}")))?;

    unsafe {
        let co = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let init = co.is_ok();

        let res = (|| -> Result<UndoPayload, MutateError> {
            let mgr: IBackgroundCopyManager =
                CoCreateInstance(&BackgroundCopyManager, None, CLSCTX_LOCAL_SERVER)
                    .map_err(|e| MutateError::Bits(e.to_string()))?;
            let job: IBackgroundCopyJob = mgr
                .GetJob(&target_guid)
                .or_else(|_| {
                    let enumerator = mgr
                        .EnumJobs(BG_JOB_ENUM_ALL_USERS)
                        .or_else(|_| mgr.EnumJobs(0))?;
                    loop {
                        let mut fetched = 0u32;
                        let mut batch = [None];
                        enumerator.Next(&mut batch, &mut fetched)?;
                        if fetched == 0 {
                            break;
                        }
                        if let Some(j) = batch[0].take()
                            && j.GetId().ok() == Some(target_guid)
                        {
                            return Ok(j);
                        }
                    }
                    Err(windows::core::Error::from_win32())
                })
                .map_err(|e| MutateError::Bits(format!("BITS job not found: {e}")))?;

            let mut notify_program = None;
            let mut notify_params = None;
            if let Ok(job2) = job.cast::<IBackgroundCopyJob2>() {
                let mut prog = PWSTR::null();
                let mut params = PWSTR::null();
                if job2.GetNotifyCmdLine(&mut prog, &mut params).is_ok() {
                    if !prog.is_null() {
                        let s = read_cotask_pwstr(prog);
                        if !s.is_empty() {
                            notify_program = Some(s);
                        }
                    }
                    if !params.is_null() {
                        let s = read_cotask_pwstr(params);
                        if !s.is_empty() {
                            notify_params = Some(s);
                        }
                    }
                }
            }

            let mut files = Vec::new();
            if let Ok(files_enum) = job.EnumFiles() {
                loop {
                    let mut fetched = 0u32;
                    let mut batch = [None];
                    if files_enum.Next(&mut batch, &mut fetched).is_err() || fetched == 0 {
                        break;
                    }
                    if let Some(f) = batch[0].take() {
                        let rem = f
                            .GetRemoteName()
                            .ok()
                            .map(|p| read_cotask_pwstr(p))
                            .unwrap_or_default();
                        let loc = f
                            .GetLocalName()
                            .ok()
                            .map(|p| read_cotask_pwstr(p))
                            .unwrap_or_default();
                        if !rem.is_empty() && !loc.is_empty() {
                            files.push((rem, loc));
                        }
                    }
                }
            }

            job.Cancel().map_err(|e| MutateError::Bits(e.to_string()))?;

            Ok(UndoPayload::BitsJob {
                job_id: job_id.to_string(),
                display_name: display_name.to_string(),
                notify_program,
                notify_params,
                files,
            })
        })();

        if init {
            CoUninitialize();
        }
        res
    }
}

#[cfg(windows)]
fn restore_bits_job(
    display_name: &str,
    notify_program: Option<&str>,
    notify_params: Option<&str>,
    files: &[(String, String)],
) -> Result<(), MutateError> {
    use windows::Win32::Networking::BackgroundIntelligentTransferService::{
        BG_JOB_TYPE_DOWNLOAD, BackgroundCopyManager, IBackgroundCopyJob, IBackgroundCopyJob2,
        IBackgroundCopyManager,
    };
    use windows::Win32::System::Com::{
        CLSCTX_LOCAL_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
        CoUninitialize,
    };
    use windows::core::{GUID, Interface, PCWSTR};

    unsafe {
        let co = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let init = co.is_ok();

        let res = (|| -> Result<(), MutateError> {
            let mgr: IBackgroundCopyManager =
                CoCreateInstance(&BackgroundCopyManager, None, CLSCTX_LOCAL_SERVER)
                    .map_err(|e| MutateError::Bits(e.to_string()))?;
            let wide_name: Vec<u16> = display_name
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let mut new_id = GUID::default();
            let mut job: Option<IBackgroundCopyJob> = None;
            mgr.CreateJob(
                PCWSTR(wide_name.as_ptr()),
                BG_JOB_TYPE_DOWNLOAD,
                &mut new_id,
                &mut job,
            )
            .map_err(|e| MutateError::Bits(e.to_string()))?;
            let job = job.ok_or_else(|| MutateError::Bits("CreateJob returned null".into()))?;

            for (remote, local) in files {
                let w_rem: Vec<u16> = remote.encode_utf16().chain(std::iter::once(0)).collect();
                let w_loc: Vec<u16> = local.encode_utf16().chain(std::iter::once(0)).collect();
                let _ = job.AddFile(PCWSTR(w_rem.as_ptr()), PCWSTR(w_loc.as_ptr()));
            }

            if let Some(prog) = notify_program
                && let Ok(job2) = job.cast::<IBackgroundCopyJob2>()
            {
                let w_prog: Vec<u16> = prog.encode_utf16().chain(std::iter::once(0)).collect();
                let w_par: Vec<u16> = notify_params
                    .unwrap_or("")
                    .encode_utf16()
                    .chain(std::iter::once(0))
                    .collect();
                let _ = job2.SetNotifyCmdLine(
                    PCWSTR(w_prog.as_ptr()),
                    if notify_params.is_some() {
                        PCWSTR(w_par.as_ptr())
                    } else {
                        PCWSTR::null()
                    },
                );
            }
            Ok(())
        })();

        if init {
            CoUninitialize();
        }
        res
    }
}

#[cfg(windows)]
unsafe fn read_cotask_pwstr(ptr: windows::core::PWSTR) -> String {
    use windows::Win32::System::Com::CoTaskMemFree;
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    unsafe {
        while *ptr.0.add(len) != 0 {
            len += 1;
        }
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(ptr.0, len));
        CoTaskMemFree(Some(ptr.0.cast()));
        s.trim().to_string()
    }
}

#[cfg(windows)]
fn parse_guid_str(s: &str) -> Option<windows::core::GUID> {
    let hex: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if hex.len() != 32 {
        return None;
    }
    let d1 = u32::from_str_radix(&hex[0..8], 16).ok()?;
    let d2 = u16::from_str_radix(&hex[8..12], 16).ok()?;
    let d3 = u16::from_str_radix(&hex[12..16], 16).ok()?;
    let mut d4 = [0u8; 8];
    for i in 0..8 {
        d4[i] = u8::from_str_radix(&hex[16 + i * 2..18 + i * 2], 16).ok()?;
    }
    Some(windows::core::GUID::from_values(d1, d2, d3, d4))
}

#[cfg(windows)]
fn reg_set_value(
    hive: RegistryHive,
    key_path: &str,
    value_name: &str,
    value_type: u32,
    bytes: &[u8],
    wow64_64: bool,
) -> Result<(), MutateError> {
    use crate::reg::hive_to_hkey;
    use windows::Win32::System::Registry::{
        HKEY, KEY_SET_VALUE, KEY_WOW64_32KEY, KEY_WOW64_64KEY, REG_OPTION_NON_VOLATILE,
        REG_SAM_FLAGS, REG_VALUE_TYPE, RegCloseKey, RegCreateKeyExW, RegSetValueExW,
    };
    use windows::core::PCWSTR;

    let wide_key: Vec<u16> = key_path.encode_utf16().chain(std::iter::once(0)).collect();
    let wow = if wow64_64 {
        KEY_WOW64_64KEY.0
    } else {
        KEY_WOW64_32KEY.0
    };
    let mut hkey = HKEY::default();
    let res = unsafe {
        RegCreateKeyExW(
            hive_to_hkey(hive),
            PCWSTR(wide_key.as_ptr()),
            Some(0),
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            REG_SAM_FLAGS(KEY_SET_VALUE.0 | wow),
            None,
            &mut hkey,
            None,
        )
    };
    if res.is_err() {
        return Err(MutateError::Registry {
            code: res.0 as u32,
            detail: format!(r"Failed to open/create {hive}\{key_path}"),
        });
    }

    let wide_val: Vec<u16> = value_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let name_pcwstr = if value_name.is_empty() {
        PCWSTR::null()
    } else {
        PCWSTR(wide_val.as_ptr())
    };
    let set_res = unsafe {
        RegSetValueExW(
            hkey,
            name_pcwstr,
            Some(0),
            REG_VALUE_TYPE(value_type),
            Some(bytes),
        )
    };
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    if set_res.is_err() {
        return Err(MutateError::Registry {
            code: set_res.0 as u32,
            detail: format!(r"Failed to set value '{value_name}' under {hive}\{key_path}"),
        });
    }
    Ok(())
}

#[cfg(windows)]
fn reg_delete_value(
    hive: RegistryHive,
    key_path: &str,
    value_name: &str,
    wow64_64: bool,
) -> Result<(), MutateError> {
    use crate::reg::hive_to_hkey;
    use windows::Win32::System::Registry::{
        HKEY, KEY_SET_VALUE, KEY_WOW64_32KEY, KEY_WOW64_64KEY, REG_SAM_FLAGS, RegCloseKey,
        RegDeleteValueW, RegOpenKeyExW,
    };
    use windows::core::PCWSTR;

    let wide_key: Vec<u16> = key_path.encode_utf16().chain(std::iter::once(0)).collect();
    let wow = if wow64_64 {
        KEY_WOW64_64KEY.0
    } else {
        KEY_WOW64_32KEY.0
    };
    let mut hkey = HKEY::default();
    let res = unsafe {
        RegOpenKeyExW(
            hive_to_hkey(hive),
            PCWSTR(wide_key.as_ptr()),
            Some(0),
            REG_SAM_FLAGS(KEY_SET_VALUE.0 | wow),
            &mut hkey,
        )
    };
    if res.is_err() {
        return Err(MutateError::Registry {
            code: res.0 as u32,
            detail: format!(r"Failed to open {hive}\{key_path}"),
        });
    }
    let wide_val: Vec<u16> = value_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let del_res = unsafe { RegDeleteValueW(hkey, PCWSTR(wide_val.as_ptr())) };
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    if del_res.is_err() {
        return Err(MutateError::Registry {
            code: del_res.0 as u32,
            detail: format!(r"Failed to delete '{value_name}' under {hive}\{key_path}"),
        });
    }
    Ok(())
}

#[cfg(windows)]
fn reg_delete_key_tree(
    hive: RegistryHive,
    key_path: &str,
    wow64_64: bool,
) -> Result<(), MutateError> {
    use crate::reg::hive_to_hkey;
    use windows::Win32::System::Registry::{
        HKEY, KEY_ALL_ACCESS, KEY_WOW64_32KEY, KEY_WOW64_64KEY, REG_SAM_FLAGS, RegCloseKey,
        RegDeleteKeyExW, RegDeleteTreeW, RegOpenKeyExW,
    };
    use windows::core::PCWSTR;

    let (parent, leaf) = key_path.rsplit_once('\\').unwrap_or(("", key_path));
    let wide_parent: Vec<u16> = parent.encode_utf16().chain(std::iter::once(0)).collect();
    let wide_leaf: Vec<u16> = leaf.encode_utf16().chain(std::iter::once(0)).collect();
    let wow = if wow64_64 {
        KEY_WOW64_64KEY.0
    } else {
        KEY_WOW64_32KEY.0
    };

    let mut hparent = HKEY::default();
    let open = unsafe {
        RegOpenKeyExW(
            hive_to_hkey(hive),
            if parent.is_empty() {
                PCWSTR::null()
            } else {
                PCWSTR(wide_parent.as_ptr())
            },
            Some(0),
            REG_SAM_FLAGS(KEY_ALL_ACCESS.0 | wow),
            &mut hparent,
        )
    };
    if open.is_err() {
        return Err(MutateError::Registry {
            code: open.0 as u32,
            detail: format!(r"Failed to open parent of {hive}\{key_path}"),
        });
    }

    let _ = unsafe { RegDeleteTreeW(hparent, PCWSTR(wide_leaf.as_ptr())) };
    let del = unsafe { RegDeleteKeyExW(hparent, PCWSTR(wide_leaf.as_ptr()), wow, Some(0)) };
    unsafe {
        let _ = RegCloseKey(hparent);
    }
    if del.is_err() && del.0 != 2 {
        return Err(MutateError::Registry {
            code: del.0 as u32,
            detail: format!(r"Failed to delete key {hive}\{key_path}"),
        });
    }
    Ok(())
}

#[cfg(windows)]
fn change_service_start_type(service_name: &str, start_type: u32) -> Result<(), MutateError> {
    use windows::Win32::System::Services::{
        ChangeServiceConfigW, CloseServiceHandle, ENUM_SERVICE_TYPE, OpenSCManagerW, OpenServiceW,
        SC_MANAGER_CONNECT, SERVICE_CHANGE_CONFIG, SERVICE_ERROR, SERVICE_NO_CHANGE,
        SERVICE_START_TYPE,
    };
    use windows::core::PCWSTR;

    unsafe {
        let scm = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT)
            .map_err(|e| MutateError::Service(e.to_string()))?;
        let wide_name: Vec<u16> = service_name
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let svc = OpenServiceW(scm, PCWSTR(wide_name.as_ptr()), SERVICE_CHANGE_CONFIG);
        let res = match svc {
            Ok(hsvc) => {
                let r = ChangeServiceConfigW(
                    hsvc,
                    ENUM_SERVICE_TYPE(SERVICE_NO_CHANGE),
                    SERVICE_START_TYPE(start_type),
                    SERVICE_ERROR(SERVICE_NO_CHANGE),
                    PCWSTR::null(),
                    PCWSTR::null(),
                    None,
                    PCWSTR::null(),
                    PCWSTR::null(),
                    PCWSTR::null(),
                    PCWSTR::null(),
                )
                .map_err(|e| MutateError::Service(e.to_string()));
                let _ = CloseServiceHandle(hsvc);
                r
            }
            Err(e) => Err(MutateError::Service(e.to_string())),
        };
        let _ = CloseServiceHandle(scm);
        res
    }
}

#[cfg(windows)]
fn delete_service_entry(
    service_name: &str,
    display_name: Option<String>,
    image_path: Option<String>,
    start_type: u32,
    service_type: u32,
) -> Result<UndoPayload, MutateError> {
    use windows::Win32::Storage::FileSystem::DELETE;
    use windows::Win32::System::Services::{
        CloseServiceHandle, DeleteService, OpenSCManagerW, OpenServiceW, SC_MANAGER_CONNECT,
    };
    use windows::core::PCWSTR;

    unsafe {
        let scm = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT)
            .map_err(|e| MutateError::Service(e.to_string()))?;
        let wide_name: Vec<u16> = service_name
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let svc = OpenServiceW(scm, PCWSTR(wide_name.as_ptr()), DELETE.0);
        let res = match svc {
            Ok(hsvc) => {
                let r = DeleteService(hsvc).map_err(|e| MutateError::Service(e.to_string()));
                let _ = CloseServiceHandle(hsvc);
                r
            }
            Err(e) => Err(MutateError::Service(e.to_string())),
        };
        let _ = CloseServiceHandle(scm);
        res?;
    }

    Ok(UndoPayload::ServiceDeleted {
        service_name: service_name.to_string(),
        display_name,
        image_path,
        start_type,
        service_type,
    })
}

#[cfg(windows)]
fn recreate_service(
    service_name: &str,
    display_name: Option<&str>,
    image_path: Option<&str>,
    start_type: u32,
    service_type: u32,
) -> Result<(), MutateError> {
    use windows::Win32::System::Services::{
        CloseServiceHandle, CreateServiceW, ENUM_SERVICE_TYPE, OpenSCManagerW,
        SC_MANAGER_CREATE_SERVICE, SERVICE_ALL_ACCESS, SERVICE_ERROR_NORMAL, SERVICE_START_TYPE,
    };
    use windows::core::PCWSTR;

    let bin_path = image_path
        .ok_or_else(|| MutateError::Service("Cannot recreate service without image_path".into()))?;
    let wide_name: Vec<u16> = service_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let wide_disp: Vec<u16> = display_name
        .unwrap_or(service_name)
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let wide_bin: Vec<u16> = bin_path.encode_utf16().chain(std::iter::once(0)).collect();

    unsafe {
        let scm = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CREATE_SERVICE)
            .map_err(|e| MutateError::Service(e.to_string()))?;
        let svc = CreateServiceW(
            scm,
            PCWSTR(wide_name.as_ptr()),
            PCWSTR(wide_disp.as_ptr()),
            SERVICE_ALL_ACCESS,
            ENUM_SERVICE_TYPE(service_type),
            SERVICE_START_TYPE(start_type),
            SERVICE_ERROR_NORMAL,
            PCWSTR(wide_bin.as_ptr()),
            PCWSTR::null(),
            None,
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
        );
        let _ = CloseServiceHandle(scm);
        match svc {
            Ok(h) => {
                let _ = CloseServiceHandle(h);
                Ok(())
            }
            Err(e) => Err(MutateError::Service(e.to_string())),
        }
    }
}

#[cfg(windows)]
fn set_scheduled_task_enabled(task_path: &str, enabled: bool) -> Result<(), MutateError> {
    use windows::Win32::Foundation::VARIANT_BOOL;
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
        CoUninitialize,
    };
    use windows::Win32::System::TaskScheduler::{ITaskService, TaskScheduler};
    use windows::Win32::System::Variant::VARIANT;
    use windows::core::BSTR;

    unsafe {
        let co = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let init = co.is_ok();
        let res = (|| -> Result<(), MutateError> {
            let service: ITaskService =
                CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER)
                    .map_err(|e| MutateError::Task(e.to_string()))?;
            let empty = VARIANT::default();
            service
                .Connect(&empty, &empty, &empty, &empty)
                .map_err(|e| MutateError::Task(e.to_string()))?;
            let (folder_path, task_name) = task_path
                .rsplit_once('\\')
                .map(|(f, n)| (if f.is_empty() { r"\" } else { f }, n))
                .unwrap_or((r"\", task_path));
            let folder = service
                .GetFolder(&BSTR::from(folder_path))
                .map_err(|e| MutateError::Task(e.to_string()))?;
            let task = folder
                .GetTask(&BSTR::from(task_name))
                .map_err(|e| MutateError::Task(e.to_string()))?;
            task.SetEnabled(VARIANT_BOOL::from(enabled))
                .map_err(|e| MutateError::Task(e.to_string()))?;
            Ok(())
        })();
        if init {
            CoUninitialize();
        }
        res
    }
}

#[cfg(windows)]
fn toggle_scheduled_task(
    task_path: &str,
    previous_enabled: bool,
    enable: bool,
) -> Result<UndoPayload, MutateError> {
    set_scheduled_task_enabled(task_path, enable)?;
    Ok(UndoPayload::ScheduledTask {
        task_path: task_path.to_string(),
        previous_enabled,
        exported_xml: None,
    })
}

#[cfg(windows)]
fn delete_scheduled_task(
    task_path: &str,
    _xml_path: Option<&str>,
    previous_enabled: bool,
) -> Result<UndoPayload, MutateError> {
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
        CoUninitialize,
    };
    use windows::Win32::System::TaskScheduler::{ITaskService, TaskScheduler};
    use windows::Win32::System::Variant::VARIANT;
    use windows::core::BSTR;

    unsafe {
        let co = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let init = co.is_ok();
        let res = (|| -> Result<Option<String>, MutateError> {
            let service: ITaskService =
                CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER)
                    .map_err(|e| MutateError::Task(e.to_string()))?;
            let empty = VARIANT::default();
            service
                .Connect(&empty, &empty, &empty, &empty)
                .map_err(|e| MutateError::Task(e.to_string()))?;
            let (folder_path, task_name) = task_path
                .rsplit_once('\\')
                .map(|(f, n)| (if f.is_empty() { r"\" } else { f }, n))
                .unwrap_or((r"\", task_path));
            let folder = service
                .GetFolder(&BSTR::from(folder_path))
                .map_err(|e| MutateError::Task(e.to_string()))?;
            let xml = folder
                .GetTask(&BSTR::from(task_name))
                .ok()
                .and_then(|t| t.Xml().ok())
                .map(|b| b.to_string());
            folder
                .DeleteTask(&BSTR::from(task_name), 0)
                .map_err(|e| MutateError::Task(e.to_string()))?;
            Ok(xml)
        })();
        if init {
            CoUninitialize();
        }
        let exported_xml = res?;
        Ok(UndoPayload::ScheduledTask {
            task_path: task_path.to_string(),
            previous_enabled,
            exported_xml,
        })
    }
}

#[cfg(windows)]
fn restore_scheduled_task_xml(task_path: &str, xml: &str) -> Result<(), MutateError> {
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
        CoUninitialize,
    };
    use windows::Win32::System::TaskScheduler::{
        ITaskService, TASK_CREATE_OR_UPDATE, TASK_LOGON_INTERACTIVE_TOKEN, TaskScheduler,
    };
    use windows::Win32::System::Variant::VARIANT;
    use windows::core::BSTR;

    unsafe {
        let co = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let init = co.is_ok();
        let res = (|| -> Result<(), MutateError> {
            let service: ITaskService =
                CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER)
                    .map_err(|e| MutateError::Task(e.to_string()))?;
            let empty = VARIANT::default();
            service
                .Connect(&empty, &empty, &empty, &empty)
                .map_err(|e| MutateError::Task(e.to_string()))?;
            let (folder_path, task_name) = task_path
                .rsplit_once('\\')
                .map(|(f, n)| (if f.is_empty() { r"\" } else { f }, n))
                .unwrap_or((r"\", task_path));
            let folder = service
                .GetFolder(&BSTR::from(folder_path))
                .map_err(|e| MutateError::Task(e.to_string()))?;
            folder
                .RegisterTask(
                    &BSTR::from(task_name),
                    &BSTR::from(xml),
                    TASK_CREATE_OR_UPDATE.0,
                    &empty,
                    &empty,
                    TASK_LOGON_INTERACTIVE_TOKEN,
                    &empty,
                )
                .map_err(|e| MutateError::Task(e.to_string()))?;
            Ok(())
        })();
        if init {
            CoUninitialize();
        }
        res
    }
}

#[cfg(not(windows))]
fn reg_set_value(
    _hive: RegistryHive,
    _key_path: &str,
    _value_name: &str,
    _value_type: u32,
    _bytes: &[u8],
    _wow64_64: bool,
) -> Result<(), MutateError> {
    Err(MutateError::Unsupported("Windows only".into()))
}

#[cfg(not(windows))]
fn reg_delete_value(
    _hive: RegistryHive,
    _key_path: &str,
    _value_name: &str,
    _wow64_64: bool,
) -> Result<(), MutateError> {
    Err(MutateError::Unsupported("Windows only".into()))
}

#[cfg(not(windows))]
fn reg_delete_key_tree(
    _hive: RegistryHive,
    _key_path: &str,
    _wow64_64: bool,
) -> Result<(), MutateError> {
    Err(MutateError::Unsupported("Windows only".into()))
}

#[cfg(not(windows))]
fn change_service_start_type(_service_name: &str, _start_type: u32) -> Result<(), MutateError> {
    Err(MutateError::Unsupported("Windows only".into()))
}

#[cfg(not(windows))]
fn delete_service_entry(
    _service_name: &str,
    _display_name: Option<String>,
    _image_path: Option<String>,
    _start_type: u32,
    _service_type: u32,
) -> Result<UndoPayload, MutateError> {
    Err(MutateError::Unsupported("Windows only".into()))
}

#[cfg(not(windows))]
fn recreate_service(
    _service_name: &str,
    _display_name: Option<&str>,
    _image_path: Option<&str>,
    _start_type: u32,
    _service_type: u32,
) -> Result<(), MutateError> {
    Err(MutateError::Unsupported("Windows only".into()))
}

#[cfg(not(windows))]
fn set_scheduled_task_enabled(_task_path: &str, _enabled: bool) -> Result<(), MutateError> {
    Err(MutateError::Unsupported("Windows only".into()))
}

#[cfg(not(windows))]
fn toggle_scheduled_task(
    _task_path: &str,
    _previous_enabled: bool,
    _enable: bool,
) -> Result<UndoPayload, MutateError> {
    Err(MutateError::Unsupported("Windows only".into()))
}

#[cfg(not(windows))]
fn delete_scheduled_task(
    _task_path: &str,
    _xml_path: Option<&str>,
    _previous_enabled: bool,
) -> Result<UndoPayload, MutateError> {
    Err(MutateError::Unsupported("Windows only".into()))
}

#[cfg(not(windows))]
fn restore_scheduled_task_xml(_task_path: &str, _xml: &str) -> Result<(), MutateError> {
    Err(MutateError::Unsupported("Windows only".into()))
}

#[cfg(not(windows))]
fn delete_wmi_subscription(
    _namespace: &str,
    _filter_name: &str,
    _consumer_name: &str,
    _consumer_type: &str,
) -> Result<UndoPayload, MutateError> {
    Err(MutateError::Unsupported("Windows only".into()))
}

#[cfg(not(windows))]
#[allow(clippy::too_many_arguments)]
fn restore_wmi_subscription(
    _namespace: &str,
    _filter_name: &str,
    _filter_query: Option<&str>,
    _filter_event_namespace: Option<&str>,
    _consumer_name: &str,
    _consumer_type: &str,
    _consumer_command: Option<&str>,
    _consumer_script_engine: Option<&str>,
    _consumer_script_text: Option<&str>,
    _consumer_script_file: Option<&str>,
    _was_bound: bool,
) -> Result<(), MutateError> {
    Err(MutateError::Unsupported("Windows only".into()))
}

#[cfg(not(windows))]
fn delete_bits_job(_job_id: &str, _display_name: &str) -> Result<UndoPayload, MutateError> {
    Err(MutateError::Unsupported("Windows only".into()))
}

#[cfg(not(windows))]
fn restore_bits_job(
    _display_name: &str,
    _notify_program: Option<&str>,
    _notify_params: Option<&str>,
    _files: &[(String, String)],
) -> Result<(), MutateError> {
    Err(MutateError::Unsupported("Windows only".into()))
}
