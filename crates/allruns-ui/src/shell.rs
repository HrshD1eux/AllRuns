// Copyright (C) 2026 HrshD1eux <hrshd1eux@proton.me>
// SPDX-License-Identifier: GPL-3.0-only

use allruns_core::{AsepEntry, EntrySource};
use std::path::Path;

#[cfg(windows)]
pub const APP_USER_MODEL_ID: &str = "com.hrshd1eux.allruns";

/// Registers the Windows AppUserModelID (`com.hrshd1eux.allruns`) for taskbar grouping.
pub fn set_app_user_model_id() {
    #[cfg(windows)]
    {
        use windows::Win32::UI::Shell::SetCurrentProcessExplicitAppUserModelID;
        use windows::core::PCWSTR;
        let wide: Vec<u16> = APP_USER_MODEL_ID
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        unsafe {
            let _ = SetCurrentProcessExplicitAppUserModelID(PCWSTR(wide.as_ptr()));
        }
    }
}

/// Opens Windows Explorer and selects the target file (`SHOpenFolderAndSelectItems`).
pub fn open_file_location(path: &str) -> Result<(), String> {
    let p = Path::new(path);
    if !p.exists() {
        return Err(format!("File does not exist on disk: {path}"));
    }
    #[cfg(windows)]
    {
        use windows::Win32::UI::Shell::{ILCreateFromPathW, ILFree, SHOpenFolderAndSelectItems};
        use windows::core::PCWSTR;

        let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
        unsafe {
            let pidl = ILCreateFromPathW(PCWSTR(wide.as_ptr()));
            if pidl.is_null() {
                return Err(format!("Could not resolve shell item for {path}"));
            }
            let res = SHOpenFolderAndSelectItems(pidl, None, 0);
            ILFree(Some(pidl));
            res.map_err(|e| e.to_string())
        }
    }
    #[cfg(not(windows))]
    {
        Err("Only supported on Windows".to_string())
    }
}

/// Returns the full Registry path suitable for `regedit.exe` `LastKey`, if entry is registry-backed.
pub fn registry_full_path(entry: &AsepEntry) -> Option<String> {
    match &entry.source {
        EntrySource::RegistryValue {
            hive,
            key_path,
            disabled_subkey,
            ..
        } => {
            let actual = match disabled_subkey {
                Some(sub) => format!(r"{key_path}\{sub}"),
                None => key_path.clone(),
            };
            Some(format!(r"{}\{actual}", hive.full_name()))
        }
        EntrySource::RegistryValueItem {
            hive,
            key_path,
            disabled,
            ..
        } => {
            let actual = if *disabled {
                format!(r"{key_path}\AutorunsDisabled")
            } else {
                key_path.clone()
            };
            Some(format!(r"{}\{actual}", hive.full_name()))
        }
        EntrySource::RegistryKey {
            hive,
            key_path,
            disabled_subkey,
            ..
        } => {
            let actual = match disabled_subkey {
                Some(sub) => format!(r"{key_path}\{sub}"),
                None => key_path.clone(),
            };
            Some(format!(r"{}\{actual}", hive.full_name()))
        }
        EntrySource::Service { service_name, .. } => Some(format!(
            r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\{service_name}"
        )),
        _ => None,
    }
}

/// Returns whether `jump_to_entry` can jump to a native Windows console/editor for this entry.
pub fn can_jump_to_entry(entry: &AsepEntry) -> bool {
    registry_full_path(entry).is_some()
        || matches!(
            entry.source,
            EntrySource::ScheduledTask { .. } | EntrySource::StartupFolder { .. }
        )
}

/// Context-aware Jump to Entry (Regedit for Registry/Services, Explorer for Startup files, Task Scheduler for tasks).
pub fn jump_to_entry(entry: &AsepEntry) -> Result<Option<String>, String> {
    if registry_full_path(entry).is_some() {
        jump_to_regedit(entry)?;
        return Ok(None);
    }
    match &entry.source {
        EntrySource::StartupFolder { file_path, .. } => {
            open_file_location(file_path)?;
            Ok(None)
        }
        EntrySource::ScheduledTask { task_path, .. } => {
            #[cfg(windows)]
            {
                use windows::Win32::UI::Shell::ShellExecuteW;
                use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
                use windows::core::PCWSTR;

                let cmd: Vec<u16> = "taskschd.msc\0".encode_utf16().collect();
                let verb: Vec<u16> = "open\0".encode_utf16().collect();
                unsafe {
                    let _ = ShellExecuteW(
                        None,
                        PCWSTR(verb.as_ptr()),
                        PCWSTR(cmd.as_ptr()),
                        PCWSTR::null(),
                        PCWSTR::null(),
                        SW_SHOWNORMAL,
                    );
                }
                Ok(Some(task_path.clone()))
            }
            #[cfg(not(windows))]
            {
                let _ = task_path;
                Err("Only supported on Windows".to_string())
            }
        }
        _ => Err("No native jump target for this entry type.".to_string()),
    }
}

/// Builds a full human-readable definition text (Scheduled Task XML, WMI Subscription, or BITS job).
pub fn load_entry_definition(
    entry: &AsepEntry,
    offline_win_dir: Option<&Path>,
) -> Option<(String, String)> {
    match &entry.source {
        EntrySource::ScheduledTask {
            task_path,
            triggers,
            author,
            xml_path,
        } => {
            let disk_path = xml_path
                .as_deref()
                .map(Path::new)
                .map(Path::to_path_buf)
                .or_else(|| {
                    let win_dir = offline_win_dir.map(Path::to_path_buf).unwrap_or_else(|| {
                        std::path::PathBuf::from(
                            std::env::var("SystemRoot")
                                .unwrap_or_else(|_| r"C:\Windows".to_string()),
                        )
                    });
                    let rel = task_path.trim_start_matches(['\\', '/']);
                    Some(win_dir.join(r"System32\Tasks").join(rel))
                });

            if let Some(p) = disk_path
                && let Ok(bytes) = std::fs::read(&p)
            {
                let xml = if bytes.starts_with(&[0xFF, 0xFE]) {
                    let units: Vec<u16> = bytes[2..]
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|c| u16::from_le_bytes(*c))
                        .collect();
                    String::from_utf16_lossy(&units)
                } else {
                    String::from_utf8_lossy(&bytes).to_string()
                };
                return Some((format!("Scheduled Task: {task_path}"), xml));
            }
            let fallback = format!(
                "Task Path: {task_path}\nAuthor: {}\nTriggers: {}\nCommand: {}",
                author.as_deref().unwrap_or("-"),
                triggers.join(", "),
                entry.raw_command
            );
            Some((format!("Scheduled Task: {task_path}"), fallback))
        }
        EntrySource::WmiSubscription {
            namespace,
            filter_name,
            filter_query,
            consumer_name,
            consumer_type,
        } => {
            let txt = format!(
                "Namespace: {namespace}\nFilter Name: {filter_name}\nFilter Query:\n{}\n\nConsumer Name: {consumer_name}\nConsumer Type: {consumer_type}\nPayload:\n{}",
                filter_query.as_deref().unwrap_or("-"),
                entry.raw_command
            );
            Some((format!("WMI Subscription: {consumer_name}"), txt))
        }
        EntrySource::BitsJob {
            job_id,
            display_name,
            notify_cmd,
        } => {
            let txt = format!(
                "Job ID: {job_id}\nDisplay Name: {display_name}\nNotify CommandLine:\n{}",
                notify_cmd.as_deref().unwrap_or(&entry.raw_command)
            );
            Some((format!("BITS Job: {display_name}"), txt))
        }
        _ => None,
    }
}

/// Opens the native Windows File Properties dialog (`ShellExecuteExW` with `lpVerb = "properties"`).
pub fn open_file_properties(path: &str) -> Result<(), String> {
    let p = Path::new(path);
    if !p.exists() {
        return Err(format!("File does not exist on disk: {path}"));
    }
    #[cfg(windows)]
    {
        use windows::Win32::UI::Shell::{
            SEE_MASK_INVOKEIDLIST, SHELLEXECUTEINFOW, ShellExecuteExW,
        };
        use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
        use windows::core::PCWSTR;

        let verb_w: Vec<u16> = "properties\0".encode_utf16().collect();
        let file_w: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
        let mut sei = SHELLEXECUTEINFOW {
            cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_INVOKEIDLIST,
            lpVerb: PCWSTR(verb_w.as_ptr()),
            lpFile: PCWSTR(file_w.as_ptr()),
            nShow: SW_SHOWNORMAL.0,
            ..Default::default()
        };
        unsafe { ShellExecuteExW(&mut sei).map_err(|e| e.to_string()) }
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        Err("Only supported on Windows".to_string())
    }
}

/// Opens a native Windows folder picker (`IFileOpenDialog` with `FOS_PICKFOLDERS`) for Offline Windows scanning.
pub fn pick_folder_dialog(title: &str) -> Option<std::path::PathBuf> {
    #[cfg(windows)]
    {
        use windows::Win32::System::Com::{
            CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
            CoTaskMemFree, CoUninitialize,
        };
        use windows::Win32::UI::Shell::{
            FOS_FILEMUSTEXIST, FOS_PICKFOLDERS, FileOpenDialog, IFileOpenDialog, SIGDN_FILESYSPATH,
        };
        use windows::core::PCWSTR;

        unsafe {
            let co = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
            let init = co.is_ok();
            let result = (|| -> Option<std::path::PathBuf> {
                let dialog: IFileOpenDialog =
                    CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER).ok()?;
                let opts = dialog.GetOptions().ok()?;
                dialog
                    .SetOptions(opts | FOS_PICKFOLDERS | FOS_FILEMUSTEXIST)
                    .ok()?;
                let title_w: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
                let _ = dialog.SetTitle(PCWSTR(title_w.as_ptr()));
                dialog.Show(None).ok()?;
                let item = dialog.GetResult().ok()?;
                let pwstr = item.GetDisplayName(SIGDN_FILESYSPATH).ok()?;
                if pwstr.is_null() {
                    return None;
                }
                let mut len = 0usize;
                while *pwstr.0.add(len) != 0 {
                    len += 1;
                }
                let path_str = String::from_utf16_lossy(std::slice::from_raw_parts(pwstr.0, len));
                CoTaskMemFree(Some(pwstr.0.cast()));
                Some(std::path::PathBuf::from(path_str))
            })();
            if init {
                CoUninitialize();
            }
            result
        }
    }
    #[cfg(not(windows))]
    {
        let _ = title;
        None
    }
}

/// Jumps directly to the entry's Registry Key in `regedit.exe` using the `LastKey` trick.
pub fn jump_to_regedit(entry: &AsepEntry) -> Result<(), String> {
    let Some(full_key) = registry_full_path(entry) else {
        return Err("This entry is not backed by a Registry key.".to_string());
    };

    #[cfg(windows)]
    {
        use windows::Win32::System::Registry::{
            HKEY, HKEY_CURRENT_USER, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, REG_SZ, RegCloseKey,
            RegCreateKeyExW, RegSetValueExW,
        };
        use windows::Win32::UI::Shell::ShellExecuteW;
        use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
        use windows::core::PCWSTR;

        let regedit_key = r"Software\Microsoft\Windows\CurrentVersion\Applets\Regedit";
        let wide_key: Vec<u16> = regedit_key
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let wide_val: Vec<u16> = "LastKey\0".encode_utf16().collect();
        let display_val = format!(r"Computer\{full_key}");
        let mut wide_data: Vec<u16> = display_val
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        let mut hkey = HKEY::default();
        unsafe {
            let ok = RegCreateKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(wide_key.as_ptr()),
                Some(0),
                PCWSTR::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE,
                None,
                &mut hkey,
                None,
            );
            if ok.is_err() {
                return Err("Could not open Regedit LastKey setting".to_string());
            }
            let bytes =
                std::slice::from_raw_parts(wide_data.as_ptr().cast::<u8>(), wide_data.len() * 2);
            let _ = RegSetValueExW(
                hkey,
                PCWSTR(wide_val.as_ptr()),
                Some(0),
                REG_SZ,
                Some(bytes),
            );
            let _ = RegCloseKey(hkey);

            let regedit_exe: Vec<u16> = "regedit.exe\0".encode_utf16().collect();
            let open_verb: Vec<u16> = "open\0".encode_utf16().collect();
            let _ = ShellExecuteW(
                None,
                PCWSTR(open_verb.as_ptr()),
                PCWSTR(regedit_exe.as_ptr()),
                PCWSTR::null(),
                PCWSTR::null(),
                SW_SHOWNORMAL,
            );
        }
        let _ = &mut wide_data;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = full_key;
        Err("Only supported on Windows".to_string())
    }
}

/// Detects Voidtools Everything executable if installed.
pub fn find_everything_exe() -> Option<std::path::PathBuf> {
    let candidates = [
        r"C:\Program Files\Everything\Everything.exe",
        r"C:\Program Files (x86)\Everything\Everything.exe",
        r"C:\Program Files\Everything 1.5a\Everything64.exe",
    ];
    for c in candidates {
        let p = Path::new(c);
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }
    None
}

/// Launches Voidtools Everything searching for the file name.
pub fn open_in_everything(image_path: &str) -> Result<(), String> {
    let exe = find_everything_exe().ok_or_else(|| {
        "Voidtools Everything is not installed in standard Program Files paths.".to_string()
    })?;
    let name = Path::new(image_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(image_path);
    std::process::Command::new(exe)
        .arg("-search")
        .arg(name)
        .spawn()
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// Detects Sysinternals Process Explorer executable if installed or in PATH.
pub fn find_procexp_exe() -> Option<std::path::PathBuf> {
    let candidates = [
        r"C:\Program Files\Sysinternals\procexp64.exe",
        r"C:\Program Files\Sysinternals\procexp.exe",
        r"C:\Sysinternals\procexp64.exe",
        r"C:\Tools\Sysinternals\procexp64.exe",
    ];
    for c in candidates {
        let p = Path::new(c);
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            for bin in ["procexp64.exe", "procexp.exe"] {
                let p = dir.join(bin);
                if p.is_file() {
                    return Some(p);
                }
            }
        }
    }
    None
}

/// Launches Process Explorer (focusing the running PID when available).
pub fn open_in_procexp(pid: Option<u32>) -> Result<(), String> {
    let exe = find_procexp_exe().ok_or_else(|| {
        "Sysinternals Process Explorer (procexp64.exe) was not found in PATH or standard folders."
            .to_string()
    })?;
    let mut cmd = std::process::Command::new(exe);
    if let Some(p) = pid {
        cmd.arg(format!("/p:{p}"));
    }
    cmd.spawn().map_err(|e| e.to_string())?;
    Ok(())
}

/// Opens a URL in the default browser.
pub fn open_url(url: &str) {
    #[cfg(windows)]
    {
        use windows::Win32::UI::Shell::ShellExecuteW;
        use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
        use windows::core::PCWSTR;

        let verb: Vec<u16> = "open\0".encode_utf16().collect();
        let target: Vec<u16> = url.encode_utf16().chain(std::iter::once(0)).collect();
        unsafe {
            let _ = ShellExecuteW(
                None,
                PCWSTR(verb.as_ptr()),
                PCWSTR(target.as_ptr()),
                PCWSTR::null(),
                PCWSTR::null(),
                SW_SHOWNORMAL,
            );
        }
    }
    #[cfg(not(windows))]
    {
        let _ = url;
    }
}
