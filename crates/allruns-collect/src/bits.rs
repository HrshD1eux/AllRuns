// Copyright (C) 2026 HrshD1eux <hrshd1eux@proton.me>
// SPDX-License-Identifier: GPL-3.0-only

#[cfg(windows)]
use crate::entry_builder::{EntrySpec, build_entry_in};
use crate::reg::RegContext;
use allruns_core::AsepEntry;
#[cfg(windows)]
use allruns_core::{AsepCategory, EntrySource, Wow64Arch};

/// Collects Background Intelligent Transfer Service (BITS) jobs, including
/// `IBackgroundCopyJob2::GetNotifyCmdLine` persistence commands (MITRE ATT&CK T1197).
pub fn collect() -> Vec<AsepEntry> {
    collect_with(&RegContext::live())
}

pub fn collect_with(ctx: &RegContext) -> Vec<AsepEntry> {
    if ctx.is_offline() {
        return Vec::new();
    }
    #[cfg(windows)]
    {
        collect_bits_windows(ctx)
    }
    #[cfg(not(windows))]
    {
        let _ = ctx;
        Vec::new()
    }
}

#[cfg(windows)]
fn collect_bits_windows(ctx: &RegContext) -> Vec<AsepEntry> {
    use windows::Win32::Networking::BackgroundIntelligentTransferService::{
        BG_JOB_ENUM_ALL_USERS, BG_JOB_STATE, BG_JOB_STATE_ACKNOWLEDGED, BG_JOB_STATE_CANCELLED,
        BackgroundCopyManager, IBackgroundCopyJob, IBackgroundCopyJob2, IBackgroundCopyManager,
    };
    use windows::Win32::System::Com::{
        CLSCTX_LOCAL_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
        CoUninitialize,
    };
    use windows::core::{Interface, PWSTR};

    let mut entries = Vec::new();

    unsafe {
        let co = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let init = co.is_ok();

        let mgr_res: windows::core::Result<IBackgroundCopyManager> =
            CoCreateInstance(&BackgroundCopyManager, None, CLSCTX_LOCAL_SERVER);

        if let Ok(mgr) = mgr_res {
            // Try all-users enumeration first (admin), fall back to current user (flags = 0).
            let enum_jobs = mgr
                .EnumJobs(BG_JOB_ENUM_ALL_USERS)
                .or_else(|_| mgr.EnumJobs(0));

            if let Ok(enumerator) = enum_jobs {
                loop {
                    let mut fetched: u32 = 0;
                    let mut batch: [Option<IBackgroundCopyJob>; 1] = [None];
                    if enumerator.Next(&mut batch, &mut fetched).is_err() || fetched == 0 {
                        break;
                    }
                    let Some(job) = batch[0].take() else {
                        continue;
                    };

                    let state = job.GetState().unwrap_or(BG_JOB_STATE(0));
                    if state == BG_JOB_STATE_CANCELLED || state == BG_JOB_STATE_ACKNOWLEDGED {
                        continue;
                    }

                    let job_id = job
                        .GetId()
                        .map(format_guid)
                        .unwrap_or_else(|_| "{00000000-0000-0000-0000-000000000000}".to_string());

                    let display_name = job
                        .GetDisplayName()
                        .ok()
                        .map(|p| take_cotask_pwstr(p))
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| job_id.clone());

                    let notify_cmd = if let Ok(job2) = job.cast::<IBackgroundCopyJob2>() {
                        let mut prog = PWSTR::null();
                        let mut params = PWSTR::null();
                        if job2.GetNotifyCmdLine(&mut prog, &mut params).is_ok() {
                            let prog_s = take_cotask_pwstr(prog);
                            let params_s = take_cotask_pwstr(params);
                            if prog_s.is_empty() {
                                None
                            } else if params_s.is_empty() {
                                Some(prog_s)
                            } else if prog_s.contains(' ') && !prog_s.starts_with('"') {
                                Some(format!(r#""{prog_s}" {params_s}"#))
                            } else {
                                Some(format!("{prog_s} {params_s}"))
                            }
                        } else {
                            None
                        }
                    } else {
                        None
                    };

                    let mut first_local_file: Option<String> = None;
                    let mut file_count = 0usize;
                    if let Ok(files_enum) = job.EnumFiles() {
                        loop {
                            let mut f_fetched: u32 = 0;
                            let mut f_batch = [None];
                            if files_enum.Next(&mut f_batch, &mut f_fetched).is_err()
                                || f_fetched == 0
                            {
                                break;
                            }
                            if let Some(f) = f_batch[0].take() {
                                file_count += 1;
                                if first_local_file.is_none()
                                    && let Ok(local_p) = f.GetLocalName()
                                {
                                    let s = take_cotask_pwstr(local_p);
                                    if !s.is_empty() {
                                        first_local_file = Some(s);
                                    }
                                }
                            }
                        }
                    }

                    let raw_command = notify_cmd
                        .clone()
                        .or(first_local_file)
                        .unwrap_or_else(|| format!("[BITS Job] {display_name}"));

                    let desc = if notify_cmd.is_some() {
                        format!("BITS Job with NotifyCmdLine ({file_count} files)")
                    } else {
                        format!("BITS Transfer Job ({file_count} files)")
                    };

                    entries.push(build_entry_in(
                        ctx,
                        EntrySpec {
                            category: AsepCategory::BitsJobs,
                            entry_name: display_name.clone(),
                            raw_command,
                            launch_location: format!(r"BITS Queue\{job_id}"),
                            enabled: true,
                            arch: Wow64Arch::Neutral,
                            description: Some(desc),
                            publisher: None,
                            clsid_hint: None,
                            source: EntrySource::BitsJob {
                                job_id,
                                display_name,
                                notify_cmd,
                            },
                        },
                    ));
                }
            }
        }

        if init {
            CoUninitialize();
        }
    }

    entries
}

#[cfg(windows)]
unsafe fn take_cotask_pwstr(ptr: windows::core::PWSTR) -> String {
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
fn format_guid(g: windows::core::GUID) -> String {
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        g.data1,
        g.data2,
        g.data3,
        g.data4[0],
        g.data4[1],
        g.data4[2],
        g.data4[3],
        g.data4[4],
        g.data4[5],
        g.data4[6],
        g.data4[7],
    )
}
