// Copyright (C) 2026 HrshD1eux <hrshd1eux@proton.me>
// SPDX-License-Identifier: GPL-3.0-only

use crate::entry_builder::{EntrySpec, build_entry_in};
use crate::reg::RegContext;
use allruns_core::{AsepCategory, AsepEntry, EntrySource, Wow64Arch, extract_clsid};
use quick_xml::Reader;
use quick_xml::events::Event;
use std::collections::HashSet;
#[cfg(windows)]
use std::path::Path;
use walkdir::WalkDir;

/// Collects Scheduled Tasks via Windows Task Scheduler COM API (`ITaskService`)
/// and supplements with `%SystemRoot%\System32\Tasks` XML fallback.
pub fn collect() -> Vec<AsepEntry> {
    collect_with(&RegContext::live())
}

pub fn collect_with(ctx: &RegContext) -> Vec<AsepEntry> {
    let mut entries = Vec::new();
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut seen_paths: HashSet<String> = HashSet::new();

    #[cfg(windows)]
    if !ctx.is_offline() {
        collect_via_com(ctx, &mut entries, &mut seen_paths);
    }

    collect_xml_fallback(ctx, &mut entries, &seen_paths);
    entries
}

#[cfg(windows)]
fn collect_via_com(ctx: &RegContext, out: &mut Vec<AsepEntry>, seen_paths: &mut HashSet<String>) {
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
        CoUninitialize,
    };
    use windows::Win32::System::TaskScheduler::{
        IAction, IComHandlerAction, IExecAction, IRegisteredTask, ITaskFolder, ITaskService,
        TASK_ACTION_COM_HANDLER, TASK_ACTION_EXEC, TASK_ACTION_TYPE, TASK_TRIGGER_BOOT,
        TASK_TRIGGER_DAILY, TASK_TRIGGER_EVENT, TASK_TRIGGER_IDLE, TASK_TRIGGER_LOGON,
        TASK_TRIGGER_MONTHLY, TASK_TRIGGER_REGISTRATION, TASK_TRIGGER_SESSION_STATE_CHANGE,
        TASK_TRIGGER_TIME, TASK_TRIGGER_TYPE2, TASK_TRIGGER_WEEKLY, TaskScheduler,
    };
    use windows::Win32::System::Variant::VARIANT;
    use windows::core::{BSTR, Interface};

    unsafe {
        let co = CoInitializeEx(None, COINIT_MULTITHREADED);
        let initialized = co.is_ok();

        let service_res: windows::core::Result<ITaskService> =
            CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER);

        if let Ok(service) = service_res {
            let empty = VARIANT::default();
            if service.Connect(&empty, &empty, &empty, &empty).is_ok()
                && let Ok(root_folder) = service.GetFolder(&BSTR::from(r"\"))
            {
                let mut stack: Vec<ITaskFolder> = vec![root_folder];
                while let Some(folder) = stack.pop() {
                    // Enumerate tasks in this folder (1 = include hidden tasks)
                    if let Ok(tasks) = folder.GetTasks(1)
                        && let Ok(count) = tasks.Count()
                    {
                        for i in 1..=count {
                            let idx = VARIANT::from(i);
                            if let Ok(task) = tasks.get_Item(&idx) {
                                push_com_task(ctx, &task, out, seen_paths);
                            }
                        }
                    }

                    // Push subfolders
                    if let Ok(subfolders) = folder.GetFolders(0)
                        && let Ok(sub_count) = subfolders.Count()
                    {
                        for i in 1..=sub_count {
                            let idx = VARIANT::from(i);
                            if let Ok(sub) = subfolders.get_Item(&idx) {
                                stack.push(sub);
                            }
                        }
                    }
                }
            }
        }

        if initialized {
            CoUninitialize();
        }
    }

    #[allow(clippy::too_many_lines)]
    fn push_com_task(
        ctx: &RegContext,
        task: &IRegisteredTask,
        out: &mut Vec<AsepEntry>,
        seen_paths: &mut HashSet<String>,
    ) {
        let task_path = unsafe { task.Path() }
            .map(|b| b.to_string())
            .unwrap_or_default();
        let task_name = unsafe { task.Name() }
            .map(|b| b.to_string())
            .unwrap_or_else(|_| task_path.clone());
        if task_path.is_empty() {
            return;
        }
        seen_paths.insert(task_path.to_ascii_lowercase());

        let enabled = unsafe { task.Enabled() }
            .map(|b| b.as_bool())
            .unwrap_or(true);
        let Ok(def) = (unsafe { task.Definition() }) else {
            return;
        };

        let mut author: Option<String> = None;
        let mut description: Option<String> = None;
        if let Ok(reg_info) = unsafe { def.RegistrationInfo() } {
            let mut a = BSTR::new();
            if unsafe { reg_info.Author(&mut a) }.is_ok() {
                let s = a.to_string();
                if !s.is_empty() && !s.starts_with("$(") {
                    author = Some(s);
                }
            }
            let mut d = BSTR::new();
            if unsafe { reg_info.Description(&mut d) }.is_ok() {
                let s = d.to_string();
                if !s.is_empty() && !s.starts_with("$(") {
                    description = Some(s);
                }
            }
        }

        let mut triggers = Vec::new();
        if let Ok(trig_coll) = unsafe { def.Triggers() } {
            let mut tc: i32 = 0;
            if unsafe { trig_coll.Count(&mut tc) }.is_ok() {
                for i in 1..=tc {
                    if let Ok(trig) = unsafe { trig_coll.get_Item(i) } {
                        let mut tt = TASK_TRIGGER_TYPE2::default();
                        if unsafe { trig.Type(&mut tt) }.is_ok() {
                            let label = match tt {
                                x if x == TASK_TRIGGER_BOOT => "Boot",
                                x if x == TASK_TRIGGER_LOGON => "Logon",
                                x if x == TASK_TRIGGER_IDLE => "Idle",
                                x if x == TASK_TRIGGER_EVENT => "Event",
                                x if x == TASK_TRIGGER_TIME => "Time",
                                x if x == TASK_TRIGGER_DAILY => "Daily",
                                x if x == TASK_TRIGGER_WEEKLY => "Weekly",
                                x if x == TASK_TRIGGER_MONTHLY => "Monthly",
                                x if x == TASK_TRIGGER_REGISTRATION => "Registration",
                                x if x == TASK_TRIGGER_SESSION_STATE_CHANGE => "SessionChange",
                                _ => "Other",
                            };
                            if !triggers.iter().any(|t| t == label) {
                                triggers.push(label.to_string());
                            }
                        }
                    }
                }
            }
        }

        let Ok(actions) = (unsafe { def.Actions() }) else {
            return;
        };
        let mut ac_count: i32 = 0;
        if unsafe { actions.Count(&mut ac_count) }.is_err() {
            return;
        }

        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        let xml_path = format!(r"{sys_root}\System32\Tasks{task_path}");
        let xml_exists = Path::new(&xml_path).is_file();

        for i in 1..=ac_count {
            let Ok(action): windows::core::Result<IAction> = (unsafe { actions.get_Item(i) })
            else {
                continue;
            };
            let mut atype = TASK_ACTION_TYPE::default();
            if unsafe { action.Type(&mut atype) }.is_err() {
                continue;
            }

            if atype == TASK_ACTION_EXEC
                && let Ok(exec) = action.cast::<IExecAction>()
            {
                let mut path_b = BSTR::new();
                let _ = unsafe { exec.Path(&mut path_b) };
                let path = path_b.to_string();
                let mut args_b = BSTR::new();
                let _ = unsafe { exec.Arguments(&mut args_b) };
                let args = args_b.to_string();
                if path.trim().is_empty() {
                    continue;
                }
                let raw_command = if args.trim().is_empty() {
                    path.clone()
                } else if path.contains(' ') && !path.starts_with('"') {
                    format!(r#""{path}" {args}"#)
                } else {
                    format!("{path} {args}")
                };

                let entry_name = if ac_count > 1 {
                    format!("{task_name} [#{i}]")
                } else {
                    task_name.clone()
                };

                out.push(build_entry_in(
                    ctx,
                    EntrySpec {
                        category: AsepCategory::ScheduledTasks,
                        entry_name,
                        raw_command,
                        launch_location: format!(
                            r"Task Scheduler\{}",
                            task_path.trim_start_matches('\\')
                        ),
                        enabled,
                        arch: Wow64Arch::Neutral,
                        description: description.clone(),
                        publisher: author.clone(),
                        clsid_hint: None,
                        source: EntrySource::ScheduledTask {
                            task_path: task_path.clone(),
                            triggers: triggers.clone(),
                            author: author.clone(),
                            xml_path: xml_exists.then(|| xml_path.clone()),
                        },
                    },
                ));
            } else if atype == TASK_ACTION_COM_HANDLER
                && let Ok(com) = action.cast::<IComHandlerAction>()
            {
                let mut clsid_b = BSTR::new();
                let _ = unsafe { com.ClassId(&mut clsid_b) };
                let clsid_raw = clsid_b.to_string();
                if clsid_raw.trim().is_empty() {
                    continue;
                }
                let clsid = extract_clsid(&clsid_raw).unwrap_or(clsid_raw);
                let entry_name = if ac_count > 1 {
                    format!("{task_name} [#{i}]")
                } else {
                    task_name.clone()
                };
                out.push(build_entry_in(
                    ctx,
                    EntrySpec {
                        category: AsepCategory::ScheduledTasks,
                        entry_name,
                        raw_command: clsid.clone(),
                        launch_location: format!(
                            r"Task Scheduler\{}",
                            task_path.trim_start_matches('\\')
                        ),
                        enabled,
                        arch: Wow64Arch::X64,
                        description: description.clone(),
                        publisher: author.clone(),
                        clsid_hint: Some(clsid),
                        source: EntrySource::ScheduledTask {
                            task_path: task_path.clone(),
                            triggers: triggers.clone(),
                            author: author.clone(),
                            xml_path: xml_exists.then(|| xml_path.clone()),
                        },
                    },
                ));
            }
        }
    }
}

fn collect_xml_fallback(ctx: &RegContext, out: &mut Vec<AsepEntry>, seen_paths: &HashSet<String>) {
    let tasks_dir = ctx.windows_dir().join(r"System32\Tasks");
    if !tasks_dir.is_dir() {
        return;
    }

    for entry in WalkDir::new(&tasks_dir).into_iter().flatten() {
        if !entry.file_type().is_file() {
            continue;
        }
        let Ok(rel) = entry.path().strip_prefix(&tasks_dir) else {
            continue;
        };
        let task_path = format!(r"\{}", rel.to_string_lossy().replace('/', r"\"));
        if seen_paths.contains(&task_path.to_ascii_lowercase()) {
            continue;
        }
        let Ok(xml_bytes) = std::fs::read(entry.path()) else {
            continue;
        };
        let xml_text = decode_task_xml(&xml_bytes);
        if let Some(parsed) = parse_task_xml(&xml_text) {
            let base_name = rel
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| task_path.clone());
            let total_actions = parsed.actions.len();
            for (idx, act) in parsed.actions.into_iter().enumerate() {
                let raw_command = match (&act.command, &act.arguments) {
                    (Some(cmd), Some(args)) if !args.is_empty() => {
                        if cmd.contains(' ') && !cmd.starts_with('"') {
                            format!(r#""{cmd}" {args}"#)
                        } else {
                            format!("{cmd} {args}")
                        }
                    }
                    (Some(cmd), _) => cmd.clone(),
                    (None, _) => match &act.clsid {
                        Some(c) => c.clone(),
                        None => continue,
                    },
                };
                let entry_name = if total_actions > 1 {
                    format!("{base_name} [#{}]", idx + 1)
                } else {
                    base_name.clone()
                };

                out.push(build_entry_in(
                    ctx,
                    EntrySpec {
                        category: AsepCategory::ScheduledTasks,
                        entry_name,
                        raw_command,
                        launch_location: format!(
                            r"Task Scheduler\{}",
                            task_path.trim_start_matches('\\')
                        ),
                        enabled: parsed.enabled,
                        arch: Wow64Arch::Neutral,
                        description: parsed.description.clone(),
                        publisher: parsed.author.clone(),
                        clsid_hint: act.clsid,
                        source: EntrySource::ScheduledTask {
                            task_path: task_path.clone(),
                            triggers: parsed.triggers.clone(),
                            author: parsed.author.clone(),
                            xml_path: Some(entry.path().to_string_lossy().to_string()),
                        },
                    },
                ));
            }
        }
    }
}

#[derive(Default)]
struct ParsedTaskAction {
    command: Option<String>,
    arguments: Option<String>,
    clsid: Option<String>,
}

struct ParsedTaskXml {
    enabled: bool,
    author: Option<String>,
    description: Option<String>,
    actions: Vec<ParsedTaskAction>,
    triggers: Vec<String>,
}

fn decode_task_xml(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let mut units = Vec::with_capacity((bytes.len() - 2) / 2);
        for c in bytes[2..].as_chunks::<2>().0 {
            units.push(u16::from_le_bytes(*c));
        }
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(bytes).to_string()
    }
}

fn parse_task_xml(xml: &str) -> Option<ParsedTaskXml> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);
    let mut current_tag = String::new();
    let mut in_settings = false;
    let mut current_action: Option<ParsedTaskAction> = None;
    let mut parsed = ParsedTaskXml {
        enabled: true,
        author: None,
        description: None,
        actions: Vec::new(),
        triggers: Vec::new(),
    };

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).to_string();
                match name.as_str() {
                    "Settings" => in_settings = true,
                    "Exec" | "ComHandler" => current_action = Some(ParsedTaskAction::default()),
                    "BootTrigger" => parsed.triggers.push("Boot".to_string()),
                    "LogonTrigger" => parsed.triggers.push("Logon".to_string()),
                    "IdleTrigger" => parsed.triggers.push("Idle".to_string()),
                    "CalendarTrigger" => parsed.triggers.push("Calendar".to_string()),
                    "EventTrigger" => parsed.triggers.push("Event".to_string()),
                    "TimeTrigger" => parsed.triggers.push("Time".to_string()),
                    _ => {}
                }
                current_tag = name;
            }
            Ok(Event::End(e)) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).to_string();
                if name == "Settings" {
                    in_settings = false;
                } else if (name == "Exec" || name == "ComHandler")
                    && let Some(act) = current_action.take()
                    && (act.command.is_some() || act.clsid.is_some())
                {
                    parsed.actions.push(act);
                }
                current_tag.clear();
            }
            Ok(Event::Text(t)) => {
                let val = t.unescape().ok()?.to_string();
                match current_tag.as_str() {
                    "Enabled" if in_settings => {
                        parsed.enabled = !val.eq_ignore_ascii_case("false");
                    }
                    "Author" if !val.starts_with("$(") => parsed.author = Some(val),
                    "Description" if !val.starts_with("$(") => parsed.description = Some(val),
                    "Command" => {
                        if let Some(act) = current_action.as_mut() {
                            act.command = Some(val);
                        }
                    }
                    "Arguments" => {
                        if let Some(act) = current_action.as_mut() {
                            act.arguments = Some(val);
                        }
                    }
                    "ClassId" => {
                        if let Some(act) = current_action.as_mut() {
                            act.clsid = extract_clsid(&val).or(Some(val));
                        }
                    }
                    _ => {}
                }
            }
            Ok(Event::Eof) => break,
            Err(_) => return None,
            _ => {}
        }
    }

    if parsed.actions.is_empty() {
        None
    } else {
        Some(parsed)
    }
}
