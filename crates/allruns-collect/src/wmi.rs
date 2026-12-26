// Copyright (C) 2026 HrshD1eux <hrshd1eux@proton.me>
// SPDX-License-Identifier: GPL-3.0-only

#[cfg(windows)]
use crate::entry_builder::{EntrySpec, build_entry};
use crate::reg::RegContext;
use allruns_core::AsepEntry;
#[cfg(windows)]
use allruns_core::{AsepCategory, EntrySource, Wow64Arch};
#[cfg(windows)]
use std::collections::HashMap;

/// Collects permanent WMI Event Subscriptions from `root\subscription`:
/// `__EventFilter`, `CommandLineEventConsumer`, `ActiveScriptEventConsumer`,
/// and `__FilterToConsumerBinding`.
pub fn collect() -> Vec<AsepEntry> {
    collect_with(&RegContext::live())
}

pub fn collect_with(ctx: &RegContext) -> Vec<AsepEntry> {
    if ctx.is_offline() {
        return Vec::new();
    }
    #[cfg(windows)]
    {
        collect_wmi_windows()
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

#[cfg(windows)]
fn collect_wmi_windows() -> Vec<AsepEntry> {
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
        CoSetProxyBlanket, CoUninitialize, EOAC_NONE, RPC_C_AUTHN_LEVEL_CALL,
        RPC_C_IMP_LEVEL_IMPERSONATE,
    };
    use windows::Win32::System::Wmi::{IWbemLocator, WbemLocator};
    use windows::core::BSTR;

    let mut entries = Vec::new();

    unsafe {
        let co = CoInitializeEx(None, COINIT_MULTITHREADED);
        let initialized = co.is_ok();

        let locator_res: windows::core::Result<IWbemLocator> =
            CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER);

        if let Ok(locator) = locator_res
            && let Ok(services) = locator.ConnectServer(
                &BSTR::from(r"root\subscription"),
                &BSTR::new(),
                &BSTR::new(),
                &BSTR::new(),
                0,
                &BSTR::new(),
                None,
            )
        {
            // Set impersonation level for WMI queries
            let _ = CoSetProxyBlanket(
                &services,
                10, // RPC_C_AUTHN_WINNT
                0,  // RPC_C_AUTHZ_NONE
                None,
                RPC_C_AUTHN_LEVEL_CALL,
                RPC_C_IMP_LEVEL_IMPERSONATE,
                None,
                EOAC_NONE,
            );

            // 1. Query __EventFilter
            let mut filters: HashMap<String, (String, String)> = HashMap::new();
            for obj in exec_wql(&services, "SELECT Name, Query FROM __EventFilter") {
                if let Some(name) = get_bstr_prop(&obj, "Name") {
                    let query = get_bstr_prop(&obj, "Query").unwrap_or_default();
                    filters.insert(name.to_ascii_lowercase(), (name, query));
                }
            }

            // 2. Query CommandLineEventConsumer
            struct ConsumerInfo {
                name: String,
                kind: String,
                command: String,
            }
            let mut consumers: HashMap<String, ConsumerInfo> = HashMap::new();
            for obj in exec_wql(
                &services,
                "SELECT Name, ExecutablePath, CommandLineTemplate FROM CommandLineEventConsumer",
            ) {
                if let Some(name) = get_bstr_prop(&obj, "Name") {
                    let template = get_bstr_prop(&obj, "CommandLineTemplate")
                        .filter(|s| !s.is_empty())
                        .or_else(|| get_bstr_prop(&obj, "ExecutablePath"))
                        .unwrap_or_default();
                    consumers.insert(
                        format!("commandlineeventconsumer:{}", name.to_ascii_lowercase()),
                        ConsumerInfo {
                            name,
                            kind: "CommandLineEventConsumer".to_string(),
                            command: template,
                        },
                    );
                }
            }

            // 3. Query ActiveScriptEventConsumer
            for obj in exec_wql(
                &services,
                "SELECT Name, ScriptingEngine, ScriptFileName, ScriptText FROM ActiveScriptEventConsumer",
            ) {
                if let Some(name) = get_bstr_prop(&obj, "Name") {
                    let engine = get_bstr_prop(&obj, "ScriptingEngine")
                        .unwrap_or_else(|| "Script".to_string());
                    let file = get_bstr_prop(&obj, "ScriptFileName").filter(|s| !s.is_empty());
                    let command = file.unwrap_or_else(|| {
                        let text = get_bstr_prop(&obj, "ScriptText").unwrap_or_default();
                        let preview: String = text.chars().take(120).collect();
                        format!("[{engine} inline script] {preview}")
                    });
                    consumers.insert(
                        format!("activescripteventconsumer:{}", name.to_ascii_lowercase()),
                        ConsumerInfo {
                            name,
                            kind: "ActiveScriptEventConsumer".to_string(),
                            command,
                        },
                    );
                }
            }

            // 4. Query __FilterToConsumerBinding
            let mut bound_consumers = std::collections::HashSet::new();
            for obj in exec_wql(
                &services,
                "SELECT Filter, Consumer FROM __FilterToConsumerBinding",
            ) {
                let filter_ref = get_bstr_prop(&obj, "Filter").unwrap_or_default();
                let consumer_ref = get_bstr_prop(&obj, "Consumer").unwrap_or_default();

                let filter_name =
                    extract_wmi_name(&filter_ref).unwrap_or_else(|| filter_ref.clone());
                let (c_class, c_name) = extract_wmi_class_and_name(&consumer_ref);
                let lookup_key = format!(
                    "{}:{}",
                    c_class.to_ascii_lowercase(),
                    c_name.to_ascii_lowercase()
                );

                let filter_query = filters
                    .get(&filter_name.to_ascii_lowercase())
                    .map(|(_, q)| q.clone());

                if let Some(c) = consumers.get(&lookup_key) {
                    bound_consumers.insert(lookup_key);
                    entries.push(build_entry(EntrySpec {
                        category: AsepCategory::Wmi,
                        entry_name: format!("{} -> {}", filter_name, c.name),
                        raw_command: c.command.clone(),
                        launch_location: r"root\subscription\__FilterToConsumerBinding".to_string(),
                        enabled: true,
                        arch: Wow64Arch::Neutral,
                        description: filter_query.clone().or_else(|| Some(c.kind.clone())),
                        publisher: None,
                        clsid_hint: None,
                        source: EntrySource::WmiSubscription {
                            namespace: r"root\subscription".to_string(),
                            filter_name,
                            filter_query,
                            consumer_name: c.name.clone(),
                            consumer_type: c.kind.clone(),
                        },
                    }));
                }
            }

            // 5. Also report unbound consumers (sometimes left behind or staged)
            for (key, c) in consumers {
                if !bound_consumers.contains(&key) {
                    entries.push(build_entry(EntrySpec {
                        category: AsepCategory::Wmi,
                        entry_name: c.name.clone(),
                        raw_command: c.command,
                        launch_location: format!(r"root\subscription\{}", c.kind),
                        enabled: false,
                        arch: Wow64Arch::Neutral,
                        description: Some("Unbound WMI Event Consumer".to_string()),
                        publisher: None,
                        clsid_hint: None,
                        source: EntrySource::WmiSubscription {
                            namespace: r"root\subscription".to_string(),
                            filter_name: "(unbound)".to_string(),
                            filter_query: None,
                            consumer_name: c.name,
                            consumer_type: c.kind,
                        },
                    }));
                }
            }
        }

        if initialized {
            CoUninitialize();
        }
    }

    entries
}

#[cfg(windows)]
pub(crate) unsafe fn exec_wql(
    services: &windows::Win32::System::Wmi::IWbemServices,
    query: &str,
) -> Vec<windows::Win32::System::Wmi::IWbemClassObject> {
    use windows::Win32::System::Wmi::{
        WBEM_FLAG_FORWARD_ONLY, WBEM_FLAG_RETURN_IMMEDIATELY, WBEM_INFINITE,
    };
    use windows::core::BSTR;

    let mut out = Vec::new();
    let Ok(enum_wbem) = (unsafe {
        services.ExecQuery(
            &BSTR::from("WQL"),
            &BSTR::from(query),
            WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
            None,
        )
    }) else {
        return out;
    };

    loop {
        let mut objs = [None];
        let mut returned: u32 = 0;
        let hr = unsafe { enum_wbem.Next(WBEM_INFINITE, &mut objs, &mut returned) };
        if hr.is_err() || returned == 0 {
            break;
        }
        if let Some(obj) = objs[0].take() {
            out.push(obj);
        }
    }
    out
}

#[cfg(windows)]
pub(crate) unsafe fn get_bstr_prop_pub(
    obj: &windows::Win32::System::Wmi::IWbemClassObject,
    prop: &str,
) -> Option<String> {
    unsafe { get_bstr_prop(obj, prop) }
}

#[cfg(windows)]
unsafe fn get_bstr_prop(
    obj: &windows::Win32::System::Wmi::IWbemClassObject,
    prop: &str,
) -> Option<String> {
    use windows::Win32::System::Variant::{VARIANT, VT_BSTR, VariantClear};
    use windows::core::PCWSTR;

    let wide: Vec<u16> = prop.encode_utf16().chain(std::iter::once(0)).collect();
    let mut val = VARIANT::default();
    let res = unsafe { obj.Get(PCWSTR(wide.as_ptr()), 0, &mut val, None, None) };
    if res.is_err() {
        return None;
    }
    let out = unsafe {
        if val.Anonymous.Anonymous.vt == VT_BSTR {
            let s = val.Anonymous.Anonymous.Anonymous.bstrVal.to_string();
            if s.is_empty() { None } else { Some(s) }
        } else {
            None
        }
    };
    unsafe {
        let _ = VariantClear(&mut val);
    }
    out
}

#[cfg(windows)]
fn extract_wmi_name(wmi_ref: &str) -> Option<String> {
    let (_, rest) = wmi_ref.split_once(".Name=\"")?;
    let name = rest.strip_suffix('"').unwrap_or(rest);
    Some(name.replace(r"\\", r"\").replace(r#"\""#, "\""))
}

#[cfg(windows)]
fn extract_wmi_class_and_name(wmi_ref: &str) -> (String, String) {
    if let Some((cls, rest)) = wmi_ref.split_once(".Name=\"") {
        let cls_only = cls.rsplit(':').next().unwrap_or(cls).to_string();
        let name = rest.strip_suffix('"').unwrap_or(rest).to_string();
        (cls_only, name)
    } else {
        (String::new(), wmi_ref.to_string())
    }
}
