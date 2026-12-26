// Copyright (C) 2026 HrshD1eux <hrshd1eux@proton.me>
// SPDX-License-Identifier: GPL-3.0-only

use crate::model::Wow64Arch;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Abstraction over environment variables so resolution logic is 100% unit-testable.
pub trait EnvProvider {
    fn get_var(&self, name: &str) -> Option<String>;
}

/// Abstraction over filesystem existence checks so `CreateProcess` splitting is unit-testable.
pub trait PathProbe {
    fn is_file(&self, path: &str) -> bool;
}

/// Abstraction over COM CLSID -> InprocServer32 / LocalServer32 lookup.
pub trait ClsidLookup {
    fn resolve_clsid(&self, clsid: &str, arch: Wow64Arch) -> Option<String>;
}

/// Live OS environment provider.
#[derive(Debug, Default, Clone, Copy)]
pub struct OsEnvProvider;

impl EnvProvider for OsEnvProvider {
    fn get_var(&self, name: &str) -> Option<String> {
        std::env::var(name).ok()
    }
}

/// Live OS filesystem probe.
#[derive(Debug, Default, Clone, Copy)]
pub struct OsPathProbe;

impl PathProbe for OsPathProbe {
    fn is_file(&self, path: &str) -> bool {
        let p = Path::new(path);
        p.is_file()
    }
}

/// In-memory environment provider for deterministic tests.
#[derive(Debug, Default, Clone)]
pub struct StaticEnvProvider {
    vars: HashMap<String, String>,
}

impl StaticEnvProvider {
    pub fn new(pairs: &[(&str, &str)]) -> Self {
        let mut vars = HashMap::new();
        for (k, v) in pairs {
            vars.insert(k.to_ascii_uppercase(), (*v).to_string());
        }
        Self { vars }
    }
}

impl EnvProvider for StaticEnvProvider {
    fn get_var(&self, name: &str) -> Option<String> {
        self.vars.get(&name.to_ascii_uppercase()).cloned()
    }
}

/// Result of resolving a raw ASEP command line or driver/CLSID reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedTarget {
    pub image_path: Option<String>,
    pub arguments: Option<String>,
    pub clsid: Option<String>,
    pub file_exists: bool,
}

/// Expands `%VAR%` environment placeholders using Windows API when available or `EnvProvider`.
pub fn expand_env_vars(input: &str, env: &dyn EnvProvider) -> String {
    #[cfg(windows)]
    {
        let _ = env;
        if let Some(expanded) = expand_env_windows(input) {
            return expanded;
        }
    }
    expand_env_portable(input, env)
}

/// Pure portable `%VAR%` expander (used directly on non-Windows and in unit tests).
pub fn expand_env_portable(input: &str, env: &dyn EnvProvider) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && let Some(rel_end) = input[i + 1..].find('%')
        {
            let var_name = &input[i + 1..i + 1 + rel_end];
            if !var_name.is_empty()
                && !var_name.contains(['\\', '/', ' '])
                && let Some(val) = env.get_var(var_name)
            {
                out.push_str(&val);
                i += rel_end + 2;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

#[cfg(windows)]
fn expand_env_windows(input: &str) -> Option<String> {
    use windows::Win32::System::Environment::ExpandEnvironmentStringsW;
    use windows::core::PCWSTR;

    let wide: Vec<u16> = input.encode_utf16().chain(std::iter::once(0)).collect();
    let needed = unsafe { ExpandEnvironmentStringsW(PCWSTR(wide.as_ptr()), None) };
    if needed == 0 {
        return None;
    }
    let mut buf = vec![0u16; needed as usize];
    let written = unsafe { ExpandEnvironmentStringsW(PCWSTR(wide.as_ptr()), Some(&mut buf)) };
    if written == 0 {
        return None;
    }
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..end]))
}

/// Normalizes kernel / native Windows path prefixes (`\SystemRoot\`, `\??\`, `\\?\`, relative `System32\`).
pub fn normalize_native_path(raw: &str, env: &dyn EnvProvider) -> String {
    let trimmed = raw.trim();
    let sys_root = env
        .get_var("SystemRoot")
        .or_else(|| env.get_var("WINDIR"))
        .unwrap_or_else(|| r"C:\Windows".to_string());

    let stripped = if let Some(rest) = trimmed.strip_prefix(r"\??\") {
        rest.to_string()
    } else if let Some(rest) = trimmed.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        trimmed.to_string()
    };

    let lower = stripped.to_ascii_lowercase();
    if let Some(rest) = lower
        .strip_prefix(r"\systemroot\")
        .map(|_| &stripped[r"\systemroot\".len()..])
    {
        return format!(r"{sys_root}\{rest}");
    }
    if lower.starts_with(r"system32\") || lower.starts_with(r"syswow64\") {
        return format!(r"{sys_root}\{stripped}");
    }
    if lower.starts_with(r"\windows\") {
        let drive = sys_root.get(0..2).unwrap_or("C:");
        return format!("{drive}{stripped}");
    }
    stripped
}

/// Extracts a `{GUID}` CLSID token if the string is or starts with a GUID.
pub fn extract_clsid(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.starts_with('{')
        && let Some(end) = trimmed.find('}')
    {
        let candidate = &trimmed[..=end];
        if candidate.len() == 38 && candidate.chars().filter(|&c| c == '-').count() == 4 {
            return Some(candidate.to_ascii_uppercase());
        }
    }
    None
}

/// Resolves a raw ASEP command line or target path using Windows `CreateProcess` semantics.
pub fn resolve_command_line(
    raw_command: &str,
    arch: Wow64Arch,
    env: &dyn EnvProvider,
    probe: &dyn PathProbe,
    clsid_lookup: Option<&dyn ClsidLookup>,
) -> ResolvedTarget {
    let trimmed = raw_command.trim();
    if trimmed.is_empty() {
        return ResolvedTarget {
            image_path: None,
            arguments: None,
            clsid: None,
            file_exists: false,
        };
    }

    if let Some(clsid) = extract_clsid(trimmed) {
        if let Some(lookup) = clsid_lookup
            && let Some(target_cmd) = lookup.resolve_clsid(&clsid, arch)
        {
            let mut resolved = resolve_command_line(&target_cmd, arch, env, probe, None);
            resolved.clsid = Some(clsid);
            return resolved;
        }
        return ResolvedTarget {
            image_path: None,
            arguments: None,
            clsid: Some(clsid),
            file_exists: false,
        };
    }

    let expanded = expand_env_vars(trimmed, env);
    let normalized = normalize_native_path(&expanded, env);

    // Case 1: Leading double-quote (`"C:\Path With Spaces\app.exe" /arg1 /arg2`).
    if let Some(after_quote) = normalized.strip_prefix('"')
        && let Some(close_idx) = after_quote.find('"')
    {
        let exe_raw = after_quote[..close_idx].trim();
        let args_raw = after_quote[close_idx + 1..].trim();
        let resolved_exe = resolve_executable_candidate(exe_raw, arch, env, probe);
        let exists = probe.is_file(&resolved_exe);
        return ResolvedTarget {
            image_path: Some(resolved_exe),
            arguments: (!args_raw.is_empty()).then(|| args_raw.to_string()),
            clsid: None,
            file_exists: exists,
        };
    }

    // Case 2: Unquoted string -> apply CreateProcessW left-to-right space splitting!
    if let Some((exe, args, exists)) = split_unquoted_create_process(&normalized, arch, env, probe)
    {
        return ResolvedTarget {
            image_path: Some(exe),
            arguments: args,
            clsid: None,
            file_exists: exists,
        };
    }

    // Case 3: Fallback when target file does not exist on disk.
    let (exe_guess, args_guess) = heuristic_split_missing(&normalized);
    let resolved_exe = resolve_executable_candidate(&exe_guess, arch, env, probe);
    let exists = probe.is_file(&resolved_exe);
    ResolvedTarget {
        image_path: Some(resolved_exe),
        arguments: args_guess,
        clsid: None,
        file_exists: exists,
    }
}

/// Implements the Windows `CreateProcessW` unquoted path-splitting algorithm:
/// For each whitespace boundary from left to right, check if `cmd[..idx]` (or + `.exe`) exists as a file.
fn split_unquoted_create_process(
    cmd: &str,
    arch: Wow64Arch,
    env: &dyn EnvProvider,
    probe: &dyn PathProbe,
) -> Option<(String, Option<String>, bool)> {
    // Also check the entire trimmed string first (e.g. `C:\Program Files\Foo\bar.exe` with no args).
    let mut split_points: Vec<usize> = cmd
        .char_indices()
        .filter(|&(_, ch)| ch == ' ' || ch == '\t')
        .map(|(idx, _)| idx)
        .collect();
    split_points.push(cmd.len());

    for idx in split_points {
        let candidate = cmd[..idx].trim();
        if candidate.is_empty() {
            continue;
        }
        let resolved = resolve_executable_candidate(candidate, arch, env, probe);
        if probe.is_file(&resolved) {
            let rest = cmd[idx..].trim();
            let args = (!rest.is_empty()).then(|| rest.to_string());
            return Some((resolved, args, true));
        }
        if !has_executable_extension(&resolved) {
            let with_exe = format!("{resolved}.exe");
            if probe.is_file(&with_exe) {
                let rest = cmd[idx..].trim();
                let args = (!rest.is_empty()).then(|| rest.to_string());
                return Some((with_exe, args, true));
            }
        }
    }
    None
}

fn heuristic_split_missing(cmd: &str) -> (String, Option<String>) {
    let lower = cmd.to_ascii_lowercase();
    const EXTS: &[&str] = &[
        ".exe", ".dll", ".sys", ".cpl", ".ocx", ".scr", ".com", ".bat", ".cmd", ".ps1", ".vbs",
        ".js", ".msc",
    ];
    for ext in EXTS {
        let mut search_from = 0;
        while let Some(rel) = lower[search_from..].find(ext) {
            let end = search_from + rel + ext.len();
            let next_char = cmd[end..].chars().next();
            if next_char.is_none() || next_char.is_some_and(char::is_whitespace) {
                let exe = cmd[..end].trim().to_string();
                let rest = cmd[end..].trim();
                let args = (!rest.is_empty()).then(|| rest.to_string());
                return (exe, args);
            }
            search_from = end;
        }
    }
    if let Some(space) = cmd.find(char::is_whitespace) {
        let exe = cmd[..space].trim().to_string();
        let rest = cmd[space..].trim();
        let args = (!rest.is_empty()).then(|| rest.to_string());
        (exe, args)
    } else {
        (cmd.trim().to_string(), None)
    }
}

fn has_executable_extension(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    [
        ".exe", ".dll", ".sys", ".cpl", ".ocx", ".scr", ".com", ".bat", ".cmd", ".ps1", ".vbs",
        ".msc",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
}

/// Resolves WoW64 redirection (`System32` vs `SysWOW64`) and bare command names via standard search paths.
pub fn resolve_executable_candidate(
    raw_exe: &str,
    arch: Wow64Arch,
    env: &dyn EnvProvider,
    probe: &dyn PathProbe,
) -> String {
    let normalized = normalize_native_path(raw_exe.trim_matches('"'), env);

    // Handle WoW64 SysWOW64 / System32 awareness when viewing 32-bit registry hives on 64-bit Windows.
    let sys_root = env
        .get_var("SystemRoot")
        .or_else(|| env.get_var("WINDIR"))
        .unwrap_or_else(|| r"C:\Windows".to_string());

    let wow_adjusted = adjust_wow64_path(&normalized, &sys_root, arch, probe);
    if probe.is_file(&wow_adjusted) {
        return wow_adjusted;
    }

    // If bare filename (no path separator), search Windows system directories and PATH.
    if !normalized.contains(['\\', '/']) {
        let mut search_dirs = Vec::new();
        if arch == Wow64Arch::X86 {
            search_dirs.push(format!(r"{sys_root}\SysWOW64"));
        }
        search_dirs.push(format!(r"{sys_root}\System32"));
        search_dirs.push(sys_root.clone());
        search_dirs.push(format!(r"{sys_root}\System32\Wbem"));
        search_dirs.push(format!(r"{sys_root}\System32\WindowsPowerShell\v1.0"));
        if let Some(path_var) = env.get_var("PATH") {
            for dir in path_var.split(';').filter(|d| !d.trim().is_empty()) {
                search_dirs.push(dir.trim().to_string());
            }
        }

        for dir in search_dirs {
            let joined = join_win_path(&dir, &normalized);
            if probe.is_file(&joined) {
                return joined;
            }
            if !has_executable_extension(&joined) {
                let with_exe = format!("{joined}.exe");
                if probe.is_file(&with_exe) {
                    return with_exe;
                }
            }
        }
    }

    wow_adjusted
}

fn adjust_wow64_path(path: &str, sys_root: &str, arch: Wow64Arch, probe: &dyn PathProbe) -> String {
    let lower = path.to_ascii_lowercase();
    let sys32_prefix = format!(r"{}\system32\", sys_root.to_ascii_lowercase());
    let sysnative_prefix = format!(r"{}\sysnative\", sys_root.to_ascii_lowercase());

    if lower.starts_with(&sysnative_prefix) {
        let rest = &path[sysnative_prefix.len()..];
        return format!(r"{sys_root}\System32\{rest}");
    }

    if arch == Wow64Arch::X86 && lower.starts_with(&sys32_prefix) {
        let rest = &path[sys32_prefix.len()..];
        let syswow = format!(r"{sys_root}\SysWOW64\{rest}");
        if probe.is_file(&syswow) {
            return syswow;
        }
    }

    path.to_string()
}

fn join_win_path(dir: &str, file: &str) -> String {
    let trimmed = dir.trim_end_matches(['\\', '/']);
    format!(r"{trimmed}\{file}")
}

/// Uses Windows `CommandLineToArgvW` when available, or portable quote-aware parser in tests.
pub fn split_argv(cmd: &str) -> Vec<String> {
    #[cfg(windows)]
    {
        if let Some(args) = split_argv_windows(cmd) {
            return args;
        }
    }
    split_argv_portable(cmd)
}

#[cfg(windows)]
fn split_argv_windows(cmd: &str) -> Option<Vec<String>> {
    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    use windows::Win32::UI::Shell::CommandLineToArgvW;
    use windows::core::PCWSTR;

    if cmd.trim().is_empty() {
        return Some(Vec::new());
    }
    let wide: Vec<u16> = cmd.encode_utf16().chain(std::iter::once(0)).collect();
    let mut argc: i32 = 0;
    let argv_ptr = unsafe { CommandLineToArgvW(PCWSTR(wide.as_ptr()), &mut argc) };
    if argv_ptr.is_null() {
        return None;
    }
    let mut out = Vec::with_capacity(argc.max(0) as usize);
    unsafe {
        for i in 0..argc.max(0) as isize {
            let p = *argv_ptr.offset(i);
            if !p.is_null() {
                let mut len = 0usize;
                while *p.0.add(len) != 0 {
                    len += 1;
                }
                let slice = std::slice::from_raw_parts(p.0, len);
                out.push(String::from_utf16_lossy(slice));
            }
        }
        let _ = LocalFree(Some(HLOCAL(argv_ptr as *mut _)));
    }
    Some(out)
}

/// Portable fallback argv splitter matching Windows quote semantics.
pub fn split_argv_portable(cmd: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut token_started = false;

    for ch in cmd.chars() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
                token_started = true;
            }
            c if c.is_whitespace() && !in_quotes => {
                if token_started {
                    args.push(std::mem::take(&mut current));
                    token_started = false;
                }
            }
            c => {
                current.push(c);
                token_started = true;
            }
        }
    }
    if token_started {
        args.push(current);
    }
    args
}

/// Windows Registry CLSID -> InprocServer32 / LocalServer32 lookup.
#[cfg(windows)]
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsClsidLookup;

#[cfg(windows)]
impl ClsidLookup for WindowsClsidLookup {
    fn resolve_clsid(&self, clsid: &str, arch: Wow64Arch) -> Option<String> {
        use windows::Win32::System::Registry::{
            HKEY, HKEY_CLASSES_ROOT, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY, REG_EXPAND_SZ,
            REG_SZ, REG_VALUE_TYPE, RegCloseKey, RegOpenKeyExW, RegQueryValueExW,
        };
        use windows::core::PCWSTR;

        let wow_flag = match arch {
            Wow64Arch::X86 => KEY_WOW64_32KEY,
            Wow64Arch::X64 | Wow64Arch::Neutral => KEY_WOW64_64KEY,
        };

        for server_subkey in ["InprocServer32", "LocalServer32"] {
            let subkey_str = format!(r"CLSID\{clsid}\{server_subkey}");
            let wide_key: Vec<u16> = subkey_str
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let mut hkey = HKEY::default();
            let status = unsafe {
                RegOpenKeyExW(
                    HKEY_CLASSES_ROOT,
                    PCWSTR(wide_key.as_ptr()),
                    Some(0),
                    KEY_READ | wow_flag,
                    &mut hkey,
                )
            };
            if status.is_err() {
                continue;
            }

            let mut val_type = REG_VALUE_TYPE::default();
            let mut byte_len: u32 = 0;
            let q1 = unsafe {
                RegQueryValueExW(
                    hkey,
                    PCWSTR::null(),
                    None,
                    Some(&mut val_type),
                    None,
                    Some(&mut byte_len),
                )
            };
            if q1.is_ok() && byte_len > 0 && (val_type == REG_SZ || val_type == REG_EXPAND_SZ) {
                let mut buf = vec![0u8; byte_len as usize];
                let q2 = unsafe {
                    RegQueryValueExW(
                        hkey,
                        PCWSTR::null(),
                        None,
                        Some(&mut val_type),
                        Some(buf.as_mut_ptr()),
                        Some(&mut byte_len),
                    )
                };
                unsafe {
                    let _ = RegCloseKey(hkey);
                }
                if q2.is_ok() {
                    let u16_len = (byte_len as usize) / 2;
                    let mut u16_buf = Vec::with_capacity(u16_len);
                    for chunk in buf[..u16_len * 2].chunks_exact(2) {
                        u16_buf.push(u16::from_le_bytes([chunk[0], chunk[1]]));
                    }
                    let end = u16_buf
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(u16_buf.len());
                    let val = String::from_utf16_lossy(&u16_buf[..end]).trim().to_string();
                    if !val.is_empty() {
                        return Some(val);
                    }
                }
            } else {
                unsafe {
                    let _ = RegCloseKey(hkey);
                }
            }
        }
        None
    }
}

/// Resolves a `.lnk` Windows shortcut target path & arguments using COM `IShellLinkW`.
#[cfg(windows)]
pub fn resolve_lnk_target(lnk_path: &Path) -> Option<(PathBuf, Option<String>)> {
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
        CoUninitialize, IPersistFile, STGM_READ,
    };
    use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};
    use windows::core::{Interface, PCWSTR};

    let wide_lnk: Vec<u16> = lnk_path
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    unsafe {
        let coinit = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let initialized = coinit.is_ok();
        let link_res: windows::core::Result<IShellLinkW> =
            CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER);
        let result = if let Ok(shell_link) = link_res {
            if let Ok(persist) = shell_link.cast::<IPersistFile>()
                && persist.Load(PCWSTR(wide_lnk.as_ptr()), STGM_READ).is_ok()
            {
                let mut target_buf = [0u16; 1024];
                let mut args_buf = [0u16; 1024];
                let _ = shell_link.GetPath(&mut target_buf, std::ptr::null_mut(), 0);
                let _ = shell_link.GetArguments(&mut args_buf);
                let target_end = target_buf
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(target_buf.len());
                let args_end = args_buf
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(args_buf.len());
                let target_str = String::from_utf16_lossy(&target_buf[..target_end]);
                let args_str = String::from_utf16_lossy(&args_buf[..args_end]);
                if target_str.trim().is_empty() {
                    None
                } else {
                    Some((
                        PathBuf::from(target_str),
                        (!args_str.trim().is_empty()).then(|| args_str.trim().to_string()),
                    ))
                }
            } else {
                None
            }
        } else {
            None
        };
        if initialized {
            CoUninitialize();
        }
        result
    }
}

#[cfg(not(windows))]
pub fn resolve_lnk_target(_lnk_path: &Path) -> Option<(PathBuf, Option<String>)> {
    None
}
