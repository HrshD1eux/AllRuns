// Copyright (C) 2026 HrshD1eux <hrshd1eux@proton.me>
// SPDX-License-Identifier: GPL-3.0-only

use serde::Deserialize;
use std::collections::HashMap;
use std::path::Path;

const DEFAULT_EN_JSON: &str = include_str!("../../../locales/en.json");

#[derive(Debug, Clone, Deserialize)]
pub struct LocaleStrings {
    pub app_title: String,
    pub toolbar: ToolbarStrings,
    pub tabs: TabStrings,
    pub columns: ColumnStrings,
    pub details: DetailStrings,
    pub boot_guard: BootGuardStrings,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ToolbarStrings {
    pub rescan: String,
    pub scanning: String,
    pub verifying: String,
    pub hide_microsoft: String,
    pub hide_windows: String,
    pub hide_vt_clean: String,
    pub unsigned_only: String,
    pub search_placeholder: String,
    pub save_baseline: String,
    pub compare_baseline: String,
    pub clear_diff: String,
    pub undo_history: String,
    pub elevate_admin: String,
    pub elevated_badge: String,
    pub standard_badge: String,
    pub options: String,
    pub help: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TabStrings {
    pub everything: String,
    pub diffs: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ColumnStrings {
    pub enabled: String,
    pub entry_name: String,
    pub description: String,
    pub publisher: String,
    pub signature: String,
    pub image_path: String,
    pub arguments: String,
    pub category: String,
    pub arch: String,
    pub launch_location: String,
    pub sha256: String,
    pub modified: String,
    pub vt: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DetailStrings {
    pub title: String,
    pub no_selection: String,
    pub jump_regedit: String,
    pub open_location: String,
    pub open_everything: String,
    pub export_reg: String,
    pub copy_sha256: String,
    pub copy_row: String,
    pub vt_check: String,
    pub toggle_disable: String,
    pub toggle_enable: String,
    pub delete_entry: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BootGuardStrings {
    pub title: String,
    pub warning_body: String,
    pub confirm_checkbox: String,
    pub proceed: String,
    pub cancel: String,
}

impl Default for LocaleStrings {
    fn default() -> Self {
        serde_json::from_str(DEFAULT_EN_JSON).expect("built-in locales/en.json must be valid")
    }
}

impl LocaleStrings {
    /// Loads a locale file by code (e.g. `en`, `ar`, `de`) from `./locales/<code>.json`,
    /// falling back gracefully to embedded `en.json`.
    pub fn load_for_code(code: &str) -> (Self, bool) {
        let rtl = matches!(code, "ar" | "he" | "fa" | "ur");
        let candidate = Path::new("locales").join(format!("{code}.json"));
        if let Ok(raw) = std::fs::read_to_string(candidate)
            && let Ok(parsed) = serde_json::from_str::<Self>(&raw)
        {
            return (parsed, rtl);
        }
        (Self::default(), rtl)
    }

    pub fn available_locales() -> HashMap<String, String> {
        let mut map = HashMap::new();
        map.insert("en".to_string(), "English".to_string());
        if let Ok(rd) = std::fs::read_dir("locales") {
            for entry in rd.flatten() {
                if let Some(stem) = entry.path().file_stem().and_then(|s| s.to_str())
                    && entry.path().extension().is_some_and(|e| e == "json")
                {
                    map.entry(stem.to_string())
                        .or_insert_with(|| stem.to_ascii_uppercase());
                }
            }
        }
        map
    }
}
