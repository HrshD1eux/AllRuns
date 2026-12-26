// Copyright (C) 2026 HrshD1eux <hrshd1eux@proton.me>
// SPDX-License-Identifier: GPL-3.0-only

use crate::theme::ThemeMode;
use allruns_core::resolve_data_dir;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TableColumn {
    Enabled,
    EntryName,
    Description,
    Publisher,
    Signature,
    SignedAt,
    ImagePath,
    Arguments,
    Category,
    Arch,
    Running,
    LaunchLocation,
    Sha256,
    Modified,
    VirusTotal,
}

impl TableColumn {
    pub const fn all() -> &'static [TableColumn] {
        &[
            Self::Enabled,
            Self::EntryName,
            Self::Description,
            Self::Publisher,
            Self::Signature,
            Self::SignedAt,
            Self::ImagePath,
            Self::Arguments,
            Self::Category,
            Self::Arch,
            Self::Running,
            Self::LaunchLocation,
            Self::Sha256,
            Self::Modified,
            Self::VirusTotal,
        ]
    }

    pub const fn default_visible(self) -> bool {
        !matches!(self, Self::Sha256 | Self::Modified | Self::SignedAt)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum VtApiTier {
    #[default]
    Free4PerMin,
    PaidBurst,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub theme: ThemeMode,
    pub locale: String,
    pub hide_microsoft: bool,
    pub hide_windows: bool,
    pub hide_vt_clean: bool,
    pub unsigned_only: bool,
    pub verify_signatures: bool,
    pub compute_sha256: bool,
    #[serde(default)]
    pub compute_extended_hashes: bool,
    #[serde(default)]
    pub check_revocation_online: bool,
    #[serde(default = "default_true")]
    pub group_by_location: bool,
    pub vt_enabled: bool,
    pub vt_api_key: String,
    #[serde(default)]
    pub vt_tier: VtApiTier,
    pub visible_columns: Vec<TableColumn>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            theme: ThemeMode::Dark,
            locale: "en".to_string(),
            hide_microsoft: false,
            hide_windows: false,
            hide_vt_clean: false,
            unsigned_only: false,
            verify_signatures: true,
            compute_sha256: true,
            compute_extended_hashes: false,
            check_revocation_online: false,
            group_by_location: true,
            vt_enabled: false,
            vt_api_key: String::new(),
            vt_tier: VtApiTier::Free4PerMin,
            visible_columns: TableColumn::all()
                .iter()
                .copied()
                .filter(|c| c.default_visible())
                .collect(),
        }
    }
}

impl AppConfig {
    pub fn config_path() -> PathBuf {
        resolve_data_dir().join("config.json")
    }

    pub fn load() -> Self {
        let p = Self::config_path();
        if let Ok(raw) = std::fs::read_to_string(p)
            && let Ok(cfg) = serde_json::from_str::<Self>(&raw)
        {
            return cfg;
        }
        Self::default()
    }

    pub fn save(&self) {
        let p = Self::config_path();
        if let Some(parent) = p.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(self) {
            let _ = std::fs::write(p, json);
        }
    }

    pub fn is_col_visible(&self, col: TableColumn) -> bool {
        self.visible_columns.contains(&col)
    }

    pub fn set_col_visible(&mut self, col: TableColumn, visible: bool) {
        if visible {
            if !self.visible_columns.contains(&col) {
                self.visible_columns.push(col);
            }
        } else if col != TableColumn::EntryName {
            self.visible_columns.retain(|&c| c != col);
        }
    }
}

pub fn render_options_window(
    ctx: &egui::Context,
    open: &mut bool,
    config: &mut AppConfig,
    logo_tex: Option<&egui::TextureHandle>,
    on_theme_changed: &mut bool,
    on_locale_changed: &mut bool,
) {
    if !*open {
        return;
    }
    egui::Window::new("Options & Preferences")
        .open(open)
        .resizable(true)
        .default_width(480.0)
        .show(ctx, |ui| {
            if let Some(tex) = logo_tex {
                ui.horizontal(|ui| {
                    egui::Frame::new()
                        .fill(egui::Color32::from_rgb(245, 247, 250))
                        .corner_radius(6.0)
                        .inner_margin(3.0)
                        .show(ui, |ui| {
                            ui.add(egui::Image::new(tex).fit_to_exact_size(egui::vec2(28.0, 28.0)));
                        });
                    ui.heading("AllRuns Settings");
                });
                ui.separator();
            }
            ui.heading("Appearance & Language");
            ui.horizontal(|ui| {
                ui.label("Theme:");
                let mut changed = false;
                changed |= ui
                    .radio_value(&mut config.theme, ThemeMode::Dark, "Dark")
                    .changed();
                changed |= ui
                    .radio_value(&mut config.theme, ThemeMode::Light, "Light")
                    .changed();
                if changed {
                    *on_theme_changed = true;
                    config.save();
                }
            });

            ui.horizontal(|ui| {
                ui.label("Locale:");
                let locales = crate::i18n::LocaleStrings::available_locales();
                let current_label = locales
                    .get(&config.locale)
                    .cloned()
                    .unwrap_or_else(|| config.locale.clone());
                egui::ComboBox::from_id_salt("locale_combo")
                    .selected_text(current_label)
                    .show_ui(ui, |ui| {
                        for (code, name) in locales {
                            if ui
                                .selectable_value(&mut config.locale, code, name)
                                .changed()
                            {
                                *on_locale_changed = true;
                                config.save();
                            }
                        }
                    });
            });

            ui.separator();
            ui.heading("Verification & Offline Privacy");
            ui.checkbox(
                &mut config.verify_signatures,
                "Verify Authenticode & Windows Catalog signatures (offline cache-only default)",
            );
            ui.checkbox(
                &mut config.compute_sha256,
                "Compute SHA-256 digests and PE version metadata",
            );
            if ui
                .checkbox(
                    &mut config.compute_extended_hashes,
                    "Compute extended DFIR hashes (MD5, SHA-1, PE ImpHash) [rescan to apply]",
                )
                .changed()
            {
                config.save();
            }
            if ui
                .checkbox(
                    &mut config.check_revocation_online,
                    "Check CRL/OCSP certificate revocation online during scans (slower; opt-in)",
                )
                .changed()
            {
                config.save();
            }
            if ui
                .checkbox(
                    &mut config.group_by_location,
                    "Group entries under collapsible Launch Location headers",
                )
                .changed()
            {
                config.save();
            }

            ui.add_space(6.0);
            ui.label(
                egui::RichText::new(
                    "Network Transparency: AllRuns makes ZERO network calls by default.",
                )
                .strong(),
            );
            if ui
                .checkbox(
                    &mut config.vt_enabled,
                    "Enable opt-in VirusTotal v3 SHA-256 hash lookups (never uploads files)",
                )
                .changed()
            {
                config.save();
            }
            ui.add_enabled_ui(config.vt_enabled, |ui| {
                ui.horizontal(|ui| {
                    ui.label("VirusTotal API Key:");
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut config.vt_api_key)
                            .password(true)
                            .hint_text("Paste your VT v3 API key"),
                    );
                    if resp.changed() {
                        config.save();
                    }
                });
                ui.horizontal(|ui| {
                    ui.label("API Rate Pacing:");
                    let mut tier_changed = false;
                    tier_changed |= ui
                        .radio_value(
                            &mut config.vt_tier,
                            VtApiTier::Free4PerMin,
                            "Free Tier (4 req/min)",
                        )
                        .changed();
                    tier_changed |= ui
                        .radio_value(
                            &mut config.vt_tier,
                            VtApiTier::PaidBurst,
                            "Paid / Standard (500ms)",
                        )
                        .changed();
                    if tier_changed {
                        config.save();
                    }
                });
            });

            ui.separator();
            ui.heading("Visible Table Columns");
            ui.horizontal_wrapped(|ui| {
                for &col in TableColumn::all() {
                    let mut vis = config.is_col_visible(col);
                    let label = format!("{col:?}");
                    if ui.checkbox(&mut vis, label).changed() {
                        config.set_col_visible(col, vis);
                        config.save();
                    }
                }
            });

            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.label(format!("Data Directory: {}", resolve_data_dir().display()));
            });
        });
}
