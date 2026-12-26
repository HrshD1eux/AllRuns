// Copyright (C) 2026 HrshD1eux <hrshd1eux@proton.me>
// SPDX-License-Identifier: GPL-3.0-only

use crate::i18n::LocaleStrings;
use crate::icons::FileIconCache;
use crate::options::{AppConfig, TableColumn};
use crate::theme::AppPalette;
use allruns_core::{AsepEntry, EntryStatus, SignatureStatus};
use egui::{Color32, RichText, Sense, Ui};
use egui_extras::{Column, TableBuilder};
use std::collections::{BTreeMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortDir {
    Asc,
    Desc,
}

impl SortDir {
    pub fn toggle(self) -> Self {
        match self {
            Self::Asc => Self::Desc,
            Self::Desc => Self::Asc,
        }
    }
}

#[derive(Debug, Clone)]
pub enum TableAction {
    Select(usize),
    ToggleEnabled(usize),
    RequestDelete(usize),
    ToggleGroup(String),
    SortBy(TableColumn),
}

enum DisplayRow {
    Header {
        group_key: String,
        label: String,
        category: String,
        count: usize,
        collapsed: bool,
    },
    Entry(usize),
}

pub fn sort_indices(entries: &[AsepEntry], indices: &mut [usize], col: TableColumn, dir: SortDir) {
    indices.sort_by(|&a, &b| {
        let ea = &entries[a];
        let eb = &entries[b];
        let ord = match col {
            TableColumn::Enabled => ea.enabled.cmp(&eb.enabled),
            TableColumn::EntryName => ea
                .entry_name
                .to_ascii_lowercase()
                .cmp(&eb.entry_name.to_ascii_lowercase()),
            TableColumn::Description => ea
                .display_description()
                .to_ascii_lowercase()
                .cmp(&eb.display_description().to_ascii_lowercase()),
            TableColumn::Publisher => ea
                .display_publisher()
                .to_ascii_lowercase()
                .cmp(&eb.display_publisher().to_ascii_lowercase()),
            TableColumn::Signature => ea
                .signature
                .status
                .display_name()
                .cmp(eb.signature.status.display_name()),
            TableColumn::SignedAt => ea.signature.timestamp.cmp(&eb.signature.timestamp),
            TableColumn::ImagePath => ea
                .image_path
                .as_deref()
                .unwrap_or("")
                .to_ascii_lowercase()
                .cmp(&eb.image_path.as_deref().unwrap_or("").to_ascii_lowercase()),
            TableColumn::Arguments => ea.arguments.cmp(&eb.arguments),
            TableColumn::Category => ea.category.cmp(&eb.category),
            TableColumn::Arch => ea.arch.to_string().cmp(&eb.arch.to_string()),
            TableColumn::Running => eb.running_pids.len().cmp(&ea.running_pids.len()),
            TableColumn::LaunchLocation => ea.launch_location.cmp(&eb.launch_location),
            TableColumn::Sha256 => ea.sha256.cmp(&eb.sha256),
            TableColumn::Modified => ea.file_modified.cmp(&eb.file_modified),
            TableColumn::VirusTotal => ea.vt.malicious.cmp(&eb.vt.malicious),
        };
        match dir {
            SortDir::Asc => ord,
            SortDir::Desc => ord.reverse(),
        }
    });
}

#[allow(clippy::too_many_arguments)]
pub fn render_entries_table(
    ui: &mut Ui,
    entries: &[AsepEntry],
    visible_indices: &[usize],
    selected_entry_idx: Option<usize>,
    config: &AppConfig,
    icon_cache: &FileIconCache,
    collapsed_groups: &HashSet<String>,
    sort_col: TableColumn,
    sort_dir: SortDir,
    palette: &AppPalette,
    locale: &LocaleStrings,
) -> Option<TableAction> {
    let mut action: Option<TableAction> = None;
    let cols: Vec<TableColumn> = TableColumn::all()
        .iter()
        .copied()
        .filter(|c| config.is_col_visible(*c))
        .collect();

    let display_rows: Vec<DisplayRow> = if config.group_by_location {
        let mut grouped: BTreeMap<(String, String), Vec<usize>> = BTreeMap::new();
        for &idx in visible_indices {
            let e = &entries[idx];
            grouped
                .entry((
                    e.category.display_name().to_string(),
                    e.launch_location.clone(),
                ))
                .or_default()
                .push(idx);
        }
        let mut rows = Vec::with_capacity(visible_indices.len() + grouped.len());
        for ((cat, loc), idxs) in grouped {
            let key = format!("{cat}||{loc}");
            let collapsed = collapsed_groups.contains(&key);
            rows.push(DisplayRow::Header {
                group_key: key,
                label: loc,
                category: cat,
                count: idxs.len(),
                collapsed,
            });
            if !collapsed {
                for idx in idxs {
                    rows.push(DisplayRow::Entry(idx));
                }
            }
        }
        rows
    } else {
        visible_indices
            .iter()
            .copied()
            .map(DisplayRow::Entry)
            .collect()
    };

    let mut builder = TableBuilder::new(ui)
        .striped(false)
        .resizable(true)
        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
        .sense(Sense::click());

    for &col in &cols {
        builder = match col {
            TableColumn::Enabled => builder.column(Column::exact(36.0)),
            TableColumn::Arch => builder.column(Column::initial(64.0).clip(true)),
            TableColumn::Running => builder.column(Column::initial(72.0).clip(true)),
            TableColumn::VirusTotal => builder.column(Column::exact(68.0)),
            TableColumn::EntryName => builder.column(Column::initial(205.0).clip(true)),
            TableColumn::Description => builder.column(Column::initial(195.0).clip(true)),
            TableColumn::Publisher => builder.column(Column::initial(165.0).clip(true)),
            TableColumn::Signature => builder.column(Column::initial(130.0).clip(true)),
            TableColumn::SignedAt => builder.column(Column::initial(135.0).clip(true)),
            TableColumn::ImagePath => builder.column(Column::initial(280.0).clip(true)),
            TableColumn::Arguments => builder.column(Column::initial(155.0).clip(true)),
            TableColumn::Category => builder.column(Column::initial(118.0).clip(true)),
            TableColumn::LaunchLocation => builder.column(Column::remainder().clip(true)),
            TableColumn::Sha256 => builder.column(Column::initial(140.0).clip(true)),
            TableColumn::Modified => builder.column(Column::initial(140.0).clip(true)),
        };
    }

    builder
        .header(24.0, |mut header| {
            for &col in &cols {
                header.col(|ui| {
                    let base = col_label(col, locale);
                    let arrow = if sort_col == col {
                        match sort_dir {
                            SortDir::Asc => " ▲",
                            SortDir::Desc => " ▼",
                        }
                    } else {
                        ""
                    };
                    if ui
                        .button(RichText::new(format!("{base}{arrow}")).strong())
                        .clicked()
                    {
                        action = Some(TableAction::SortBy(col));
                    }
                });
            }
        })
        .body(|body| {
            body.rows(22.0, display_rows.len(), |mut row| {
                let row_pos = row.index();
                match &display_rows[row_pos] {
                    DisplayRow::Header {
                        group_key,
                        label,
                        category,
                        count,
                        collapsed,
                    } => {
                        let header_bg = palette.header_group_bg();
                        let arrow = if *collapsed { "▸" } else { "▾" };
                        for &col in &cols {
                            row.col(|ui| {
                                ui.painter().rect_filled(ui.max_rect(), 0.0, header_bg);
                                match col {
                                    TableColumn::Enabled => {
                                        if ui
                                            .add(
                                                egui::Label::new(RichText::new(arrow).strong())
                                                    .sense(Sense::click()),
                                            )
                                            .clicked()
                                        {
                                            action =
                                                Some(TableAction::ToggleGroup(group_key.clone()));
                                        }
                                    }
                                    TableColumn::EntryName => {
                                        let title = format!("{label}  ({count})");
                                        let resp = ui.add(
                                            egui::Label::new(
                                                RichText::new(title).strong().color(palette.accent),
                                            )
                                            .sense(Sense::click()),
                                        );
                                        if resp.clicked() {
                                            action =
                                                Some(TableAction::ToggleGroup(group_key.clone()));
                                        }
                                        resp.on_hover_text(label);
                                    }
                                    TableColumn::Category => {
                                        ui.label(
                                            RichText::new(category)
                                                .small()
                                                .color(palette.badge_muted),
                                        );
                                    }
                                    TableColumn::LaunchLocation => {
                                        ui.label(
                                            RichText::new(label).small().color(palette.badge_muted),
                                        );
                                    }
                                    _ => {}
                                }
                            });
                        }
                    }
                    DisplayRow::Entry(entry_idx_ref) => {
                        let entry_idx = *entry_idx_ref;
                        let entry = &entries[entry_idx];
                        let is_selected = selected_entry_idx == Some(entry_idx);

                        let bg = row_tint(entry, is_selected, palette);

                        for &col in &cols {
                            row.col(|ui| {
                                if bg != Color32::TRANSPARENT {
                                    ui.painter().rect_filled(ui.max_rect(), 0.0, bg);
                                }

                                match col {
                                    TableColumn::Enabled => {
                                        let mut checked = entry.enabled;
                                        if ui.checkbox(&mut checked, "").changed() {
                                            action = Some(TableAction::ToggleEnabled(entry_idx));
                                        }
                                    }
                                    TableColumn::EntryName => {
                                        if let Some(img) = &entry.image_path
                                            && let Some(tex) = icon_cache.get(img)
                                        {
                                            ui.add(
                                                egui::Image::new(tex)
                                                    .fit_to_exact_size(egui::vec2(16.0, 16.0)),
                                            );
                                        }
                                        let mut text = RichText::new(&entry.entry_name);
                                        if !entry.enabled {
                                            text = text.color(palette.badge_muted);
                                        }
                                        let resp = ui.selectable_label(is_selected, text);
                                        if resp.clicked() {
                                            action = Some(TableAction::Select(entry_idx));
                                        }
                                        resp.context_menu(|ui| {
                                            let toggle_txt =
                                                if entry.enabled { "Disable" } else { "Enable" };
                                            if ui.button(toggle_txt).clicked() {
                                                action =
                                                    Some(TableAction::ToggleEnabled(entry_idx));
                                                ui.close_menu();
                                            }
                                            if ui.button("Delete (Undoable)").clicked() {
                                                action =
                                                    Some(TableAction::RequestDelete(entry_idx));
                                                ui.close_menu();
                                            }
                                        });
                                    }
                                    TableColumn::Description => {
                                        let desc = entry.display_description();
                                        if ui
                                            .add(egui::Label::new(desc).sense(Sense::click()))
                                            .clicked()
                                        {
                                            action = Some(TableAction::Select(entry_idx));
                                        }
                                    }
                                    TableColumn::Publisher => {
                                        let pub_str = entry.display_publisher();
                                        if ui
                                            .add(egui::Label::new(pub_str).sense(Sense::click()))
                                            .clicked()
                                        {
                                            action = Some(TableAction::Select(entry_idx));
                                        }
                                    }
                                    TableColumn::Signature => {
                                        let (label, color) = sig_badge(entry, palette);
                                        if ui
                                            .add(
                                                egui::Label::new(RichText::new(label).color(color))
                                                    .sense(Sense::click()),
                                            )
                                            .clicked()
                                        {
                                            action = Some(TableAction::Select(entry_idx));
                                        }
                                    }
                                    TableColumn::SignedAt => {
                                        let ts =
                                            entry.signature.timestamp.as_deref().unwrap_or("-");
                                        if ui
                                            .add(egui::Label::new(ts).sense(Sense::click()))
                                            .clicked()
                                        {
                                            action = Some(TableAction::Select(entry_idx));
                                        }
                                    }
                                    TableColumn::ImagePath => {
                                        let path_str = entry
                                            .image_path
                                            .as_deref()
                                            .unwrap_or(&entry.raw_command);
                                        let resp = ui
                                            .add(egui::Label::new(path_str).sense(Sense::click()));
                                        if resp.clicked() {
                                            action = Some(TableAction::Select(entry_idx));
                                        }
                                    }
                                    TableColumn::Arguments => {
                                        let args = entry.arguments.as_deref().unwrap_or("");
                                        if ui
                                            .add(egui::Label::new(args).sense(Sense::click()))
                                            .clicked()
                                        {
                                            action = Some(TableAction::Select(entry_idx));
                                        }
                                    }
                                    TableColumn::Category => {
                                        if ui
                                            .add(
                                                egui::Label::new(entry.category.display_name())
                                                    .sense(Sense::click()),
                                            )
                                            .clicked()
                                        {
                                            action = Some(TableAction::Select(entry_idx));
                                        }
                                    }
                                    TableColumn::Arch => {
                                        let arch_txt = match entry.pe_metadata.pe_arch {
                                            Some(pe) => {
                                                let pe_s = pe.to_string();
                                                let reg_s = entry.arch.to_string();
                                                if reg_s == "-" || reg_s == pe_s {
                                                    pe_s
                                                } else {
                                                    format!("{reg_s}/{pe_s}")
                                                }
                                            }
                                            None => entry.arch.to_string(),
                                        };
                                        if ui
                                            .add(egui::Label::new(arch_txt).sense(Sense::click()))
                                            .clicked()
                                        {
                                            action = Some(TableAction::Select(entry_idx));
                                        }
                                    }
                                    TableColumn::Running => {
                                        let (txt, col) = if entry.running_pids.is_empty() {
                                            ("-", palette.badge_muted)
                                        } else {
                                            ("LIVE", palette.badge_verified)
                                        };
                                        let label_txt = if entry.running_pids.is_empty() {
                                            txt.to_string()
                                        } else if entry.running_pids.len() == 1 {
                                            format!("PID {}", entry.running_pids[0])
                                        } else {
                                            format!("{} PIDs", entry.running_pids.len())
                                        };
                                        if ui
                                            .add(
                                                egui::Label::new(
                                                    RichText::new(label_txt).color(col),
                                                )
                                                .sense(Sense::click()),
                                            )
                                            .clicked()
                                        {
                                            action = Some(TableAction::Select(entry_idx));
                                        }
                                    }
                                    TableColumn::LaunchLocation => {
                                        if ui
                                            .add(
                                                egui::Label::new(&entry.launch_location)
                                                    .sense(Sense::click()),
                                            )
                                            .clicked()
                                        {
                                            action = Some(TableAction::Select(entry_idx));
                                        }
                                    }
                                    TableColumn::Sha256 => {
                                        let s = entry
                                            .sha256
                                            .as_deref()
                                            .map(|h| &h[..h.len().min(12)])
                                            .unwrap_or("");
                                        if ui
                                            .add(egui::Label::new(s).sense(Sense::click()))
                                            .clicked()
                                        {
                                            action = Some(TableAction::Select(entry_idx));
                                        }
                                    }
                                    TableColumn::Modified => {
                                        let m = entry
                                            .file_modified
                                            .map(|dt| dt.format("%Y-%m-%d %H:%M").to_string())
                                            .unwrap_or_default();
                                        if ui
                                            .add(egui::Label::new(m).sense(Sense::click()))
                                            .clicked()
                                        {
                                            action = Some(TableAction::Select(entry_idx));
                                        }
                                    }
                                    TableColumn::VirusTotal => {
                                        let (txt, col) = if !entry.vt.queried {
                                            ("-", palette.badge_muted)
                                        } else if entry.vt.malicious > 0 {
                                            ("DETECTED", palette.badge_danger)
                                        } else {
                                            ("0", palette.badge_verified)
                                        };
                                        let label_txt =
                                            if entry.vt.queried && entry.vt.malicious > 0 {
                                                format!(
                                                    "{}/{}",
                                                    entry.vt.malicious,
                                                    entry.vt.total_engines()
                                                )
                                            } else if entry.vt.queried {
                                                format!("0/{}", entry.vt.total_engines())
                                            } else {
                                                txt.to_string()
                                            };
                                        if ui
                                            .add(
                                                egui::Label::new(
                                                    RichText::new(label_txt).color(col),
                                                )
                                                .sense(Sense::click()),
                                            )
                                            .clicked()
                                        {
                                            action = Some(TableAction::Select(entry_idx));
                                        }
                                    }
                                }
                            });
                        }
                    }
                }
            });
        });

    action
}

fn col_label(col: TableColumn, locale: &LocaleStrings) -> &str {
    match col {
        TableColumn::Enabled => &locale.columns.enabled,
        TableColumn::EntryName => &locale.columns.entry_name,
        TableColumn::Description => &locale.columns.description,
        TableColumn::Publisher => &locale.columns.publisher,
        TableColumn::Signature => &locale.columns.signature,
        TableColumn::SignedAt => "Signed At",
        TableColumn::ImagePath => &locale.columns.image_path,
        TableColumn::Arguments => &locale.columns.arguments,
        TableColumn::Category => &locale.columns.category,
        TableColumn::Arch => &locale.columns.arch,
        TableColumn::Running => "Running",
        TableColumn::LaunchLocation => &locale.columns.launch_location,
        TableColumn::Sha256 => &locale.columns.sha256,
        TableColumn::Modified => &locale.columns.modified,
        TableColumn::VirusTotal => &locale.columns.vt,
    }
}

fn row_tint(entry: &AsepEntry, selected: bool, palette: &AppPalette) -> Color32 {
    if selected {
        return palette.row_selected_bg;
    }
    if entry.status == EntryStatus::MissingFile {
        return palette.row_missing_bg;
    }
    if !entry.enabled {
        return palette.row_disabled_bg;
    }
    if matches!(
        entry.signature.status,
        SignatureStatus::Unsigned | SignatureStatus::InvalidSignature | SignatureStatus::Revoked
    ) {
        return palette.row_unsigned_bg;
    }
    Color32::TRANSPARENT
}

fn sig_badge(entry: &AsepEntry, palette: &AppPalette) -> (&'static str, Color32) {
    match entry.signature.status {
        SignatureStatus::Verified => ("Verified", palette.badge_verified),
        SignatureStatus::CatalogVerified => ("Catalog Verified", palette.badge_catalog),
        SignatureStatus::Unsigned => ("Not Signed", palette.badge_unsigned),
        SignatureStatus::InvalidSignature => ("Invalid Sig", palette.badge_danger),
        SignatureStatus::Revoked => ("Revoked", palette.badge_danger),
        SignatureStatus::Unknown => {
            if entry.status == EntryStatus::MissingFile {
                ("Missing File", palette.badge_danger)
            } else {
                ("Pending", palette.badge_muted)
            }
        }
    }
}
