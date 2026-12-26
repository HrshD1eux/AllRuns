// Copyright (C) 2026 HrshD1eux <hrshd1eux@proton.me>
// SPDX-License-Identifier: GPL-3.0-only

use crate::theme::AppPalette;
use allruns_core::{DiffEntry, DiffReport, EntryDiffState};
use egui::{Color32, RichText, Sense, Ui};
use egui_extras::{Column, TableBuilder};

pub fn render_diff_view(
    ui: &mut Ui,
    report: Option<&DiffReport>,
    selected_diff_idx: &mut Option<usize>,
    show_unchanged: &mut bool,
    palette: &AppPalette,
) {
    let Some(report) = report else {
        ui.vertical_centered(|ui| {
            ui.add_space(40.0);
            ui.heading("No Baseline Loaded");
            ui.label("Click 'Compare Baseline (Ctrl+D)' to compare the current system state against a saved JSON snapshot.");
        });
        return;
    };

    ui.horizontal_wrapped(|ui| {
        ui.strong(format!(
            "Baseline: {}",
            report.baseline_created_at.format("%Y-%m-%d %H:%M:%S UTC")
        ));
        ui.colored_label(
            palette.badge_verified,
            format!("+ Added: {}", report.added_count),
        );
        ui.colored_label(
            palette.badge_unsigned,
            format!("~ Modified: {}", report.changed_count),
        );
        ui.colored_label(
            palette.badge_danger,
            format!("- Removed: {}", report.removed_count),
        );
        ui.colored_label(
            palette.badge_muted,
            format!("= Unchanged: {}", report.unchanged_count),
        );
        ui.checkbox(show_unchanged, "Show Unchanged");
    });

    ui.separator();

    let rows: Vec<(usize, &DiffEntry)> = report
        .entries
        .iter()
        .enumerate()
        .filter(|(_, d)| *show_unchanged || d.state != EntryDiffState::Unchanged)
        .collect();

    TableBuilder::new(ui)
        .resizable(true)
        .sense(Sense::click())
        .column(Column::exact(95.0))
        .column(Column::initial(125.0).clip(true))
        .column(Column::initial(200.0).clip(true))
        .column(Column::initial(210.0).clip(true))
        .column(Column::initial(270.0).clip(true))
        .column(Column::remainder().clip(true))
        .header(24.0, |mut header| {
            header.col(|ui| {
                ui.strong("Change");
            });
            header.col(|ui| {
                ui.strong("Category");
            });
            header.col(|ui| {
                ui.strong("Entry");
            });
            header.col(|ui| {
                ui.strong("Changed Fields");
            });
            header.col(|ui| {
                ui.strong("Image Path");
            });
            header.col(|ui| {
                ui.strong("Launch Location");
            });
        })
        .body(|body| {
            body.rows(22.0, rows.len(), |mut row| {
                let (orig_idx, item) = rows[row.index()];
                let is_sel = *selected_diff_idx == Some(orig_idx);
                let bg = if is_sel {
                    palette.row_selected_bg
                } else {
                    match item.state {
                        EntryDiffState::Added => palette.row_diff_added_bg,
                        EntryDiffState::Changed => palette.row_diff_changed_bg,
                        EntryDiffState::Removed => palette.row_diff_removed_bg,
                        EntryDiffState::Unchanged => Color32::TRANSPARENT,
                    }
                };

                let Some(primary) = item.primary() else {
                    return;
                };

                let (state_txt, state_col) = match item.state {
                    EntryDiffState::Added => ("+ Added", palette.badge_verified),
                    EntryDiffState::Changed => ("~ Modified", palette.badge_unsigned),
                    EntryDiffState::Removed => ("- Removed", palette.badge_danger),
                    EntryDiffState::Unchanged => ("= Same", palette.badge_muted),
                };

                let fields_txt: String = item
                    .changed_fields
                    .iter()
                    .map(|f| f.label())
                    .collect::<Vec<_>>()
                    .join(", ");

                row.col(|ui| {
                    if bg != Color32::TRANSPARENT {
                        ui.painter().rect_filled(ui.max_rect(), 0.0, bg);
                    }
                    if ui
                        .add(
                            egui::Label::new(RichText::new(state_txt).color(state_col).strong())
                                .sense(Sense::click()),
                        )
                        .clicked()
                    {
                        *selected_diff_idx = Some(orig_idx);
                    }
                });
                row.col(|ui| {
                    if bg != Color32::TRANSPARENT {
                        ui.painter().rect_filled(ui.max_rect(), 0.0, bg);
                    }
                    if ui
                        .add(
                            egui::Label::new(primary.category.display_name()).sense(Sense::click()),
                        )
                        .clicked()
                    {
                        *selected_diff_idx = Some(orig_idx);
                    }
                });
                row.col(|ui| {
                    if bg != Color32::TRANSPARENT {
                        ui.painter().rect_filled(ui.max_rect(), 0.0, bg);
                    }
                    if ui
                        .add(egui::Label::new(&primary.entry_name).sense(Sense::click()))
                        .clicked()
                    {
                        *selected_diff_idx = Some(orig_idx);
                    }
                });
                row.col(|ui| {
                    if bg != Color32::TRANSPARENT {
                        ui.painter().rect_filled(ui.max_rect(), 0.0, bg);
                    }
                    if ui
                        .add(egui::Label::new(&fields_txt).sense(Sense::click()))
                        .clicked()
                    {
                        *selected_diff_idx = Some(orig_idx);
                    }
                });
                row.col(|ui| {
                    if bg != Color32::TRANSPARENT {
                        ui.painter().rect_filled(ui.max_rect(), 0.0, bg);
                    }
                    let p = primary
                        .image_path
                        .as_deref()
                        .unwrap_or(&primary.raw_command);
                    if ui.add(egui::Label::new(p).sense(Sense::click())).clicked() {
                        *selected_diff_idx = Some(orig_idx);
                    }
                });
                row.col(|ui| {
                    if bg != Color32::TRANSPARENT {
                        ui.painter().rect_filled(ui.max_rect(), 0.0, bg);
                    }
                    if ui
                        .add(egui::Label::new(&primary.launch_location).sense(Sense::click()))
                        .clicked()
                    {
                        *selected_diff_idx = Some(orig_idx);
                    }
                });
            });
        });

    if let Some(sel) = *selected_diff_idx
        && let Some(item) = report.entries.get(sel)
        && item.state == EntryDiffState::Changed
        && let (Some(base), Some(curr)) = (&item.baseline, &item.current)
    {
        ui.separator();
        ui.strong(format!("Field Comparison for '{}'", curr.entry_name));
        egui::Grid::new("diff_compare_grid")
            .num_columns(3)
            .striped(true)
            .show(ui, |ui| {
                ui.strong("Field");
                ui.strong("Baseline");
                ui.strong("Current");
                ui.end_row();

                ui.label("Command");
                ui.label(&base.raw_command);
                ui.label(&curr.raw_command);
                ui.end_row();

                ui.label("Signer");
                ui.label(format!(
                    "{} ({})",
                    base.signature.status,
                    base.display_publisher()
                ));
                ui.label(format!(
                    "{} ({})",
                    curr.signature.status,
                    curr.display_publisher()
                ));
                ui.end_row();

                ui.label("SHA-256");
                ui.label(base.sha256.as_deref().unwrap_or("-"));
                ui.label(curr.sha256.as_deref().unwrap_or("-"));
                ui.end_row();
            });
    }
}
