// Copyright (C) 2026 HrshD1eux <hrshd1eux@proton.me>
// SPDX-License-Identifier: GPL-3.0-only

use crate::i18n::LocaleStrings;
use crate::shell::{can_jump_to_entry, find_everything_exe, find_procexp_exe};
use crate::theme::AppPalette;
use allruns_core::{AsepEntry, EntrySource, GuardSeverity, UndoRecord, assess_boot_guard};
use egui::{RichText, Ui};

#[derive(Debug, Clone)]
pub enum InspectorAction {
    ToggleEnabled(usize),
    DeleteEntry(usize),
    JumpToEntry(usize),
    ViewDefinition(usize),
    RecheckOnlineRevocation(usize),
    OpenLocation(String),
    OpenProperties(String),
    OpenInEverything(String),
    OpenInProcexp(Option<u32>),
    ExportReg(usize),
    CopyText(String),
    CheckVirusTotal(usize),
    OpenUrl(String),
}

pub fn render_details_panel(
    ui: &mut Ui,
    entry_idx: Option<usize>,
    entry: Option<&AsepEntry>,
    vt_enabled: bool,
    palette: &AppPalette,
    locale: &LocaleStrings,
) -> Option<InspectorAction> {
    let mut action = None;

    let (Some(idx), Some(e)) = (entry_idx, entry) else {
        ui.strong(&locale.details.title);
        ui.label(RichText::new(&locale.details.no_selection).color(palette.badge_muted));
        return None;
    };

    let guard = assess_boot_guard(e);
    let has_everything = find_everything_exe().is_some();
    let has_procexp = find_procexp_exe().is_some();

    ui.horizontal_wrapped(|ui| {
        ui.heading(&e.entry_name);
        let pe_arch_label = e
            .pe_metadata
            .pe_arch
            .map(|p| format!(", PE: {p}"))
            .unwrap_or_default();
        ui.label(format!(
            "• {} ({}{})",
            e.category.display_name(),
            e.arch,
            pe_arch_label
        ));

        if !e.running_pids.is_empty() {
            let pid_list: Vec<String> = e.running_pids.iter().map(ToString::to_string).collect();
            ui.colored_label(
                palette.badge_verified,
                format!("[Running PID: {}]", pid_list.join(", ")),
            );
        }

        if guard.is_guarded {
            ui.colored_label(palette.badge_danger, "[CRITICAL BOOT GUARD]");
        } else if guard.severity == GuardSeverity::Warning {
            ui.colored_label(palette.badge_unsigned, "[OS Component]");
        }

        for flag in &e.risk_flags {
            ui.colored_label(palette.badge_unsigned, format!("[{}]", flag.label()));
        }
    });

    ui.horizontal_wrapped(|ui| {
        let toggle_lbl = if e.enabled {
            &locale.details.toggle_disable
        } else {
            &locale.details.toggle_enable
        };
        if ui.button(toggle_lbl).clicked() {
            action = Some(InspectorAction::ToggleEnabled(idx));
        }
        if ui.button(&locale.details.delete_entry).clicked() {
            action = Some(InspectorAction::DeleteEntry(idx));
        }
        if can_jump_to_entry(e) {
            let jump_lbl = match e.source {
                EntrySource::ScheduledTask { .. } => "Open Task Scheduler",
                EntrySource::StartupFolder { .. } => "Jump to Startup Item",
                _ => &locale.details.jump_regedit,
            };
            if ui.button(jump_lbl).clicked() {
                action = Some(InspectorAction::JumpToEntry(idx));
            }
        }
        if matches!(
            e.source,
            EntrySource::ScheduledTask { .. }
                | EntrySource::WmiSubscription { .. }
                | EntrySource::BitsJob { .. }
        ) && ui.button("View Definition").clicked()
        {
            action = Some(InspectorAction::ViewDefinition(idx));
        }
        if let Some(img) = &e.image_path {
            if ui.button(&locale.details.open_location).clicked() {
                action = Some(InspectorAction::OpenLocation(img.clone()));
            }
            if ui.button("File Properties").clicked() {
                action = Some(InspectorAction::OpenProperties(img.clone()));
            }
            if ui.button("Recheck CRL/OCSP").clicked() {
                action = Some(InspectorAction::RecheckOnlineRevocation(idx));
            }
            if has_everything && ui.button(&locale.details.open_everything).clicked() {
                action = Some(InspectorAction::OpenInEverything(img.clone()));
            }
            if has_procexp && ui.button("Open in Process Explorer").clicked() {
                action = Some(InspectorAction::OpenInProcexp(
                    e.running_pids.first().copied(),
                ));
            }
        }
        if ui.button(&locale.details.export_reg).clicked() {
            action = Some(InspectorAction::ExportReg(idx));
        }
        if let Some(sha) = &e.sha256
            && ui.button(&locale.details.copy_sha256).clicked()
        {
            action = Some(InspectorAction::CopyText(sha.clone()));
        }
        if ui.button(&locale.details.copy_row).clicked() {
            let summary = format!(
                "{} | {} | {} | {} | {}",
                e.entry_name,
                e.category.display_name(),
                e.signature.status.display_name(),
                e.image_path.as_deref().unwrap_or(&e.raw_command),
                e.launch_location
            );
            action = Some(InspectorAction::CopyText(summary));
        }
        if vt_enabled && e.sha256.is_some() && ui.button(&locale.details.vt_check).clicked() {
            action = Some(InspectorAction::CheckVirusTotal(idx));
        }
    });

    ui.separator();

    egui::ScrollArea::vertical()
        .max_height(155.0)
        .show(ui, |ui| {
            egui::Grid::new("inspector_grid")
                .num_columns(2)
                .spacing([14.0, 3.0])
                .striped(true)
                .show(ui, |ui| {
                    kv(ui, "Launch Location", &e.launch_location);
                    kv(ui, "Raw Command", &e.raw_command);
                    if let Some(img) = &e.image_path {
                        kv(ui, "Image Path", img);
                    }
                    if let Some(args) = &e.arguments {
                        kv(ui, "Arguments", args);
                    }
                    if let Some(clsid) = &e.clsid {
                        kv(ui, "COM CLSID", clsid);
                    }
                    kv(
                        ui,
                        "Signature",
                        &format!(
                            "{} ({:?}) — Subject: {} | Issuer: {} | Signed: {}",
                            e.signature.status.display_name(),
                            e.signature.trust_source,
                            e.signature.subject_cn.as_deref().unwrap_or("-"),
                            e.signature.issuer_cn.as_deref().unwrap_or("-"),
                            e.signature.timestamp.as_deref().unwrap_or("-")
                        ),
                    );
                    if e.pe_metadata.file_description.is_some()
                        || e.pe_metadata.file_version.is_some()
                        || e.pe_metadata.company_name.is_some()
                    {
                        kv(
                            ui,
                            "PE Metadata",
                            &format!(
                                "Company: {} | Desc: {} | Version: {}",
                                e.pe_metadata.company_name.as_deref().unwrap_or("-"),
                                e.pe_metadata.file_description.as_deref().unwrap_or("-"),
                                e.pe_metadata.file_version.as_deref().unwrap_or("-"),
                            ),
                        );
                    }
                    if let Some(sha) = &e.sha256 {
                        let size_str = e
                            .file_size
                            .map(|b| format!("{b} bytes"))
                            .unwrap_or_else(|| "-".to_string());
                        kv(ui, "SHA-256 / Size", &format!("{sha} ({size_str})"));
                    }
                    if e.md5.is_some() || e.sha1.is_some() || e.imphash.is_some() {
                        kv(
                            ui,
                            "DFIR Hashes",
                            &format!(
                                "MD5: {} | SHA-1: {} | ImpHash: {}",
                                e.md5.as_deref().unwrap_or("-"),
                                e.sha1.as_deref().unwrap_or("-"),
                                e.imphash.as_deref().unwrap_or("-")
                            ),
                        );
                    }
                    if e.vt.queried {
                        ui.strong("VirusTotal");
                        ui.horizontal(|ui| {
                            ui.label(format!(
                                "Malicious: {} | Suspicious: {} | Harmless: {} | Undetected: {}",
                                e.vt.malicious, e.vt.suspicious, e.vt.harmless, e.vt.undetected
                            ));
                            if let Some(link) = &e.vt.permalink
                                && ui.link("View Report").clicked()
                            {
                                action = Some(InspectorAction::OpenUrl(link.clone()));
                            }
                        });
                        ui.end_row();
                    }
                });
        });

    action
}

fn kv(ui: &mut Ui, key: &str, val: &str) {
    ui.strong(key);
    ui.label(val);
    ui.end_row();
}

pub fn render_undo_window(
    ctx: &egui::Context,
    open: &mut bool,
    records: &[UndoRecord],
) -> Option<UndoRecord> {
    if !*open {
        return None;
    }
    let mut to_revert: Option<UndoRecord> = None;

    egui::Window::new("Undo History & Quarantine Ledger")
        .open(open)
        .resizable(true)
        .default_width(680.0)
        .default_height(360.0)
        .show(ctx, |ui| {
            if records.is_empty() {
                ui.label(
                    "No pending undo records. Every disable/enable/delete action is logged here.",
                );
                return;
            }
            egui::ScrollArea::vertical().show(ui, |ui| {
                for rec in records.iter().rev() {
                    ui.group(|ui| {
                        ui.horizontal(|ui| {
                            ui.strong(format!("{:?}", rec.action));
                            ui.label(&rec.entry_name);
                            ui.label(format!("({})", rec.category.display_name()));
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if ui.button("Revert").clicked() {
                                        to_revert = Some(rec.clone());
                                    }
                                    ui.label(rec.timestamp.format("%Y-%m-%d %H:%M:%S").to_string());
                                },
                            );
                        });
                        ui.small(&rec.launch_location);
                    });
                }
            });
        });

    to_revert
}
