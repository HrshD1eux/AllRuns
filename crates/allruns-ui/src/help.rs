// Copyright (C) 2026 HrshD1eux <hrshd1eux@proton.me>
// SPDX-License-Identifier: GPL-3.0-only

pub fn render_help_window(
    ctx: &egui::Context,
    open: &mut bool,
    logo_tex: Option<&egui::TextureHandle>,
) {
    if !*open {
        return;
    }
    egui::Window::new("AllRuns Help & Shortcuts (F1)")
        .open(open)
        .resizable(true)
        .default_width(540.0)
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                if let Some(tex) = logo_tex {
                    egui::Frame::new()
                        .fill(egui::Color32::from_rgb(245, 247, 250))
                        .corner_radius(8.0)
                        .inner_margin(4.0)
                        .show(ui, |ui| {
                            ui.add(
                                egui::Image::new(tex).fit_to_exact_size(egui::vec2(42.0, 42.0)),
                            );
                        });
                }
                ui.vertical(|ui| {
                    ui.heading("AllRuns — Modern Rust Replacement for Sysinternals Autoruns");
                    ui.label("GNU GPL-3.0-only • Copyright (C) 2026 HrshD1eux");
                });
            });
            ui.separator();

            ui.heading("Search & Filter Syntax");
            ui.monospace("sig:unsigned          Show only unsigned entries");
            ui.monospace("sig:invalid           Invalid or revoked signatures");
            ui.monospace("sig:microsoft         Microsoft-signed entries");
            ui.monospace("cat:wmi | cat:tasks   Filter by ASEP category");
            ui.monospace("state:disabled        Disabled entries only");
            ui.monospace("status:missing        Missing target files");
            ui.monospace("status:added          Diff mode: newly added entries");
            ui.monospace("vt:>0                 VirusTotal detections > 0");
            ui.monospace("-microsoft            Exclude Microsoft entries");
            ui.monospace("/powershell.*-enc/    Case-insensitive regex");

            ui.separator();
            ui.heading("Keyboard Shortcuts");
            egui::Grid::new("shortcuts_grid").num_columns(2).spacing([24.0, 4.0]).show(ui, |ui| {
                ui.strong("F5"); ui.label("Rescan all persistence vectors"); ui.end_row();
                ui.strong("Ctrl + F"); ui.label("Focus search/filter box"); ui.end_row();
                ui.strong("Ctrl + D"); ui.label("Compare against saved baseline JSON"); ui.end_row();
                ui.strong("Up / Down"); ui.label("Navigate rows"); ui.end_row();
                ui.strong("Space"); ui.label("Toggle enable / disable selected entry"); ui.end_row();
                ui.strong("Delete"); ui.label("Delete selected entry (records Undo entry)"); ui.end_row();
                ui.strong("Ctrl + C"); ui.label("Copy selected entry summary"); ui.end_row();
                ui.strong("F1"); ui.label("Open this help window"); ui.end_row();
            });

            ui.separator();
            ui.heading("Safety Guarantees");
            ui.label("• Offline-first: Authenticode & Windows Catalog verification never blocks on CRL network timeouts.");
            ui.label("• Critical Boot Guard: Winlogon Userinit/Shell, BootExecute, Boot Drivers, and Core LSA/Services are guarded.");
            ui.label("• Reversible Mutations: Every Disable/Enable/Delete writes an atomic record to undo_log.json.");
        });
}
