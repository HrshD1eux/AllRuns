// Copyright (C) 2026 HrshD1eux <hrshd1eux@proton.me>
// SPDX-License-Identifier: GPL-3.0-only

use egui::{Color32, Visuals};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ThemeMode {
    #[default]
    Dark,
    Light,
}

#[derive(Debug, Clone, Copy)]
pub struct AppPalette {
    pub row_unsigned_bg: Color32,
    pub row_missing_bg: Color32,
    pub row_disabled_bg: Color32,
    pub row_diff_added_bg: Color32,
    pub row_diff_changed_bg: Color32,
    pub row_diff_removed_bg: Color32,
    pub row_selected_bg: Color32,
    pub badge_verified: Color32,
    pub badge_catalog: Color32,
    pub badge_unsigned: Color32,
    pub badge_danger: Color32,
    pub badge_muted: Color32,
    pub accent: Color32,
}

impl AppPalette {
    pub fn header_group_bg(self) -> Color32 {
        Color32::from_rgba_unmultiplied(128, 140, 160, 38)
    }

    pub fn for_mode(mode: ThemeMode) -> Self {
        match mode {
            ThemeMode::Dark => Self {
                row_unsigned_bg: Color32::from_rgba_unmultiplied(210, 125, 45, 32),
                row_missing_bg: Color32::from_rgba_unmultiplied(205, 58, 58, 36),
                row_disabled_bg: Color32::from_rgba_unmultiplied(120, 126, 138, 22),
                row_diff_added_bg: Color32::from_rgba_unmultiplied(46, 160, 67, 36),
                row_diff_changed_bg: Color32::from_rgba_unmultiplied(210, 153, 34, 36),
                row_diff_removed_bg: Color32::from_rgba_unmultiplied(248, 81, 73, 36),
                row_selected_bg: Color32::from_rgba_unmultiplied(56, 139, 253, 56),
                badge_verified: Color32::from_rgb(86, 211, 100),
                badge_catalog: Color32::from_rgb(108, 190, 245),
                badge_unsigned: Color32::from_rgb(240, 168, 70),
                badge_danger: Color32::from_rgb(248, 81, 73),
                badge_muted: Color32::from_rgb(139, 148, 158),
                accent: Color32::from_rgb(88, 166, 255),
            },
            ThemeMode::Light => Self {
                row_unsigned_bg: Color32::from_rgba_unmultiplied(245, 158, 11, 34),
                row_missing_bg: Color32::from_rgba_unmultiplied(239, 68, 68, 32),
                row_disabled_bg: Color32::from_rgba_unmultiplied(148, 163, 184, 30),
                row_diff_added_bg: Color32::from_rgba_unmultiplied(34, 197, 94, 36),
                row_diff_changed_bg: Color32::from_rgba_unmultiplied(234, 179, 8, 38),
                row_diff_removed_bg: Color32::from_rgba_unmultiplied(239, 68, 68, 34),
                row_selected_bg: Color32::from_rgba_unmultiplied(37, 99, 235, 42),
                badge_verified: Color32::from_rgb(21, 128, 61),
                badge_catalog: Color32::from_rgb(3, 105, 161),
                badge_unsigned: Color32::from_rgb(180, 83, 9),
                badge_danger: Color32::from_rgb(185, 28, 28),
                badge_muted: Color32::from_rgb(100, 116, 139),
                accent: Color32::from_rgb(37, 99, 235),
            },
        }
    }

    pub fn apply_egui_theme(ctx: &egui::Context, mode: ThemeMode) {
        let mut visuals = match mode {
            ThemeMode::Dark => {
                let mut v = Visuals::dark();
                v.panel_fill = Color32::from_rgb(20, 23, 28);
                v.window_fill = Color32::from_rgb(24, 28, 34);
                v.faint_bg_color = Color32::from_rgb(28, 33, 40);
                v.extreme_bg_color = Color32::from_rgb(14, 17, 21);
                v
            }
            ThemeMode::Light => {
                let mut v = Visuals::light();
                v.panel_fill = Color32::from_rgb(246, 248, 250);
                v.window_fill = Color32::from_rgb(255, 255, 255);
                v.faint_bg_color = Color32::from_rgb(239, 242, 246);
                v
            }
        };
        visuals.selection.bg_fill = Self::for_mode(mode).accent.gamma_multiply(0.35);
        ctx.set_visuals(visuals);
    }
}
