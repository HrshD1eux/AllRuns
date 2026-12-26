// Copyright (C) 2026 HrshD1eux <hrshd1eux@proton.me>
// SPDX-License-Identifier: GPL-3.0-only

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod details;
mod diff_view;
mod help;
mod i18n;
mod icons;
mod options;
mod shell;
mod table;
mod theme;

use allruns_collect::{
    CollectOptions, ScanTarget, UserProfileInfo, collect_all_for_target, delete_entry,
    enumerate_offline_user_hives, enumerate_user_profiles, export_entry_reg, is_elevated,
    relaunch_elevated, revert_undo_record, set_entry_enabled,
};
use allruns_core::{
    AsepCategory, AsepEntry, CompiledQuery, DiffReport, EntryDiffState, FilterOptions,
    SignatureStatus, Snapshot, UndoLedger, UndoRecord, assess_boot_guard, diff_snapshots,
    matches_filters,
};
use allruns_verify::{
    OfflineCatalogIndex, VerifiedBinaryData, VerifyOptions, VirusTotalClient, apply_verified_data,
    collect_running_image_pids, evaluate_risk_flags, verify_file_signature_with_options,
    verify_single_path_with_catalog,
};
use crossbeam_channel::{Receiver, unbounded};
use details::{InspectorAction, render_details_panel, render_undo_window};
use diff_view::render_diff_view;
use eframe::egui;
use help::render_help_window;
use i18n::LocaleStrings;
use icons::{ExtractedIcon, FileIconCache, build_app_logo_texture, extract_file_icon_rgba};
use options::{AppConfig, TableColumn, VtApiTier, render_options_window};
use shell::{
    jump_to_entry, load_entry_definition, open_file_location, open_file_properties,
    open_in_everything, open_in_procexp, open_url, pick_folder_dialog, set_app_user_model_id,
};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use table::{SortDir, TableAction, render_entries_table, sort_indices};
use theme::AppPalette;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveTab {
    Everything,
    Category(AsepCategory),
    Diffs,
}

enum WorkerMsg {
    Collected {
        scan_id: u64,
        entries: Vec<AsepEntry>,
        elapsed_ms: u128,
    },
    ScanError {
        scan_id: u64,
        error: String,
    },
    VerifiedBatch {
        scan_id: u64,
        results: Vec<(String, VerifiedBinaryData)>,
    },
    RunningPids {
        scan_id: u64,
        pids: HashMap<String, Vec<u32>>,
    },
    IconsBatch {
        scan_id: u64,
        icons: Vec<(String, Option<ExtractedIcon>)>,
    },
    ScanFinished {
        scan_id: u64,
        total_ms: u128,
    },
    VtResult {
        entry_idx: usize,
        sha256: String,
        result: Result<allruns_core::VirusTotalInfo, String>,
    },
    VtBulkProgress {
        done: usize,
        total: usize,
        sha256: String,
        result: Result<allruns_core::VirusTotalInfo, String>,
    },
    VtBulkDone {
        completed: usize,
        cancelled: bool,
    },
    RevocationResult {
        entry_idx: usize,
        image_path: String,
        sig: allruns_core::SignatureInfo,
    },
}

#[derive(Debug, Clone)]
enum PendingDangerousAction {
    Toggle { entry_idx: usize, enable: bool },
    Delete { entry_idx: usize },
}

struct AllRunsApp {
    config: AppConfig,
    locale: LocaleStrings,
    rtl: bool,
    palette: AppPalette,
    is_admin: bool,

    entries: Vec<AsepEntry>,
    filtered_indices: Vec<usize>,
    selected_idx: Option<usize>,
    active_tab: ActiveTab,
    search_query: String,
    focus_search_next_frame: bool,
    sort_col: TableColumn,
    sort_dir: SortDir,

    scan_id: u64,
    scan_target: ScanTarget,
    user_profiles: Vec<UserProfileInfo>,
    offline_user_hives: Vec<(String, PathBuf)>,
    icon_cache: FileIconCache,
    app_logo: Option<egui::TextureHandle>,
    collapsed_groups: HashSet<String>,
    definition_modal: Option<(String, String)>,
    scanning: bool,
    verifying: bool,
    verified_paths_done: usize,
    verified_paths_total: usize,
    last_scan_ms: Option<u128>,
    worker_rx: Option<Receiver<WorkerMsg>>,
    vt_rx: Option<Receiver<WorkerMsg>>,
    vt_bulk_running: bool,
    vt_bulk_done: usize,
    vt_bulk_total: usize,
    vt_bulk_interval_ms: u64,
    vt_bulk_cancel: Option<Arc<AtomicBool>>,

    diff_report: Option<DiffReport>,
    selected_diff_idx: Option<usize>,
    show_unchanged_diff: bool,

    ledger: UndoLedger,
    undo_records: Vec<UndoRecord>,
    show_undo_window: bool,
    show_options_window: bool,
    show_help_window: bool,

    pending_guard: Option<(PendingDangerousAction, String)>,
    guard_confirmed: bool,
    status_banner: Option<(String, bool)>,
}

impl AllRunsApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let config = AppConfig::load();
        let (locale, rtl) = LocaleStrings::load_for_code(&config.locale);
        let palette = AppPalette::for_mode(config.theme);
        AppPalette::apply_egui_theme(&cc.egui_ctx, config.theme);

        let ledger = UndoLedger::default_location();
        let undo_records = ledger.active_records().unwrap_or_default();
        let user_profiles = enumerate_user_profiles();
        let app_logo = build_app_logo_texture(&cc.egui_ctx);

        let mut app = Self {
            config,
            locale,
            rtl,
            palette,
            is_admin: is_elevated(),
            entries: Vec::new(),
            filtered_indices: Vec::new(),
            selected_idx: None,
            active_tab: ActiveTab::Everything,
            search_query: String::new(),
            focus_search_next_frame: false,
            sort_col: TableColumn::Category,
            sort_dir: SortDir::Asc,
            scan_id: 0,
            scan_target: ScanTarget::LiveCurrentUser,
            user_profiles,
            offline_user_hives: Vec::new(),
            icon_cache: FileIconCache::default(),
            app_logo,
            collapsed_groups: HashSet::new(),
            definition_modal: None,
            scanning: false,
            verifying: false,
            verified_paths_done: 0,
            verified_paths_total: 0,
            last_scan_ms: None,
            worker_rx: None,
            vt_rx: None,
            vt_bulk_running: false,
            vt_bulk_done: 0,
            vt_bulk_total: 0,
            vt_bulk_interval_ms: 15_200,
            vt_bulk_cancel: None,
            diff_report: None,
            selected_diff_idx: None,
            show_unchanged_diff: false,
            ledger,
            undo_records,
            show_undo_window: false,
            show_options_window: false,
            show_help_window: false,
            pending_guard: None,
            guard_confirmed: false,
            status_banner: None,
        };
        app.start_scan(cc.egui_ctx.clone());
        app
    }

    fn start_scan(&mut self, ctx: egui::Context) {
        self.scan_id += 1;
        let scan_id = self.scan_id;
        self.scanning = true;
        self.verifying = false;
        self.verified_paths_done = 0;
        self.verified_paths_total = 0;
        self.selected_idx = None;

        let target = self.scan_target.clone();
        let offline_win_dir = match &target {
            ScanTarget::OfflineWindowsDir { windows_dir, .. } => Some(windows_dir.clone()),
            _ => None,
        };
        let is_live = !matches!(target, ScanTarget::OfflineWindowsDir { .. });
        let verify_opts = VerifyOptions {
            verify_signatures: self.config.verify_signatures,
            compute_sha256: self.config.compute_sha256,
            compute_extended_hashes: self.config.compute_extended_hashes,
            extract_pe_metadata: self.config.compute_sha256,
            online_revocation: self.config.check_revocation_online,
            offline_windows_dir: offline_win_dir.clone(),
        };

        let (tx, rx) = unbounded();
        self.worker_rx = Some(rx);

        std::thread::spawn(move || {
            let t0 = Instant::now();
            let entries = match collect_all_for_target(&CollectOptions {
                category: None,
                target,
            }) {
                Ok(e) => e,
                Err(err) => {
                    let _ = tx.send(WorkerMsg::ScanError {
                        scan_id,
                        error: err.to_string(),
                    });
                    ctx.request_repaint();
                    return;
                }
            };
            let collect_ms = t0.elapsed().as_millis();

            let unique_paths: Vec<String> = {
                let mut seen = HashSet::new();
                let mut out = Vec::new();
                for e in &entries {
                    if let Some(p) = &e.image_path
                        && !p.is_empty()
                    {
                        let key = p.to_ascii_lowercase();
                        if seen.insert(key) {
                            out.push(p.clone());
                        }
                    }
                }
                out
            };

            let _ = tx.send(WorkerMsg::Collected {
                scan_id,
                entries,
                elapsed_ms: collect_ms,
            });
            ctx.request_repaint();

            if is_live {
                let pids = collect_running_image_pids();
                let _ = tx.send(WorkerMsg::RunningPids { scan_id, pids });
                ctx.request_repaint();
            }

            let offline_cat = offline_win_dir.as_deref().map(OfflineCatalogIndex::build);

            if verify_opts.verify_signatures || verify_opts.compute_sha256 {
                use rayon::prelude::*;
                for chunk in unique_paths.chunks(40) {
                    let results: Vec<(String, VerifiedBinaryData)> = chunk
                        .par_iter()
                        .map(|p| {
                            let data = verify_single_path_with_catalog(
                                Path::new(p),
                                &verify_opts,
                                offline_cat.as_ref(),
                            );
                            (p.to_ascii_lowercase(), data)
                        })
                        .collect();
                    if tx
                        .send(WorkerMsg::VerifiedBatch { scan_id, results })
                        .is_err()
                    {
                        return;
                    }
                    ctx.request_repaint();
                }
            }

            for chunk in unique_paths.chunks(40) {
                let icons: Vec<(String, Option<ExtractedIcon>)> = chunk
                    .iter()
                    .map(|p| (p.to_ascii_lowercase(), extract_file_icon_rgba(Path::new(p))))
                    .collect();
                if tx.send(WorkerMsg::IconsBatch { scan_id, icons }).is_err() {
                    return;
                }
                ctx.request_repaint();
            }

            let total_ms = t0.elapsed().as_millis();
            let _ = tx.send(WorkerMsg::ScanFinished { scan_id, total_ms });
            ctx.request_repaint();
        });
    }

    fn poll_worker(&mut self, ctx: &egui::Context) {
        let mut need_refilter = false;
        let mut msgs = Vec::new();
        if let Some(rx) = &self.worker_rx {
            while let Ok(msg) = rx.try_recv() {
                msgs.push(msg);
            }
        }
        if let Some(rx) = &self.vt_rx {
            while let Ok(msg) = rx.try_recv() {
                msgs.push(msg);
            }
        }

        for msg in msgs {
            match msg {
                WorkerMsg::Collected {
                    scan_id,
                    entries,
                    elapsed_ms,
                } if scan_id == self.scan_id => {
                    let mut unique = HashSet::new();
                    for e in &entries {
                        if let Some(p) = &e.image_path
                            && !p.is_empty()
                        {
                            unique.insert(p.to_ascii_lowercase());
                        }
                    }
                    self.verified_paths_total = unique.len();
                    self.entries = entries;
                    self.scanning = false;
                    self.verifying = self.verified_paths_total > 0
                        && (self.config.verify_signatures || self.config.compute_sha256);
                    self.last_scan_ms = Some(elapsed_ms);
                    need_refilter = true;
                }
                WorkerMsg::ScanError { scan_id, error } if scan_id == self.scan_id => {
                    self.scanning = false;
                    self.verifying = false;
                    self.status_banner = Some((error, true));
                }
                WorkerMsg::VerifiedBatch { scan_id, results } if scan_id == self.scan_id => {
                    self.verified_paths_done += results.len();
                    let map: HashMap<String, VerifiedBinaryData> = results.into_iter().collect();
                    for entry in &mut self.entries {
                        if let Some(p) = &entry.image_path
                            && let Some(data) = map.get(&p.to_ascii_lowercase())
                        {
                            apply_verified_data(entry, data);
                        }
                    }
                    need_refilter = true;
                }
                WorkerMsg::RunningPids { scan_id, pids } if scan_id == self.scan_id => {
                    for entry in &mut self.entries {
                        if let Some(p) = &entry.image_path
                            && let Some(list) = pids.get(&p.to_ascii_lowercase())
                        {
                            entry.running_pids = list.clone();
                        }
                    }
                    need_refilter = true;
                }
                WorkerMsg::IconsBatch { scan_id, icons } if scan_id == self.scan_id => {
                    for (path_key, icon) in icons {
                        if !self.icon_cache.contains_key(&path_key) {
                            self.icon_cache.insert_extracted(ctx, path_key, icon);
                        }
                    }
                }
                WorkerMsg::ScanFinished { scan_id, total_ms } if scan_id == self.scan_id => {
                    self.scanning = false;
                    self.verifying = false;
                    self.last_scan_ms = Some(total_ms);
                    need_refilter = true;
                }
                WorkerMsg::VtResult {
                    entry_idx,
                    sha256,
                    result,
                } => {
                    if let Some(e) = self.entries.get_mut(entry_idx)
                        && e.sha256.as_deref() == Some(sha256.as_str())
                    {
                        match result {
                            Ok(vt) => {
                                e.vt = vt;
                                self.status_banner = Some((
                                    format!("VirusTotal check complete for {}", e.entry_name),
                                    false,
                                ));
                            }
                            Err(err) => {
                                self.status_banner = Some((err, true));
                            }
                        }
                    }
                }
                WorkerMsg::VtBulkProgress {
                    done,
                    total,
                    sha256,
                    result,
                } => {
                    self.vt_bulk_done = done;
                    self.vt_bulk_total = total;
                    match result {
                        Ok(vt) => {
                            for e in &mut self.entries {
                                if e.sha256.as_deref() == Some(sha256.as_str()) {
                                    e.vt = vt.clone();
                                }
                            }
                            need_refilter = true;
                        }
                        Err(err) => {
                            self.status_banner = Some((err, true));
                        }
                    }
                }
                WorkerMsg::VtBulkDone {
                    completed,
                    cancelled,
                } => {
                    self.vt_bulk_running = false;
                    self.vt_bulk_cancel = None;
                    let msg = if cancelled {
                        format!("VirusTotal bulk check cancelled after {completed} hashes.")
                    } else {
                        format!("VirusTotal bulk check complete ({completed} unique hashes).")
                    };
                    self.status_banner = Some((msg, false));
                }
                WorkerMsg::RevocationResult {
                    entry_idx,
                    image_path,
                    sig,
                } => {
                    if let Some(e) = self.entries.get_mut(entry_idx)
                        && e.image_path.as_deref() == Some(image_path.as_str())
                    {
                        let status_name = sig.status.display_name().to_string();
                        let is_revoked = sig.status == SignatureStatus::Revoked;
                        e.signature = sig;
                        e.risk_flags = evaluate_risk_flags(e);
                        self.status_banner = Some((
                            format!(
                                "Online CRL/OCSP recheck for '{}': {status_name}",
                                e.entry_name
                            ),
                            is_revoked,
                        ));
                        need_refilter = true;
                    }
                }
                _ => {}
            }
        }
        if need_refilter {
            self.rebuild_filter();
        }
    }

    fn rebuild_filter(&mut self) {
        let cat = match self.active_tab {
            ActiveTab::Category(c) => Some(c),
            ActiveTab::Everything | ActiveTab::Diffs => None,
        };
        let opts = FilterOptions {
            hide_microsoft: self.config.hide_microsoft,
            hide_windows: self.config.hide_windows,
            hide_vt_clean: self.config.hide_vt_clean,
            unsigned_only: self.config.unsigned_only,
            category: cat,
            query: self.search_query.clone(),
        };
        let compiled = CompiledQuery::parse(&opts.query);

        let diff_map: HashMap<&str, EntryDiffState> = self
            .diff_report
            .as_ref()
            .map(|r| r.entries.iter().map(|d| (d.id.as_str(), d.state)).collect())
            .unwrap_or_default();

        self.filtered_indices = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| {
                let d = diff_map.get(e.id.as_str()).copied();
                matches_filters(e, d, &opts, &compiled)
            })
            .map(|(i, _)| i)
            .collect();

        sort_indices(
            &self.entries,
            &mut self.filtered_indices,
            self.sort_col,
            self.sort_dir,
        );
    }

    fn request_toggle(&mut self, entry_idx: usize) {
        if matches!(self.scan_target, ScanTarget::OfflineWindowsDir { .. }) {
            self.status_banner = Some((
                "Offline Windows inspection is read-only; mutations are disabled.".to_string(),
                true,
            ));
            return;
        }
        let Some(entry) = self.entries.get(entry_idx) else {
            return;
        };
        let target_enable = !entry.enabled;
        let guard = assess_boot_guard(entry);
        if guard.is_guarded {
            self.pending_guard = Some((
                PendingDangerousAction::Toggle {
                    entry_idx,
                    enable: target_enable,
                },
                guard.reason,
            ));
            self.guard_confirmed = false;
        } else {
            self.execute_toggle(entry_idx, target_enable);
        }
    }

    fn request_delete(&mut self, entry_idx: usize) {
        if matches!(self.scan_target, ScanTarget::OfflineWindowsDir { .. }) {
            self.status_banner = Some((
                "Offline Windows inspection is read-only; mutations are disabled.".to_string(),
                true,
            ));
            return;
        }
        let Some(entry) = self.entries.get(entry_idx) else {
            return;
        };
        let guard = assess_boot_guard(entry);
        if guard.is_guarded {
            self.pending_guard = Some((PendingDangerousAction::Delete { entry_idx }, guard.reason));
            self.guard_confirmed = false;
        } else {
            self.execute_delete(entry_idx);
        }
    }

    fn execute_toggle(&mut self, entry_idx: usize, enable: bool) {
        let Some(entry) = self.entries.get(entry_idx).cloned() else {
            return;
        };
        match set_entry_enabled(&entry, enable, &self.ledger) {
            Ok(_) => {
                if let Some(e) = self.entries.get_mut(entry_idx) {
                    e.enabled = enable;
                    e.status = if enable {
                        allruns_core::EntryStatus::Enabled
                    } else {
                        allruns_core::EntryStatus::Disabled
                    };
                }
                self.undo_records = self.ledger.active_records().unwrap_or_default();
                self.rebuild_filter();
                self.status_banner = Some((
                    format!(
                        "{} '{}' (undo recorded).",
                        if enable { "Enabled" } else { "Disabled" },
                        entry.entry_name
                    ),
                    false,
                ));
            }
            Err(err) => {
                self.status_banner = Some((err.to_string(), true));
            }
        }
    }

    fn execute_delete(&mut self, entry_idx: usize) {
        let Some(entry) = self.entries.get(entry_idx).cloned() else {
            return;
        };
        match delete_entry(&entry, &self.ledger) {
            Ok(_) => {
                self.entries.remove(entry_idx);
                self.selected_idx = None;
                self.undo_records = self.ledger.active_records().unwrap_or_default();
                self.rebuild_filter();
                self.status_banner = Some((
                    format!(
                        "Deleted '{}' (undo recorded in Undo History).",
                        entry.entry_name
                    ),
                    false,
                ));
            }
            Err(err) => {
                self.status_banner = Some((err.to_string(), true));
            }
        }
    }

    fn save_baseline_dialog(&mut self) {
        if let Some(path) = native_save_dialog(
            "Save AllRuns Baseline Snapshot (.json or XML .arn)",
            "allruns-baseline.json",
            "JSON Snapshot (*.json)\0*.json\0Autoruns XML (*.arn;*.xml)\0*.arn;*.xml\0",
        ) {
            let snap = Snapshot::new(self.entries.clone(), self.is_admin, None);
            match snap.save_to_file(&path) {
                Ok(()) => {
                    self.status_banner = Some((
                        format!("Saved {} entries to {}", snap.entries.len(), path.display()),
                        false,
                    ));
                }
                Err(e) => self.status_banner = Some((e.to_string(), true)),
            }
        }
    }

    fn trigger_online_revocation_recheck(&mut self, entry_idx: usize, ctx: &egui::Context) {
        let Some(entry) = self.entries.get(entry_idx) else {
            return;
        };
        let Some(img_path) = entry.image_path.clone() else {
            return;
        };
        let offline_win_dir = match &self.scan_target {
            ScanTarget::OfflineWindowsDir { windows_dir, .. } => Some(windows_dir.clone()),
            _ => None,
        };
        let ctx_clone = ctx.clone();
        let (tx, rx) = unbounded();
        self.vt_rx = Some(rx);
        self.status_banner = Some((
            format!(
                "Checking online CRL/OCSP revocation for '{}'...",
                entry.entry_name
            ),
            false,
        ));
        std::thread::spawn(move || {
            let offline_cat = offline_win_dir.as_deref().map(OfflineCatalogIndex::build);
            let sig = verify_file_signature_with_options(
                Path::new(&img_path),
                offline_cat.as_ref(),
                true,
            );
            let _ = tx.send(WorkerMsg::RevocationResult {
                entry_idx,
                image_path: img_path,
                sig,
            });
            ctx_clone.request_repaint();
        });
    }

    fn compare_baseline_dialog(&mut self) {
        if let Some(path) = native_open_dialog(
            "Select Baseline Snapshot (.json or XML .arn)",
            "Snapshots (*.json;*.arn)\0*.json;*.arn\0All (*.*)\0*.*\0",
        ) {
            match Snapshot::load_from_file(&path) {
                Ok(baseline) => {
                    let current = Snapshot::new(self.entries.clone(), self.is_admin, None);
                    self.diff_report = Some(diff_snapshots(&baseline, &current));
                    self.selected_diff_idx = None;
                    self.active_tab = ActiveTab::Diffs;
                    self.rebuild_filter();
                }
                Err(e) => self.status_banner = Some((e.to_string(), true)),
            }
        }
    }

    fn trigger_vt_lookup(&mut self, entry_idx: usize, ctx: &egui::Context) {
        if !self.config.vt_enabled || self.config.vt_api_key.trim().is_empty() {
            self.status_banner = Some((
                "Enable VirusTotal opt-in and enter your API key in Options first.".to_string(),
                true,
            ));
            return;
        }
        let Some(entry) = self.entries.get(entry_idx) else {
            return;
        };
        let Some(sha) = entry.sha256.clone() else {
            return;
        };
        let api_key = self.config.vt_api_key.clone();
        let ctx_clone = ctx.clone();
        let (tx, rx) = unbounded();
        self.vt_rx = Some(rx);
        self.status_banner = Some((
            format!("Querying VirusTotal for {}...", entry.entry_name),
            false,
        ));

        std::thread::spawn(move || {
            let result = match VirusTotalClient::new(api_key) {
                Ok(mut client) => client.lookup_hash(&sha).map_err(|e| e.to_string()),
                Err(e) => Err(e.to_string()),
            };
            let _ = tx.send(WorkerMsg::VtResult {
                entry_idx,
                sha256: sha,
                result,
            });
            ctx_clone.request_repaint();
        });
    }

    fn trigger_vt_bulk(&mut self, ctx: &egui::Context, unsigned_only: bool) {
        if self.vt_bulk_running {
            return;
        }
        if !self.config.vt_enabled || self.config.vt_api_key.trim().is_empty() {
            self.status_banner = Some((
                "Enable VirusTotal opt-in and enter your API key in Options first.".to_string(),
                true,
            ));
            return;
        }

        let mut seen = HashSet::new();
        let mut hashes = Vec::new();
        for &idx in &self.filtered_indices {
            if let Some(e) = self.entries.get(idx)
                && !e.vt.queried
                && (!unsigned_only
                    || matches!(
                        e.signature.status,
                        SignatureStatus::Unsigned
                            | SignatureStatus::InvalidSignature
                            | SignatureStatus::Revoked
                            | SignatureStatus::Unknown
                    ))
                && let Some(sha) = &e.sha256
            {
                let key = sha.to_ascii_lowercase();
                if seen.insert(key.clone()) {
                    hashes.push(key);
                }
            }
        }
        if hashes.is_empty() {
            self.status_banner = Some((
                "No unqueried matching entries with SHA-256 hashes found.".to_string(),
                false,
            ));
            return;
        }

        let interval_ms = match self.config.vt_tier {
            VtApiTier::Free4PerMin => 15_200,
            VtApiTier::PaidBurst => 500,
        };
        let tier_label = match self.config.vt_tier {
            VtApiTier::Free4PerMin => "4 req/min",
            VtApiTier::PaidBurst => "paid burst",
        };
        let total = hashes.len();
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_clone = Arc::clone(&cancel);
        self.vt_bulk_cancel = Some(cancel);
        self.vt_bulk_running = true;
        self.vt_bulk_done = 0;
        self.vt_bulk_total = total;
        self.vt_bulk_interval_ms = interval_ms;

        let api_key = self.config.vt_api_key.clone();
        let ctx_clone = ctx.clone();
        let (tx, rx) = unbounded();
        self.vt_rx = Some(rx);
        self.status_banner = Some((
            format!("Starting VirusTotal bulk check ({total} unique hashes, {tier_label})..."),
            false,
        ));

        std::thread::spawn(move || {
            let mut client = match VirusTotalClient::new(api_key) {
                Ok(c) => c,
                Err(e) => {
                    let _ = tx.send(WorkerMsg::VtBulkProgress {
                        done: 0,
                        total,
                        sha256: String::new(),
                        result: Err(e.to_string()),
                    });
                    let _ = tx.send(WorkerMsg::VtBulkDone {
                        completed: 0,
                        cancelled: false,
                    });
                    ctx_clone.request_repaint();
                    return;
                }
            };
            client.set_min_interval(Duration::from_millis(interval_ms));

            let mut completed = 0usize;
            for (idx, sha) in hashes.into_iter().enumerate() {
                if cancel_clone.load(Ordering::Relaxed) {
                    let _ = tx.send(WorkerMsg::VtBulkDone {
                        completed,
                        cancelled: true,
                    });
                    ctx_clone.request_repaint();
                    return;
                }
                let result = client.lookup_hash(&sha).map_err(|e| e.to_string());
                if result.is_ok() {
                    completed += 1;
                }
                let _ = tx.send(WorkerMsg::VtBulkProgress {
                    done: idx + 1,
                    total,
                    sha256: sha,
                    result,
                });
                ctx_clone.request_repaint();
            }

            let _ = tx.send(WorkerMsg::VtBulkDone {
                completed,
                cancelled: false,
            });
            ctx_clone.request_repaint();
        });
    }

    fn handle_shortcuts(&mut self, ctx: &egui::Context) {
        if ctx.input(|i| i.key_pressed(egui::Key::F5)) {
            self.start_scan(ctx.clone());
        }
        if ctx.input(|i| i.key_pressed(egui::Key::F1)) {
            self.show_help_window = !self.show_help_window;
        }
        if ctx.input(|i| i.modifiers.ctrl && i.key_pressed(egui::Key::F)) {
            self.focus_search_next_frame = true;
        }
        if ctx.input(|i| i.modifiers.ctrl && i.key_pressed(egui::Key::D)) {
            self.compare_baseline_dialog();
        }
        if ctx.wants_keyboard_input() {
            return;
        }
        if ctx.input(|i| i.key_pressed(egui::Key::ArrowDown)) && !self.filtered_indices.is_empty() {
            let next_pos = match self.selected_idx {
                Some(sel) => self
                    .filtered_indices
                    .iter()
                    .position(|&x| x == sel)
                    .map(|p| (p + 1).min(self.filtered_indices.len() - 1))
                    .unwrap_or(0),
                None => 0,
            };
            self.selected_idx = Some(self.filtered_indices[next_pos]);
        }
        if ctx.input(|i| i.key_pressed(egui::Key::ArrowUp)) && !self.filtered_indices.is_empty() {
            let prev_pos = match self.selected_idx {
                Some(sel) => self
                    .filtered_indices
                    .iter()
                    .position(|&x| x == sel)
                    .map(|p| p.saturating_sub(1))
                    .unwrap_or(0),
                None => 0,
            };
            self.selected_idx = Some(self.filtered_indices[prev_pos]);
        }
        if ctx.input(|i| i.key_pressed(egui::Key::Space))
            && let Some(sel) = self.selected_idx
        {
            self.request_toggle(sel);
        }
        if ctx.input(|i| i.key_pressed(egui::Key::Delete))
            && let Some(sel) = self.selected_idx
        {
            self.request_delete(sel);
        }
        if ctx.input(|i| i.modifiers.ctrl && i.key_pressed(egui::Key::C))
            && let Some(sel) = self.selected_idx
            && let Some(e) = self.entries.get(sel)
        {
            let summary = format!(
                "{} | {} | {} | {}",
                e.entry_name,
                e.category.display_name(),
                e.image_path.as_deref().unwrap_or(&e.raw_command),
                e.launch_location
            );
            ctx.copy_text(summary);
        }
    }
}

impl eframe::App for AllRunsApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_worker(ctx);
        self.handle_shortcuts(ctx);

        // Top toolbar
        egui::TopBottomPanel::top("top_toolbar").show(ctx, |ui| {
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                let rescan_lbl = if self.scanning {
                    &self.locale.toolbar.scanning
                } else {
                    &self.locale.toolbar.rescan
                };
                if ui
                    .add_enabled(!self.scanning, egui::Button::new(rescan_lbl))
                    .clicked()
                {
                    self.start_scan(ctx.clone());
                }

                let mut filter_changed = false;
                if ui
                    .checkbox(
                        &mut self.config.hide_microsoft,
                        &self.locale.toolbar.hide_microsoft,
                    )
                    .changed()
                {
                    filter_changed = true;
                }
                if ui
                    .checkbox(
                        &mut self.config.hide_windows,
                        &self.locale.toolbar.hide_windows,
                    )
                    .changed()
                {
                    filter_changed = true;
                }
                if ui
                    .checkbox(
                        &mut self.config.unsigned_only,
                        &self.locale.toolbar.unsigned_only,
                    )
                    .changed()
                {
                    filter_changed = true;
                }
                if self.config.vt_enabled
                    && ui
                        .checkbox(
                            &mut self.config.hide_vt_clean,
                            &self.locale.toolbar.hide_vt_clean,
                        )
                        .changed()
                {
                    filter_changed = true;
                }
                if ui
                    .checkbox(&mut self.config.group_by_location, "Group by Location")
                    .changed()
                {
                    self.config.save();
                }
                if filter_changed {
                    self.config.save();
                    self.rebuild_filter();
                }

                ui.separator();
                let search_edit = egui::TextEdit::singleline(&mut self.search_query)
                    .desired_width(240.0)
                    .hint_text(&self.locale.toolbar.search_placeholder);
                let resp = ui.add(search_edit);
                if self.focus_search_next_frame {
                    resp.request_focus();
                    self.focus_search_next_frame = false;
                }
                if resp.changed() {
                    self.rebuild_filter();
                }
                if !self.search_query.is_empty() && ui.button("✕").clicked() {
                    self.search_query.clear();
                    self.rebuild_filter();
                }

                ui.separator();
                if ui.button(&self.locale.toolbar.save_baseline).clicked() {
                    self.save_baseline_dialog();
                }
                if ui.button(&self.locale.toolbar.compare_baseline).clicked() {
                    self.compare_baseline_dialog();
                }
                if self.diff_report.is_some()
                    && ui.button(&self.locale.toolbar.clear_diff).clicked()
                {
                    self.diff_report = None;
                    if self.active_tab == ActiveTab::Diffs {
                        self.active_tab = ActiveTab::Everything;
                    }
                    self.rebuild_filter();
                }

                let undo_btn = format!(
                    "{} ({})",
                    self.locale.toolbar.undo_history,
                    self.undo_records.len()
                );
                if ui.button(undo_btn).clicked() {
                    self.show_undo_window = !self.show_undo_window;
                }
                if self.config.vt_enabled {
                    if self.vt_bulk_running {
                        if ui.button("Cancel VT").clicked()
                            && let Some(flag) = &self.vt_bulk_cancel
                        {
                            flag.store(true, Ordering::Relaxed);
                        }
                    } else {
                        if ui.button("VT Check Visible").clicked() {
                            self.trigger_vt_bulk(ctx, false);
                        }
                        if ui.button("VT Check Unsigned").clicked() {
                            self.trigger_vt_bulk(ctx, true);
                        }
                    }
                }

                // Target / Profile Switcher (Current User, HKU\<SID> / NTUSER.DAT, or Offline Windows Hive)
                let target_label = match &self.scan_target {
                    ScanTarget::LiveCurrentUser => "Target: Current User".to_string(),
                    ScanTarget::LiveUserSid(sid) => format!("User: {sid}"),
                    ScanTarget::OfflineWindowsDir { windows_dir, .. } => {
                        format!("Offline: {}", windows_dir.display())
                    }
                };
                egui::ComboBox::from_id_salt("scan_target_combo")
                    .selected_text(target_label)
                    .show_ui(ui, |ui| {
                        let is_cur = matches!(self.scan_target, ScanTarget::LiveCurrentUser);
                        if ui
                            .selectable_label(is_cur, "Live: Current User (HKCU + HKLM)")
                            .clicked()
                        {
                            self.scan_target = ScanTarget::LiveCurrentUser;
                            self.start_scan(ctx.clone());
                        }
                        for prof in &self.user_profiles.clone() {
                            let selected = matches!(&self.scan_target, ScanTarget::LiveUserSid(s) if s == &prof.sid);
                            let lbl = if prof.hive_loaded {
                                format!("User: {}", prof.account_label)
                            } else {
                                format!("User: {} [Mount NTUSER.DAT]", prof.account_label)
                            };
                            if ui.selectable_label(selected, lbl).clicked() {
                                self.scan_target = ScanTarget::LiveUserSid(prof.sid.clone());
                                self.start_scan(ctx.clone());
                            }
                        }
                    });

                if let ScanTarget::OfflineWindowsDir {
                    windows_dir,
                    user_ntuser_dat,
                } = &self.scan_target.clone()
                {
                    if !self.offline_user_hives.is_empty() {
                        let current_user = user_ntuser_dat
                            .as_ref()
                            .and_then(|p| {
                                self.offline_user_hives
                                    .iter()
                                    .find(|(_, hp)| hp == p)
                                    .map(|(u, _)| u.clone())
                            })
                            .unwrap_or_else(|| "System Only".to_string());
                        egui::ComboBox::from_id_salt("offline_user_combo")
                            .selected_text(format!("Offline User: {current_user}"))
                            .show_ui(ui, |ui| {
                                if ui
                                    .selectable_label(
                                        user_ntuser_dat.is_none(),
                                        "System Only (HKLM)",
                                    )
                                    .clicked()
                                {
                                    self.scan_target = ScanTarget::OfflineWindowsDir {
                                        windows_dir: windows_dir.clone(),
                                        user_ntuser_dat: None,
                                    };
                                    self.start_scan(ctx.clone());
                                }
                                for (user_name, hive_path) in &self.offline_user_hives.clone() {
                                    let selected = user_ntuser_dat.as_ref() == Some(hive_path);
                                    if ui.selectable_label(selected, user_name).clicked() {
                                        self.scan_target = ScanTarget::OfflineWindowsDir {
                                            windows_dir: windows_dir.clone(),
                                            user_ntuser_dat: Some(hive_path.clone()),
                                        };
                                        self.start_scan(ctx.clone());
                                    }
                                }
                            });
                    }
                    if ui.button("Back to Live").clicked() {
                        self.offline_user_hives.clear();
                        self.scan_target = ScanTarget::LiveCurrentUser;
                        self.start_scan(ctx.clone());
                    }
                } else if ui.button("Offline System...").clicked()
                    && let Some(win_dir) =
                        pick_folder_dialog(r"Select Offline Windows Folder (e.g. D:\Windows)")
                {
                    let hives = enumerate_offline_user_hives(&win_dir);
                    let default_hive = hives.first().map(|(_, p)| p.clone());
                    self.offline_user_hives = hives;
                    self.scan_target = ScanTarget::OfflineWindowsDir {
                        windows_dir: win_dir,
                        user_ntuser_dat: default_hive,
                    };
                    self.start_scan(ctx.clone());
                }

                if ui.button(&self.locale.toolbar.options).clicked() {
                    self.show_options_window = !self.show_options_window;
                }
                if ui.button(&self.locale.toolbar.help).clicked() {
                    self.show_help_window = !self.show_help_window;
                }

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if self.is_admin {
                        ui.colored_label(
                            self.palette.badge_verified,
                            &self.locale.toolbar.elevated_badge,
                        );
                    } else {
                        if ui.button(&self.locale.toolbar.elevate_admin).clicked() {
                            if let Err(e) = relaunch_elevated("") {
                                self.status_banner = Some((e.to_string(), true));
                            } else {
                                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                            }
                        }
                        ui.colored_label(
                            self.palette.badge_muted,
                            &self.locale.toolbar.standard_badge,
                        );
                    }
                });
            });
            ui.add_space(4.0);
        });

        // Left category tabs
        egui::SidePanel::left("category_sidebar")
            .resizable(true)
            .default_width(172.0)
            .show(ctx, |ui| {
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if let Some(tex) = &self.app_logo {
                        egui::Frame::new()
                            .fill(egui::Color32::from_rgb(245, 247, 250))
                            .corner_radius(6.0)
                            .inner_margin(3.0)
                            .show(ui, |ui| {
                                ui.add(
                                    egui::Image::new(tex).fit_to_exact_size(egui::vec2(26.0, 26.0)),
                                );
                            });
                    }
                    ui.vertical(|ui| {
                        ui.strong("AllRuns");
                        ui.small(format!("v{}", env!("CARGO_PKG_VERSION")));
                    });
                });
                ui.separator();
                egui::ScrollArea::vertical().show(ui, |ui| {
                    let all_count = self.entries.len();
                    if ui
                        .selectable_label(
                            self.active_tab == ActiveTab::Everything,
                            format!("{} ({all_count})", self.locale.tabs.everything),
                        )
                        .clicked()
                    {
                        self.active_tab = ActiveTab::Everything;
                        self.rebuild_filter();
                    }

                    if self.diff_report.is_some() {
                        let diff_changes = self
                            .diff_report
                            .as_ref()
                            .map(|r| r.added_count + r.changed_count + r.removed_count)
                            .unwrap_or(0);
                        if ui
                            .selectable_label(
                                self.active_tab == ActiveTab::Diffs,
                                format!("{} ({diff_changes})", self.locale.tabs.diffs),
                            )
                            .clicked()
                        {
                            self.active_tab = ActiveTab::Diffs;
                        }
                    }

                    ui.separator();

                    for &cat in AsepCategory::all() {
                        let cnt = self.entries.iter().filter(|e| e.category == cat).count();
                        if cnt == 0
                            && !matches!(
                                cat,
                                AsepCategory::Logon
                                    | AsepCategory::Services
                                    | AsepCategory::ScheduledTasks
                                    | AsepCategory::Wmi
                            )
                        {
                            continue;
                        }
                        if ui
                            .selectable_label(
                                self.active_tab == ActiveTab::Category(cat),
                                format!("{} ({cnt})", cat.display_name()),
                            )
                            .clicked()
                        {
                            self.active_tab = ActiveTab::Category(cat);
                            self.rebuild_filter();
                        }
                    }
                });
            });

        // Bottom inspector + status bar
        egui::TopBottomPanel::bottom("bottom_inspector")
            .resizable(true)
            .default_height(215.0)
            .show(ctx, |ui| {
                if self.active_tab != ActiveTab::Diffs {
                    let sel_entry = self.selected_idx.and_then(|i| self.entries.get(i));
                    if let Some(act) = render_details_panel(
                        ui,
                        self.selected_idx,
                        sel_entry,
                        self.config.vt_enabled,
                        &self.palette,
                        &self.locale,
                    ) {
                        match act {
                            InspectorAction::ToggleEnabled(idx) => self.request_toggle(idx),
                            InspectorAction::DeleteEntry(idx) => self.request_delete(idx),
                            InspectorAction::JumpToEntry(idx) => {
                                if let Some(e) = self.entries.get(idx) {
                                    match jump_to_entry(e) {
                                        Ok(Some(task_path)) => {
                                            ctx.copy_text(task_path.clone());
                                            self.status_banner = Some((
                                                format!(
                                                    "Opened Task Scheduler; copied '{task_path}' to clipboard."
                                                ),
                                                false,
                                            ));
                                        }
                                        Ok(None) => {}
                                        Err(err) => {
                                            self.status_banner = Some((err, true));
                                        }
                                    }
                                }
                            }
                            InspectorAction::ViewDefinition(idx) => {
                                if let Some(e) = self.entries.get(idx) {
                                    let off_win = match &self.scan_target {
                                        ScanTarget::OfflineWindowsDir { windows_dir, .. } => {
                                            Some(windows_dir.as_path())
                                        }
                                        _ => None,
                                    };
                                    if let Some(def) = load_entry_definition(e, off_win) {
                                        self.definition_modal = Some(def);
                                    } else {
                                        self.status_banner = Some((
                                            "No extended definition available for this entry."
                                                .to_string(),
                                            true,
                                        ));
                                    }
                                }
                            }
                            InspectorAction::RecheckOnlineRevocation(idx) => {
                                self.trigger_online_revocation_recheck(idx, ctx);
                            }
                            InspectorAction::OpenLocation(p) => {
                                if let Err(err) = open_file_location(&p) {
                                    self.status_banner = Some((err, true));
                                }
                            }
                            InspectorAction::OpenProperties(p) => {
                                if let Err(err) = open_file_properties(&p) {
                                    self.status_banner = Some((err, true));
                                }
                            }
                            InspectorAction::OpenInEverything(p) => {
                                if let Err(err) = open_in_everything(&p) {
                                    self.status_banner = Some((err, true));
                                }
                            }
                            InspectorAction::OpenInProcexp(pid) => {
                                if let Err(err) = open_in_procexp(pid) {
                                    self.status_banner = Some((err, true));
                                }
                            }
                            InspectorAction::ExportReg(idx) => {
                                if let Some(e) = self.entries.get(idx)
                                    && let Some(path) = native_save_dialog(
                                        "Export Entry",
                                        &format!("{}.reg", sanitize_filename(&e.entry_name)),
                                        "Registry File (*.reg)\0*.reg\0All (*.*)\0*.*\0",
                                    )
                                {
                                    match export_entry_reg(e, &path) {
                                        Ok(()) => {
                                            self.status_banner = Some((
                                                format!("Exported to {}", path.display()),
                                                false,
                                            ));
                                        }
                                        Err(err) => {
                                            self.status_banner = Some((err.to_string(), true));
                                        }
                                    }
                                }
                            }
                            InspectorAction::CopyText(txt) => {
                                ctx.copy_text(txt);
                                self.status_banner =
                                    Some(("Copied to clipboard.".to_string(), false));
                            }
                            InspectorAction::CheckVirusTotal(idx) => {
                                self.trigger_vt_lookup(idx, ctx);
                            }
                            InspectorAction::OpenUrl(url) => open_url(&url),
                        }
                    }
                    ui.separator();
                }

                // Status bar
                ui.horizontal(|ui| {
                    ui.label(format!(
                        "Showing {} of {} entries",
                        self.filtered_indices.len(),
                        self.entries.len()
                    ));
                    if self.verifying {
                        ui.spinner();
                        ui.label(format!(
                            "{} ({}/{})",
                            self.locale.toolbar.verifying,
                            self.verified_paths_done.min(self.verified_paths_total),
                            self.verified_paths_total
                        ));
                    } else if let Some(ms) = self.last_scan_ms {
                        ui.label(format!("• Scan + Verify: {ms} ms"));
                    }
                    if self.vt_bulk_running {
                        ui.separator();
                        ui.spinner();
                        let remaining = self.vt_bulk_total.saturating_sub(self.vt_bulk_done);
                        let eta_secs = (remaining as u64 * self.vt_bulk_interval_ms) / 1000;
                        ui.label(format!(
                            "VT Bulk: {}/{} (~{}s left)",
                            self.vt_bulk_done, self.vt_bulk_total, eta_secs
                        ));
                    }
                    if let Some((msg, is_err)) = &self.status_banner {
                        ui.separator();
                        let col = if *is_err {
                            self.palette.badge_danger
                        } else {
                            self.palette.badge_verified
                        };
                        ui.colored_label(col, msg);
                    }
                });
            });

        // Main central table / diff panel
        egui::CentralPanel::default().show(ctx, |ui| {
            if self.rtl {
                // RTL-aware direction hint when an RTL locale is active
                ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Truncate);
            }

            if self.active_tab == ActiveTab::Diffs {
                render_diff_view(
                    ui,
                    self.diff_report.as_ref(),
                    &mut self.selected_diff_idx,
                    &mut self.show_unchanged_diff,
                    &self.palette,
                );
            } else if let Some(tbl_act) = render_entries_table(
                ui,
                &self.entries,
                &self.filtered_indices,
                self.selected_idx,
                &self.config,
                &self.icon_cache,
                &self.collapsed_groups,
                self.sort_col,
                self.sort_dir,
                &self.palette,
                &self.locale,
            ) {
                match tbl_act {
                    TableAction::Select(idx) => self.selected_idx = Some(idx),
                    TableAction::ToggleEnabled(idx) => self.request_toggle(idx),
                    TableAction::RequestDelete(idx) => self.request_delete(idx),
                    TableAction::ToggleGroup(group_key) => {
                        if !self.collapsed_groups.remove(&group_key) {
                            self.collapsed_groups.insert(group_key);
                        }
                    }
                    TableAction::SortBy(col) => {
                        if self.sort_col == col {
                            self.sort_dir = self.sort_dir.toggle();
                        } else {
                            self.sort_col = col;
                            self.sort_dir = SortDir::Asc;
                        }
                        sort_indices(
                            &self.entries,
                            &mut self.filtered_indices,
                            self.sort_col,
                            self.sort_dir,
                        );
                    }
                }
            }
        });

        // Secondary Boot Guard Confirmation Modal
        if let Some((pending, reason)) = self.pending_guard.clone() {
            let mut close = false;
            let mut execute = false;
            egui::Window::new(&self.locale.boot_guard.title)
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.colored_label(
                        self.palette.badge_danger,
                        &self.locale.boot_guard.warning_body,
                    );
                    ui.add_space(6.0);
                    ui.label(&reason);
                    ui.add_space(8.0);
                    ui.checkbox(
                        &mut self.guard_confirmed,
                        &self.locale.boot_guard.confirm_checkbox,
                    );
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui
                            .add_enabled(
                                self.guard_confirmed,
                                egui::Button::new(&self.locale.boot_guard.proceed),
                            )
                            .clicked()
                        {
                            execute = true;
                            close = true;
                        }
                        if ui.button(&self.locale.boot_guard.cancel).clicked() {
                            close = true;
                        }
                    });
                });
            if execute {
                match pending {
                    PendingDangerousAction::Toggle { entry_idx, enable } => {
                        self.execute_toggle(entry_idx, enable);
                    }
                    PendingDangerousAction::Delete { entry_idx } => {
                        self.execute_delete(entry_idx);
                    }
                }
            }
            if close {
                self.pending_guard = None;
                self.guard_confirmed = false;
            }
        }

        // Undo window
        if let Some(rec) = render_undo_window(ctx, &mut self.show_undo_window, &self.undo_records) {
            match revert_undo_record(&rec, &self.ledger) {
                Ok(()) => {
                    self.undo_records = self.ledger.active_records().unwrap_or_default();
                    self.status_banner = Some((
                        format!("Reverted action for '{}'. Rescanning...", rec.entry_name),
                        false,
                    ));
                    self.start_scan(ctx.clone());
                }
                Err(e) => {
                    self.status_banner = Some((e.to_string(), true));
                }
            }
        }

        // Options window
        let mut theme_changed = false;
        let mut locale_changed = false;
        render_options_window(
            ctx,
            &mut self.show_options_window,
            &mut self.config,
            self.app_logo.as_ref(),
            &mut theme_changed,
            &mut locale_changed,
        );
        if theme_changed {
            self.palette = AppPalette::for_mode(self.config.theme);
            AppPalette::apply_egui_theme(ctx, self.config.theme);
        }
        if locale_changed {
            let (loc, rtl) = LocaleStrings::load_for_code(&self.config.locale);
            self.locale = loc;
            self.rtl = rtl;
            ctx.send_viewport_cmd(egui::ViewportCommand::Title(self.locale.app_title.clone()));
        }

        render_help_window(ctx, &mut self.show_help_window, self.app_logo.as_ref());

        if let Some((def_title, def_body)) = self.definition_modal.clone() {
            let mut open = true;
            egui::Window::new(def_title)
                .open(&mut open)
                .resizable(true)
                .default_width(640.0)
                .default_height(420.0)
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        if ui.button("Copy Definition").clicked() {
                            ctx.copy_text(def_body.clone());
                            self.status_banner =
                                Some(("Definition copied to clipboard.".to_string(), false));
                        }
                    });
                    ui.separator();
                    egui::ScrollArea::both().show(ui, |ui| {
                        let mut text_ro = def_body.as_str();
                        ui.add(
                            egui::TextEdit::multiline(&mut text_ro)
                                .code_editor()
                                .desired_width(f32::INFINITY),
                        );
                    });
                });
            if !open {
                self.definition_modal = None;
            }
        }
    }
}

fn sanitize_filename(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

#[cfg(windows)]
fn native_open_dialog(title: &str, filter: &str) -> Option<PathBuf> {
    use windows::Win32::UI::Controls::Dialogs::{
        GetOpenFileNameW, OFN_FILEMUSTEXIST, OFN_PATHMUSTEXIST, OPENFILENAMEW,
    };
    use windows::core::{PCWSTR, PWSTR};

    let mut file_buf = [0u16; 512];
    let wide_title: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
    let wide_filter: Vec<u16> = filter.encode_utf16().chain(std::iter::once(0)).collect();
    let mut ofn = OPENFILENAMEW {
        lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
        lpstrFilter: PCWSTR(wide_filter.as_ptr()),
        lpstrFile: PWSTR(file_buf.as_mut_ptr()),
        nMaxFile: file_buf.len() as u32,
        lpstrTitle: PCWSTR(wide_title.as_ptr()),
        Flags: OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST,
        ..Default::default()
    };
    let ok = unsafe { GetOpenFileNameW(&mut ofn) };
    if ok.as_bool() {
        let end = file_buf
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(file_buf.len());
        Some(PathBuf::from(String::from_utf16_lossy(&file_buf[..end])))
    } else {
        None
    }
}

#[cfg(windows)]
fn native_save_dialog(title: &str, default_name: &str, filter: &str) -> Option<PathBuf> {
    use windows::Win32::UI::Controls::Dialogs::{
        GetSaveFileNameW, OFN_OVERWRITEPROMPT, OFN_PATHMUSTEXIST, OPENFILENAMEW,
    };
    use windows::core::{PCWSTR, PWSTR};

    let mut file_buf = [0u16; 512];
    for (i, u) in default_name.encode_utf16().take(500).enumerate() {
        file_buf[i] = u;
    }
    let wide_title: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
    let wide_filter: Vec<u16> = filter.encode_utf16().chain(std::iter::once(0)).collect();
    let mut ofn = OPENFILENAMEW {
        lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
        lpstrFilter: PCWSTR(wide_filter.as_ptr()),
        lpstrFile: PWSTR(file_buf.as_mut_ptr()),
        nMaxFile: file_buf.len() as u32,
        lpstrTitle: PCWSTR(wide_title.as_ptr()),
        Flags: OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST,
        ..Default::default()
    };
    let ok = unsafe { GetSaveFileNameW(&mut ofn) };
    if ok.as_bool() {
        let end = file_buf
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(file_buf.len());
        Some(PathBuf::from(String::from_utf16_lossy(&file_buf[..end])))
    } else {
        None
    }
}

#[cfg(not(windows))]
fn native_open_dialog(_title: &str, _filter: &str) -> Option<PathBuf> {
    None
}

#[cfg(not(windows))]
fn native_save_dialog(_title: &str, _default_name: &str, _filter: &str) -> Option<PathBuf> {
    None
}

fn main() -> eframe::Result<()> {
    set_app_user_model_id();

    let icon = Arc::new(icons::build_app_icon());
    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("AllRuns — Persistence & Autorun Explorer")
            .with_inner_size([1320.0, 820.0])
            .with_min_inner_size([920.0, 580.0])
            .with_icon(icon),
        ..Default::default()
    };

    eframe::run_native(
        "AllRuns",
        native_options,
        Box::new(|cc| Ok(Box::new(AllRunsApp::new(cc)))),
    )
}
