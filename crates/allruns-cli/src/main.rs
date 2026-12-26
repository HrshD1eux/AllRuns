// Copyright (C) 2026 HrshD1eux <hrshd1eux@proton.me>
// SPDX-License-Identifier: GPL-3.0-only

use allruns_collect::{CollectOptions, ScanTarget, collect_all_for_target, is_elevated};
use allruns_core::{
    AsepCategory, AsepEntry, CompiledQuery, DiffReport, EntryDiffState, FilterOptions, Snapshot,
    diff_snapshots, export_arn_xml, matches_filters,
};
use allruns_verify::{VerifyOptions, VirusTotalClient, verify_entries_parallel};
use anyhow::{Context, Result};
use clap::{Parser, ValueEnum};
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum OutputFormat {
    Table,
    Json,
    Csv,
    AutorunscCsv,
    AutorunscXml,
}

#[derive(Debug, Parser)]
#[command(
    name = "allruns-cli",
    version,
    about = "Fast, offline-first Windows ASEP persistence scanner and baseline differ (AllRuns)",
    author = "HrshD1eux <hrshd1eux@proton.me>"
)]
struct Cli {
    /// Run a read-only persistence scan across configured ASEP locations.
    #[arg(long)]
    scan: bool,

    /// Filter to a single category (e.g. logon, explorer, tasks, services, drivers, wmi, ifeo).
    #[arg(long)]
    category: Option<String>,

    /// Show only unsigned, invalid, or unknown-signature entries.
    #[arg(long)]
    unsigned_only: bool,

    /// Hide Microsoft-signed entries.
    #[arg(long)]
    hide_microsoft: bool,

    /// Hide Microsoft Windows OS component entries.
    #[arg(long)]
    hide_windows: bool,

    /// Perform parallel Authenticode/Catalog signature verification, SHA-256 hashing, and PE metadata extraction.
    #[arg(long)]
    verify: bool,

    /// Compute extended hashes (MD5, SHA-1, SHA-256, and PE ImpHash) in addition to standard verification.
    #[arg(long)]
    full_hashes: bool,

    /// Enable opt-in online CRL/OCSP certificate revocation checking (slower; default is strict offline cache-only).
    #[arg(long)]
    check_revocation: bool,

    /// Free-text or structured query (e.g. "cat:wmi sig:unsigned -microsoft").
    #[arg(long, short = 'q')]
    query: Option<String>,

    /// Output format: table, json, or csv.
    #[arg(long, value_enum, default_value_t = OutputFormat::Table)]
    format: OutputFormat,

    /// Save the scan results as a baseline snapshot JSON file.
    #[arg(long, value_name = "FILE")]
    save_baseline: Option<PathBuf>,

    /// Compare the current scan against a previously saved baseline snapshot JSON file.
    #[arg(long, value_name = "BASELINE_JSON")]
    diff: Option<PathBuf>,

    /// Optional opt-in VirusTotal v3 API key (SHA-256 hash lookup only; never uploads binaries).
    #[arg(long, value_name = "API_KEY")]
    vt_api_key: Option<String>,

    /// Use 500ms VT request spacing (for paid VT keys) instead of free-tier 4 req/min (15.2s) pacing.
    #[arg(long)]
    vt_burst: bool,

    /// Scan a specific local user profile SID under HKEY_USERS\<SID> instead of current HKCU.
    #[arg(long, value_name = "SID")]
    user_sid: Option<String>,

    /// Scan an offline/mounted Windows directory (e.g. D:\Windows) via RegLoadAppKeyW.
    #[arg(long, value_name = "WINDOWS_DIR")]
    offline_windows: Option<PathBuf>,

    /// Optional offline user NTUSER.DAT hive path to pair with --offline-windows.
    #[arg(long, value_name = "NTUSER_DAT")]
    offline_user_hive: Option<PathBuf>,
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    let should_run = cli.scan
        || cli.save_baseline.is_some()
        || cli.diff.is_some()
        || cli.user_sid.is_some()
        || cli.offline_windows.is_some();
    if !should_run
        && cli.category.is_none()
        && !cli.unsigned_only
        && !cli.hide_microsoft
        && !cli.hide_windows
        && !cli.verify
        && cli.query.is_none()
    {
        use clap::CommandFactory;
        Cli::command().print_help()?;
        println!();
        return Ok(());
    }

    let parsed_category = if let Some(raw_cat) = &cli.category {
        Some(
            AsepCategory::parse_loose(raw_cat)
                .with_context(|| format!("Unknown ASEP category: '{raw_cat}'"))?,
        )
    } else {
        None
    };

    let offline_dir_for_verify = cli.offline_windows.clone();
    let target = if let Some(win_dir) = &cli.offline_windows {
        ScanTarget::OfflineWindowsDir {
            windows_dir: win_dir.clone(),
            user_ntuser_dat: cli.offline_user_hive.clone(),
        }
    } else if let Some(sid) = &cli.user_sid {
        ScanTarget::LiveUserSid(sid.clone())
    } else {
        ScanTarget::LiveCurrentUser
    };

    let mut entries = collect_all_for_target(&CollectOptions {
        category: parsed_category,
        target,
    })?;

    // Always verify when --verify, --full-hashes, --check-revocation, --unsigned-only, --hide-microsoft, --hide-windows, --save-baseline, or --diff is set.
    let need_verify = cli.verify
        || cli.full_hashes
        || cli.check_revocation
        || cli.unsigned_only
        || cli.hide_microsoft
        || cli.hide_windows
        || cli.save_baseline.is_some()
        || cli.diff.is_some();

    if need_verify {
        verify_entries_parallel(
            &mut entries,
            &VerifyOptions {
                compute_extended_hashes: cli.full_hashes
                    || matches!(
                        cli.format,
                        OutputFormat::AutorunscCsv | OutputFormat::AutorunscXml
                    ),
                online_revocation: cli.check_revocation,
                offline_windows_dir: offline_dir_for_verify,
                ..Default::default()
            },
        );
    }

    if let Some(api_key) = &cli.vt_api_key {
        let mut vt_client = VirusTotalClient::new(api_key.clone())?;
        if !cli.vt_burst {
            vt_client.set_min_interval(Duration::from_millis(15_200));
        }
        for entry in &mut entries {
            if let Some(hash) = &entry.sha256
                && let Ok(vt_info) = vt_client.lookup_hash(hash)
            {
                entry.vt = vt_info;
            }
        }
    }

    let elevated = is_elevated();
    let current_snap = Snapshot::new(entries.clone(), elevated, None);

    if let Some(out_path) = &cli.save_baseline {
        current_snap
            .save_to_file(out_path)
            .with_context(|| format!("Failed to save baseline to {}", out_path.display()))?;
        eprintln!(
            "Saved {} entries to baseline {}",
            current_snap.entries.len(),
            out_path.display()
        );
    }

    let filter_opts = FilterOptions {
        hide_microsoft: cli.hide_microsoft,
        hide_windows: cli.hide_windows,
        hide_vt_clean: false,
        unsigned_only: cli.unsigned_only,
        category: parsed_category,
        query: cli.query.clone().unwrap_or_default(),
    };
    let compiled_query = CompiledQuery::parse(&filter_opts.query);

    if let Some(baseline_path) = &cli.diff {
        let baseline = Snapshot::load_from_file(baseline_path)
            .with_context(|| format!("Failed to load baseline {}", baseline_path.display()))?;
        let mut report = diff_snapshots(&baseline, &current_snap);
        report.entries.retain(|d| {
            d.state != EntryDiffState::Unchanged
                && d.primary().is_some_and(|e| {
                    matches_filters(e, Some(d.state), &filter_opts, &compiled_query)
                })
        });
        print_diff_report(&report, cli.format)?;
    } else {
        let filtered: Vec<&AsepEntry> = entries
            .iter()
            .filter(|e| matches_filters(e, None, &filter_opts, &compiled_query))
            .collect();
        print_entries(&filtered, cli.format)?;
    }

    Ok(())
}

fn print_entries(entries: &[&AsepEntry], format: OutputFormat) -> Result<()> {
    match format {
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(entries)?);
        }
        OutputFormat::Csv => {
            println!(
                "category,entry_name,enabled,status,arch,signature,publisher,image_path,arguments,launch_location,sha256"
            );
            for e in entries {
                println!(
                    "{},{},{},{},{},{},{},{},{},{},{}",
                    csv_esc(e.category.display_name()),
                    csv_esc(&e.entry_name),
                    e.enabled,
                    csv_esc(&e.status.to_string()),
                    csv_esc(&e.arch.to_string()),
                    csv_esc(e.signature.status.display_name()),
                    csv_esc(e.display_publisher()),
                    csv_esc(e.image_path.as_deref().unwrap_or("")),
                    csv_esc(e.arguments.as_deref().unwrap_or("")),
                    csv_esc(&e.launch_location),
                    csv_esc(e.sha256.as_deref().unwrap_or("")),
                );
            }
        }
        OutputFormat::AutorunscCsv => {
            println!(
                "Time,Entry Location,Entry,Enabled,Category,Profile,Description,Signer,Company,Image Path,Version,Launch String,MD5,SHA-1,PESHA-1,PESHA-256,SHA-256,IMP"
            );
            for e in entries {
                let time_str = e
                    .file_modified
                    .map(|t| t.format("%Y-%m-%d %H:%M").to_string())
                    .unwrap_or_default();
                let signer = e
                    .signature
                    .subject_cn
                    .as_deref()
                    .map(|cn| {
                        if e.signature.status.is_trusted() {
                            format!("(Verified) {cn}")
                        } else {
                            format!("(Not verified) {cn}")
                        }
                    })
                    .unwrap_or_else(|| {
                        if e.signature.status.is_trusted() {
                            "(Verified)".to_string()
                        } else {
                            "(Not verified)".to_string()
                        }
                    });
                println!(
                    "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}",
                    csv_esc(&time_str),
                    csv_esc(&e.launch_location),
                    csv_esc(&e.entry_name),
                    if e.enabled { "enabled" } else { "disabled" },
                    csv_esc(e.category.display_name()),
                    csv_esc(&e.arch.to_string()),
                    csv_esc(e.display_description()),
                    csv_esc(&signer),
                    csv_esc(e.display_publisher()),
                    csv_esc(e.image_path.as_deref().unwrap_or("")),
                    csv_esc(e.pe_metadata.file_version.as_deref().unwrap_or("")),
                    csv_esc(&e.raw_command),
                    csv_esc(e.md5.as_deref().unwrap_or("")),
                    csv_esc(e.sha1.as_deref().unwrap_or("")),
                    csv_esc(""),
                    csv_esc(""),
                    csv_esc(e.sha256.as_deref().unwrap_or("")),
                    csv_esc(e.imphash.as_deref().unwrap_or("")),
                );
            }
        }
        OutputFormat::AutorunscXml => {
            let owned: Vec<AsepEntry> = entries.iter().map(|&e| e.clone()).collect();
            print!("{}", export_arn_xml(&owned));
        }
        OutputFormat::Table => {
            println!(
                "{:<16} {:<28} {:<9} {:<18} {:<26} IMAGE PATH",
                "CATEGORY", "ENTRY", "STATE", "SIGNATURE", "PUBLISHER"
            );
            println!("{}", "-".repeat(120));
            for e in entries {
                println!(
                    "{:<16} {:<28} {:<9} {:<18} {:<26} {}",
                    trunc(e.category.display_name(), 15),
                    trunc(&e.entry_name, 27),
                    if e.enabled { "Enabled" } else { "Disabled" },
                    trunc(e.signature.status.display_name(), 17),
                    trunc(e.display_publisher(), 25),
                    e.image_path.as_deref().unwrap_or(&e.raw_command)
                );
            }
            eprintln!("\nTotal: {} entries", entries.len());
        }
    }
    Ok(())
}

fn print_diff_report(report: &DiffReport, format: OutputFormat) -> Result<()> {
    match format {
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(report)?);
        }
        OutputFormat::Csv | OutputFormat::AutorunscCsv | OutputFormat::AutorunscXml => {
            println!("diff_state,category,entry_name,changed_fields,image_path,launch_location");
            for d in &report.entries {
                if let Some(e) = d.primary() {
                    let fields: Vec<&str> = d.changed_fields.iter().map(|f| f.label()).collect();
                    println!(
                        "{},{},{},{},{},{}",
                        csv_esc(&d.state.to_string()),
                        csv_esc(e.category.display_name()),
                        csv_esc(&e.entry_name),
                        csv_esc(&fields.join(";")),
                        csv_esc(e.image_path.as_deref().unwrap_or("")),
                        csv_esc(&e.launch_location),
                    );
                }
            }
        }
        OutputFormat::Table => {
            println!(
                "Baseline: {} | Added: {} | Modified: {} | Removed: {}",
                report.baseline_created_at,
                report.added_count,
                report.changed_count,
                report.removed_count
            );
            println!("{}", "-".repeat(120));
            for d in &report.entries {
                if let Some(e) = d.primary() {
                    let tag = match d.state {
                        EntryDiffState::Added => "[+ ADDED]",
                        EntryDiffState::Changed => "[~ MODIFIED]",
                        EntryDiffState::Removed => "[- REMOVED]",
                        EntryDiffState::Unchanged => "[= SAME]",
                    };
                    let fields: Vec<&str> = d.changed_fields.iter().map(|f| f.label()).collect();
                    let detail = if fields.is_empty() {
                        String::new()
                    } else {
                        format!(" ({})", fields.join(", "))
                    };
                    println!(
                        "{:<13} {:<16} {:<28} {}{}",
                        tag,
                        trunc(e.category.display_name(), 15),
                        trunc(&e.entry_name, 27),
                        e.image_path.as_deref().unwrap_or(&e.raw_command),
                        detail
                    );
                }
            }
        }
    }
    Ok(())
}

fn csv_esc(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn trunc(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}
