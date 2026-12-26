// Copyright (C) 2026 HrshD1eux <hrshd1eux@proton.me>
// SPDX-License-Identifier: GPL-3.0-only

use crate::model::{AsepEntry, EntryDiffState};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use thiserror::Error;

pub const SNAPSHOT_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Error)]
pub enum SnapshotError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Unsupported snapshot schema version {0} (expected {SNAPSHOT_SCHEMA_VERSION})")]
    UnsupportedSchema(u32),
    #[error("{0}")]
    UnsupportedArn(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotHeader {
    pub schema_version: u32,
    pub app_version: String,
    pub created_at: DateTime<Utc>,
    pub hostname: String,
    pub os_arch: String,
    pub is_elevated: bool,
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub header: SnapshotHeader,
    pub entries: Vec<AsepEntry>,
}

impl Snapshot {
    pub fn new(entries: Vec<AsepEntry>, is_elevated: bool, note: Option<String>) -> Self {
        let hostname = std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .unwrap_or_else(|_| "unknown".to_string());
        Self {
            header: SnapshotHeader {
                schema_version: SNAPSHOT_SCHEMA_VERSION,
                app_version: env!("CARGO_PKG_VERSION").to_string(),
                created_at: Utc::now(),
                hostname,
                os_arch: std::env::consts::ARCH.to_string(),
                is_elevated,
                note,
            },
            entries,
        }
    }

    pub fn save_to_file(&self, path: &Path) -> Result<(), SnapshotError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let is_arn_ext = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("arn") || e.eq_ignore_ascii_case("xml"));
        if is_arn_ext {
            let xml = crate::arn::export_arn_xml(&self.entries);
            std::fs::write(path, xml)?;
            return Ok(());
        }
        let json = serde_json::to_string_pretty(self)?;
        std::fs::write(path, json)?;
        Ok(())
    }

    pub fn load_from_file(path: &Path) -> Result<Self, SnapshotError> {
        let bytes = std::fs::read(path)?;
        let is_arn_ext = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("arn") || e.eq_ignore_ascii_case("xml"));
        if is_arn_ext || bytes.starts_with(&[0xFF, 0xFE]) || bytes.starts_with(b"<") {
            return crate::arn::parse_arn_xml(&bytes);
        }
        let data = String::from_utf8_lossy(&bytes);
        let snap: Self = serde_json::from_str(&data)?;
        if snap.header.schema_version != SNAPSHOT_SCHEMA_VERSION {
            return Err(SnapshotError::UnsupportedSchema(snap.header.schema_version));
        }
        Ok(snap)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffChangeField {
    ImagePath,
    Arguments,
    RawCommand,
    Sha256,
    Signer,
    Status,
    Enabled,
    Publisher,
}

impl DiffChangeField {
    pub const fn label(self) -> &'static str {
        match self {
            Self::ImagePath => "Image Path",
            Self::Arguments => "Arguments",
            Self::RawCommand => "Command Line",
            Self::Sha256 => "SHA-256",
            Self::Signer => "Signer",
            Self::Status => "Status",
            Self::Enabled => "Enabled",
            Self::Publisher => "Publisher",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffEntry {
    pub id: String,
    pub state: EntryDiffState,
    pub baseline: Option<AsepEntry>,
    pub current: Option<AsepEntry>,
    pub changed_fields: Vec<DiffChangeField>,
}

impl DiffEntry {
    /// Returns the most relevant `AsepEntry` for display (current if present, otherwise baseline).
    pub fn primary(&self) -> Option<&AsepEntry> {
        self.current.as_ref().or(self.baseline.as_ref())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffReport {
    pub baseline_created_at: DateTime<Utc>,
    pub current_created_at: DateTime<Utc>,
    pub added_count: usize,
    pub changed_count: usize,
    pub removed_count: usize,
    pub unchanged_count: usize,
    pub entries: Vec<DiffEntry>,
}

/// Deterministically compares a baseline snapshot against a current snapshot.
pub fn diff_snapshots(baseline: &Snapshot, current: &Snapshot) -> DiffReport {
    let mut base_map: BTreeMap<String, &AsepEntry> = BTreeMap::new();
    for entry in &baseline.entries {
        base_map.insert(entry.id.clone(), entry);
    }

    let mut curr_map: BTreeMap<String, &AsepEntry> = BTreeMap::new();
    for entry in &current.entries {
        curr_map.insert(entry.id.clone(), entry);
    }

    let mut diff_entries = Vec::new();
    let mut added_count = 0usize;
    let mut changed_count = 0usize;
    let mut removed_count = 0usize;
    let mut unchanged_count = 0usize;

    for (id, curr) in &curr_map {
        match base_map.get(id) {
            None => {
                added_count += 1;
                diff_entries.push(DiffEntry {
                    id: id.clone(),
                    state: EntryDiffState::Added,
                    baseline: None,
                    current: Some((*curr).clone()),
                    changed_fields: Vec::new(),
                });
            }
            Some(base) => {
                let changed_fields = compute_changed_fields(base, curr);
                if changed_fields.is_empty() {
                    unchanged_count += 1;
                    diff_entries.push(DiffEntry {
                        id: id.clone(),
                        state: EntryDiffState::Unchanged,
                        baseline: Some((*base).clone()),
                        current: Some((*curr).clone()),
                        changed_fields,
                    });
                } else {
                    changed_count += 1;
                    diff_entries.push(DiffEntry {
                        id: id.clone(),
                        state: EntryDiffState::Changed,
                        baseline: Some((*base).clone()),
                        current: Some((*curr).clone()),
                        changed_fields,
                    });
                }
            }
        }
    }

    for (id, base) in &base_map {
        if !curr_map.contains_key(id) {
            removed_count += 1;
            diff_entries.push(DiffEntry {
                id: id.clone(),
                state: EntryDiffState::Removed,
                baseline: Some((*base).clone()),
                current: None,
                changed_fields: Vec::new(),
            });
        }
    }

    // Deterministic ordering: Added -> Changed -> Removed -> Unchanged, then category & entry_name.
    diff_entries.sort_by(|a, b| {
        state_rank(a.state)
            .cmp(&state_rank(b.state))
            .then_with(|| {
                let ap = a.primary().map(|e| (e.category, e.entry_name.as_str()));
                let bp = b.primary().map(|e| (e.category, e.entry_name.as_str()));
                ap.cmp(&bp)
            })
            .then_with(|| a.id.cmp(&b.id))
    });

    DiffReport {
        baseline_created_at: baseline.header.created_at,
        current_created_at: current.header.created_at,
        added_count,
        changed_count,
        removed_count,
        unchanged_count,
        entries: diff_entries,
    }
}

const fn state_rank(state: EntryDiffState) -> u8 {
    match state {
        EntryDiffState::Added => 0,
        EntryDiffState::Changed => 1,
        EntryDiffState::Removed => 2,
        EntryDiffState::Unchanged => 3,
    }
}

fn compute_changed_fields(base: &AsepEntry, curr: &AsepEntry) -> Vec<DiffChangeField> {
    let mut fields = Vec::new();
    if !eq_opt_ci(base.image_path.as_deref(), curr.image_path.as_deref()) {
        fields.push(DiffChangeField::ImagePath);
    }
    if base.arguments != curr.arguments {
        fields.push(DiffChangeField::Arguments);
    }
    if base.raw_command != curr.raw_command {
        fields.push(DiffChangeField::RawCommand);
    }
    if base.sha256 != curr.sha256 && (base.sha256.is_some() || curr.sha256.is_some()) {
        fields.push(DiffChangeField::Sha256);
    }
    if base.signature.status != curr.signature.status
        || base.signature.subject_cn != curr.signature.subject_cn
    {
        fields.push(DiffChangeField::Signer);
    }
    if base.status != curr.status {
        fields.push(DiffChangeField::Status);
    }
    if base.enabled != curr.enabled {
        fields.push(DiffChangeField::Enabled);
    }
    if base.display_publisher() != curr.display_publisher() {
        fields.push(DiffChangeField::Publisher);
    }
    fields
}

fn eq_opt_ci(a: Option<&str>, b: Option<&str>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => x.eq_ignore_ascii_case(y),
        _ => false,
    }
}
