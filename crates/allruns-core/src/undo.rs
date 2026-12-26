// Copyright (C) 2026 HrshD1eux <hrshd1eux@proton.me>
// SPDX-License-Identifier: GPL-3.0-only

use crate::model::{AsepCategory, RegistryHive, ValueListKind};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum UndoError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Undo record '{0}' not found")]
    NotFound(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UndoActionKind {
    Disable,
    Enable,
    Delete,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SerializedRegValue {
    pub name: String,
    pub value_type: u32,
    pub data_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum UndoPayload {
    RegistryValue {
        hive: RegistryHive,
        key_path: String,
        value_name: String,
        value_type: u32,
        data_hex: String,
        wow64_64: bool,
        disabled_subkey: Option<String>,
    },
    RegistryValueItem {
        hive: RegistryHive,
        key_path: String,
        value_name: String,
        item_value: String,
        delimiter: ValueListKind,
        wow64_64: bool,
        original_index: usize,
    },
    RegistryKey {
        hive: RegistryHive,
        key_path: String,
        wow64_64: bool,
        values: Vec<SerializedRegValue>,
        disabled_subkey: Option<String>,
    },
    ServiceStartType {
        service_name: String,
        previous_start_type: u32,
    },
    ServiceDeleted {
        service_name: String,
        display_name: Option<String>,
        image_path: Option<String>,
        start_type: u32,
        service_type: u32,
    },
    ScheduledTask {
        task_path: String,
        previous_enabled: bool,
        exported_xml: Option<String>,
    },
    StartupFile {
        original_path: String,
        backup_path: String,
    },
    WmiSubscription {
        namespace: String,
        filter_name: String,
        filter_query: Option<String>,
        filter_event_namespace: Option<String>,
        consumer_name: String,
        consumer_type: String,
        consumer_command: Option<String>,
        consumer_script_engine: Option<String>,
        consumer_script_text: Option<String>,
        consumer_script_file: Option<String>,
        was_bound: bool,
    },
    BitsJob {
        job_id: String,
        display_name: String,
        notify_program: Option<String>,
        notify_params: Option<String>,
        files: Vec<(String, String)>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UndoRecord {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    pub entry_id: String,
    pub entry_name: String,
    pub category: AsepCategory,
    pub launch_location: String,
    pub action: UndoActionKind,
    pub payload: UndoPayload,
    pub reverted: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UndoLogFile {
    pub schema_version: u32,
    pub records: Vec<UndoRecord>,
}

/// Returns true if portable mode marker `allruns.portable` exists next to the executable.
pub fn is_portable_mode() -> bool {
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        return dir.join("allruns.portable").exists();
    }
    false
}

/// Resolves the active AllRuns data directory:
/// - `<exe_dir>\data` when `allruns.portable` is present
/// - `%LOCALAPPDATA%\AllRuns` otherwise.
pub fn resolve_data_dir() -> PathBuf {
    if is_portable_mode()
        && let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        return dir.join("data");
    }
    if let Some(base) = directories::BaseDirs::new() {
        return base.data_local_dir().join("AllRuns");
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        return PathBuf::from(local).join("AllRuns");
    }
    PathBuf::from("data")
}

/// Persistent undo ledger backed by `undo_log.json`.
#[derive(Debug, Clone)]
pub struct UndoLedger {
    path: PathBuf,
}

impl UndoLedger {
    pub fn default_location() -> Self {
        Self {
            path: resolve_data_dir().join("undo_log.json"),
        }
    }

    pub fn at_path(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn load(&self) -> Result<UndoLogFile, UndoError> {
        if !self.path.exists() {
            return Ok(UndoLogFile {
                schema_version: 1,
                records: Vec::new(),
            });
        }
        let raw = std::fs::read_to_string(&self.path)?;
        let log: UndoLogFile = serde_json::from_str(&raw)?;
        Ok(log)
    }

    pub fn save(&self, log: &UndoLogFile) -> Result<(), UndoError> {
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = self.path.with_extension("json.tmp");
        let json = serde_json::to_string_pretty(log)?;
        std::fs::write(&tmp, json)?;
        std::fs::rename(&tmp, &self.path)?;
        Ok(())
    }

    pub fn append(&self, record: UndoRecord) -> Result<(), UndoError> {
        let mut log = self.load()?;
        log.schema_version = 1;
        log.records.push(record);
        self.save(&log)
    }

    pub fn mark_reverted(&self, record_id: &str) -> Result<(), UndoError> {
        let mut log = self.load()?;
        let rec = log
            .records
            .iter_mut()
            .find(|r| r.id == record_id)
            .ok_or_else(|| UndoError::NotFound(record_id.to_string()))?;
        rec.reverted = true;
        self.save(&log)
    }

    pub fn active_records(&self) -> Result<Vec<UndoRecord>, UndoError> {
        let log = self.load()?;
        Ok(log.records.into_iter().filter(|r| !r.reverted).collect())
    }
}

/// Encodes raw bytes to lowercase hex without extra dependencies.
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decodes lowercase/uppercase hex into bytes.
pub fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    let bytes = hex.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = from_hex_nibble(pair[0])?;
        let lo = from_hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

const fn from_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Generates a unique timestamped undo record ID.
pub fn new_undo_id(entry_id: &str) -> String {
    let nanos = Utc::now().timestamp_nanos_opt().unwrap_or_default();
    format!("{nanos}-{entry_id}")
}
