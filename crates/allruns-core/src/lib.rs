// Copyright (C) 2026 HrshD1eux <hrshd1eux@proton.me>
// SPDX-License-Identifier: GPL-3.0-only

pub mod arn;
pub mod boot_guard;
pub mod filter;
pub mod model;
pub mod resolver;
pub mod snapshot;
pub mod undo;

pub use arn::{export_arn_xml, parse_arn_xml};
pub use boot_guard::{BootGuardAssessment, GuardSeverity, assess_boot_guard};
pub use filter::{CompiledQuery, FilterOptions, matches_filters};
pub use model::{
    AsepCategory, AsepEntry, EntryDiffState, EntrySource, EntryStatus, PeMachine, PeMetadata,
    RegistryHive, RiskFlag, SignatureInfo, SignatureStatus, TrustSource, ValueListKind,
    VirusTotalInfo, Wow64Arch, compute_entry_id,
};
pub use resolver::{
    ClsidLookup, EnvProvider, OsEnvProvider, OsPathProbe, PathProbe, ResolvedTarget,
    StaticEnvProvider, expand_env_portable, expand_env_vars, extract_clsid, normalize_native_path,
    resolve_command_line, resolve_lnk_target, split_argv, split_argv_portable,
};
pub use snapshot::{
    DiffChangeField, DiffEntry, DiffReport, SNAPSHOT_SCHEMA_VERSION, Snapshot, SnapshotError,
    SnapshotHeader, diff_snapshots,
};
pub use undo::{
    SerializedRegValue, UndoActionKind, UndoError, UndoLedger, UndoLogFile, UndoPayload,
    UndoRecord, decode_hex, encode_hex, is_portable_mode, new_undo_id, resolve_data_dir,
};
