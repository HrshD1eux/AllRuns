// Copyright (C) 2026 HrshD1eux <hrshd1eux@proton.me>
// SPDX-License-Identifier: GPL-3.0-only

use crate::model::{
    AsepCategory, AsepEntry, EntryDiffState, EntryStatus, SignatureStatus, Wow64Arch,
};
use regex::Regex;

/// Toolbar and filter-bar state shared across UI and CLI.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FilterOptions {
    pub hide_microsoft: bool,
    pub hide_windows: bool,
    pub hide_vt_clean: bool,
    pub unsigned_only: bool,
    pub category: Option<AsepCategory>,
    pub query: String,
}

#[derive(Debug, Clone)]
enum QueryPredicate {
    Text(String),
    ExcludeText(String),
    Not(Box<QueryPredicate>),
    Regex(Regex),
    ExcludeRegex(Regex),
    Category(AsepCategory),
    Sig(SigFilter),
    StateEnabled(bool),
    StateRunning,
    StatusMissing,
    StatusOrphaned,
    DiffState(EntryDiffState),
    Arch(Wow64Arch),
    VtMin(u32),
    VtExact(u32),
}

#[derive(Debug, Clone, Copy)]
enum SigFilter {
    Unsigned,
    Invalid,
    Microsoft,
    Verified,
    Catalog,
    Trusted,
}

/// Parsed query expression evaluated quickly in memory.
#[derive(Debug, Clone, Default)]
pub struct CompiledQuery {
    predicates: Vec<QueryPredicate>,
}

impl CompiledQuery {
    pub fn parse(raw: &str) -> Self {
        let tokens = tokenize_query(raw);
        let mut predicates = Vec::with_capacity(tokens.len());

        for tok in tokens {
            let (negated, body) = if let Some(rest) = tok.strip_prefix('-') {
                if rest.is_empty() {
                    continue;
                }
                (true, rest)
            } else {
                (false, tok.as_str())
            };

            if let Some(pred) = parse_structured_predicate(body) {
                predicates.push(if negated {
                    QueryPredicate::Not(Box::new(pred))
                } else {
                    pred
                });
                continue;
            }

            if body.len() >= 2 && body.starts_with('/') && body.ends_with('/') {
                let pat = &body[1..body.len() - 1];
                if let Ok(re) = Regex::new(&format!("(?i){pat}")) {
                    predicates.push(if negated {
                        QueryPredicate::ExcludeRegex(re)
                    } else {
                        QueryPredicate::Regex(re)
                    });
                    continue;
                }
            }

            if let Some(pat) = body.strip_prefix("re:")
                && let Ok(re) = Regex::new(&format!("(?i){pat}"))
            {
                predicates.push(if negated {
                    QueryPredicate::ExcludeRegex(re)
                } else {
                    QueryPredicate::Regex(re)
                });
                continue;
            }

            let lowered = body.to_ascii_lowercase();
            predicates.push(if negated {
                QueryPredicate::ExcludeText(lowered)
            } else {
                QueryPredicate::Text(lowered)
            });
        }

        Self { predicates }
    }

    pub fn matches(&self, entry: &AsepEntry, diff_state: Option<EntryDiffState>) -> bool {
        self.predicates
            .iter()
            .all(|pred| eval_predicate(pred, entry, diff_state))
    }
}

fn eval_predicate(
    pred: &QueryPredicate,
    entry: &AsepEntry,
    diff_state: Option<EntryDiffState>,
) -> bool {
    match pred {
        QueryPredicate::Text(needle) => entry_contains(entry, needle, true),
        QueryPredicate::ExcludeText(needle) => {
            if needle == "microsoft" && entry.is_microsoft_entry() {
                return false;
            }
            !entry_contains(entry, needle, false)
        }
        QueryPredicate::Not(inner) => !eval_predicate(inner, entry, diff_state),
        QueryPredicate::Regex(re) => entry_matches_regex(entry, re),
        QueryPredicate::ExcludeRegex(re) => !entry_matches_regex(entry, re),
        QueryPredicate::Category(cat) => entry.category == *cat,
        QueryPredicate::Sig(sf) => match sf {
            SigFilter::Unsigned => entry.signature.status == SignatureStatus::Unsigned,
            SigFilter::Invalid => matches!(
                entry.signature.status,
                SignatureStatus::InvalidSignature | SignatureStatus::Revoked
            ),
            SigFilter::Microsoft => entry.is_microsoft_entry(),
            SigFilter::Verified => entry.signature.status == SignatureStatus::Verified,
            SigFilter::Catalog => entry.signature.status == SignatureStatus::CatalogVerified,
            SigFilter::Trusted => entry.signature.status.is_trusted(),
        },
        QueryPredicate::StateEnabled(want) => entry.enabled == *want,
        QueryPredicate::StateRunning => !entry.running_pids.is_empty(),
        QueryPredicate::StatusMissing => entry.status == EntryStatus::MissingFile,
        QueryPredicate::StatusOrphaned => entry.status == EntryStatus::Orphaned,
        QueryPredicate::DiffState(wanted) => diff_state == Some(*wanted),
        QueryPredicate::Arch(arch) => entry.arch == *arch,
        QueryPredicate::VtMin(min) => entry.vt.queried && entry.vt.malicious >= *min,
        QueryPredicate::VtExact(exact) => entry.vt.queried && entry.vt.malicious == *exact,
    }
}

/// Evaluates `FilterOptions` + compiled query against an entry.
pub fn matches_filters(
    entry: &AsepEntry,
    diff_state: Option<EntryDiffState>,
    opts: &FilterOptions,
    compiled: &CompiledQuery,
) -> bool {
    if let Some(cat) = opts.category
        && entry.category != cat
    {
        return false;
    }
    if opts.hide_microsoft && entry.is_microsoft_entry() {
        return false;
    }
    if opts.hide_windows && entry.is_windows_entry() {
        return false;
    }
    if opts.hide_vt_clean && entry.vt.is_clean() {
        return false;
    }
    if opts.unsigned_only && entry.signature.status.is_trusted() {
        return false;
    }
    compiled.matches(entry, diff_state)
}

fn parse_structured_predicate(token: &str) -> Option<QueryPredicate> {
    let (key, val) = token.split_once(':')?;
    let val_lower = val.trim().to_ascii_lowercase();
    match key.to_ascii_lowercase().as_str() {
        "cat" | "category" => AsepCategory::parse_loose(&val_lower).map(QueryPredicate::Category),
        "sig" | "signer" => match val_lower.as_str() {
            "unsigned" | "notsigned" => Some(QueryPredicate::Sig(SigFilter::Unsigned)),
            "invalid" | "revoked" => Some(QueryPredicate::Sig(SigFilter::Invalid)),
            "microsoft" | "ms" => Some(QueryPredicate::Sig(SigFilter::Microsoft)),
            "verified" => Some(QueryPredicate::Sig(SigFilter::Verified)),
            "catalog" => Some(QueryPredicate::Sig(SigFilter::Catalog)),
            "trusted" | "signed" => Some(QueryPredicate::Sig(SigFilter::Trusted)),
            _ => None,
        },
        "state" => match val_lower.as_str() {
            "enabled" | "on" | "active" => Some(QueryPredicate::StateEnabled(true)),
            "disabled" | "off" => Some(QueryPredicate::StateEnabled(false)),
            "running" | "live" => Some(QueryPredicate::StateRunning),
            _ => None,
        },
        "status" => match val_lower.as_str() {
            "missing" | "missing_file" => Some(QueryPredicate::StatusMissing),
            "orphaned" => Some(QueryPredicate::StatusOrphaned),
            "added" => Some(QueryPredicate::DiffState(EntryDiffState::Added)),
            "changed" | "modified" => Some(QueryPredicate::DiffState(EntryDiffState::Changed)),
            "removed" => Some(QueryPredicate::DiffState(EntryDiffState::Removed)),
            "unchanged" => Some(QueryPredicate::DiffState(EntryDiffState::Unchanged)),
            _ => None,
        },
        "arch" => match val_lower.as_str() {
            "x64" | "64" => Some(QueryPredicate::Arch(Wow64Arch::X64)),
            "x86" | "32" => Some(QueryPredicate::Arch(Wow64Arch::X86)),
            _ => None,
        },
        "vt" => {
            if let Some(num) = val_lower.strip_prefix(">=") {
                num.parse::<u32>().ok().map(QueryPredicate::VtMin)
            } else if let Some(num) = val_lower.strip_prefix('>') {
                num.parse::<u32>()
                    .ok()
                    .map(|n| QueryPredicate::VtMin(n.saturating_add(1)))
            } else {
                val_lower.parse::<u32>().ok().map(QueryPredicate::VtExact)
            }
        }
        _ => None,
    }
}

fn entry_contains(entry: &AsepEntry, needle_lower: &str, include_location: bool) -> bool {
    let fields = [
        Some(entry.entry_name.as_str()),
        entry.description.as_deref(),
        entry.pe_metadata.file_description.as_deref(),
        entry.publisher.as_deref(),
        entry.signature.subject_cn.as_deref(),
        entry.pe_metadata.company_name.as_deref(),
        entry.image_path.as_deref(),
        Some(entry.raw_command.as_str()),
        entry.arguments.as_deref(),
        include_location.then_some(entry.launch_location.as_str()),
        entry.sha256.as_deref(),
        entry.md5.as_deref(),
        entry.sha1.as_deref(),
        entry.imphash.as_deref(),
        entry.clsid.as_deref(),
        Some(entry.category.display_name()),
    ];
    fields
        .into_iter()
        .flatten()
        .any(|s| s.to_ascii_lowercase().contains(needle_lower))
}

fn entry_matches_regex(entry: &AsepEntry, re: &Regex) -> bool {
    let fields = [
        Some(entry.entry_name.as_str()),
        entry.description.as_deref(),
        entry.pe_metadata.file_description.as_deref(),
        entry.signature.subject_cn.as_deref(),
        entry.image_path.as_deref(),
        Some(entry.raw_command.as_str()),
        entry.arguments.as_deref(),
        Some(entry.launch_location.as_str()),
    ];
    fields.into_iter().flatten().any(|s| re.is_match(s))
}

fn tokenize_query(raw: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    for ch in raw.chars() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
            }
            c if c.is_whitespace() && !in_quotes => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            c => current.push(c),
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}
