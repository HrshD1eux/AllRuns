// Copyright (C) 2026 HrshD1eux <hrshd1eux@proton.me>
// SPDX-License-Identifier: GPL-3.0-only

use crate::model::{
    AsepCategory, AsepEntry, EntrySource, EntryStatus, PeMetadata, RegistryHive, SignatureInfo,
    SignatureStatus, TrustSource, VirusTotalInfo, Wow64Arch, compute_entry_id,
};
use crate::snapshot::{SNAPSHOT_SCHEMA_VERSION, Snapshot, SnapshotError, SnapshotHeader};
use chrono::Utc;
use quick_xml::Reader;
use quick_xml::events::Event;

/// Parses a Sysinternals Autoruns XML `.arn` / `autorunsc -x` export into an AllRuns `Snapshot`.
pub fn parse_arn_xml(raw_bytes: &[u8]) -> Result<Snapshot, SnapshotError> {
    let text = decode_xml_bytes(raw_bytes);
    let trimmed = text.trim_start_matches('\u{feff}').trim();

    if !trimmed.starts_with('<') {
        return Err(SnapshotError::UnsupportedArn(
            "Binary Sysinternals .arn format detected; please export from Autoruns/autorunsc as XML (.arn/.xml) for diffing."
                .to_string(),
        ));
    }

    let mut reader = Reader::from_str(trimmed);
    reader.config_mut().trim_text(true);

    let mut entries = Vec::new();
    let mut current_tag = String::new();
    let mut in_item = false;
    let mut fields = ArnItemFields::default();

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let tag = String::from_utf8_lossy(e.name().as_ref()).to_ascii_lowercase();
                if tag == "item" {
                    in_item = true;
                    fields = ArnItemFields::default();
                } else if in_item {
                    current_tag = tag;
                }
            }
            Ok(Event::End(e)) => {
                let tag = String::from_utf8_lossy(e.name().as_ref()).to_ascii_lowercase();
                if tag == "item" && in_item {
                    if let Some(entry) = std::mem::take(&mut fields).into_entry() {
                        entries.push(entry);
                    }
                    in_item = false;
                }
                current_tag.clear();
            }
            Ok(Event::Text(t)) => {
                if !in_item || current_tag.is_empty() {
                    continue;
                }
                let val = t.unescape().unwrap_or_default().trim().to_string();
                match current_tag.as_str() {
                    "location" => fields.location = Some(val),
                    "itemname" => fields.item_name = Some(val),
                    "enabled" => fields.enabled = Some(val),
                    "category" => fields.category = Some(val),
                    "description" => fields.description = Some(val),
                    "company" => fields.company = Some(val),
                    "signer" => fields.signer = Some(val),
                    "version" => fields.version = Some(val),
                    "imagepath" => fields.image_path = Some(val),
                    "launchstring" => fields.launch_string = Some(val),
                    "md5hash" | "md5" => fields.md5 = Some(val),
                    "sha1hash" | "sha-1" | "sha1" => fields.sha1 = Some(val),
                    "sha256hash" | "sha-256" | "sha256" => fields.sha256 = Some(val),
                    "imphash" | "imp" => fields.imphash = Some(val),
                    _ => {}
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(SnapshotError::UnsupportedArn(format!(
                    "Invalid XML in .arn file: {e}"
                )));
            }
            _ => {}
        }
    }

    Ok(Snapshot {
        header: SnapshotHeader {
            schema_version: SNAPSHOT_SCHEMA_VERSION,
            app_version: "sysinternals-arn-import".to_string(),
            created_at: Utc::now(),
            hostname: "imported-arn".to_string(),
            os_arch: std::env::consts::ARCH.to_string(),
            is_elevated: false,
            note: Some("Imported from Sysinternals Autoruns XML (.arn)".to_string()),
        },
        entries,
    })
}

#[derive(Default)]
struct ArnItemFields {
    location: Option<String>,
    item_name: Option<String>,
    enabled: Option<String>,
    category: Option<String>,
    description: Option<String>,
    company: Option<String>,
    signer: Option<String>,
    version: Option<String>,
    image_path: Option<String>,
    launch_string: Option<String>,
    md5: Option<String>,
    sha1: Option<String>,
    sha256: Option<String>,
    imphash: Option<String>,
}

impl ArnItemFields {
    fn into_entry(self) -> Option<AsepEntry> {
        let entry_name = self.item_name?;
        let launch_location = self.location.unwrap_or_else(|| "Unknown".to_string());
        let category = self
            .category
            .as_deref()
            .and_then(AsepCategory::parse_loose)
            .unwrap_or(AsepCategory::Logon);
        let enabled = !self
            .enabled
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("disabled") || s.eq_ignore_ascii_case("false"));

        let signer_clean = self.signer.filter(|s| !s.is_empty());
        let (sig_status, subject_cn, is_ms) = match &signer_clean {
            Some(s) if s.to_ascii_lowercase().contains("(verified)") => {
                let cn = s.split("(Verified)").next().unwrap_or(s).trim().to_string();
                let ms = cn.to_ascii_lowercase().contains("microsoft");
                (SignatureStatus::Verified, Some(cn), ms)
            }
            Some(s) if s.to_ascii_lowercase().contains("not verified") => {
                (SignatureStatus::Unsigned, None, false)
            }
            Some(s) => {
                let ms = s.to_ascii_lowercase().contains("microsoft");
                (SignatureStatus::Verified, Some(s.clone()), ms)
            }
            None => (SignatureStatus::Unknown, None, false),
        };

        let raw_command = self
            .launch_string
            .clone()
            .or_else(|| self.image_path.clone())
            .unwrap_or_default();

        let status = if !enabled {
            EntryStatus::Disabled
        } else if self
            .image_path
            .as_deref()
            .is_some_and(|p| p.to_ascii_lowercase().starts_with("file not found"))
        {
            EntryStatus::MissingFile
        } else {
            EntryStatus::Enabled
        };

        let arch = if launch_location.to_ascii_lowercase().contains("wow6432node")
            || launch_location.to_ascii_lowercase().contains("(x86)")
        {
            Wow64Arch::X86
        } else {
            Wow64Arch::X64
        };

        let id = compute_entry_id(category, &launch_location, &entry_name, arch);

        Some(AsepEntry {
            id,
            category,
            entry_name: entry_name.clone(),
            description: self.description.clone(),
            publisher: self.company.clone().or_else(|| subject_cn.clone()),
            image_path: self.image_path,
            raw_command,
            arguments: None,
            launch_location: launch_location.clone(),
            status,
            enabled,
            arch,
            clsid: None,
            signature: SignatureInfo {
                status: sig_status,
                trust_source: if sig_status.is_trusted() {
                    TrustSource::EmbeddedAuthenticode
                } else {
                    TrustSource::Unknown
                },
                subject_cn,
                issuer_cn: None,
                is_microsoft: is_ms,
                is_os_component: false,
                timestamp: None,
                error_detail: None,
            },
            pe_metadata: PeMetadata {
                company_name: self.company,
                file_description: self.description,
                file_version: self.version,
                product_name: None,
                original_filename: None,
                pe_arch: None,
            },
            file_size: None,
            file_modified: None,
            sha256: self.sha256.filter(|s| !s.is_empty()),
            md5: self.md5.filter(|s| !s.is_empty()),
            sha1: self.sha1.filter(|s| !s.is_empty()),
            imphash: self.imphash.filter(|s| !s.is_empty()),
            vt: VirusTotalInfo::default(),
            risk_flags: Vec::new(),
            running_pids: Vec::new(),
            source: EntrySource::RegistryValue {
                hive: RegistryHive::Hklm,
                key_path: launch_location,
                value_name: entry_name,
                wow64_64: arch != Wow64Arch::X86,
                disabled_subkey: None,
            },
        })
    }
}

fn decode_xml_bytes(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let mut units = Vec::with_capacity((bytes.len() - 2) / 2);
        for c in bytes[2..].chunks_exact(2) {
            units.push(u16::from_le_bytes([c[0], c[1]]));
        }
        String::from_utf16_lossy(&units)
    } else if bytes.starts_with(&[0xFE, 0xFF]) {
        let mut units = Vec::with_capacity((bytes.len() - 2) / 2);
        for c in bytes[2..].chunks_exact(2) {
            units.push(u16::from_be_bytes([c[0], c[1]]));
        }
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(bytes).to_string()
    }
}

/// Serializes entries as Sysinternals Autoruns XML `.arn` (`<autoruns><item>...</item></autoruns>`).
pub fn export_arn_xml(entries: &[AsepEntry]) -> String {
    let mut out = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<autoruns>\n");
    for e in entries {
        out.push_str("  <item>\n");
        push_xml_tag(&mut out, "location", &e.launch_location);
        push_xml_tag(&mut out, "itemname", &e.entry_name);
        push_xml_tag(
            &mut out,
            "enabled",
            if e.enabled { "enabled" } else { "disabled" },
        );
        push_xml_tag(&mut out, "category", e.category.display_name());
        let desc = e.display_description();
        if !desc.is_empty() {
            push_xml_tag(&mut out, "description", desc);
        }
        let pub_name = e.display_publisher();
        if !pub_name.is_empty() {
            push_xml_tag(&mut out, "company", pub_name);
        }
        if let Some(sub) = &e.signature.subject_cn {
            let prefix = if e.signature.status.is_trusted() {
                "(Verified) "
            } else {
                "(Not verified) "
            };
            push_xml_tag(&mut out, "signer", &format!("{prefix}{sub}"));
        }
        if let Some(ver) = &e.pe_metadata.file_version {
            push_xml_tag(&mut out, "version", ver);
        }
        if let Some(img) = &e.image_path {
            push_xml_tag(&mut out, "imagepath", img);
        }
        if !e.raw_command.is_empty() {
            push_xml_tag(&mut out, "launchstring", &e.raw_command);
        }
        if let Some(md5) = &e.md5 {
            push_xml_tag(&mut out, "md5hash", md5);
        }
        if let Some(sha1) = &e.sha1 {
            push_xml_tag(&mut out, "sha1hash", sha1);
        }
        if let Some(sha256) = &e.sha256 {
            push_xml_tag(&mut out, "sha256hash", sha256);
        }
        if let Some(imp) = &e.imphash {
            push_xml_tag(&mut out, "imphash", imp);
        }
        out.push_str("  </item>\n");
    }
    out.push_str("</autoruns>\n");
    out
}

fn push_xml_tag(out: &mut String, tag: &str, val: &str) {
    out.push_str("    <");
    out.push_str(tag);
    out.push('>');
    for ch in val.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if c.is_control() && c != '\t' && c != '\n' && c != '\r' => {}
            c => out.push(c),
        }
    }
    out.push_str("</");
    out.push_str(tag);
    out.push_str(">\n");
}
