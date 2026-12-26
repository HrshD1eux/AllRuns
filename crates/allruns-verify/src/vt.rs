// Copyright (C) 2026 HrshD1eux <hrshd1eux@proton.me>
// SPDX-License-Identifier: GPL-3.0-only

use allruns_core::{VirusTotalInfo, resolve_data_dir};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum VtError {
    #[error("VirusTotal API key is not configured (explicit opt-in required)")]
    MissingApiKey,
    #[error("HTTP request error: {0}")]
    Http(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("VirusTotal API error ({status}): {message}")]
    Api { status: u16, message: String },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct VtCacheFile {
    entries: HashMap<String, VirusTotalInfo>,
}

/// Opt-in VirusTotal v3 SHA-256 hash lookup client with persistent local JSON hash cache,
/// configurable rate pacing, and HTTP 429 `Retry-After` backoff (never uploads files).
pub struct VirusTotalClient {
    api_key: String,
    cache_path: PathBuf,
    cache: HashMap<String, VirusTotalInfo>,
    agent: ureq::Agent,
    min_interval: Duration,
    last_request: Option<Instant>,
}

impl VirusTotalClient {
    pub fn new(api_key: String) -> Result<Self, VtError> {
        Self::with_cache_path(api_key, resolve_data_dir().join("vt_cache.json"))
    }

    pub fn with_cache_path(api_key: String, cache_path: PathBuf) -> Result<Self, VtError> {
        if api_key.trim().is_empty() {
            return Err(VtError::MissingApiKey);
        }
        let cache = load_cache(&cache_path);
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(10))
            .timeout_read(Duration::from_secs(15))
            .user_agent(concat!("AllRuns/", env!("CARGO_PKG_VERSION")))
            .build();

        Ok(Self {
            api_key: api_key.trim().to_string(),
            cache_path,
            cache,
            agent,
            min_interval: Duration::from_millis(500),
            last_request: None,
        })
    }

    /// Configures strict pacing (e.g., 15.2s for VirusTotal free tier 4 req/min).
    pub fn set_min_interval(&mut self, interval: Duration) {
        self.min_interval = interval;
    }

    pub fn get_cached(&self, sha256: &str) -> Option<&VirusTotalInfo> {
        self.cache.get(&sha256.to_ascii_lowercase())
    }

    /// Queries VirusTotal v3 `/api/v3/files/{sha256}` if not already cached locally.
    pub fn lookup_hash(&mut self, sha256: &str) -> Result<VirusTotalInfo, VtError> {
        let key = sha256.to_ascii_lowercase();
        if let Some(cached) = self.cache.get(&key) {
            return Ok(cached.clone());
        }

        let url = format!("https://www.virustotal.com/api/v3/files/{key}");

        for attempt in 0..3 {
            if let Some(prev) = self.last_request {
                let elapsed = prev.elapsed();
                if elapsed < self.min_interval {
                    std::thread::sleep(self.min_interval - elapsed);
                }
            }
            self.last_request = Some(Instant::now());

            match self.agent.get(&url).set("x-apikey", &self.api_key).call() {
                Ok(resp) => {
                    let body: serde_json::Value = serde_json::from_reader(resp.into_reader())?;
                    let stats = &body["data"]["attributes"]["last_analysis_stats"];
                    let info = VirusTotalInfo {
                        queried: true,
                        malicious: stats["malicious"].as_u64().unwrap_or(0) as u32,
                        suspicious: stats["suspicious"].as_u64().unwrap_or(0) as u32,
                        harmless: stats["harmless"].as_u64().unwrap_or(0) as u32,
                        undetected: stats["undetected"].as_u64().unwrap_or(0) as u32,
                        permalink: Some(format!("https://www.virustotal.com/gui/file/{key}")),
                        checked_at: Some(Utc::now()),
                    };
                    self.cache.insert(key, info.clone());
                    self.save_cache();
                    return Ok(info);
                }
                Err(ureq::Error::Status(404, _)) => {
                    let info = VirusTotalInfo {
                        queried: true,
                        malicious: 0,
                        suspicious: 0,
                        harmless: 0,
                        undetected: 0,
                        permalink: Some(format!("https://www.virustotal.com/gui/file/{key}")),
                        checked_at: Some(Utc::now()),
                    };
                    self.cache.insert(key, info.clone());
                    self.save_cache();
                    return Ok(info);
                }
                Err(ureq::Error::Status(429, resp)) if attempt < 2 => {
                    let retry_secs = resp
                        .header("Retry-After")
                        .and_then(|v| v.parse::<u64>().ok())
                        .unwrap_or(16 * (attempt as u64 + 1));
                    std::thread::sleep(Duration::from_secs(retry_secs.min(65)));
                    continue;
                }
                Err(ureq::Error::Status(code, resp)) => {
                    let text = resp.into_string().unwrap_or_default();
                    return Err(VtError::Api {
                        status: code,
                        message: text,
                    });
                }
                Err(ureq::Error::Transport(t)) => {
                    return Err(VtError::Http(t.to_string()));
                }
            }
        }

        Err(VtError::Api {
            status: 429,
            message: "VirusTotal API rate limit exceeded after retries".to_string(),
        })
    }

    fn save_cache(&self) {
        if let Some(parent) = self.cache_path.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = std::fs::create_dir_all(parent);
        }
        let file = VtCacheFile {
            entries: self.cache.clone(),
        };
        if let Ok(json) = serde_json::to_string_pretty(&file) {
            let _ = std::fs::write(&self.cache_path, json);
        }
    }
}

fn load_cache(path: &Path) -> HashMap<String, VirusTotalInfo> {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return HashMap::new();
    };
    serde_json::from_str::<VtCacheFile>(&raw)
        .map(|f| f.entries)
        .unwrap_or_default()
}
