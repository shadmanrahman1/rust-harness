//! Server configuration and storage path resolution.

use std::path::{Path, PathBuf};

use rh_core::{ResolvePathOptions, RhConfig, resolve_paths};

/// Configuration for booting the Rust Harness HTTP/SSE/WebSocket server.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// TCP host address to bind (default `"127.0.0.1"`).
    pub host: String,
    /// TCP port to bind (`0` selects an ephemeral OS-assigned port).
    pub port: u16,
    /// Optional SQLite database URI (`sqlite:///...`) or filesystem path.
    /// Defaults to `<data_dir>/chat.db`.
    pub database_uri: Option<String>,
    /// Optional artifact directory for uploaded files and agent bundles.
    /// Defaults to `<data_dir>/artifacts`.
    pub artifact_dir: Option<PathBuf>,
    /// Optional configuration home override (`OMNIGENT_CONFIG_HOME`).
    pub config_home: Option<PathBuf>,
    /// Optional data directory override (`OMNIGENT_DATA_DIR`).
    pub data_dir: Option<PathBuf>,
    /// Directory holding the built React SPA (`omnigent/server/static/web-ui`).
    pub web_ui_dir: Option<PathBuf>,
    /// Optional URL mount prefix (e.g. `"/rust-harness"`).
    pub base_path: String,
    /// Auth mode (`"none"`, `"header"`, `"accounts"`, `"oidc"`).
    pub auth_mode: String,
    /// Whether the server may execute local background scheduled tasks.
    pub scheduler_enabled: bool,
    /// Whether `OMNIGENT_HIDE_COST` hides USD spend figures from API responses.
    pub hide_cost: bool,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            port: 6768,
            database_uri: None,
            artifact_dir: None,
            config_home: None,
            data_dir: None,
            web_ui_dir: detect_default_web_ui_dir(),
            base_path: String::new(),
            auth_mode: "none".to_string(),
            scheduler_enabled: true,
            hide_cost: std::env::var("OMNIGENT_HIDE_COST")
                .map(|v| matches!(v.as_str(), "1" | "true" | "TRUE"))
                .unwrap_or(false),
        }
    }
}

impl ServerConfig {
    /// Resolve the SQLite backing path from `database_uri` or `data_dir`.
    /// Returns `None` when `":memory:"` is explicitly requested.
    pub fn resolve_db_path(&self) -> Option<PathBuf> {
        if let Some(uri) = self.database_uri.as_deref() {
            let trimmed = uri.trim();
            if trimmed == ":memory:" || trimmed == "sqlite:///:memory:" {
                return None;
            }
            if let Some(rest) = trimmed.strip_prefix("sqlite:///") {
                return Some(PathBuf::from(rest));
            }
            if let Some(rest) = trimmed.strip_prefix("sqlite://") {
                return Some(PathBuf::from(rest));
            }
            return Some(PathBuf::from(trimmed));
        }
        let opts = ResolvePathOptions {
            config_home_override: self.config_home.clone(),
            data_dir_override: self.data_dir.clone(),
            ..Default::default()
        };
        let fallback_dir = resolve_paths(&opts)
            .map(|p| p.data_dir)
            .unwrap_or_else(|_| PathBuf::from("."));
        let data_dir = self.data_dir.clone().unwrap_or(fallback_dir);
        Some(data_dir.join("chat.db"))
    }

    /// Resolve the artifact storage directory.
    pub fn resolve_artifact_dir(&self) -> PathBuf {
        if let Some(ref dir) = self.artifact_dir {
            return dir.clone();
        }
        let opts = ResolvePathOptions {
            config_home_override: self.config_home.clone(),
            data_dir_override: self.data_dir.clone(),
            ..Default::default()
        };
        let fallback_dir = resolve_paths(&opts)
            .map(|p| p.data_dir)
            .unwrap_or_else(|_| PathBuf::from("."));
        let data_dir = self.data_dir.clone().unwrap_or(fallback_dir);
        data_dir.join("artifacts")
    }

    /// Resolve normalized `base_path` (either empty or leading-slash without trailing slash).
    pub fn normalized_base_path(&self) -> String {
        let trimmed = self.base_path.trim().trim_matches('/');
        if trimmed.is_empty() {
            String::new()
        } else {
            format!("/{trimmed}")
        }
    }

    /// Resolve [`RhConfig`] paths using config/data overrides when provided.
    pub fn resolve_rh_config(&self) -> RhConfig {
        let mut cfg = RhConfig::default();
        if let Some(ref uri) = self.database_uri {
            cfg.raw
                .insert("database_uri".to_string(), serde_json::json!(uri));
        }
        if let Some(ref art) = self.artifact_dir {
            cfg.raw.insert(
                "artifact_location".to_string(),
                serde_json::json!(art.to_string_lossy().into_owned()),
            );
        }
        cfg
    }
}

/// Detect `omnigent/server/static/web-ui` relative to current dir or executable if present.
pub fn detect_default_web_ui_dir() -> Option<PathBuf> {
    for env_key in ["RH_WEB_UI_DIR", "OMNIGENT_WEB_UI_DIR"] {
        if let Ok(raw) = std::env::var(env_key) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                let p = PathBuf::from(trimmed);
                if p.join("index.html").is_file() {
                    return Some(p);
                }
            }
        }
    }
    let candidates = [
        PathBuf::from("omnigent/server/static/web-ui"),
        PathBuf::from("../omnigent/server/static/web-ui"),
        PathBuf::from("../../omnigent/server/static/web-ui"),
    ];
    for candidate in candidates {
        if candidate.join("index.html").is_file() {
            return Some(candidate);
        }
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(parent) = exe.parent()
    {
        for rel in ["web-ui", "../share/rust-harness/web-ui"] {
            let p = parent.join(rel);
            if p.join("index.html").is_file() {
                return Some(p);
            }
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let p = PathBuf::from(home).join(".local/share/rust-harness/web-ui");
        if p.join("index.html").is_file() {
            return Some(p);
        }
    }
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        let p = PathBuf::from(local_app_data).join("rust-harness/web-ui");
        if p.join("index.html").is_file() {
            return Some(p);
        }
    }
    None
}

/// Helper to normalize an arbitrary path check.
pub fn is_valid_web_ui_dir(path: Option<&Path>) -> bool {
    path.is_some_and(|p| p.join("index.html").is_file())
}
