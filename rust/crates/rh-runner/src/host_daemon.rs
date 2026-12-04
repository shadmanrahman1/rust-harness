//! Host daemon identity, lockfiles, readiness inventory, skill/bundle discovery,
//! workspace helpers, and WebSocket tunnel frame codec.
//!
//! Mirrors `omnigent/host/identity.py`, `omnigent/host/daemon_lifecycle.py`,
//! `omnigent/host/skills.py`, `omnigent/host/frames.py`, and
//! `omnigent/runner/transports/ws_tunnel/frames.py`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use chrono::Utc;
use rh_core::{AgentSpec, parse_agent_spec_yaml, validate_agent_spec};
use rh_harnesses::registry::{
    AuthCheckHook, DefaultAuthCheckHook, HarnessCategory, HarnessReadiness, HarnessRegistry,
};
use rh_pty::{SandboxBackendKind, detect_containment_capability};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use thiserror::Error;
use uuid::Uuid;

use crate::workspace_fs::{
    DirectoryListing, FileReadResult, FsEntry, ListDirectoryOptions, ReadFileOptions, WorkspaceFs,
    WorkspaceFsError, WriteFileResult,
};
use crate::workspace_search::{
    ContentSearchOptions, ContentSearchResult, FuzzySearchOptions, FuzzySearchResult,
    WorkspaceSearchError, content_search_with_options, fuzzy_file_search_with_options,
};

/// Current WebSocket runner tunnel frame protocol major version.
pub const RUNNER_TUNNEL_PROTOCOL_VERSION: u32 = 1;

/// Maximum encoded size of a single WebSocket tunnel frame (16 MiB).
pub const RUNNER_TUNNEL_MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;

/// Default daemon record target marker for local single-host mode.
pub const LOCAL_DAEMON_TARGET: &str = "local";

/// Errors returned by [`HostDaemon`] and tunnel frame operations.
#[derive(Debug, Error)]
pub enum HostDaemonError {
    #[error("invalid host id {0:?}: expected a 32-char UUID")]
    InvalidHostId(String),

    #[error("daemon lock already held for target {target:?} (pid={holder_pid:?})")]
    LockContended {
        target: String,
        holder_pid: Option<u32>,
    },

    #[error("tunnel frame error: {0}")]
    TunnelFrame(String),

    #[error("workspace filesystem error: {0}")]
    WorkspaceFs(#[from] WorkspaceFsError),

    #[error("workspace search error: {0}")]
    WorkspaceSearch(#[from] WorkspaceSearchError),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Persistent host identity (`host_id` as 32-char lowercase UUID hex + human-readable `name`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostIdentity {
    pub host_id: String,
    pub name: String,
}

impl HostIdentity {
    /// Normalize and validate a UUID-shaped `host_id` into bare 32-char lowercase hex.
    pub fn normalize_host_id(raw: &str) -> Result<String, HostDaemonError> {
        let parsed = Uuid::parse_str(raw.trim())
            .map_err(|_| HostDaemonError::InvalidHostId(raw.to_string()))?;
        Ok(parsed.simple().to_string())
    }

    /// Generate a fresh host identity for `name`.
    pub fn generate(name: impl Into<String>) -> Self {
        Self {
            host_id: Uuid::new_v4().simple().to_string(),
            name: name.into(),
        }
    }
}

/// Token metadata bound to a host daemon or launched runner (redacted in `Debug`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostTokenMetadata {
    pub token_id: String,
    pub token: String,
    pub issued_at_epoch: i64,
}

impl fmt::Debug for HostTokenMetadata {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostTokenMetadata")
            .field("token_id", &self.token_id)
            .field("token", &"[REDACTED]")
            .field("issued_at_epoch", &self.issued_at_epoch)
            .finish()
    }
}

/// Registry metadata for a host daemon lock/record file (`<data-dir>/daemons/<digest>.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostLockRecord {
    pub pid: u32,
    pub target: String,
    pub mode: String,
    pub server_url: Option<String>,
    pub host_id: String,
    pub started_at: i64,
    #[serde(default)]
    pub token_id: Option<String>,
}

/// Capability tokens advertised by the host daemon in `Hello` frames.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostCapabilities {
    pub tokens: Vec<String>,
    pub sandbox_profiles: Vec<SandboxProfileDescriptor>,
    pub interactive_shells: Vec<String>,
}

impl Default for HostCapabilities {
    fn default() -> Self {
        Self::detect()
    }
}

impl HostCapabilities {
    /// Detect host capabilities including OS sandbox backend descriptors and shells.
    pub fn detect() -> Self {
        let cap = detect_containment_capability();
        let mut profiles = vec![
            SandboxProfileDescriptor {
                id: "linux_bwrap".to_string(),
                backend: SandboxBackendKind::LinuxBwrap,
                supported: cap.backend == SandboxBackendKind::LinuxBwrap,
                egress_capable: cap.backend == SandboxBackendKind::LinuxBwrap,
                strict_confinement: cap.backend == SandboxBackendKind::LinuxBwrap,
                notes: (cap.backend != SandboxBackendKind::LinuxBwrap)
                    .then(|| "requires Linux host with bubblewrap".to_string()),
            },
            SandboxProfileDescriptor {
                id: "darwin_seatbelt".to_string(),
                backend: SandboxBackendKind::DarwinSeatbelt,
                supported: cap.backend == SandboxBackendKind::DarwinSeatbelt,
                egress_capable: cap.backend == SandboxBackendKind::DarwinSeatbelt,
                strict_confinement: cap.backend == SandboxBackendKind::DarwinSeatbelt,
                notes: (cap.backend != SandboxBackendKind::DarwinSeatbelt)
                    .then(|| "requires macOS sandbox-exec".to_string()),
            },
            SandboxProfileDescriptor {
                id: "windows_job_object".to_string(),
                backend: SandboxBackendKind::WindowsJobObject,
                supported: cap.backend == SandboxBackendKind::WindowsJobObject,
                egress_capable: false,
                strict_confinement: false,
                notes: Some(
                    "process-tree & resource containment only; no filesystem/network isolation"
                        .to_string(),
                ),
            },
            SandboxProfileDescriptor {
                id: "none".to_string(),
                backend: SandboxBackendKind::None,
                supported: true,
                egress_capable: false,
                strict_confinement: false,
                notes: Some("unconfined caller process".to_string()),
            },
        ];
        // Sort active/supported profiles first for clear UI presentation.
        profiles.sort_by_key(|p| (!p.supported, !p.strict_confinement));

        let tokens = vec![
            "codex_side_chat".to_string(),
            "mcp_inventory".to_string(),
            "mcp_tools".to_string(),
            "plugins".to_string(),
            "skill_content".to_string(),
            "workflows".to_string(),
            "worktree_create_budget".to_string(),
            "clone_repository".to_string(),
            "session-event-ingest-v1".to_string(),
        ];

        Self {
            tokens,
            sandbox_profiles: profiles,
            interactive_shells: rh_core::installed_interactive_shells(),
        }
    }
}

/// Descriptor for an OS sandbox profile advertised by the host daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxProfileDescriptor {
    pub id: String,
    pub backend: SandboxBackendKind,
    pub supported: bool,
    pub egress_capable: bool,
    pub strict_confinement: bool,
    pub notes: Option<String>,
}

/// Summary of a discovered local skill (`SKILL.md`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillSummary {
    pub name: String,
    pub description: String,
    pub display_name: Option<String>,
    pub path: PathBuf,
    pub user_invocable: bool,
    pub source: String,
}

/// Summary of a discovered local agent bundle (`config.yaml`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentBundleSummary {
    pub name: String,
    pub description: Option<String>,
    pub harness: String,
    pub path: PathBuf,
    pub valid: bool,
    pub validation_errors: Vec<String>,
}

/// Point-in-time status snapshot for [`HostDaemon`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostStatus {
    pub host_id: String,
    pub name: String,
    pub pid: u32,
    pub target: String,
    pub lock_held: bool,
    pub capabilities: HostCapabilities,
    pub harness_readiness: Vec<HarnessReadiness>,
}

/// Typed WebSocket runner tunnel frames matching `omnigent/runner/transports/ws_tunnel/frames.py`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum RunnerTunnelFrame {
    #[serde(rename = "hello")]
    Hello {
        runner_version: String,
        frame_protocol_version: u32,
        #[serde(default)]
        harnesses: Vec<String>,
        #[serde(default)]
        envs: Vec<String>,
        #[serde(default)]
        telemetry_opt_out: bool,
        #[serde(default)]
        direct_attach_port: Option<u16>,
        #[serde(default)]
        direct_attach_token: Option<String>,
        #[serde(default)]
        capabilities: Vec<String>,
        #[serde(default)]
        connection_id: Option<String>,
    },
    #[serde(rename = "request")]
    Request {
        id: String,
        method: String,
        path: String,
        #[serde(default)]
        headers: Vec<[String; 2]>,
        #[serde(default)]
        query_string: String,
        #[serde(default)]
        body: Option<String>,
        #[serde(default = "default_utf8_encoding")]
        encoding: String,
        #[serde(default)]
        stream: bool,
    },
    #[serde(rename = "response.head")]
    ResponseHead {
        id: String,
        status: u16,
        #[serde(default)]
        headers: Vec<[String; 2]>,
    },
    #[serde(rename = "response.body")]
    ResponseBody {
        id: String,
        body: String,
        #[serde(default = "default_utf8_encoding")]
        encoding: String,
    },
    #[serde(rename = "response.end")]
    ResponseEnd {
        id: String,
        #[serde(default)]
        error: Option<String>,
    },
    #[serde(rename = "request.cancel")]
    RequestCancel {
        id: String,
        #[serde(default = "default_cancel_reason")]
        reason: String,
    },
    #[serde(rename = "ping")]
    Ping { ts: i64 },
    #[serde(rename = "pong")]
    Pong {
        ts: i64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        keep_warm: Option<bool>,
    },
    #[serde(rename = "ws.open")]
    WsOpen {
        ch_id: String,
        path: String,
        #[serde(default)]
        query_string: String,
    },
    #[serde(rename = "ws.frame")]
    WsFrame {
        ch_id: String,
        data: String,
        #[serde(default = "default_utf8_encoding")]
        encoding: String,
    },
    #[serde(rename = "ws.close")]
    WsClose {
        ch_id: String,
        #[serde(default = "default_ws_close_code")]
        code: u16,
        #[serde(default)]
        reason: String,
    },
    #[serde(rename = "event.ready")]
    EventReady,
    #[serde(rename = "event.batch")]
    EventBatch {
        id: String,
        session_id: String,
        events: Vec<JsonValue>,
    },
    #[serde(rename = "event.ack")]
    EventAck {
        id: String,
        applied: usize,
        #[serde(default)]
        error: Option<String>,
        #[serde(default)]
        retryable: bool,
    },
}

fn default_utf8_encoding() -> String {
    "utf-8".to_string()
}

fn default_cancel_reason() -> String {
    "client_disconnected".to_string()
}

fn default_ws_close_code() -> u16 {
    1000
}

impl RunnerTunnelFrame {
    /// Encode this frame as compact JSON, enforcing [`RUNNER_TUNNEL_MAX_MESSAGE_BYTES`].
    pub fn encode(&self) -> Result<String, HostDaemonError> {
        self.validate_encoding()?;
        let raw = serde_json::to_string(self)?;
        if raw.len() > RUNNER_TUNNEL_MAX_MESSAGE_BYTES {
            return Err(HostDaemonError::TunnelFrame(format!(
                "encoded frame size {} exceeds max {} bytes",
                raw.len(),
                RUNNER_TUNNEL_MAX_MESSAGE_BYTES
            )));
        }
        Ok(raw)
    }

    /// Decode and validate a JSON WebSocket tunnel frame.
    pub fn decode(raw: &str) -> Result<Self, HostDaemonError> {
        if raw.len() > RUNNER_TUNNEL_MAX_MESSAGE_BYTES {
            return Err(HostDaemonError::TunnelFrame(format!(
                "incoming frame size {} exceeds max {} bytes",
                raw.len(),
                RUNNER_TUNNEL_MAX_MESSAGE_BYTES
            )));
        }
        let frame: Self = serde_json::from_str(raw)
            .map_err(|err| HostDaemonError::TunnelFrame(format!("invalid frame JSON: {err}")))?;
        frame.validate_encoding()?;
        Ok(frame)
    }

    fn validate_encoding(&self) -> Result<(), HostDaemonError> {
        let enc = match self {
            Self::Request { encoding, .. }
            | Self::ResponseBody { encoding, .. }
            | Self::WsFrame { encoding, .. } => Some(encoding.as_str()),
            _ => None,
        };
        if let Some(e) = enc
            && !matches!(e, "utf-8" | "base64")
        {
            return Err(HostDaemonError::TunnelFrame(format!(
                "unsupported body encoding {e:?}; expected 'utf-8' or 'base64'"
            )));
        }
        Ok(())
    }
}

/// Host-side daemon coordinating identity, lockfiles, readiness, workspace ops, and discovery.
pub struct HostDaemon {
    identity: HostIdentity,
    data_dir: PathBuf,
    target: String,
    server_url: Option<String>,
    token: HostTokenMetadata,
    registry: HarnessRegistry,
    lock_file: Option<File>,
    lock_path: Option<PathBuf>,
}

impl HostDaemon {
    /// Create a [`HostDaemon`] using an explicit `identity`, `data_dir`, and optional `server_url`.
    pub fn new(
        identity: HostIdentity,
        data_dir: impl Into<PathBuf>,
        server_url: Option<String>,
    ) -> Result<Self, HostDaemonError> {
        let normalized_id = HostIdentity::normalize_host_id(&identity.host_id)?;
        let target = server_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(LOCAL_DAEMON_TARGET)
            .to_string();
        let token = HostTokenMetadata {
            token_id: format!("htok_{}", Uuid::new_v4().simple()),
            token: format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple()),
            issued_at_epoch: Utc::now().timestamp(),
        };
        Ok(Self {
            identity: HostIdentity {
                host_id: normalized_id,
                name: identity.name,
            },
            data_dir: data_dir.into(),
            target,
            server_url,
            token,
            registry: HarnessRegistry::new(),
            lock_file: None,
            lock_path: None,
        })
    }

    /// Load an existing host identity JSON/YAML file or create and persist a new one.
    pub fn load_or_create_identity(
        identity_path: &Path,
        fallback_name: Option<&str>,
    ) -> Result<HostIdentity, HostDaemonError> {
        if identity_path.exists() {
            let text = fs::read_to_string(identity_path)?;
            if let Ok(parsed) = serde_json::from_str::<HostIdentity>(&text) {
                let normalized = HostIdentity::normalize_host_id(&parsed.host_id)?;
                return Ok(HostIdentity {
                    host_id: normalized,
                    name: parsed.name,
                });
            }
        }
        let name = fallback_name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(detect_hostname);
        let identity = HostIdentity::generate(name);
        if let Some(parent) = identity_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(
            identity_path,
            serde_json::to_string_pretty(&identity)? + "\n",
        )?;
        Ok(identity)
    }

    pub fn identity(&self) -> &HostIdentity {
        &self.identity
    }

    pub fn token_metadata(&self) -> &HostTokenMetadata {
        &self.token
    }

    pub fn registry(&self) -> &HarnessRegistry {
        &self.registry
    }

    /// Compute the deterministic lock/record file path under `<data_dir>/daemons/`.
    pub fn lock_record_path(&self) -> PathBuf {
        let digest_uuid = Uuid::new_v5(&Uuid::NAMESPACE_OID, self.target.as_bytes()).simple();
        let prefix = &digest_uuid.to_string()[..16];
        self.data_dir.join("daemons").join(format!("{prefix}.json"))
    }

    /// Acquire the daemon ownership record & lock file in `<data_dir>/daemons/`.
    pub fn acquire_lock(&mut self) -> Result<HostLockRecord, HostDaemonError> {
        let path = self.lock_record_path();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }

        if path.exists()
            && let Some(existing) = self.read_lock_record()?
            && existing.pid != std::process::id()
            && rh_pty::process_alive(existing.pid)
        {
            return Err(HostDaemonError::LockContended {
                target: self.target.clone(),
                holder_pid: Some(existing.pid),
            });
        }

        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(&path)?;

        let record = HostLockRecord {
            pid: std::process::id(),
            target: self.target.clone(),
            mode: if self.server_url.is_some() {
                "server".to_string()
            } else {
                "local".to_string()
            },
            server_url: self.server_url.clone(),
            host_id: self.identity.host_id.clone(),
            started_at: Utc::now().timestamp(),
            token_id: Some(self.token.token_id.clone()),
        };

        let payload = serde_json::to_string_pretty(&record)? + "\n";
        file.write_all(payload.as_bytes())?;
        file.flush()?;
        self.lock_file = Some(file);
        self.lock_path = Some(path);
        Ok(record)
    }

    /// Read the currently persisted daemon lock record, if present and valid.
    pub fn read_lock_record(&self) -> Result<Option<HostLockRecord>, HostDaemonError> {
        let path = self.lock_record_path();
        if !path.exists() {
            return Ok(None);
        }
        let raw = fs::read_to_string(&path)?;
        match serde_json::from_str::<HostLockRecord>(&raw) {
            Ok(rec) => Ok(Some(rec)),
            Err(_) => Ok(None),
        }
    }

    /// Check whether this daemon process still owns its lock record on disk.
    pub fn still_owner(&self) -> bool {
        let Ok(Some(rec)) = self.read_lock_record() else {
            return false;
        };
        rec.pid == std::process::id() && rec.host_id == self.identity.host_id
    }

    /// Release the held lock handle and remove the record file if this process still owns it.
    pub fn release_lock(&mut self) -> Result<(), HostDaemonError> {
        let owns = self.still_owner();
        self.lock_file = None;
        if owns
            && let Some(path) = self.lock_path.take()
            && path.exists()
        {
            let _ = fs::remove_file(path);
        }
        Ok(())
    }

    /// Collect readiness across all built-in harnesses (12 native, SDK, and ACP).
    pub fn harness_readiness(&self, auth_hook: &dyn AuthCheckHook) -> Vec<HarnessReadiness> {
        let entries = self.registry.list_all();
        let mut unique: Vec<(&str, Option<&str>)> = Vec::new();
        for entry in &entries {
            if let Some(bin) = entry.binary.as_deref() {
                let key = (bin, entry.binary_env_override.as_deref());
                if !unique.contains(&key) {
                    unique.push(key);
                }
            }
        }
        type ResolvedBin<'a> = ((&'a str, Option<&'a str>), Option<PathBuf>);
        let resolved_list: Vec<ResolvedBin<'_>> = std::thread::scope(|s| {
            let handles: Vec<_> = unique
                .into_iter()
                .map(|(bin, env_var)| {
                    s.spawn(move || ((bin, env_var), rh_core::resolve_cli_binary(bin, env_var)))
                })
                .collect();
            handles.into_iter().filter_map(|h| h.join().ok()).collect()
        });
        entries
            .into_iter()
            .filter_map(|entry| {
                self.registry.diagnose_readiness_with_resolver(
                    &entry.id,
                    auth_hook,
                    |bin, env_var| {
                        resolved_list
                            .iter()
                            .find(|((b, e), _)| *b == bin && *e == env_var)
                            .and_then(|(_, path)| path.clone())
                    },
                )
            })
            .collect()
    }

    /// Collect readiness specifically for all 12 native CLI harnesses.
    pub fn native_harness_readiness(&self, auth_hook: &dyn AuthCheckHook) -> Vec<HarnessReadiness> {
        self.harness_readiness(auth_hook)
            .into_iter()
            .filter(|r| r.category == HarnessCategory::NativeCli)
            .collect()
    }

    /// Build a full [`HostStatus`] snapshot using [`DefaultAuthCheckHook`] or a custom hook.
    pub fn status(&self, auth_hook: Option<&dyn AuthCheckHook>) -> HostStatus {
        let default_hook = DefaultAuthCheckHook::new();
        let hook = auth_hook.unwrap_or(&default_hook);
        HostStatus {
            host_id: self.identity.host_id.clone(),
            name: self.identity.name.clone(),
            pid: std::process::id(),
            target: self.target.clone(),
            lock_held: self.still_owner(),
            capabilities: HostCapabilities::detect(),
            harness_readiness: self.harness_readiness(hook),
        }
    }

    // ── Workspace filesystem & search delegation ──

    pub fn list_directory(
        &self,
        root: impl AsRef<Path>,
        path: &str,
        options: ListDirectoryOptions,
    ) -> Result<DirectoryListing, HostDaemonError> {
        Ok(WorkspaceFs::new(root)?.list_directory(path, options)?)
    }

    pub fn read_file(
        &self,
        root: impl AsRef<Path>,
        path: &str,
        options: ReadFileOptions,
    ) -> Result<FileReadResult, HostDaemonError> {
        Ok(WorkspaceFs::new(root)?.read_file(path, options)?)
    }

    pub fn write_file(
        &self,
        root: impl AsRef<Path>,
        path: &str,
        content: &[u8],
    ) -> Result<WriteFileResult, HostDaemonError> {
        Ok(WorkspaceFs::new(root)?.write_file(path, content)?)
    }

    pub fn stat_path(
        &self,
        root: impl AsRef<Path>,
        path: &str,
    ) -> Result<FsEntry, HostDaemonError> {
        Ok(WorkspaceFs::new(root)?.stat_path(path)?)
    }

    pub fn fuzzy_search(
        &self,
        root: impl AsRef<Path>,
        query: &str,
        options: &FuzzySearchOptions,
    ) -> Result<FuzzySearchResult, HostDaemonError> {
        Ok(fuzzy_file_search_with_options(root, query, options)?)
    }

    pub fn content_search(
        &self,
        root: impl AsRef<Path>,
        query: &str,
        options: &ContentSearchOptions,
    ) -> Result<ContentSearchResult, HostDaemonError> {
        Ok(content_search_with_options(root, query, options)?)
    }

    // ── Local skill & agent bundle discovery ──

    /// Discover `SKILL.md` definitions under standard workspace skill directories
    /// (`.omnigent/skills`, `.claude/skills`, `skills`) plus any `extra_dirs`.
    pub fn discover_skills(
        &self,
        workspace_root: &Path,
        extra_dirs: &[PathBuf],
    ) -> Vec<SkillSummary> {
        let mut roots: Vec<(&str, PathBuf)> = vec![
            ("omnigent", workspace_root.join(".omnigent").join("skills")),
            ("claude", workspace_root.join(".claude").join("skills")),
            ("workspace", workspace_root.join("skills")),
        ];
        for dir in extra_dirs {
            roots.push(("extra", dir.clone()));
        }

        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for (source, base) in roots {
            if !base.is_dir() {
                continue;
            }
            let Ok(entries) = fs::read_dir(&base) else {
                continue;
            };
            let mut dirs: Vec<PathBuf> = entries
                .filter_map(|e| e.ok().map(|d| d.path()))
                .filter(|p| p.is_dir())
                .collect();
            dirs.sort();

            for skill_dir in dirs {
                let skill_file = skill_dir.join("SKILL.md");
                if !skill_file.is_file() {
                    continue;
                }
                let Ok(raw) = fs::read_to_string(&skill_file) else {
                    continue;
                };
                let dir_name = skill_dir
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("skill")
                    .to_string();
                let parsed = parse_skill_summary(&raw, &dir_name, skill_file, source);
                if seen.insert(parsed.name.clone()) {
                    out.push(parsed);
                }
            }
        }
        out
    }

    /// Discover and validate agent bundles (`config.yaml`) under `<workspace>/.omnigent/agents`
    /// and `<workspace>/agents` (or `extra_dirs`).
    pub fn discover_agent_bundles(
        &self,
        workspace_root: &Path,
        extra_dirs: &[PathBuf],
    ) -> Vec<AgentBundleSummary> {
        let mut search_dirs = vec![
            workspace_root.join(".omnigent").join("agents"),
            workspace_root.join("agents"),
        ];
        search_dirs.extend(extra_dirs.iter().cloned());

        let mut seen_paths = BTreeSet::new();
        let mut bundles = Vec::new();

        for base in search_dirs {
            if !base.is_dir() {
                continue;
            }
            let Ok(entries) = fs::read_dir(&base) else {
                continue;
            };
            let mut subdirs: Vec<PathBuf> = entries
                .filter_map(|e| e.ok().map(|d| d.path()))
                .filter(|p| p.is_dir())
                .collect();
            subdirs.sort();

            for dir in subdirs {
                let cfg_path = dir.join("config.yaml");
                if !cfg_path.is_file() || !seen_paths.insert(cfg_path.clone()) {
                    continue;
                }
                let Ok(yaml_text) = fs::read_to_string(&cfg_path) else {
                    continue;
                };
                let fallback_name = dir
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("agent")
                    .to_string();
                match parse_agent_spec_yaml(&yaml_text, Some(&dir), false) {
                    Ok(spec) => {
                        let validation = validate_agent_spec(&spec);
                        let name = spec.name.clone().unwrap_or(fallback_name);
                        let harness = spec.executor.harness_kind().to_string();
                        bundles.push(AgentBundleSummary {
                            name,
                            description: spec.description,
                            harness,
                            path: dir,
                            valid: validation.valid(),
                            validation_errors: validation
                                .errors
                                .into_iter()
                                .map(|e| format!("{}: {}", e.path, e.message))
                                .collect(),
                        });
                    }
                    Err(err) => {
                        bundles.push(AgentBundleSummary {
                            name: fallback_name,
                            description: None,
                            harness: AgentSpec::default().executor.harness_kind().to_string(),
                            path: dir,
                            valid: false,
                            validation_errors: vec![err.to_string()],
                        });
                    }
                }
            }
        }
        bundles
    }
}

impl Drop for HostDaemon {
    fn drop(&mut self) {
        let _ = self.release_lock();
    }
}

fn detect_hostname() -> String {
    std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "localhost".to_string())
}

fn parse_skill_summary(
    raw: &str,
    fallback_name: &str,
    path: PathBuf,
    source: &str,
) -> SkillSummary {
    let mut name = fallback_name.to_string();
    let mut description = String::new();
    let mut display_name = None;
    let mut user_invocable = true;

    let normalized = raw.replace("\r\n", "\n");
    let mut body_start = 0usize;
    if let Some(rest) = normalized.strip_prefix("---\n")
        && let Some(end_idx) = rest.find("\n---")
    {
        let fm = &rest[..end_idx];
        body_start = 4 + end_idx + 4;
        let fields = parse_frontmatter_kv(fm);
        if let Some(v) = fields.get("name")
            && !v.is_empty()
        {
            name = v.clone();
        }
        if let Some(v) = fields.get("description") {
            description = v.clone();
        }
        if let Some(v) = fields.get("display_name")
            && !v.is_empty()
        {
            display_name = Some(v.clone());
        }
        if let Some(v) = fields.get("user_invocable") {
            user_invocable = !matches!(v.to_ascii_lowercase().as_str(), "false" | "0" | "no");
        }
    }

    if description.is_empty() {
        let body = normalized.get(body_start..).unwrap_or(&normalized);
        description = body
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty() && !l.starts_with('#'))
            .unwrap_or("")
            .to_string();
    }

    SkillSummary {
        name,
        description,
        display_name,
        path,
        user_invocable,
        source: source.to_string(),
    }
}

fn parse_frontmatter_kv(fm: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in fm.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((key, val)) = trimmed.split_once(':') {
            let k = key.trim().to_string();
            let v = val.trim().trim_matches('"').trim_matches('\'').to_string();
            map.insert(k, v);
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;
    use rh_harnesses::registry::{AuthCheckStatus, FnAuthCheckHook, HarnessEntry};

    fn temp_dir(label: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("rh-host-test-{label}-{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn host_identity_lock_and_token_redaction() {
        let dir = temp_dir("lock");
        let id_path = dir.join("host_id.json");
        let id1 = HostDaemon::load_or_create_identity(&id_path, Some("dev-box")).unwrap();
        let id2 = HostDaemon::load_or_create_identity(&id_path, Some("other")).unwrap();
        assert_eq!(id1, id2);
        assert_eq!(id1.host_id.len(), 32);

        let mut daemon = HostDaemon::new(id1.clone(), &dir, None).unwrap();
        let debug_tok = format!("{:?}", daemon.token_metadata());
        assert!(debug_tok.contains("[REDACTED]"));
        assert!(!debug_tok.contains(&daemon.token_metadata().token));

        let rec = daemon.acquire_lock().unwrap();
        assert_eq!(rec.host_id, id1.host_id);
        assert!(daemon.still_owner());
        daemon.release_lock().unwrap();
        assert!(!daemon.still_owner());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn readiness_inventory_covers_all_12_native_sdk_and_acp() {
        let dir = temp_dir("readiness");
        let daemon = HostDaemon::new(HostIdentity::generate("node"), &dir, None).unwrap();
        let hook = FnAuthCheckHook(|_: &HarnessEntry| AuthCheckStatus::Authenticated);
        let status = daemon.status(Some(&hook));
        let native_count = status
            .harness_readiness
            .iter()
            .filter(|r| r.category == HarnessCategory::NativeCli)
            .count();
        assert_eq!(native_count, 12);
        assert!(
            status
                .harness_readiness
                .iter()
                .any(|r| r.category == HarnessCategory::Sdk)
        );
        assert!(
            status
                .harness_readiness
                .iter()
                .any(|r| r.category == HarnessCategory::Acp)
        );
        assert!(!status.capabilities.sandbox_profiles.is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn delegates_workspace_fs_search_and_discovers_skills_and_bundles() {
        let dir = temp_dir("discover");
        let daemon = HostDaemon::new(HostIdentity::generate("node"), &dir, None).unwrap();

        daemon
            .write_file(&dir, "src/lib.rs", b"pub fn hello() {}\n")
            .unwrap();
        let listing = daemon
            .list_directory(&dir, "src", ListDirectoryOptions::default())
            .unwrap();
        assert_eq!(listing.entries.len(), 1);
        assert_eq!(listing.entries[0].name, "lib.rs");

        let fuzzy = daemon
            .fuzzy_search(&dir, "lib.rs", &FuzzySearchOptions::default())
            .unwrap();
        assert!(!fuzzy.matches.is_empty());

        let content = daemon
            .content_search(&dir, "hello", &ContentSearchOptions::default())
            .unwrap();
        assert_eq!(content.matches.len(), 1);

        // Skill discovery
        let skill_dir = dir.join(".omnigent").join("skills").join("review-code");
        fs::create_dir_all(&skill_dir).unwrap();
        fs::write(
            skill_dir.join("SKILL.md"),
            "---\nname: review-code\ndisplay_name: Review Code\ndescription: Audits diffs\n---\n# Review\n",
        )
        .unwrap();

        let skills = daemon.discover_skills(&dir, &[]);
        assert_eq!(skills.len(), 1);
        assert_eq!(skills[0].name, "review-code");
        assert_eq!(skills[0].display_name.as_deref(), Some("Review Code"));
        assert_eq!(skills[0].description, "Audits diffs");

        // Agent bundle discovery
        let bundle_dir = dir.join(".omnigent").join("agents").join("reviewer");
        fs::create_dir_all(&bundle_dir).unwrap();
        fs::write(
            bundle_dir.join("config.yaml"),
            "spec_version: 1\nname: reviewer\ndescription: Code reviewer\nexecutor:\n  type: omnigent\n  config:\n    harness: claude-sdk\n",
        )
        .unwrap();

        let bundles = daemon.discover_agent_bundles(&dir, &[]);
        assert_eq!(bundles.len(), 1);
        assert!(
            bundles[0].valid,
            "errors: {:?}",
            bundles[0].validation_errors
        );
        assert_eq!(bundles[0].name, "reviewer");
        assert_eq!(bundles[0].harness, "claude-sdk");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tunnel_frames_roundtrip_and_validate_encoding() {
        let frames = vec![
            RunnerTunnelFrame::Hello {
                runner_version: "0.24.0".to_string(),
                frame_protocol_version: RUNNER_TUNNEL_PROTOCOL_VERSION,
                harnesses: vec!["claude-sdk".to_string(), "codex".to_string()],
                envs: vec!["caller_process".to_string()],
                telemetry_opt_out: false,
                direct_attach_port: None,
                direct_attach_token: None,
                capabilities: vec!["session-event-ingest-v1".to_string()],
                connection_id: Some("conn_1".to_string()),
            },
            RunnerTunnelFrame::Request {
                id: "req_1".to_string(),
                method: "POST".to_string(),
                path: "/v1/turn".to_string(),
                headers: vec![["content-type".to_string(), "application/json".to_string()]],
                query_string: String::new(),
                body: Some("{}".to_string()),
                encoding: "utf-8".to_string(),
                stream: false,
            },
            RunnerTunnelFrame::Ping { ts: 12345 },
            RunnerTunnelFrame::Pong {
                ts: 12345,
                keep_warm: Some(true),
            },
            RunnerTunnelFrame::EventBatch {
                id: "b1".to_string(),
                session_id: "ses_1".to_string(),
                events: vec![serde_json::json!({"type": "ping"})],
            },
        ];

        for frame in frames {
            let encoded = frame.encode().unwrap();
            let decoded = RunnerTunnelFrame::decode(&encoded).unwrap();
            assert_eq!(decoded, frame);
        }

        let bad_json =
            r#"{"kind":"request","id":"r1","method":"GET","path":"/","encoding":"latin1"}"#;
        assert!(RunnerTunnelFrame::decode(bad_json).is_err());
    }
}
