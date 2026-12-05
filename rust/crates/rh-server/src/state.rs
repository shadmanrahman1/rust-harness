//! Shared server state, SSE broadcast channels, elicitation parking, and runtime stores.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use chrono::Utc;
use rh_core::{AgentSpec, RhConfig};
use rh_db::{
    AgentStore, ConversationStore, Db, FileStore, MetadataStore, PolicyStore, PreferenceStore,
    SchedulerStore, now_epoch, rusqlite,
};
use rh_harnesses::HarnessRegistry;
use rh_harnesses::registry::DefaultAuthCheckHook;
use rh_policy::{AuthService, DeviceGrantStore, PolicyEngine};
use rh_pty::TerminalRegistry;
use rh_runner::{HostDaemon, HostIdentity, McpManager, RunnerSupervisor, SessionOrchestrator};
use serde::{Deserialize, Serialize};
use serde_json::{Value as JsonValue, json};
use tokio::sync::{Mutex, RwLock, broadcast, oneshot};

use crate::config::ServerConfig;
use crate::error::ServerResult;

/// Live SSE frame pushed on `GET /v1/sessions/{id}/stream`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SseFrame {
    pub event_name: Option<String>,
    pub payload: JsonValue,
    pub terminal: bool,
}

/// Pending elicitation parked waiting for `POST /v1/sessions/{id}/elicitations/{eid}/resolve`.
#[derive(Debug)]
pub struct PendingElicitation {
    pub id: String,
    pub session_id: String,
    pub message: String,
    pub requested_schema: Option<JsonValue>,
    pub created_at: i64,
    pub resolved: Option<ElicitationVerdict>,
    pub waiters: Vec<oneshot::Sender<ElicitationVerdict>>,
}

/// Verdict resolving a pending elicitation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ElicitationVerdict {
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<JsonValue>,
    pub resolved_at: i64,
}

/// In-memory pending input queued for native-terminal sessions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingInputEntry {
    pub pending_id: String,
    pub content: JsonValue,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
    pub created_at: i64,
}

/// Registered runner state tracked by `/v1/runners*`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisteredRunner {
    pub id: String,
    pub host_id: Option<String>,
    pub session_id: Option<String>,
    pub status: String,
    pub connected: bool,
    pub registered_at: i64,
    pub last_seen_at: i64,
    pub token: String,
    pub capabilities: Vec<String>,
}

/// Browser action request tracked by `/v1/sessions/{id}/browser/*`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserActionRecord {
    pub action_id: String,
    pub session_id: String,
    pub action: String,
    pub payload: JsonValue,
    pub status: String,
    pub claimed_by: Option<String>,
    pub result: Option<JsonValue>,
    pub created_at: i64,
}

/// In-memory MCP registry entry (`MCP-02`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpRegistryEntry {
    pub id: String,
    pub name: String,
    pub transport: String,
    pub url: Option<String>,
    pub command: Option<String>,
    pub args: Vec<String>,
    pub enabled: bool,
    pub created_at: i64,
}

/// In-memory gadget entry (`FM-20`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GadgetRecord {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub code: String,
    pub revision: i64,
    pub published: bool,
    pub owner_id: String,
    pub share_mode: String,
    pub created_at: i64,
    pub updated_at: i64,
    pub comments: Vec<JsonValue>,
}

/// Application state shared across all Axum route handlers.
pub struct AppState {
    pub config: ServerConfig,
    pub rh_config: RhConfig,
    pub db: Db,
    pub artifact_dir: PathBuf,
    pub harness_registry: HarnessRegistry,
    pub supervisor: Arc<RunnerSupervisor>,
    pub host_daemon: Arc<RwLock<HostDaemon>>,
    pub terminals: Arc<TerminalRegistry>,
    pub mcp: Arc<McpManager>,
    pub orchestrator: Arc<SessionOrchestrator>,
    pub auth_service: AuthService,
    pub device_grants: Arc<DeviceGrantStore>,
    pub http_client: reqwest::Client,
    pub started_at: i64,

    // Per-session live state
    pub session_streams: RwLock<HashMap<String, broadcast::Sender<SseFrame>>>,
    pub updates_tx: broadcast::Sender<JsonValue>,
    pub session_policies: RwLock<HashMap<String, PolicyEngine>>,
    pub session_specs: RwLock<HashMap<String, AgentSpec>>,
    pub elicitations: RwLock<HashMap<String, PendingElicitation>>,
    pub pending_inputs: RwLock<HashMap<String, Vec<PendingInputEntry>>>,
    pub codex_goals: RwLock<HashMap<String, JsonValue>>,
    pub browser_actions: RwLock<HashMap<String, BrowserActionRecord>>,
    pub runners: RwLock<HashMap<String, RegisteredRunner>>,
    pub session_environments: RwLock<HashMap<String, JsonValue>>,
    pub session_mcp_servers: RwLock<HashMap<String, Vec<JsonValue>>>,
    pub mcp_registry: RwLock<HashMap<String, McpRegistryEntry>>,
    pub gadgets: RwLock<HashMap<String, GadgetRecord>>,
    pub proactive_settings: RwLock<JsonValue>,
    pub sandbox_profiles: RwLock<Vec<JsonValue>>,
    pub recovery_admissions: RwLock<HashMap<String, JsonValue>>,
    pub session_read_states: RwLock<HashMap<String, i64>>,
    pub session_sharing: RwLock<HashMap<String, Vec<JsonValue>>>,
    pub cached_harnesses: RwLock<Option<JsonValue>>,
    harnesses_warming: Mutex<()>,
    pub live_runner: Arc<crate::live_runner::LiveRunnerManager>,
    pub bound_addr: RwLock<Option<String>>,
}

impl AppState {
    /// Construct [`AppState`] from [`ServerConfig`], opening SQLite DB and seeding local host identity.
    pub fn from_config(config: ServerConfig) -> ServerResult<Self> {
        let db = match config.resolve_db_path() {
            Some(path) => Db::open(path)?,
            None => Db::open_in_memory()?,
        };
        let artifact_dir = config.resolve_artifact_dir();
        std::fs::create_dir_all(&artifact_dir)?;

        let data_dir = config
            .data_dir
            .clone()
            .unwrap_or_else(|| artifact_dir.parent().unwrap_or(&artifact_dir).to_path_buf());
        let host_id_path = data_dir.join("host_identity.json");
        let host_identity = HostDaemon::load_or_create_identity(&host_id_path, Some("local"))
            .unwrap_or_else(|_| HostIdentity::generate("local"));
        let host_daemon = HostDaemon::new(host_identity, &data_dir, None)?;

        let (updates_tx, _) = broadcast::channel(256);
        let rh_config = config.resolve_rh_config();
        let auth_secret = b"rust-harness-local-ephemeral-signing-key-32b".to_vec();

        let state = Self {
            config,
            rh_config,
            db,
            artifact_dir,
            harness_registry: HarnessRegistry::new(),
            supervisor: Arc::new(RunnerSupervisor::new()),
            host_daemon: Arc::new(RwLock::new(host_daemon)),
            terminals: Arc::new(TerminalRegistry::new()),
            mcp: Arc::new(McpManager::default()),
            orchestrator: Arc::new(SessionOrchestrator::default()),
            auth_service: AuthService::new(auth_secret),
            device_grants: Arc::new(DeviceGrantStore::new()),
            http_client: reqwest::Client::new(),
            started_at: Utc::now().timestamp(),
            session_streams: RwLock::new(HashMap::new()),
            updates_tx,
            session_policies: RwLock::new(HashMap::new()),
            session_specs: RwLock::new(HashMap::new()),
            elicitations: RwLock::new(HashMap::new()),
            pending_inputs: RwLock::new(HashMap::new()),
            codex_goals: RwLock::new(HashMap::new()),
            browser_actions: RwLock::new(HashMap::new()),
            runners: RwLock::new(HashMap::new()),
            session_environments: RwLock::new(HashMap::new()),
            session_mcp_servers: RwLock::new(HashMap::new()),
            mcp_registry: RwLock::new(HashMap::new()),
            gadgets: RwLock::new(HashMap::new()),
            proactive_settings: RwLock::new(json!({
                "enabled": false,
                "cadence_minutes": 60,
                "report_only": true,
            })),
            sandbox_profiles: RwLock::new(vec![json!({
                "id": "local-default",
                "name": "Local Default",
                "provider": "local",
                "supported": true,
            })]),
            recovery_admissions: RwLock::new(HashMap::new()),
            session_read_states: RwLock::new(HashMap::new()),
            session_sharing: RwLock::new(HashMap::new()),
            cached_harnesses: RwLock::new(None),
            harnesses_warming: Mutex::new(()),
            live_runner: Arc::new(crate::live_runner::LiveRunnerManager::new()),
            bound_addr: RwLock::new(None),
        };

        state.seed_local_host_row();
        state.seed_builtin_agents();
        let _ = state.metadata().reconcile_interrupted_live_sessions();
        Ok(state)
    }

    /// Return cached harness readiness or wait for the initial local discovery.
    pub async fn cached_or_trigger_harnesses(self: &Arc<Self>) -> JsonValue {
        if let Some(cached) = self.cached_harnesses.read().await.clone() {
            return cached;
        }
        let _warmup = self.harnesses_warming.lock().await;
        if let Some(cached) = self.cached_harnesses.read().await.clone() {
            return cached;
        }
        self.refresh_harnesses().await
    }

    /// Recompute harness readiness off the async worker pool and update cache.
    pub async fn refresh_harnesses(self: &Arc<Self>) -> JsonValue {
        let daemon_arc = Arc::clone(&self.host_daemon);
        let computed = tokio::task::spawn_blocking(move || {
            let daemon = daemon_arc.blocking_read();
            let hook = DefaultAuthCheckHook::new();
            let list = daemon.harness_readiness(&hook);
            serde_json::to_value(list).unwrap_or_else(|_| json!([]))
        })
        .await
        .unwrap_or_else(|_| json!([]));
        *self.cached_harnesses.write().await = Some(computed.clone());
        computed
    }

    fn seed_local_host_row(&self) {
        if let Ok(daemon) = self.host_daemon.try_read() {
            let ident = daemon.identity().clone();
            if let Ok(id_bytes) = rh_db::uuid_to_bytes(&ident.host_id) {
                let now = now_epoch();
                let configured = serde_json::to_vec(&serde_json::json!({
                    "capabilities": ["long_session_messages", "refresh_harnesses"],
                    "version": rh_core::UPSTREAM_COMPAT_VERSION,
                }))
                .ok();
                let _ = self.db.with_immediate_tx("seed_local_host", |tx| {
                    let exists: Option<i64> = tx
                        .query_row(
                            "SELECT 1 FROM hosts WHERE workspace_id = 0 AND (host_id = ?1 OR (user_id = 'local' AND name = ?2)) LIMIT 1",
                            rusqlite::params![id_bytes.as_slice(), ident.name],
                            |r| r.get(0),
                        )
                        .ok();
                    if exists.is_none() {
                        tx.execute(
                            "INSERT INTO hosts (workspace_id, host_id, user_id, name, status, created_at, updated_at, configured_harnesses)
                             VALUES (0, ?1, 'local', ?2, 1, ?3, ?3, ?4)",
                            rusqlite::params![
                                id_bytes.as_slice(),
                                ident.name,
                                now,
                                configured.as_deref(),
                            ],
                        )?;
                    } else {
                        tx.execute(
                            "UPDATE hosts SET status = 1, updated_at = ?3 WHERE workspace_id = 0 AND (host_id = ?1 OR (user_id = 'local' AND name = ?2))",
                            rusqlite::params![id_bytes.as_slice(), ident.name, now],
                        )?;
                    }
                    Ok(())
                });
            }
        }
    }

    fn seed_builtin_agents(&self) {
        let allowlist: Option<std::collections::HashSet<String>> =
            std::env::var("OMNIGENT_SEEDED_AGENTS").ok().map(|raw| {
                raw.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect()
            });

        let mut specs: Vec<(String, String, String)> = Vec::new();
        for entry in self.harness_registry.list_all() {
            if let Some(ref native) = entry.native_metadata {
                specs.push((
                    native.agent_name.clone(),
                    entry.id.clone(),
                    format!("Built-in {} coding agent", native.display_name),
                ));
            }
        }
        for (name, harness, desc) in [
            ("copilot", "copilot", "Built-in GitHub Copilot agent"),
            ("grok", "grok", "Built-in Grok Build ACP agent"),
            ("jcode", "jcode", "Built-in Jcode ACP agent"),
        ] {
            if !specs.iter().any(|(n, _, _)| n == name) {
                specs.push((name.to_string(), harness.to_string(), desc.to_string()));
            }
        }

        let builtin_root = self.artifact_dir.join(".builtin_agents");
        let existing_names: std::collections::HashSet<String> = self
            .agents()
            .list(1000, None, None, rh_db::SortOrder::Asc)
            .map(|page| page.data.into_iter().map(|a| a.name).collect())
            .unwrap_or_default();

        for (name, harness, description) in specs {
            if let Some(ref allowed) = allowlist
                && !allowed.contains(&name)
            {
                continue;
            }
            if existing_names.contains(&name) {
                continue;
            }
            let dir = builtin_root.join(&name);
            let cfg_path = dir.join("config.yaml");
            if std::fs::create_dir_all(&dir).is_ok() {
                let yaml = format!(
                    "spec_version: 1
name: {name}
description: {description}
executor:
  type: omnigent
  config:
    harness: {harness}
"
                );
                let _ = std::fs::write(&cfg_path, yaml);
            }
            let agent_id = builtin_agent_id(&name);
            let _ = self.agents().create(rh_db::CreateAgentParams {
                agent_id,
                name,
                bundle_location: dir.to_string_lossy().into_owned(),
                description: Some(description),
                kind: Some("server".to_string()),
                created_by: None,
            });
        }
    }

    pub fn conversations(&self) -> ConversationStore {
        ConversationStore::new(self.db.clone())
    }

    pub fn agents(&self) -> AgentStore {
        AgentStore::new(self.db.clone())
    }

    pub fn files(&self) -> FileStore {
        FileStore::new(self.db.clone())
    }

    pub fn metadata(&self) -> MetadataStore {
        MetadataStore::new(self.db.clone())
    }

    pub fn preferences(&self) -> PreferenceStore {
        PreferenceStore::new(self.db.clone())
    }

    pub fn policies(&self) -> PolicyStore {
        PolicyStore::new(self.db.clone())
    }

    pub fn scheduler(&self) -> SchedulerStore {
        SchedulerStore::new(self.db.clone())
    }

    /// Get or create a live broadcast channel for `session_id`.
    pub async fn get_or_create_stream(&self, session_id: &str) -> broadcast::Sender<SseFrame> {
        let key = rh_db::normalize_uuid(session_id);
        {
            let guard = self.session_streams.read().await;
            if let Some(tx) = guard.get(&key) {
                return tx.clone();
            }
        }
        let mut guard = self.session_streams.write().await;
        guard
            .entry(key)
            .or_insert_with(|| broadcast::channel(512).0)
            .clone()
    }

    /// Publish a live SSE frame to any currently subscribed listeners (no replay buffer).
    pub async fn publish_sse(&self, session_id: &str, frame: SseFrame) {
        let key = rh_db::normalize_uuid(session_id);
        let guard = self.session_streams.read().await;
        if let Some(tx) = guard.get(&key) {
            let _ = tx.send(frame);
        }
    }

    /// Broadcast a global session update event to `WS /v1/sessions/updates` listeners.
    pub fn broadcast_session_update(&self, payload: JsonValue) {
        let _ = self.updates_tx.send(payload);
    }
}

/// Deterministic 32-char lowercase hex ID for a built-in server agent, matching
/// upstream `omnigent.db.utils.builtin_agent_id(name)`.
pub(crate) fn builtin_agent_id(name: &str) -> String {
    let digest = rh_db::sha256(format!("builtin:{name}").as_bytes());
    let mut out = String::with_capacity(32);
    for b in &digest[..16] {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}
