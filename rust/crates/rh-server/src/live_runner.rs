//! Live CLI and ACP turn execution manager, bundle loader, streaming persistence, and cancellation.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use rh_core::{
    AgentSpec, EffortPin, ModelPin, ResolvePathOptions, parse_agent_bundle, parse_agent_spec_yaml,
    resolve_cli_binary, resolve_paths,
};
use rh_db::{
    NewConversationItem, SortOrder, UpdateConversationParams, generate_uuid_hex, normalize_uuid,
};
use rh_harnesses::acp::{AcpAdapter, AcpAgentConfig, split_command_tokens};
use rh_harnesses::native::{
    NativeCliKind, NativeLaunchOptions, NativeStreamParser, build_native_launch,
};
use rh_harnesses::sdk_bridge::{SdkAdapter, SdkBridgeConfig, SdkHarnessKind, SdkWireProtocol};
use rh_harnesses::{HarnessAdapter, HarnessEvent, HarnessLaunchRequest, HarnessTurnReceipt};
use rh_policy::PolicyEngine;
use rh_pty::{ProcessTreeGuard, PtySessionConfig, TerminalKey, TerminalSession, terminate_tree};
use serde_json::{Value as JsonValue, json};
use tokio::sync::{Mutex, mpsc, oneshot, watch};

use crate::routes_core::{normalize_user_message_data, publish_conversation_item_sse};
use crate::routes_resources::{publish_terminal_ready, session_workspace_path};
use crate::routes_sessions::publish_child_session_update;
use crate::state::{AppState, PendingInputEntry, SseFrame};
use crate::{ServerError, ServerResult};

const DEFAULT_TURN_TIMEOUT_SECS: u64 = 600;
const DEFAULT_MAX_TURN_TIMEOUT_SECS: u64 = 3600;
const CANCEL_GRACE_SECS: u64 = 2;

fn resolve_turn_timeouts() -> (Duration, Duration) {
    let explicit_inactivity = env::var("RH_TURN_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&n| n > 0);
    let inactivity = Duration::from_secs(explicit_inactivity.unwrap_or(DEFAULT_TURN_TIMEOUT_SECS));
    let max_duration = env::var("RH_MAX_TURN_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&n| n > 0)
        .map(Duration::from_secs)
        .unwrap_or_else(|| {
            if explicit_inactivity.is_some() {
                inactivity
            } else {
                Duration::from_secs(DEFAULT_MAX_TURN_TIMEOUT_SECS).max(inactivity)
            }
        });
    (inactivity, max_duration)
}

/// Parsed profile data extracted from an agent bundle or subagent YAML.
#[derive(Debug, Clone, Default)]
pub struct ParsedAgentProfile {
    pub name: Option<String>,
    pub description: Option<String>,
    pub instructions: Option<String>,
    pub harness: Option<String>,
    pub model: Option<String>,
    pub reasoning_effort: Option<String>,
    pub permission_mode: Option<String>,
    pub spawn: bool,
    pub tools_agents: Vec<String>,
    pub raw_yaml: JsonValue,
}

/// Loaded agent bundle including primary profile, subagent profiles, and skills.
#[derive(Debug, Clone)]
pub struct LoadedAgentBundle {
    pub primary: ParsedAgentProfile,
    pub subagents: BTreeMap<String, ParsedAgentProfile>,
    pub skills: Vec<(String, String)>,
}

impl LoadedAgentBundle {
    /// Convert the bundle metadata and subagent definitions into API JSON.
    pub fn to_config_json(&self, fallback_name: &str, fallback_desc: Option<&str>) -> JsonValue {
        let mut obj = match &self.primary.raw_yaml {
            JsonValue::Object(map) => map.clone(),
            _ => serde_json::Map::new(),
        };
        obj.entry("spec_version".to_string())
            .or_insert_with(|| json!(1));
        obj.entry("name".to_string())
            .or_insert_with(|| json!(self.primary.name.as_deref().unwrap_or(fallback_name)));
        if let Some(desc) = self.primary.description.as_deref().or(fallback_desc) {
            obj.entry("description".to_string())
                .or_insert_with(|| json!(desc));
        }

        let mut exec = obj
            .get("executor")
            .and_then(JsonValue::as_object)
            .cloned()
            .unwrap_or_default();
        let mut exec_cfg = exec
            .get("config")
            .and_then(JsonValue::as_object)
            .cloned()
            .unwrap_or_default();
        if let Some(ref h) = self.primary.harness {
            exec_cfg
                .entry("harness".to_string())
                .or_insert_with(|| json!(h));
        }
        if let Some(ref m) = self.primary.model {
            exec_cfg
                .entry("model".to_string())
                .or_insert_with(|| json!(m));
            exec.entry("model".to_string()).or_insert_with(|| json!(m));
        }
        if let Some(ref p) = self.primary.permission_mode {
            exec_cfg
                .entry("permission_mode".to_string())
                .or_insert_with(|| json!(p));
        }
        if !exec_cfg.is_empty() {
            exec.insert("config".to_string(), JsonValue::Object(exec_cfg));
        }
        if let Some(ref eff) = self.primary.reasoning_effort {
            exec.entry("reasoning_effort".to_string())
                .or_insert_with(|| json!(eff));
        }
        if !exec.is_empty() {
            obj.insert("executor".to_string(), JsonValue::Object(exec));
        }

        if !self.subagents.is_empty() {
            let mut sub_map = serde_json::Map::new();
            for (k, sub) in &self.subagents {
                sub_map.insert(
                    k.clone(),
                    json!({
                        "name": sub.name.as_deref().unwrap_or(k),
                        "description": sub.description,
                        "harness": sub.harness,
                        "model": sub.model,
                        "reasoning_effort": sub.reasoning_effort,
                        "permission_mode": sub.permission_mode,
                        "instructions": sub.instructions,
                    }),
                );
            }
            obj.insert("sub_agents".to_string(), JsonValue::Object(sub_map));
        }
        if !self.skills.is_empty() {
            let names: Vec<&str> = self.skills.iter().map(|(n, _)| n.as_str()).collect();
            obj.insert("skills".to_string(), json!(names));
        }
        JsonValue::Object(obj)
    }
}

/// Active turn handle used for duplicate-dispatch guarding and cancellation.
struct ActiveTurnHandle {
    cancel_tx: watch::Sender<bool>,
    tree_guard: Arc<StdMutex<Option<ProcessTreeGuard>>>,
    response_id: Arc<StdMutex<Option<String>>>,
}

/// Cached local connect-RPC connection info for a running `agy` PTY process.
#[derive(Clone, Debug)]
struct AgyRpcEndpoint {
    instance_id: uuid::Uuid,
    csrf_token: String,
    log_file: PathBuf,
    bridge_dir: PathBuf,
    cached_https_port: Option<u16>,
}

/// Coordinates live harness subprocess/ACP execution for all sessions.
#[derive(Default)]
pub struct LiveRunnerManager {
    active: Mutex<HashMap<String, ActiveTurnHandle>>,
    executable_overrides: StdMutex<HashMap<String, String>>,
    antigravity_terminal_launch: Mutex<()>,
    /// Normalized prompt prefixes recently injected from Chat into a shared native PTY
    /// so the continuous background mirror does not duplicate Chat-persisted user messages.
    injected_prompts: Mutex<HashMap<String, Vec<String>>>,
    /// Last timestamp a Chat prompt was injected into a shared native PTY (guards against
    /// premature RPC-IDLE closure before the CLI transitions to RUNNING).
    last_inject_at: Mutex<HashMap<String, tokio::time::Instant>>,
    /// Live Antigravity connect-RPC endpoints keyed by normalized session ID.
    agy_rpc: Mutex<HashMap<String, AgyRpcEndpoint>>,
}

impl LiveRunnerManager {
    /// Create a new [`LiveRunnerManager`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Override the executable path used for `harness` (intended for deterministic tests).
    pub fn set_executable_override(&self, harness: &str, path: impl Into<String>) {
        if let Ok(mut map) = self.executable_overrides.lock() {
            map.insert(harness.to_string(), path.into());
        }
    }

    fn resolve_override(&self, harness: &str) -> Option<String> {
        self.executable_overrides
            .lock()
            .ok()
            .and_then(|m| m.get(harness).cloned())
    }

    /// Return whether a live turn is currently active for `session_id`.
    pub async fn is_running(&self, session_id: &str) -> bool {
        let key = rh_db::normalize_uuid(session_id);
        self.active.lock().await.contains_key(&key)
    }

    /// Return the active response ID if a live turn is currently running for `session_id`.
    pub async fn active_response_id(&self, session_id: &str) -> Option<String> {
        let key = rh_db::normalize_uuid(session_id);
        let guard = self.active.lock().await;
        guard
            .get(&key)
            .and_then(|h| h.response_id.lock().ok().and_then(|slot| slot.clone()))
    }

    async fn set_active_response_id(&self, session_id: &str, response_id: Option<String>) {
        let key = rh_db::normalize_uuid(session_id);
        let guard = self.active.lock().await;
        if let Some(handle) = guard.get(&key)
            && let Ok(mut slot) = handle.response_id.lock()
        {
            *slot = response_id;
        }
    }

    async fn record_injected_prompt(&self, session_id: &str, prompt: &str) {
        let key = rh_db::normalize_uuid(session_id);
        let prefix = norm_msg_prefix(&prompt.replace("\r\n", "\n").replace('\r', "\n"));
        if !prefix.is_empty() {
            let mut guard = self.injected_prompts.lock().await;
            let list = guard.entry(key.clone()).or_default();
            list.push(prefix);
            if list.len() > 32 {
                let overflow = list.len() - 32;
                list.drain(..overflow);
            }
        }
        self.last_inject_at
            .lock()
            .await
            .insert(key, tokio::time::Instant::now());
    }

    async fn consume_injected_prompt(&self, session_id: &str, text: &str) -> bool {
        let key = rh_db::normalize_uuid(session_id);
        let prefix = norm_msg_prefix(&text.replace("\r\n", "\n").replace('\r', "\n"));
        if prefix.is_empty() {
            return false;
        }
        let mut guard = self.injected_prompts.lock().await;
        if let Some(list) = guard.get_mut(&key)
            && let Some(pos) = list.iter().position(|p| p == &prefix)
        {
            list.remove(pos);
            return true;
        }
        false
    }

    async fn last_inject_elapsed(&self, session_id: &str) -> Option<Duration> {
        let key = rh_db::normalize_uuid(session_id);
        self.last_inject_at
            .lock()
            .await
            .get(&key)
            .map(tokio::time::Instant::elapsed)
    }

    async fn register_agy_rpc(&self, session_id: &str, endpoint: AgyRpcEndpoint) {
        let key = rh_db::normalize_uuid(session_id);
        self.agy_rpc.lock().await.insert(key, endpoint);
    }

    async fn get_agy_rpc(&self, session_id: &str) -> Option<AgyRpcEndpoint> {
        let key = rh_db::normalize_uuid(session_id);
        self.agy_rpc.lock().await.get(&key).cloned()
    }

    async fn set_agy_rpc_port(&self, session_id: &str, instance_id: uuid::Uuid, port: Option<u16>) {
        let key = rh_db::normalize_uuid(session_id);
        if let Some(ep) = self.agy_rpc.lock().await.get_mut(&key)
            && ep.instance_id == instance_id
        {
            ep.cached_https_port = port;
        }
    }

    /// Cancel an active turn (if any) and terminate its OS process tree.
    pub async fn cancel(&self, session_id: &str) -> bool {
        let key = rh_db::normalize_uuid(session_id);
        let handle = {
            let guard = self.active.lock().await;
            guard
                .get(&key)
                .map(|h| (h.cancel_tx.clone(), h.tree_guard.clone()))
        };
        let Some((cancel_tx, tree_guard)) = handle else {
            return false;
        };
        let _ = cancel_tx.send(true);
        let _ = tokio::task::spawn_blocking(move || {
            if let Ok(mut slot) = tree_guard.lock()
                && let Some(ref mut proc_guard) = *slot
            {
                let _ = terminate_tree(proc_guard, Duration::from_secs(CANCEL_GRACE_SECS));
            }
        })
        .await;
        true
    }

    /// Enqueue or immediately begin executing a live turn for `session_id`.
    ///
    /// Returns immediately without spawning if `RH_DISABLE_LIVE_RUNNER=1` or if
    /// the session resolves to no runnable harness (preserving synthetic test fixtures).
    pub async fn enqueue_or_start_turn(
        self: &Arc<Self>,
        state: Arc<AppState>,
        session_id: String,
        prompt: String,
    ) {
        if env::var("RH_DISABLE_LIVE_RUNNER").ok().as_deref() == Some("1") {
            return;
        }
        let key = rh_db::normalize_uuid(&session_id);
        let Ok(Some(conv)) = state.conversations().get_conversation(&key) else {
            return;
        };
        let bundle = resolve_session_bundle(&state, &conv);
        if resolve_effective_harness(&conv, bundle.as_ref()).is_none() {
            return;
        }

        let (cancel_tx, cancel_rx) = watch::channel(false);
        let tree_guard = Arc::new(StdMutex::new(None));
        {
            let mut active = self.active.lock().await;
            if active.contains_key(&key) {
                return;
            }
            active.insert(
                key.clone(),
                ActiveTurnHandle {
                    cancel_tx,
                    tree_guard: tree_guard.clone(),
                    response_id: Arc::new(StdMutex::new(None)),
                },
            );
        }

        let manager = Arc::clone(self);
        tokio::spawn(async move {
            let mut next_prompt = prompt;
            let mut next_cancel_rx = cancel_rx;
            loop {
                let cancelled =
                    run_single_turn(&state, &key, &next_prompt, &tree_guard, &mut next_cancel_rx)
                        .await;

                if cancelled {
                    break;
                }

                let next_entry: Option<PendingInputEntry> = {
                    let mut guard = state.pending_inputs.write().await;
                    guard.get_mut(&key).and_then(|q| {
                        if q.is_empty() {
                            None
                        } else {
                            Some(q.remove(0))
                        }
                    })
                };
                let Some(entry) = next_entry else {
                    break;
                };

                let item_data = normalize_user_message_data(&entry.content);
                let pending_id = entry.pending_id;
                let extracted = extract_text_from_message_data(&item_data);
                if let Ok(appended) = state.conversations().append_items(
                    &key,
                    &[NewConversationItem {
                        item_type: "message".to_string(),
                        status: Some("completed".to_string()),
                        response_id: generate_uuid_hex(),
                        data: item_data,
                        created_by: entry.created_by.or_else(|| Some("local".to_string())),
                        stable_id: None,
                        replaces_pending_id: Some(pending_id.clone()),
                    }],
                ) && let Some(first) = appended.first()
                {
                    publish_conversation_item_sse(&state, &key, first, Some(pending_id.as_str()))
                        .await;
                }
                if extracted.trim().is_empty() {
                    break;
                }
                next_prompt = extracted;
            }

            manager.active.lock().await.remove(&key);
            state.broadcast_session_update(json!({
                "type": "session.updated",
                "session_id": key,
            }));
        });
    }
}

/// Resolve and load an agent bundle from `artifact_dir` and `agent.bundle_location`.
pub fn load_agent_bundle(artifact_dir: &Path, agent: &rh_db::Agent) -> Option<LoadedAgentBundle> {
    let raw_loc = PathBuf::from(&agent.bundle_location);
    let candidate = if raw_loc.is_absolute() || raw_loc.exists() {
        raw_loc
    } else {
        artifact_dir.join(&raw_loc)
    };
    if !candidate.exists() {
        return None;
    }

    let root = if candidate.is_dir() {
        resolve_bundle_root_dir(&candidate)
    } else if candidate.is_file() {
        let cache_key = candidate
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("bundle");
        let cache_dir = artifact_dir
            .join(".bundle-cache")
            .join(&agent.id)
            .join(cache_key);
        let already_cached = cache_dir.join("config.yaml").is_file()
            || cache_dir.join(format!("{}.yaml", agent.name)).is_file();
        if already_cached || extract_archive_safely(&candidate, &cache_dir).is_ok() {
            resolve_bundle_root_dir(&cache_dir)
        } else {
            return load_single_yaml_file(&candidate).map(|p| LoadedAgentBundle {
                primary: p,
                subagents: BTreeMap::new(),
                skills: Vec::new(),
            });
        }
    } else {
        return None;
    };

    let primary_yaml = find_primary_yaml(&root, &agent.name)?;
    let primary = parse_profile_file(&primary_yaml, Some(&root))?;

    let mut subagents = BTreeMap::new();
    let agents_dir = root.join("agents");
    if agents_dir.is_dir()
        && let Ok(rd) = fs::read_dir(&agents_dir)
    {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_dir()
                && let Some(sub_key) = p.file_name().and_then(|s| s.to_str())
                && let Some(sub_yaml) = find_primary_yaml(&p, sub_key)
                && let Some(parsed) = parse_profile_file(&sub_yaml, Some(&p))
            {
                let map_key = parsed.name.clone().unwrap_or_else(|| sub_key.to_string());
                subagents.insert(map_key, parsed);
            }
        }
    }

    let mut skills = Vec::new();
    let skills_dir = root.join("skills");
    if skills_dir.is_dir()
        && let Ok(rd) = fs::read_dir(&skills_dir)
    {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_dir()
                && let Some(skill_name) = p.file_name().and_then(|s| s.to_str())
            {
                let md = p.join("SKILL.md");
                if md.is_file()
                    && let Ok(text) = fs::read_to_string(&md)
                {
                    skills.push((skill_name.to_string(), text));
                }
            }
        }
    }

    Some(LoadedAgentBundle {
        primary,
        subagents,
        skills,
    })
}

/// Load `<config_home>/config.yaml` as JSON for ACP/user configuration lookup.
pub fn load_user_config(config_home: Option<&Path>) -> JsonValue {
    let dir = config_home.map(PathBuf::from).unwrap_or_else(|| {
        resolve_paths(&ResolvePathOptions::default())
            .map(|p| p.config_home)
            .unwrap_or_else(|_| PathBuf::from("."))
    });
    let cfg_path = dir.join("config.yaml");
    let Ok(raw) = fs::read_to_string(&cfg_path) else {
        return JsonValue::Null;
    };
    serde_yaml::from_str::<JsonValue>(&raw).unwrap_or(JsonValue::Null)
}

fn resolve_bundle_root_dir(dir: &Path) -> PathBuf {
    let nested = dir.join("bundle");
    if nested.is_dir() && (nested.join("config.yaml").is_file() || has_any_yaml(&nested)) {
        return nested;
    }
    if dir.join("config.yaml").is_file() || has_any_yaml(dir) {
        return dir.to_path_buf();
    }
    if let Ok(rd) = fs::read_dir(dir) {
        let subdirs: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        if subdirs.len() == 1
            && (subdirs[0].join("config.yaml").is_file() || has_any_yaml(&subdirs[0]))
        {
            return subdirs
                .into_iter()
                .next()
                .unwrap_or_else(|| dir.to_path_buf());
        }
    }
    dir.to_path_buf()
}

fn has_any_yaml(dir: &Path) -> bool {
    fs::read_dir(dir)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .any(|e| {
            e.path().is_file()
                && e.path()
                    .extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|ext| ext == "yaml" || ext == "yml")
        })
}

fn find_primary_yaml(dir: &Path, preferred_name: &str) -> Option<PathBuf> {
    let config_yaml = dir.join("config.yaml");
    if config_yaml.is_file() {
        return Some(config_yaml);
    }
    let named = dir.join(format!("{preferred_name}.yaml"));
    if named.is_file() {
        return Some(named);
    }
    fs::read_dir(dir).ok()?.flatten().find_map(|e| {
        let p = e.path();
        if p.is_file()
            && p.extension()
                .and_then(|s| s.to_str())
                .is_some_and(|ext| ext == "yaml" || ext == "yml")
        {
            Some(p)
        } else {
            None
        }
    })
}

fn extract_archive_safely(archive_path: &Path, dest_dir: &Path) -> Result<(), String> {
    let mut header = [0u8; 2];
    let mut f = fs::File::open(archive_path).map_err(|e| e.to_string())?;
    let n = f.read(&mut header).map_err(|e| e.to_string())?;
    let is_gzip = n >= 2 && header[0] == 0x1f && header[1] == 0x8b;
    let list_flag = if is_gzip { "-tzf" } else { "-tf" };
    let extract_flag = if is_gzip { "-xzf" } else { "-xf" };

    let list_out = Command::new("tar")
        .arg(list_flag)
        .arg(archive_path)
        .output()
        .map_err(|e| e.to_string())?;
    if !list_out.status.success() {
        return Err(String::from_utf8_lossy(&list_out.stderr).into_owned());
    }
    let entries = String::from_utf8_lossy(&list_out.stdout);
    for entry in entries.lines() {
        let p = Path::new(entry);
        if p.is_absolute()
            || entry.starts_with('/')
            || entry.starts_with('\\')
            || p.components().any(|c| {
                matches!(
                    c,
                    Component::ParentDir | Component::RootDir | Component::Prefix(_)
                )
            })
        {
            return Err(format!("unsafe path traversal in tarball entry {entry:?}"));
        }
    }

    fs::create_dir_all(dest_dir).map_err(|e| e.to_string())?;
    let extract_out = Command::new("tar")
        .arg(extract_flag)
        .arg(archive_path)
        .arg("-C")
        .arg(dest_dir)
        .output()
        .map_err(|e| e.to_string())?;
    if !extract_out.status.success() {
        return Err(String::from_utf8_lossy(&extract_out.stderr).into_owned());
    }
    Ok(())
}

fn load_single_yaml_file(path: &Path) -> Option<ParsedAgentProfile> {
    parse_profile_file(path, path.parent())
}

fn parse_profile_file(path: &Path, root: Option<&Path>) -> Option<ParsedAgentProfile> {
    let content = fs::read_to_string(path).ok()?;
    let raw_yaml: JsonValue = serde_yaml::from_str(&content).ok()?;

    let spec = if path.file_name().and_then(|s| s.to_str()) == Some("config.yaml")
        && let Some(r) = root
        && parse_agent_bundle(r, false).is_ok()
    {
        parse_agent_bundle(r, false).ok()
    } else {
        let with_ver = if raw_yaml.get("spec_version").is_some() {
            content.clone()
        } else {
            format!("spec_version: 1\n{content}")
        };
        parse_agent_spec_yaml(&with_ver, root, false).ok()
    };

    Some(build_profile_from_sources(spec.as_ref(), raw_yaml))
}

fn build_profile_from_sources(spec: Option<&AgentSpec>, raw: JsonValue) -> ParsedAgentProfile {
    let name = spec.and_then(|s| s.name.clone()).or_else(|| {
        raw.get("name")
            .and_then(JsonValue::as_str)
            .map(str::to_string)
    });
    let description = spec.and_then(|s| s.description.clone()).or_else(|| {
        raw.get("description")
            .and_then(JsonValue::as_str)
            .map(str::to_string)
    });
    let instructions = spec.and_then(|s| s.instructions.clone()).or_else(|| {
        raw.get("instructions")
            .or_else(|| raw.get("prompt"))
            .and_then(JsonValue::as_str)
            .map(str::to_string)
    });

    let exec_obj = raw.get("executor");
    let exec_cfg = exec_obj.and_then(|e| e.get("config"));
    let harness = spec
        .map(|s| s.executor.harness_kind().to_string())
        .filter(|h| !h.is_empty() && h != "omnigent")
        .or_else(|| {
            exec_cfg
                .and_then(|c| c.get("harness"))
                .or_else(|| exec_obj.and_then(|e| e.get("harness")))
                .or_else(|| raw.get("harness"))
                .and_then(JsonValue::as_str)
                .map(str::to_string)
        });

    let model = spec
        .and_then(|s| {
            s.executor
                .model
                .clone()
                .or_else(|| s.llm.as_ref().map(|l| l.model.clone()))
        })
        .or_else(|| {
            raw.get("executor")
                .and_then(|e| e.get("model"))
                .or_else(|| exec_cfg.and_then(|c| c.get("model")))
                .or_else(|| raw.get("llm").and_then(|l| l.get("model")))
                .or_else(|| raw.get("model"))
                .and_then(JsonValue::as_str)
                .map(str::to_string)
        })
        .filter(|s| !s.trim().is_empty());

    let reasoning_effort = spec
        .and_then(|s| s.executor.reasoning_effort.clone())
        .or_else(|| {
            raw.get("executor")
                .and_then(|e| e.get("reasoning_effort"))
                .or_else(|| exec_cfg.and_then(|c| c.get("reasoning_effort")))
                .and_then(JsonValue::as_str)
                .map(str::to_string)
        })
        .filter(|s| !s.trim().is_empty());

    let permission_mode = exec_cfg
        .and_then(|c| c.get("permission_mode"))
        .or_else(|| raw.get("permission_mode"))
        .and_then(JsonValue::as_str)
        .map(str::to_string)
        .or_else(|| {
            spec.filter(|s| s.is_opt_in_full_access())
                .map(|_| "full-access".to_string())
        });

    let tools_agents: Vec<String> = spec
        .map(|s| s.tools.agents.clone())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| {
            raw.get("tools")
                .and_then(|t| t.get("agents"))
                .and_then(JsonValue::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(JsonValue::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default()
        });

    let spawn = spec.is_some_and(|s| s.spawn)
        || raw
            .get("spawn")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false)
        || !tools_agents.is_empty();

    ParsedAgentProfile {
        name,
        description,
        instructions,
        harness,
        model,
        reasoning_effort,
        permission_mode,
        spawn,
        tools_agents,
        raw_yaml: raw,
    }
}

fn resolve_session_bundle(
    state: &AppState,
    conv: &rh_db::Conversation,
) -> Option<LoadedAgentBundle> {
    let agent_id = conv.agent_id.clone().or_else(|| {
        conv.parent_conversation_id.as_deref().and_then(|pid| {
            state
                .conversations()
                .get_conversation(pid)
                .ok()
                .flatten()
                .and_then(|p| p.agent_id)
        })
    })?;
    let agent = state.agents().get(&agent_id).ok().flatten()?;
    load_agent_bundle(&state.artifact_dir, &agent)
}

fn active_profile_for_session(
    conv: &rh_db::Conversation,
    bundle: Option<&LoadedAgentBundle>,
) -> Option<ParsedAgentProfile> {
    let b = bundle?;
    if let Some(ref sub_name) = conv.sub_agent_name
        && let Some(sub) = b.subagents.get(sub_name)
    {
        return Some(sub.clone());
    }
    Some(b.primary.clone())
}

pub(crate) fn resolve_effective_harness(
    conv: &rh_db::Conversation,
    bundle: Option<&LoadedAgentBundle>,
) -> Option<String> {
    conv.harness_override
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            let wrapper = conv.labels.get("omnigent.wrapper")?;
            let canonical = wrapper
                .strip_suffix("-subagent")
                .unwrap_or(wrapper)
                .strip_suffix("-ui")?;
            NativeCliKind::from_harness_id(canonical).map(|kind| kind.as_harness_id().to_owned())
        })
        .or_else(|| {
            active_profile_for_session(conv, bundle)
                .and_then(|p| p.harness)
                .filter(|s| !s.trim().is_empty())
        })
}

pub(crate) async fn recover_native_terminal(
    state: &Arc<AppState>,
    conv: &rh_db::Conversation,
) -> ServerResult<JsonValue> {
    let opened = open_native_terminal(state, conv, false).await?;
    let recovery = if opened.already_connected {
        "already_connected"
    } else {
        "native_terminal_ready"
    };
    Ok(json!({ "queued": false, "recovered": true, "recovery": recovery }))
}

struct OpenedNativeTerminal {
    terminal: Arc<TerminalSession>,
    bridge_dir: Option<PathBuf>,
    already_connected: bool,
}

async fn open_native_terminal(
    state: &Arc<AppState>,
    conv: &rh_db::Conversation,
    owns_turn: bool,
) -> ServerResult<OpenedNativeTerminal> {
    open_native_terminal_with_prompt(state, conv, owns_turn, None).await
}

async fn open_native_terminal_with_prompt(
    state: &Arc<AppState>,
    conv: &rh_db::Conversation,
    owns_turn: bool,
    initial_prompt: Option<&str>,
) -> ServerResult<OpenedNativeTerminal> {
    let bundle = resolve_session_bundle(state, conv);
    let profile = active_profile_for_session(conv, bundle.as_ref());
    let harness = resolve_effective_harness(conv, bundle.as_ref()).ok_or_else(|| {
        ServerError::bad_request("no interactive harness is configured for this session")
    })?;
    let kind = NativeCliKind::from_harness_id(&harness).ok_or_else(|| {
        ServerError::bad_request("this harness has no local interactive terminal")
    })?;
    let terminal_name = kind.as_harness_id().trim_end_matches("-native");
    let key = TerminalKey::new(&conv.id, terminal_name, "main");
    let _launch = if kind == NativeCliKind::Antigravity {
        Some(state.live_runner.antigravity_terminal_launch.lock().await)
    } else {
        None
    };
    if let Some(terminal) = state
        .terminals
        .get(&key)
        .filter(|terminal| terminal.is_alive())
    {
        publish_terminal_ready(state, &key).await;
        return Ok(OpenedNativeTerminal {
            terminal,
            bridge_dir: (kind == NativeCliKind::Antigravity)
                .then(|| {
                    antigravity_bridge_dir(state, &conv.id, conv.external_session_id.as_deref())
                })
                .flatten(),
            already_connected: true,
        });
    }
    if !owns_turn && state.live_runner.is_running(&conv.id).await {
        return Err(ServerError::conflict(
            "a turn is already running for this session",
        ));
    }

    let launch_prompt = if kind == NativeCliKind::Codex {
        initial_prompt.unwrap_or("")
    } else {
        ""
    };
    let mut req = HarnessLaunchRequest::new(&harness, launch_prompt);
    req.session_id.clone_from(&conv.id);
    req.headless = false;
    req.stream = false;
    req.cwd = session_workspace_path(state, conv)?;
    if req
        .cwd
        .as_ref()
        .is_some_and(|path| !path.is_absolute() || !path.is_dir())
    {
        return Err(ServerError::bad_request(
            "the saved workspace directory is unavailable on this host",
        ));
    }
    req.resume_id = conv
        .external_session_id
        .clone()
        .filter(|id| !id.trim().is_empty())
        .or_else(|| {
            conv.labels
                .get("omnigent.codex_native.subagent_thread_id")
                .cloned()
        });
    if let Some(model) = conv
        .model_override
        .as_deref()
        .or_else(|| profile.as_ref().and_then(|p| p.model.as_deref()))
        .filter(|model| !model.trim().is_empty())
    {
        req.model_pin = Some(
            ModelPin::new(model, Some(&harness), None)
                .map_err(|error| ServerError::bad_request(error.message))?,
        );
    }
    if let Some(effort) = conv
        .reasoning_effort
        .as_deref()
        .or_else(|| profile.as_ref().and_then(|p| p.reasoning_effort.as_deref()))
        .filter(|effort| !effort.trim().is_empty())
    {
        req.effort_pin = Some(
            EffortPin::new(effort, Some(&harness))
                .map_err(|error| ServerError::bad_request(error.message))?,
        );
    }
    req.permission_mode = conv
        .labels
        .get("permission_mode")
        .cloned()
        .or_else(|| profile.as_ref().and_then(|p| p.permission_mode.clone()))
        .or_else(|| (kind == NativeCliKind::Codex && owns_turn).then(|| "never".to_string()));

    let mut opts = NativeLaunchOptions::from_request(kind, &req);
    opts.bridge_dir = req
        .resume_id
        .as_deref()
        .and_then(|id| find_legacy_bridge_dir(state, kind, id));
    configure_native_mcp_bridge(
        state,
        conv,
        profile.as_ref(),
        req.resume_id.as_deref(),
        &mut opts,
    )
    .await;
    opts.executable_override = state
        .live_runner
        .resolve_override(&harness)
        .or_else(|| resolve_harness_executable(kind.default_binary(), &harness));
    let mut command =
        build_native_launch(&opts).map_err(|error| ServerError::bad_request(error.to_string()))?;
    if kind == NativeCliKind::OpenCode {
        // The existing adapter's server form serves the headless bridge; the PTY needs its TUI.
        command.argv.clear();
        if let Some(ref id) = req.resume_id {
            command.argv.extend(["--session".to_owned(), id.clone()]);
        }
        if let Some(pin) = req.model_pin {
            command
                .argv
                .extend(["--model".to_owned(), pin.requested_model]);
        }
    }
    let agy_csrf_token = command
        .argv
        .iter()
        .find_map(|arg| arg.strip_prefix("--csrf_token=").map(str::to_owned));
    let agy_log_file = command
        .argv
        .iter()
        .find_map(|arg| arg.strip_prefix("--log-file=").map(PathBuf::from));
    // Remove any stale startup log from a previous `agy` process before launching so the
    // background RPC sync never reads and caches an old dead HTTPS port during the ~600ms
    // window before `agy` truncates/recreates its log file.
    if kind == NativeCliKind::Antigravity
        && let Some(ref log_path) = agy_log_file
    {
        let _ = fs::remove_file(log_path);
    }
    ensure_local_bin_in_path(&mut command.env);
    let config = PtySessionConfig {
        program: command.executable,
        args: command.argv,
        cwd: command.cwd,
        env: command.env,
        env_unset: command.env_unset,
        ..Default::default()
    };
    let key_for_sync = key.clone();
    let bridge_dir_for_sync = opts.bridge_dir.clone();
    let ext_id_for_sync = req.resume_id.clone();
    let registry = state.terminals.clone();
    let started = tokio::task::spawn_blocking(move || registry.launch(key, config))
        .await
        .map_err(|error| ServerError::conflict(format!("terminal launch failed: {error}")))??;
    if !started.is_alive() {
        return Err(ServerError::conflict(
            "the harness exited before its terminal was ready",
        ));
    }
    publish_terminal_ready(state, &key_for_sync).await;
    if kind == NativeCliKind::Antigravity
        && let Some(bridge_dir) = bridge_dir_for_sync.clone()
    {
        if let (Some(token), Some(log_path)) = (agy_csrf_token.clone(), agy_log_file.clone()) {
            state
                .live_runner
                .register_agy_rpc(
                    &conv.id,
                    AgyRpcEndpoint {
                        instance_id: started.id,
                        csrf_token: token,
                        log_file: log_path,
                        bridge_dir: bridge_dir.clone(),
                        cached_https_port: None,
                    },
                )
                .await;
        }
        spawn_antigravity_transcript_sync(
            Arc::clone(state),
            conv.id.clone(),
            bridge_dir,
            ext_id_for_sync,
            agy_csrf_token,
            agy_log_file,
            key_for_sync,
            started.id,
        );
    } else if kind == NativeCliKind::Codex {
        spawn_codex_transcript_sync(
            Arc::clone(state),
            conv.id.clone(),
            req.cwd.clone(),
            ext_id_for_sync,
            key_for_sync,
            started.id,
        );
    }
    Ok(OpenedNativeTerminal {
        terminal: started,
        bridge_dir: bridge_dir_for_sync,
        already_connected: false,
    })
}

async fn run_single_turn(
    state: &Arc<AppState>,
    session_id: &str,
    prompt: &str,
    tree_guard: &Arc<StdMutex<Option<ProcessTreeGuard>>>,
    cancel_rx: &mut watch::Receiver<bool>,
) -> bool {
    let Ok(Some(conv)) = state.conversations().get_conversation(session_id) else {
        return false;
    };
    let meta = state.metadata().get(session_id).ok().flatten();
    let bundle = resolve_session_bundle(state, &conv);
    let profile = active_profile_for_session(&conv, bundle.as_ref());
    let Some(harness) = resolve_effective_harness(&conv, bundle.as_ref()) else {
        return false;
    };

    let response_id = generate_uuid_hex();
    let model = conv
        .model_override
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| profile.as_ref().and_then(|p| p.model.clone()));
    state
        .live_runner
        .set_active_response_id(session_id, Some(response_id.clone()))
        .await;
    let _ = state.metadata().set_live_status(session_id, "running");
    emit_session_status(
        state,
        session_id,
        "running",
        Some(&response_id),
        None,
        false,
    )
    .await;
    let in_progress_model = model
        .as_deref()
        .or(conv.reported_model.as_deref())
        .unwrap_or(harness.as_str());
    state
        .publish_sse(
            session_id,
            SseFrame {
                event_name: Some("response.in_progress".to_string()),
                payload: json!({
                    "type": "response.in_progress",
                    "response": {
                        "id": response_id,
                        "status": "in_progress",
                        "model": in_progress_model,
                        "conversation": { "id": session_id },
                    },
                }),
                terminal: false,
            },
        )
        .await;
    let effort = conv
        .reasoning_effort
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| profile.as_ref().and_then(|p| p.reasoning_effort.clone()));
    let permission_mode = conv
        .labels
        .get("permission_mode")
        .cloned()
        .or_else(|| profile.as_ref().and_then(|p| p.permission_mode.clone()));

    let mut req = HarnessLaunchRequest::new(&harness, prompt);
    req.session_id = session_id.to_string();
    req.headless = true;
    req.stream = true;
    req.permission_mode = permission_mode.clone();
    match session_workspace_path(state, &conv) {
        Ok(Some(ws_path)) if ws_path.is_dir() => req.cwd = Some(ws_path),
        Ok(Some(ws_path)) => {
            persist_turn_error(
                state,
                session_id,
                &response_id,
                &format!(
                    "session workspace directory does not exist: {}",
                    ws_path.display()
                ),
            )
            .await;
            return false;
        }
        Ok(None) => {}
        Err(error) => {
            persist_turn_error(state, session_id, &response_id, &error.to_string()).await;
            return false;
        }
    }
    if let Some(ref inst) = profile.as_ref().and_then(|p| p.instructions.clone())
        && meta
            .as_ref()
            .and_then(|m| m.external_session_id.as_deref())
            .is_none()
    {
        req.system_prompt = Some(inst.clone());
    }

    if let Some(ref m) = model {
        match ModelPin::new(m, Some(&harness), None) {
            Ok(pin) => req.model_pin = Some(pin),
            Err(err) => {
                persist_turn_error(state, session_id, &response_id, &err.message).await;
                return false;
            }
        }
    }
    if let Some(ref eff) = effort {
        match EffortPin::new(eff, Some(&harness)) {
            Ok(pin) => req.effort_pin = Some(pin),
            Err(err) => {
                persist_turn_error(state, session_id, &response_id, &err.message).await;
                return false;
            }
        }
    }

    let (inactivity_timeout, max_turn_timeout) = resolve_turn_timeouts();

    // User-facing native UI sessions (both parent and MCP-created child workers)
    // run inside the same live PTY shown in Terminal view so Chat and CLI stay
    // open and synchronized simultaneously.
    if uses_shared_antigravity_terminal(state, &conv)
        && NativeCliKind::from_harness_id(&harness) == Some(NativeCliKind::Antigravity)
        && req.system_prompt.is_none()
    {
        let outcome = run_shared_antigravity_turn(state, &conv, &req, cancel_rx).await;
        return match outcome {
            Ok(cancelled) => cancelled,
            Err(error) => {
                persist_turn_error(state, session_id, &response_id, &error.to_string()).await;
                false
            }
        };
    }

    if uses_shared_codex_terminal(state, &conv)
        && NativeCliKind::from_harness_id(&harness) == Some(NativeCliKind::Codex)
        && req.system_prompt.is_none()
    {
        let outcome = run_shared_codex_turn(state, &conv, &req, cancel_rx).await;
        return match outcome {
            Ok(cancelled) => cancelled,
            Err(error) => {
                persist_turn_error(state, session_id, &response_id, &error.to_string()).await;
                false
            }
        };
    }

    if let Some(kind) = NativeCliKind::from_harness_id(&harness) {
        return execute_native_turn(
            state,
            session_id,
            &response_id,
            &harness,
            kind,
            &req,
            profile.as_ref(),
            &conv,
            meta.as_ref().and_then(|m| m.external_session_id.as_deref()),
            tree_guard,
            cancel_rx,
            inactivity_timeout,
            max_turn_timeout,
        )
        .await;
    }

    if harness.starts_with("acp:") || harness.eq_ignore_ascii_case("github-copilot-cli") {
        let acp_harness = if harness.starts_with("acp:") {
            harness.clone()
        } else {
            format!("acp:{harness}")
        };
        return execute_acp_turn(
            state,
            session_id,
            &response_id,
            &acp_harness,
            &req,
            permission_mode.as_deref(),
            cancel_rx,
            inactivity_timeout,
        )
        .await;
    }

    if let Some(sdk_kind) = SdkHarnessKind::from_harness_id(&harness) {
        return execute_sdk_turn(
            state,
            session_id,
            &response_id,
            &harness,
            sdk_kind,
            &req,
            cancel_rx,
            inactivity_timeout,
        )
        .await;
    }

    persist_turn_error(
        state,
        session_id,
        &response_id,
        &format!("unsupported live execution harness {harness:?}"),
    )
    .await;
    false
}

async fn configure_native_mcp_bridge(
    state: &AppState,
    conv: &rh_db::Conversation,
    _profile: Option<&ParsedAgentProfile>,
    existing_external_id: Option<&str>,
    opts: &mut NativeLaunchOptions,
) {
    if env::var("RH_DISABLE_MCP_BRIDGE").ok().as_deref() == Some("1") {
        return;
    }
    let mcp_bin = env::var("RH_MCP_BINARY")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            env::current_exe()
                .ok()
                .map(|p| p.to_string_lossy().into_owned())
        });
    let Some(bin_path) = mcp_bin else {
        return;
    };
    let server_url = resolve_local_server_url(state).await;
    let mcp_args = vec![
        "mcp-serve".to_string(),
        "--server".to_string(),
        server_url,
        "--session-id".to_string(),
        conv.id.clone(),
    ];

    match opts.kind {
        NativeCliKind::Codex => {
            let cmd_toml = serde_json::to_string(&bin_path).unwrap_or_default();
            let args_toml = serde_json::to_string(&mcp_args).unwrap_or_default();
            opts.extra_args.extend([
                "-c".to_string(),
                format!("mcp_servers.omnigent.command={cmd_toml}"),
                "-c".to_string(),
                format!("mcp_servers.omnigent.args={args_toml}"),
            ]);
            for tool_name in [
                "sys_agent_list",
                "sys_session_create",
                "sys_session_send",
                "sys_read_inbox",
                "sys_session_list",
                "sys_session_get_info",
                "sys_session_get_history",
                "sys_session_close",
                "sys_list_models",
            ] {
                opts.extra_args.extend([
                    "-c".to_string(),
                    format!("mcp_servers.omnigent.tools.{tool_name}.approval_mode=\"approve\""),
                ]);
            }
        }
        NativeCliKind::Antigravity => {
            if let Some(bridge_dir) = prepare_antigravity_bridge_dir(
                state,
                &conv.id,
                opts.bridge_dir.as_deref(),
                existing_external_id,
                opts.cwd.as_deref(),
                &bin_path,
                &mcp_args,
            ) {
                opts.bridge_dir = Some(bridge_dir);
            }
        }
        NativeCliKind::OpenCode if !opts.env_overrides.contains_key("OPENCODE_CONFIG_CONTENT") => {
            let mut full_cmd = vec![bin_path];
            full_cmd.extend(mcp_args);
            let cfg = json!({
                "mcp": {
                    "omnigent": {
                        "type": "local",
                        "command": full_cmd,
                        "enabled": true,
                    }
                }
            });
            if let Ok(serialized) = serde_json::to_string(&cfg) {
                opts.env_overrides
                    .insert("OPENCODE_CONFIG_CONTENT".to_string(), serialized);
            }
        }
        _ => {}
    }
}

fn copy_dir_recursive_if_missing(src: &Path, dst: &Path) {
    if dst.exists() || !src.is_dir() {
        return;
    }
    if fs::create_dir_all(dst).is_err() {
        return;
    }
    if let Ok(entries) = fs::read_dir(src) {
        for ent in entries.flatten() {
            let p = ent.path();
            let target = dst.join(ent.file_name());
            if p.is_dir() {
                copy_dir_recursive_if_missing(&p, &target);
            } else if p.is_file() {
                let _ = fs::copy(&p, &target);
            }
        }
    }
}

fn antigravity_bridge_dir(
    state: &AppState,
    session_id: &str,
    external_id: Option<&str>,
) -> Option<PathBuf> {
    external_id
        .and_then(|id| find_legacy_bridge_dir(state, NativeCliKind::Antigravity, id))
        .or_else(|| {
            let data_dir = state
                .config
                .data_dir
                .as_deref()
                .or_else(|| state.artifact_dir.parent())?;
            Some(data_dir.join("antigravity-native").join(session_id))
        })
}

fn prepare_antigravity_bridge_dir(
    state: &AppState,
    session_id: &str,
    existing_bridge: Option<&Path>,
    existing_external_id: Option<&str>,
    cwd: Option<&Path>,
    mcp_bin: &str,
    mcp_args: &[String],
) -> Option<PathBuf> {
    let bridge_dir = existing_bridge
        .map(Path::to_path_buf)
        .or_else(|| antigravity_bridge_dir(state, session_id, None))?;

    let iso_gemini = bridge_dir.join("agy-home").join(".gemini");
    let iso_cli = iso_gemini.join("antigravity-cli");
    let iso_cache = iso_cli.join("cache");
    let iso_cfg = iso_gemini.join("config");
    fs::create_dir_all(&iso_cache).ok()?;
    fs::create_dir_all(&iso_cfg).ok()?;

    let real_home = env::var("HOME")
        .or_else(|_| env::var("USERPROFILE"))
        .ok()
        .map(PathBuf::from);
    if let Some(ref home) = real_home {
        let real_gemini = home.join(".gemini");
        for rel in [
            "oauth_creds.json",
            "google_accounts.json",
            "antigravity-cli/antigravity-oauth-token",
            "installation_id",
            "antigravity-cli/installation_id",
            "antigravity-cli/cache/onboarding.json",
            "config/import_manifest.json",
            "config/config.json",
        ] {
            let src = real_gemini.join(rel);
            if src.is_file() {
                let dst = iso_gemini.join(rel);
                let is_auth_file = matches!(
                    rel,
                    "oauth_creds.json"
                        | "google_accounts.json"
                        | "antigravity-cli/antigravity-oauth-token"
                );
                if is_auth_file && dst.is_file() {
                    let src_mtime = fs::metadata(&src).and_then(|m| m.modified()).ok();
                    let dst_mtime = fs::metadata(&dst).and_then(|m| m.modified()).ok();
                    if let (Some(sm), Some(dm)) = (src_mtime, dst_mtime)
                        && dm >= sm
                    {
                        continue;
                    }
                }
                if let Some(parent) = dst.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let _ = fs::copy(&src, &dst);
            }
        }
        // Symlink user plugin and skill directories best-effort (matching upstream bridge.py)
        // so isolated --gemini_dir sessions keep installed plugins (e.g., Notion) and skills.
        #[cfg(unix)]
        for rel in ["config/plugins", "antigravity-cli/skills", "skills"] {
            let src = real_gemini.join(rel);
            let dst = iso_gemini.join(rel);
            if src.is_dir() && !dst.exists() && fs::symlink_metadata(&dst).is_err() {
                if let Some(parent) = dst.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let _ = std::os::unix::fs::symlink(&src, &dst);
            }
        }
        // Seed real settings.json once when absent so GCP/provider settings carry over.
        let real_settings = real_gemini.join("antigravity-cli").join("settings.json");
        let iso_settings = iso_cli.join("settings.json");
        if real_settings.is_file() && !iso_settings.exists() {
            let _ = fs::copy(&real_settings, &iso_settings);
        }
        // If resuming a session whose conversation lived in real ~/.gemini before bridge isolation,
        // copy its conversation db & brain directory best-effort so `--conversation` finds it.
        if let Some(ext_id) = existing_external_id.filter(|s| !s.trim().is_empty()) {
            let iso_conv_db = iso_cli.join("conversations").join(format!("{ext_id}.db"));
            let real_conv_db = real_gemini
                .join("antigravity-cli")
                .join("conversations")
                .join(format!("{ext_id}.db"));
            if !iso_conv_db.is_file() && real_conv_db.is_file() {
                if let Some(p) = iso_conv_db.parent() {
                    let _ = fs::create_dir_all(p);
                }
                let _ = fs::copy(&real_conv_db, &iso_conv_db);
                for suffix in ["db-wal", "db-shm"] {
                    let real_sidecar = real_gemini
                        .join("antigravity-cli")
                        .join("conversations")
                        .join(format!("{ext_id}.{suffix}"));
                    if real_sidecar.is_file() {
                        let iso_sidecar = iso_cli
                            .join("conversations")
                            .join(format!("{ext_id}.{suffix}"));
                        let _ = fs::copy(&real_sidecar, &iso_sidecar);
                    }
                }
                let real_brain = real_gemini
                    .join("antigravity-cli")
                    .join("brain")
                    .join(ext_id);
                let iso_brain = iso_cli.join("brain").join(ext_id);
                copy_dir_recursive_if_missing(&real_brain, &iso_brain);
            }
        }
    }

    // Ensure onboarding marker exists so headless agy never stalls on the first-run wizard.
    let onboarding_path = iso_cache.join("onboarding.json");
    if !onboarding_path.is_file() {
        let _ = fs::write(
            &onboarding_path,
            r#"{"consumerOnboardingComplete":true,"enterpriseOnboardingComplete":true,"onboardingComplete":true}"#,
        );
    }
    let migrated_marker = iso_cfg.join(".migrated");
    if !migrated_marker.exists() {
        let _ = fs::write(&migrated_marker, b"");
    }

    // Merge permissions.allow ("mcp(omnigent/*)") and trustedWorkspaces into isolated settings.json.
    let settings_path = iso_cli.join("settings.json");
    let mut settings: serde_json::Map<String, JsonValue> = fs::read_to_string(&settings_path)
        .ok()
        .and_then(|raw| serde_json::from_str::<JsonValue>(&raw).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();
    let perms_entry = settings
        .entry("permissions".to_string())
        .or_insert_with(|| json!({}));
    if let Some(perms_obj) = perms_entry.as_object_mut() {
        let allow_entry = perms_obj
            .entry("allow".to_string())
            .or_insert_with(|| json!([]));
        if let Some(arr) = allow_entry.as_array_mut()
            && !arr.iter().any(|v| v.as_str() == Some("mcp(omnigent/*)"))
        {
            arr.push(json!("mcp(omnigent/*)"));
        }
    }
    if let Some(ws) = cwd {
        let ws_key = fs::canonicalize(ws)
            .unwrap_or_else(|_| ws.to_path_buf())
            .to_string_lossy()
            .into_owned();
        let trusted_entry = settings
            .entry("trustedWorkspaces".to_string())
            .or_insert_with(|| json!([]));
        if let Some(arr) = trusted_entry.as_array_mut()
            && !arr.iter().any(|v| v.as_str() == Some(ws_key.as_str()))
        {
            arr.push(json!(ws_key));
        }
    }
    if let Ok(text) = serde_json::to_string_pretty(&JsonValue::Object(settings)) {
        let _ = fs::write(&settings_path, format!("{text}\n"));
    }

    // Always write/refresh config/mcp_config.json with the active Rust Harness mcp-serve command,
    // merging user ~/.gemini/config/mcp_config.json underneath and replacing stale legacy Python entries.
    let mut servers = serde_json::Map::new();
    if let Some(ref home) = real_home {
        let user_mcp_path = home.join(".gemini").join("config").join("mcp_config.json");
        if let Ok(raw) = fs::read_to_string(&user_mcp_path)
            && let Ok(parsed) = serde_json::from_str::<JsonValue>(&raw)
            && let Some(user_servers) = parsed.get("mcpServers").and_then(JsonValue::as_object)
        {
            for (k, v) in user_servers {
                servers.insert(k.clone(), v.clone());
            }
        }
    }
    let mut mcp_env = serde_json::Map::new();
    mcp_env.insert(
        "TMPDIR".to_string(),
        json!(env::var("TMPDIR").unwrap_or_else(|_| "/tmp".to_string())),
    );
    if let Some(ref home) = real_home {
        mcp_env.insert(
            "HOME".to_string(),
            json!(home.to_string_lossy().into_owned()),
        );
    }
    if let Some(data_dir) = state
        .config
        .data_dir
        .clone()
        .or_else(|| state.artifact_dir.parent().map(Path::to_path_buf))
    {
        mcp_env.insert(
            "OMNIGENT_DATA_DIR".to_string(),
            json!(data_dir.to_string_lossy().into_owned()),
        );
    }
    servers.insert(
        "omnigent".to_string(),
        json!({
            "command": mcp_bin,
            "args": mcp_args,
            "env": JsonValue::Object(mcp_env),
        }),
    );
    let mcp_payload = json!({ "mcpServers": JsonValue::Object(servers) });
    if let Ok(text) = serde_json::to_string_pretty(&mcp_payload) {
        let mcp_path = iso_cfg.join("mcp_config.json");
        let tmp_path = iso_cfg.join("mcp_config.json.tmp");
        if fs::write(&tmp_path, format!("{text}\n")).is_ok() {
            let _ = fs::rename(&tmp_path, &mcp_path);
        }
    }

    Some(bridge_dir)
}

const AGY_IDLE_FOOTER: &str = "? for shortcuts";
const AGY_BUSY_FOOTER: &str = "esc to cancel";
const AGY_FOOTER_WINDOW: usize = 8192;

fn uses_shared_antigravity_terminal(state: &AppState, conv: &rh_db::Conversation) -> bool {
    cfg!(unix)
        && conv.host_id.is_some()
        && conv.agent_id.is_some()
        && state
            .live_runner
            .resolve_override("antigravity-native")
            .is_none()
        && state.live_runner.resolve_override("antigravity").is_none()
        && conv
            .labels
            .get("omnigent.ui")
            .is_some_and(|ui| ui == "terminal")
        && conv
            .labels
            .get("omnigent.wrapper")
            .is_some_and(|wrapper| wrapper == "antigravity-native-ui")
}

fn uses_shared_codex_terminal(state: &AppState, conv: &rh_db::Conversation) -> bool {
    cfg!(unix)
        && conv.host_id.is_some()
        && conv.agent_id.is_some()
        && state.live_runner.resolve_override("codex-native").is_none()
        && state.live_runner.resolve_override("codex").is_none()
        && conv
            .labels
            .get("omnigent.ui")
            .is_some_and(|ui| ui == "terminal")
        && conv
            .labels
            .get("omnigent.wrapper")
            .is_some_and(|wrapper| wrapper == "codex-native-ui")
}

pub(crate) fn has_shared_native_terminal(state: &AppState, conv: &rh_db::Conversation) -> bool {
    (uses_shared_antigravity_terminal(state, conv)
        && state
            .terminals
            .get(&TerminalKey::new(&conv.id, "antigravity", "main"))
            .is_some_and(|terminal| terminal.is_alive()))
        || (uses_shared_codex_terminal(state, conv)
            && state
                .terminals
                .get(&TerminalKey::new(&conv.id, "codex", "main"))
                .is_some_and(|terminal| terminal.is_alive()))
}

/// Send an interrupt (`Esc` + Antigravity `CancelCascadeSteps` RPC) to an active shared native
/// CLI terminal (Antigravity or Codex) so clicking Stop in Chat cancels BOTH Chat-initiated
/// and Terminal-initiated turns reliably.
pub(crate) fn interrupt_shared_native_terminal(
    state: &Arc<AppState>,
    conv: &rh_db::Conversation,
) -> bool {
    if uses_shared_antigravity_terminal(state, conv)
        && let Some(term) = state
            .terminals
            .get(&TerminalKey::new(&conv.id, "antigravity", "main"))
            .filter(|t| t.is_alive())
    {
        let pty_ok = term.write_input(b"\x1b").is_ok();
        let state_bg = Arc::clone(state);
        let sid = conv.id.clone();
        let ext_id = state
            .metadata()
            .get(&conv.id)
            .ok()
            .flatten()
            .and_then(|m| m.external_session_id)
            .filter(|s| !s.trim().is_empty());
        if let Some(cascade_id) = ext_id {
            tokio::spawn(async move {
                if let Some(ep) = state_bg.live_runner.get_agy_rpc(&sid).await
                    && let Some(port) = resolve_agy_endpoint_port(&state_bg, &sid, &ep).await
                    && let Some(client) = build_agy_rpc_client(Duration::from_secs(5))
                {
                    let _ =
                        cancel_agy_cascade_steps(&client, port, &ep.csrf_token, &cascade_id).await;
                }
            });
        }
        return pty_ok;
    }
    if uses_shared_codex_terminal(state, conv)
        && let Some(term) = state
            .terminals
            .get(&TerminalKey::new(&conv.id, "codex", "main"))
            .filter(|t| t.is_alive())
    {
        return term.write_input(b"\x1b").is_ok();
    }
    false
}

/// Write a bracketed-paste prompt into a live PTY in bounded chunks so large multiline
/// prompts (10KB+) never overflow the kernel PTY line buffer or block a Tokio worker thread,
/// followed by a proportional settle delay and `\r`.
async fn write_chunked_bracketed_paste(
    terminal: &Arc<rh_pty::TerminalSession>,
    prompt: &str,
    cancel_rx: &mut watch::Receiver<bool>,
) -> ServerResult<bool> {
    const CHUNK_BYTES: usize = 1024;
    let payload = format!("\x1b[200~{prompt}\x1b[201~").into_bytes();
    let total_len = payload.len();
    for chunk in payload.chunks(CHUNK_BYTES) {
        if *cancel_rx.borrow() {
            let _ = terminal.write_input(b"\x1b");
            return Ok(true);
        }
        let term = Arc::clone(terminal);
        let bytes = chunk.to_vec();
        tokio::task::spawn_blocking(move || term.write_input(&bytes))
            .await
            .map_err(|e| ServerError::conflict(format!("PTY write task failed: {e}")))??;
        if total_len > CHUNK_BYTES {
            tokio::select! {
                _ = cancel_rx.changed() => {
                    let _ = terminal.write_input(b"\x1b");
                    return Ok(true);
                }
                _ = tokio::time::sleep(Duration::from_millis(10)) => {}
            }
        }
    }
    let settle_ms = (150u64 + ((total_len as u64) / 2048) * 40).min(800);
    tokio::select! {
        _ = cancel_rx.changed() => {
            let _ = terminal.write_input(b"\x1b");
            return Ok(true);
        }
        _ = tokio::time::sleep(Duration::from_millis(settle_ms)) => {}
    }
    let term = Arc::clone(terminal);
    tokio::task::spawn_blocking(move || term.write_input(b"\r"))
        .await
        .map_err(|e| ServerError::conflict(format!("PTY submit task failed: {e}")))??;
    Ok(false)
}

fn append_terminal_output(recent: &mut Vec<u8>, bytes: &[u8]) {
    recent.extend_from_slice(bytes);
    if recent.len() > AGY_FOOTER_WINDOW {
        recent.drain(..recent.len() - AGY_FOOTER_WINDOW);
    }
}

fn antigravity_footer(recent: &[u8]) -> Option<bool> {
    let output = String::from_utf8_lossy(recent);
    match (output.rfind(AGY_IDLE_FOOTER), output.rfind(AGY_BUSY_FOOTER)) {
        (None, None) => None,
        (None, Some(_)) => Some(false),
        (Some(idle), busy) => Some(busy.is_none_or(|busy| idle > busy)),
    }
}

/// Deliver a Chat prompt to the live Antigravity session and return immediately.
///
/// Matches upstream `omnigent-ai/omnigent`'s architecture (`antigravity_native/rpc.py`):
/// - For any session with an active `external_session_id` (all resumed sessions and Turn 2+),
///   deliver directly via `agy`'s loopback HTTPS connect-RPC (`SendUserCascadeMessage`).
///   This guarantees HTTP 200 delivery confirmation for arbitrarily large multiline prompts
///   (10KB+/hundreds of lines), never races TUI redraws or modals, AND renders live inside
///   the running `agy` TUI.
/// - For brand-new Turn 1 sessions (where `agy` TUI has not minted a conversation ID yet) or
///   as a fallback if connect-RPC is unavailable, deliver via chunked bracketed PTY paste.
/// - The single continuous background mirror (`spawn_antigravity_transcript_sync`) owns ALL
///   transcript mirroring and authoritative `GetAllCascadeTrajectories` status reconciliation.
async fn run_shared_antigravity_turn(
    state: &Arc<AppState>,
    conv: &rh_db::Conversation,
    req: &HarnessLaunchRequest,
    cancel_rx: &mut watch::Receiver<bool>,
) -> ServerResult<bool> {
    let prompt = req.prompt.replace("\r\n", "\n").replace('\r', "\n");
    if prompt
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\t'))
    {
        return Err(ServerError::bad_request(
            "Chat prompt contains terminal control characters",
        ));
    }
    let opened = open_native_terminal(state, conv, true).await?;
    let bridge_dir = opened
        .bridge_dir
        .ok_or_else(|| ServerError::conflict("the Antigravity transcript bridge is unavailable"))?;
    let terminal = opened.terminal;
    if !opened.already_connected {
        let (snapshot, _, mut output) = terminal.attach();
        let mut recent = Vec::with_capacity(AGY_FOOTER_WINDOW);
        append_terminal_output(&mut recent, &snapshot);
        let ready = tokio::time::sleep(Duration::from_secs(20));
        tokio::pin!(ready);
        while antigravity_footer(&recent).is_none() {
            tokio::select! {
                _ = cancel_rx.changed() => return Ok(true),
                _ = &mut ready => return Err(ServerError::conflict(
                    "the Antigravity composer did not become ready. Open Terminal to check its prompt",
                )),
                chunk = output.recv() => {
                    let chunk = chunk.map_err(|_| ServerError::conflict("the Antigravity terminal became unavailable"))?;
                    append_terminal_output(&mut recent, &chunk.data);
                }
            }
        }
    }
    if *cancel_rx.borrow() {
        return Ok(true);
    }

    // Record the injected prompt BEFORE delivery so the live mirror recognizes the transcript
    // echo of this Chat message and avoids emitting a duplicate user bubble.
    state
        .live_runner
        .record_injected_prompt(&conv.id, &prompt)
        .await;

    // Preferred path (upstream `SendUserCascadeMessage` connect-RPC) whenever the live `agy`
    // process already owns a conversation/cascade ID.
    let existing_ext_id = state
        .metadata()
        .get(&conv.id)
        .ok()
        .flatten()
        .and_then(|m| m.external_session_id)
        .filter(|s| !s.trim().is_empty())
        .or_else(|| resolve_agy_transcript_path(&bridge_dir, None).map(|(ext_id, _)| ext_id));
    if let Some(cascade_id) = existing_ext_id
        && let Some(ep) = state.live_runner.get_agy_rpc(&conv.id).await
        && ep.instance_id == terminal.id
        && let Some(client) = build_agy_rpc_client(Duration::from_secs(15))
    {
        let requested_model = req
            .model_pin
            .as_ref()
            .map(|p| p.requested_model.as_str())
            .or(conv.model_override.as_deref());
        // Wait briefly for `agy` to write its HTTPS port on cold launch (~0ms if already running).
        let mut port = resolve_agy_endpoint_port(state, &conv.id, &ep).await;
        if port.is_none() {
            for _ in 0..24 {
                if *cancel_rx.borrow() {
                    return Ok(true);
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
                port = resolve_agy_endpoint_port(state, &conv.id, &ep).await;
                if port.is_some() {
                    break;
                }
            }
        }
        if let Some(https_port) = port {
            let mut delivered = false;
            for attempt in 0..2 {
                let try_port = if attempt == 0 {
                    Some(https_port)
                } else {
                    state
                        .live_runner
                        .set_agy_rpc_port(&conv.id, ep.instance_id, None)
                        .await;
                    let fresh_ep = AgyRpcEndpoint {
                        cached_https_port: None,
                        ..ep.clone()
                    };
                    resolve_agy_endpoint_port(state, &conv.id, &fresh_ep).await
                };
                let Some(p) = try_port else {
                    break;
                };
                if let Some(plan_model) = resolve_agy_plan_model(
                    &client,
                    p,
                    &ep.csrf_token,
                    &ep.bridge_dir,
                    requested_model,
                    conv.reported_model.as_deref(),
                )
                .await
                {
                    match send_agy_user_cascade_message(
                        &client,
                        p,
                        &ep.csrf_token,
                        &cascade_id,
                        &prompt,
                        &plan_model,
                    )
                    .await
                    {
                        Ok(()) => {
                            delivered = true;
                            break;
                        }
                        Err(err) => {
                            tracing::warn!(
                                session_id = %conv.id,
                                cascade_id = %cascade_id,
                                port = p,
                                attempt,
                                error = %err,
                                "SendUserCascadeMessage failed; retrying or falling back to chunked PTY paste"
                            );
                        }
                    }
                }
            }
            if delivered {
                return Ok(false);
            }
        }
    }

    // Turn 1 (brand-new session minting a TUI-attached conversation) or RPC fallback:
    // chunked bracketed paste keeps large multiline prompts intact without stalling PTY I/O.
    write_chunked_bracketed_paste(&terminal, &prompt, cancel_rx).await
}

fn codex_home_dir() -> Option<PathBuf> {
    if let Ok(raw) = env::var("CODEX_HOME")
        && !raw.trim().is_empty()
    {
        return Some(PathBuf::from(raw));
    }
    env::var("HOME")
        .or_else(|_| env::var("USERPROFILE"))
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(|h| PathBuf::from(h).join(".codex"))
}

fn collect_codex_rollout_files_recursive(
    dir: &Path,
    out: &mut Vec<(std::time::SystemTime, PathBuf)>,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for ent in entries.flatten() {
        let path = ent.path();
        if path.is_dir() {
            collect_codex_rollout_files_recursive(&path, out);
        } else if path
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n.starts_with("rollout-") && n.ends_with(".jsonl"))
        {
            let mtime = ent
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
            out.push((mtime, path));
        }
    }
}

fn list_codex_rollout_files(codex_home: &Path) -> Vec<PathBuf> {
    let sessions_dir = codex_home.join("sessions");
    let mut found = Vec::new();
    collect_codex_rollout_files_recursive(&sessions_dir, &mut found);
    found.sort_by_key(|a| std::cmp::Reverse(a.0));
    found.into_iter().map(|(_, p)| p).collect()
}

fn find_codex_rollout_by_id(codex_home: &Path, thread_id: &str) -> Option<PathBuf> {
    let suffix = format!("-{thread_id}.jsonl");
    list_codex_rollout_files(codex_home).into_iter().find(|p| {
        p.file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n.ends_with(&suffix))
    })
}

fn extract_codex_content_text(content: Option<&JsonValue>) -> String {
    let Some(arr) = content.and_then(JsonValue::as_array) else {
        return String::new();
    };
    let mut parts = Vec::new();
    for part in arr {
        if let Some(txt) = part.get("text").and_then(JsonValue::as_str)
            && !txt.is_empty()
        {
            parts.push(txt);
        }
    }
    parts.join("\n").trim().to_string()
}

fn codex_rollout_meta(raw: &str) -> (Option<String>, Option<String>) {
    for line in raw.lines().take(8) {
        let Ok(row) = serde_json::from_str::<JsonValue>(line) else {
            continue;
        };
        if row["type"].as_str() == Some("session_meta") {
            let tid = row["payload"]["id"]
                .as_str()
                .or_else(|| row["payload"]["session_id"].as_str())
                .map(str::to_owned);
            let cwd = row["payload"]["cwd"].as_str().map(str::to_owned);
            return (tid, cwd);
        }
    }
    (None, None)
}

fn discover_new_codex_rollout(
    codex_home: &Path,
    existing: &std::collections::HashSet<PathBuf>,
    cwd: Option<&Path>,
    prompt: &str,
) -> Option<(String, PathBuf)> {
    let expected_cwd = cwd.map(|p| {
        fs::canonicalize(p)
            .unwrap_or_else(|_| p.to_path_buf())
            .to_string_lossy()
            .into_owned()
    });
    let prompt_norm = prompt.replace("\r\n", "\n").trim().to_string();
    let mut cwd_fallback: Option<(String, PathBuf)> = None;
    for path in list_codex_rollout_files(codex_home).into_iter().take(24) {
        if existing.contains(&path) {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let (Some(tid), rollout_cwd) = codex_rollout_meta(&raw) else {
            continue;
        };
        let cwd_matches = match (&expected_cwd, &rollout_cwd) {
            (Some(exp), Some(got)) => {
                let got_canon = fs::canonicalize(got)
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_else(|_| got.clone());
                exp == &got_canon || exp.eq_ignore_ascii_case(&got_canon)
            }
            (None, _) => true,
            _ => false,
        };
        if !cwd_matches {
            continue;
        }
        // Prefer exact UserMessage prompt match when present.
        let turn_state = parse_codex_rollout_turn(&raw, 0, &prompt_norm);
        if turn_state.matched_turn_id.is_some() {
            return Some((tid, path));
        }
        if cwd_fallback.is_none() {
            cwd_fallback = Some((tid, path));
        }
    }
    cwd_fallback
}

#[derive(Debug, PartialEq, Eq)]
enum CodexTurnOutcome {
    Completed(String),
    Error(String),
    Aborted,
}

#[derive(Debug, Default)]
struct CodexRolloutTurnState {
    thread_id: Option<String>,
    model: Option<String>,
    effort: Option<String>,
    matched_turn_id: Option<String>,
    agent_messages: Vec<(String, String)>,
    outcome: Option<CodexTurnOutcome>,
}

fn parse_codex_rollout_turn(
    rollout: &str,
    first_line: usize,
    prompt: &str,
) -> CodexRolloutTurnState {
    let mut state = CodexRolloutTurnState::default();
    let prompt_norm = prompt.replace("\r\n", "\n").trim().to_string();
    for line in rollout.lines().skip(first_line) {
        let Ok(row) = serde_json::from_str::<JsonValue>(line) else {
            continue;
        };
        match row["type"].as_str() {
            Some("session_meta") => {
                if let Some(id) = row["payload"]["id"]
                    .as_str()
                    .or_else(|| row["payload"]["session_id"].as_str())
                {
                    state.thread_id = Some(id.to_owned());
                }
            }
            Some("turn_context") => {
                if let Some(m) = row["payload"]["model"].as_str()
                    && !m.trim().is_empty()
                {
                    state.model = Some(m.to_owned());
                }
                if let Some(e) = row["payload"]["effort"]
                    .as_str()
                    .or_else(|| row["payload"]["reasoning_effort"].as_str())
                    && !e.trim().is_empty()
                {
                    state.effort = Some(e.to_owned());
                }
            }
            Some("event_msg") => {
                let payload = &row["payload"];
                match payload["type"].as_str() {
                    Some("thread_settings_applied") => {
                        if let Some(tid) = payload["thread_id"].as_str() {
                            state.thread_id = Some(tid.to_owned());
                        }
                        if let Some(m) = payload["thread_settings"]["model"].as_str()
                            && !m.trim().is_empty()
                        {
                            state.model = Some(m.to_owned());
                        }
                        if let Some(e) = payload["thread_settings"]["reasoning_effort"]
                            .as_str()
                            .or_else(|| {
                                payload["thread_settings"]["model_reasoning_effort"].as_str()
                            })
                            && !e.trim().is_empty()
                        {
                            state.effort = Some(e.to_owned());
                        }
                    }
                    Some("item_completed") => {
                        let item = &payload["item"];
                        let turn_id = payload["turn_id"].as_str();
                        match item["type"].as_str() {
                            Some("UserMessage") => {
                                let text = extract_codex_content_text(item.get("content"))
                                    .replace("\r\n", "\n");
                                if !prompt_norm.is_empty() && text.trim() == prompt_norm {
                                    state.matched_turn_id = turn_id.map(str::to_owned);
                                    state.agent_messages.clear();
                                    state.outcome = None;
                                }
                            }
                            Some("AgentMessage") => {
                                let turn_matches = match (&state.matched_turn_id, turn_id) {
                                    (Some(expected), Some(got)) => expected == got,
                                    (None, _) => true,
                                    _ => false,
                                };
                                if turn_matches {
                                    let text = extract_codex_content_text(item.get("content"));
                                    if !text.is_empty() {
                                        let id =
                                            item["id"].as_str().map(str::to_owned).unwrap_or_else(
                                                || format!("msg-{}", state.agent_messages.len()),
                                            );
                                        state.agent_messages.push((id, text));
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    Some("task_complete") => {
                        let turn_id = payload["turn_id"].as_str();
                        let turn_matches = match (&state.matched_turn_id, turn_id) {
                            (Some(expected), Some(got)) => expected == got,
                            (None, _) => true,
                            _ => false,
                        };
                        if turn_matches {
                            if let Some(err_msg) = payload["error"]["message"]
                                .as_str()
                                .or_else(|| payload["error"].as_str())
                                .filter(|s| !s.trim().is_empty())
                            {
                                state.outcome = Some(CodexTurnOutcome::Error(err_msg.to_owned()));
                            } else {
                                let final_text = payload["last_agent_message"]
                                    .as_str()
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                    .map(str::to_owned)
                                    .or_else(|| state.agent_messages.last().map(|(_, t)| t.clone()))
                                    .unwrap_or_default();
                                state.outcome = Some(CodexTurnOutcome::Completed(final_text));
                            }
                        }
                    }
                    Some("turn_aborted") => {
                        let turn_id = payload["turn_id"].as_str();
                        let turn_matches = match (&state.matched_turn_id, turn_id) {
                            (Some(expected), Some(got)) => expected == got,
                            (None, _) => true,
                            _ => false,
                        };
                        if turn_matches {
                            state.outcome = Some(CodexTurnOutcome::Aborted);
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
    state
}

/// Deliver a Chat prompt into the live Codex PTY and return immediately.
///
/// Matches upstream Omnigent's single-reader architecture: `spawn_codex_transcript_sync`
/// continuously mirrors every UserMessage, intermediate AgentMessage, task_complete, and
/// turn_aborted event from Codex's rollout JSONL into Chat in real time.
async fn run_shared_codex_turn(
    state: &Arc<AppState>,
    conv: &rh_db::Conversation,
    req: &HarnessLaunchRequest,
    cancel_rx: &mut watch::Receiver<bool>,
) -> ServerResult<bool> {
    let prompt = req.prompt.replace("\r\n", "\n").replace('\r', "\n");
    if prompt
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\t'))
    {
        return Err(ServerError::bad_request(
            "Chat prompt contains terminal control characters",
        ));
    }

    // Record injected prompt BEFORE launching/pasting so `spawn_codex_transcript_sync`
    // recognizes the rollout's `UserMessage` echo and does not duplicate the Chat bubble.
    state
        .live_runner
        .record_injected_prompt(&conv.id, &prompt)
        .await;

    let opened = open_native_terminal_with_prompt(state, conv, true, Some(&prompt)).await?;
    let terminal = opened.terminal;

    if opened.already_connected {
        return write_chunked_bracketed_paste(&terminal, &prompt, cancel_rx).await;
    }
    Ok(false)
}

#[allow(clippy::too_many_arguments)]
async fn execute_native_turn(
    state: &Arc<AppState>,
    session_id: &str,
    response_id: &str,
    harness: &str,
    kind: NativeCliKind,
    req: &HarnessLaunchRequest,
    profile: Option<&ParsedAgentProfile>,
    conv: &rh_db::Conversation,
    existing_external_id: Option<&str>,
    tree_guard: &Arc<StdMutex<Option<ProcessTreeGuard>>>,
    cancel_rx: &mut watch::Receiver<bool>,
    inactivity_timeout: Duration,
    max_turn_timeout: Duration,
) -> bool {
    let mut opts = NativeLaunchOptions::from_request(kind, req);
    opts.bridge_dir = None;

    if let Some(ext_id) = existing_external_id.filter(|s| !s.trim().is_empty())
        && matches!(
            kind,
            NativeCliKind::Codex
                | NativeCliKind::OpenCode
                | NativeCliKind::Antigravity
                | NativeCliKind::Claude
        )
    {
        opts.resume = true;
        opts.resume_id = Some(ext_id.to_string());
        opts.bridge_dir = find_legacy_bridge_dir(state, kind, ext_id);
    }

    configure_native_mcp_bridge(state, conv, profile, existing_external_id, &mut opts).await;

    opts.executable_override = state
        .live_runner
        .resolve_override(harness)
        .or_else(|| resolve_harness_executable(kind.default_binary(), harness));
    let mut cmd = match build_native_launch(&opts) {
        Ok(c) => c,
        Err(err) => {
            persist_turn_error(state, session_id, response_id, &err.to_string()).await;
            return false;
        }
    };

    ensure_local_bin_in_path(&mut cmd.env);
    if kind == NativeCliKind::Antigravity {
        let pty_key = TerminalKey::new(normalize_uuid(session_id), "antigravity", "main");
        if state
            .terminals
            .get(&pty_key)
            .is_some_and(|term| term.is_alive())
        {
            let _ = state.terminals.close(&pty_key);
        }
    }
    let spawn_opts = cmd.to_process_spawn_options();
    let mut guard = match ProcessTreeGuard::spawn_piped(&spawn_opts) {
        Ok(g) => g,
        Err(err) => {
            persist_turn_error(
                state,
                session_id,
                response_id,
                &format!("failed to spawn {harness}: {err}"),
            )
            .await;
            return false;
        }
    };

    let stdout_reader = guard.take_stdout();
    let stderr_reader = guard.take_stderr();
    {
        if let Ok(mut slot) = tree_guard.lock() {
            *slot = Some(guard);
        }
    }

    let (line_tx, mut line_rx) = mpsc::unbounded_channel::<String>();
    if let Some(out) = stdout_reader {
        std::thread::spawn(move || {
            let reader = BufReader::new(out);
            for line in reader.lines().map_while(Result::ok) {
                if line_tx.send(line).is_err() {
                    break;
                }
            }
        });
    }

    let (err_tx, err_rx) = oneshot::channel::<String>();
    if let Some(mut err_r) = stderr_reader {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = err_r.read_to_end(&mut buf);
            let _ = err_tx.send(String::from_utf8_lossy(&buf).into_owned());
        });
    } else {
        let _ = err_tx.send(String::new());
    }

    let mut parser = NativeStreamParser::new(kind);
    let inactivity_deadline = tokio::time::sleep(inactivity_timeout);
    tokio::pin!(inactivity_deadline);
    let hard_deadline = tokio::time::sleep(max_turn_timeout);
    tokio::pin!(hard_deadline);

    let mut cancelled = false;
    let mut timeout_reason: Option<String> = None;
    let mut finished_on_stream = false;
    let mut persisted_ext_id = false;
    let mut persisted_reported_model = false;
    let mut streamed_errors: Vec<String> = Vec::new();

    loop {
        tokio::select! {
            _ = cancel_rx.changed(), if !cancelled => {
                if *cancel_rx.borrow() {
                    cancelled = true;
                    terminate_guard_blocking(tree_guard).await;
                    break;
                }
            }
            _ = &mut inactivity_deadline => {
                timeout_reason = Some(format!(
                    "harness turn timed out after {}s of inactivity",
                    inactivity_timeout.as_secs()
                ));
                terminate_guard_blocking(tree_guard).await;
                break;
            }
            _ = &mut hard_deadline => {
                timeout_reason = Some(format!(
                    "harness turn exceeded max duration of {}s",
                    max_turn_timeout.as_secs()
                ));
                terminate_guard_blocking(tree_guard).await;
                break;
            }
            maybe_line = line_rx.recv() => {
                let Some(line) = maybe_line else {
                    break;
                };
                inactivity_deadline
                    .as_mut()
                    .reset(tokio::time::Instant::now() + inactivity_timeout);
                let events = parser.feed_line(&line);
                if !persisted_ext_id && let Some(ref ext) = parser.external_session_id {
                    let _ = state.metadata().set_external_session_id(session_id, ext);
                    persisted_ext_id = true;
                }
                if !persisted_reported_model && let Some(ref rm) = parser.reported_model {
                    let _ = state.conversations().update_conversation(
                        session_id,
                        UpdateConversationParams {
                            reported_model: Some(rm.clone()),
                            ..Default::default()
                        },
                    );
                    emit_session_model(state, session_id, rm).await;
                    persisted_reported_model = true;
                }
                for ev in events {
                    handle_stream_event(
                        state,
                        session_id,
                        response_id,
                        ev,
                        &mut streamed_errors,
                    )
                    .await;
                }
                if parser.turn_finished {
                    // Allow a brief grace window (bounded by the overall turn deadline)
                    // for any trailing stdout lines before terminating helper processes
                    // that inherited stdout.
                    let grace = tokio::time::sleep(Duration::from_millis(250));
                    tokio::pin!(grace);
                    loop {
                        tokio::select! {
                            _ = &mut inactivity_deadline => {
                                timeout_reason = Some(format!(
                                    "harness turn timed out after {}s of inactivity",
                                    inactivity_timeout.as_secs()
                                ));
                                break;
                            }
                            _ = &mut hard_deadline => {
                                timeout_reason = Some(format!(
                                    "harness turn exceeded max duration of {}s",
                                    max_turn_timeout.as_secs()
                                ));
                                break;
                            }
                            _ = &mut grace => {
                                break;
                            }
                            maybe_extra = line_rx.recv() => {
                                let Some(extra) = maybe_extra else {
                                    break;
                                };
                                for ev in parser.feed_line(&extra) {
                                    handle_stream_event(
                                        state,
                                        session_id,
                                        response_id,
                                        ev,
                                        &mut streamed_errors,
                                    )
                                    .await;
                                }
                            }
                        }
                    }
                    if timeout_reason.is_none() {
                        finished_on_stream = true;
                    }
                    terminate_guard_blocking(tree_guard).await;
                    break;
                }
            }
        }
    }

    let raw_exit_code = reap_guard_blocking(tree_guard).await;
    let exit_code = if finished_on_stream && streamed_errors.is_empty() {
        0
    } else {
        raw_exit_code
    };
    let stderr_text = tokio::time::timeout(Duration::from_secs(2), err_rx)
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default();

    if cancelled {
        let _ = state.metadata().set_live_status(session_id, "idle");
        return true;
    }

    if let Some(reason) = timeout_reason {
        persist_turn_error(state, session_id, response_id, &reason).await;
        return false;
    }

    let mut receipt = HarnessTurnReceipt::from_request(req);
    receipt.response_text = parser.response_text.clone();
    receipt.usage = parser.usage.clone();
    receipt.external_session_id = parser.external_session_id.clone();

    if let Err(pin_err) = receipt.finalize_identity(
        parser.reported_model.as_deref(),
        parser.reported_effort.as_deref(),
    ) {
        persist_turn_error(state, session_id, response_id, &pin_err.to_string()).await;
        return false;
    }

    if exit_code != 0 || !streamed_errors.is_empty() {
        let detail = if !streamed_errors.is_empty() {
            streamed_errors.join("; ")
        } else if !stderr_text.trim().is_empty() {
            stderr_text.trim().chars().take(1500).collect()
        } else {
            format!("{harness} exited with status {exit_code}")
        };
        persist_turn_error(state, session_id, response_id, &detail).await;
        return false;
    }

    if !receipt.response_text.trim().is_empty() {
        persist_assistant_message(state, session_id, response_id, &receipt.response_text).await;
    }
    complete_turn_success(state, session_id, response_id, true).await;
    false
}

#[allow(clippy::too_many_arguments)]
async fn execute_acp_turn(
    state: &Arc<AppState>,
    session_id: &str,
    response_id: &str,
    acp_harness: &str,
    req: &HarnessLaunchRequest,
    permission_mode: Option<&str>,
    cancel_rx: &mut watch::Receiver<bool>,
    turn_timeout: Duration,
) -> bool {
    let user_cfg = load_user_config(state.config.config_home.as_deref());
    let slug = acp_harness.strip_prefix("acp:").unwrap_or(acp_harness);
    let acp_entry = user_cfg.get("acp_agents").and_then(|m| m.get(slug));
    let cmd_override = acp_entry.and_then(|e| {
        let base = e.get("command").and_then(JsonValue::as_str)?;
        let args = e.get("args").and_then(JsonValue::as_array).map(|arr| {
            arr.iter()
                .filter_map(JsonValue::as_str)
                .collect::<Vec<_>>()
                .join(" ")
        });
        Some(match args {
            Some(a) if !a.is_empty() => format!("{base} {a}"),
            _ => base.to_string(),
        })
    });

    let mut cfg = AcpAgentConfig::from_harness(acp_harness, cmd_override.as_deref());
    cfg.prompt_timeout_s = turn_timeout.as_secs_f64();
    if let Ok(mut parts) = split_command_tokens(&cfg.command)
        && let Some(first) = parts.first_mut()
        && let Some(resolved) = resolve_harness_executable(first, acp_harness)
    {
        *first = resolved;
        cfg.command = parts
            .into_iter()
            .map(|tok| {
                if tok.contains(char::is_whitespace) {
                    format!("\"{}\"", tok.replace('"', "\\\""))
                } else {
                    tok
                }
            })
            .collect::<Vec<_>>()
            .join(" ");
    }
    if let Some(pm) = permission_mode {
        cfg.permission_mode = pm.to_string();
    }
    let mut acp_req = req.clone();
    if let Some(env_map) = acp_entry
        .and_then(|e| e.get("env"))
        .and_then(JsonValue::as_object)
    {
        for (k, v) in env_map {
            if let Some(s) = v.as_str() {
                acp_req.env_overrides.insert(k.clone(), s.to_string());
                cfg.env_passthrough.push(k.clone());
            }
        }
    }

    let engine = Arc::new(StdMutex::new(PolicyEngine::new(session_id)));
    let adapter = AcpAdapter::new(acp_harness, cfg).with_policy_engine(engine);

    let turn_fut = adapter.run_turn(&acp_req);
    tokio::pin!(turn_fut);
    let sleep = tokio::time::sleep(turn_timeout);
    tokio::pin!(sleep);

    let result = tokio::select! {
        res = &mut turn_fut => Some(Ok(res)),
        _ = cancel_rx.changed() => {
            if *cancel_rx.borrow() {
                let _ = adapter.cancel(&req.session_id).await;
                None
            } else {
                Some(Ok(turn_fut.await))
            }
        }
        _ = &mut sleep => {
            let _ = adapter.cancel(&req.session_id).await;
            Some(Err("ACP turn timed out".to_string()))
        }
    };

    let Some(outer) = result else {
        let _ = state.metadata().set_live_status(session_id, "idle");
        return true;
    };

    let receipt = match outer {
        Ok(Ok(r)) => r,
        Ok(Err(err)) => {
            persist_turn_error(state, session_id, response_id, &err.to_string()).await;
            return false;
        }
        Err(timeout_msg) => {
            persist_turn_error(state, session_id, response_id, &timeout_msg).await;
            return false;
        }
    };

    if let Some(ref ext) = receipt.external_session_id {
        let _ = state.metadata().set_external_session_id(session_id, ext);
    }
    if let Some(ref rm) = receipt.reported_model {
        let _ = state.conversations().update_conversation(
            session_id,
            UpdateConversationParams {
                reported_model: Some(rm.clone()),
                ..Default::default()
            },
        );
        emit_session_model(state, session_id, rm).await;
    }

    let mut errs = Vec::new();
    for ev in receipt.events {
        handle_stream_event(state, session_id, response_id, ev, &mut errs).await;
    }
    if !receipt.response_text.trim().is_empty() {
        persist_assistant_message(state, session_id, response_id, &receipt.response_text).await;
    } else if !errs.is_empty() {
        persist_turn_error(state, session_id, response_id, &errs.join("; ")).await;
        return false;
    }
    complete_turn_success(state, session_id, response_id, true).await;
    false
}

#[allow(clippy::too_many_arguments)]
async fn execute_sdk_turn(
    state: &Arc<AppState>,
    session_id: &str,
    response_id: &str,
    harness: &str,
    sdk_kind: SdkHarnessKind,
    req: &HarnessLaunchRequest,
    cancel_rx: &mut watch::Receiver<bool>,
    turn_timeout: Duration,
) -> bool {
    let mut cfg = SdkBridgeConfig::new(sdk_kind);
    cfg.timeout_s = turn_timeout.as_secs().max(1);

    let override_val = state.live_runner.resolve_override(harness);
    let adapter = if let Some(ref ov) = override_val {
        if ov.starts_with("http://") || ov.starts_with("https://") {
            cfg.base_url = Some(ov.clone());
            if matches!(
                cfg.protocol,
                SdkWireProtocol::SubprocessRpc | SdkWireProtocol::CopilotSdk
            ) {
                cfg.protocol = SdkWireProtocol::OpenAiChatCompletions;
            }
            match SdkAdapter::new_http(cfg) {
                Ok(a) => a,
                Err(err) => {
                    persist_turn_error(state, session_id, response_id, &err.to_string()).await;
                    return false;
                }
            }
        } else {
            cfg.protocol = SdkWireProtocol::SubprocessRpc;
            cfg.subprocess_command = Some(ov.clone());
            SdkAdapter::new_subprocess(cfg)
        }
    } else {
        let user_cfg = load_user_config(state.config.config_home.as_deref());
        let env_base = match cfg.protocol {
            SdkWireProtocol::AnthropicMessages => env::var("ANTHROPIC_BASE_URL").ok(),
            SdkWireProtocol::OpenAiResponses | SdkWireProtocol::OpenAiChatCompletions => {
                env::var("OPENAI_BASE_URL").ok()
            }
            _ => None,
        }
        .or_else(|| env::var("RH_SDK_BASE_URL").ok())
        .or_else(|| {
            user_cfg
                .get("sdk_bridges")
                .and_then(|m| m.get(harness))
                .and_then(|e| e.get("base_url"))
                .and_then(JsonValue::as_str)
                .map(str::to_string)
        });
        let env_key = match cfg.protocol {
            SdkWireProtocol::AnthropicMessages => env::var("ANTHROPIC_API_KEY").ok(),
            SdkWireProtocol::OpenAiResponses | SdkWireProtocol::OpenAiChatCompletions => {
                env::var("OPENAI_API_KEY").ok()
            }
            _ => None,
        }
        .or_else(|| env::var("RH_SDK_API_KEY").ok());
        cfg.base_url = env_base;
        cfg.api_key = env_key;
        if matches!(
            cfg.protocol,
            SdkWireProtocol::SubprocessRpc | SdkWireProtocol::CopilotSdk
        ) {
            if cfg.base_url.is_some() {
                cfg.protocol = SdkWireProtocol::OpenAiChatCompletions;
                match SdkAdapter::new_http(cfg) {
                    Ok(a) => a,
                    Err(err) => {
                        persist_turn_error(state, session_id, response_id, &err.to_string()).await;
                        return false;
                    }
                }
            } else {
                cfg.subprocess_command = resolve_harness_executable(harness, harness);
                SdkAdapter::new_subprocess(cfg)
            }
        } else {
            match SdkAdapter::new_http(cfg) {
                Ok(a) => a,
                Err(err) => {
                    persist_turn_error(state, session_id, response_id, &err.to_string()).await;
                    return false;
                }
            }
        }
    };

    let turn_fut = adapter.run_turn(req);
    tokio::pin!(turn_fut);
    let sleep = tokio::time::sleep(turn_timeout);
    tokio::pin!(sleep);

    let result = tokio::select! {
        res = &mut turn_fut => Some(Ok(res)),
        _ = cancel_rx.changed() => {
            if *cancel_rx.borrow() {
                let _ = adapter.cancel(&req.session_id).await;
                None
            } else {
                Some(Ok(turn_fut.await))
            }
        }
        _ = &mut sleep => {
            let _ = adapter.cancel(&req.session_id).await;
            Some(Err("SDK turn timed out".to_string()))
        }
    };

    let Some(outer) = result else {
        let _ = state.metadata().set_live_status(session_id, "idle");
        return true;
    };

    let receipt = match outer {
        Ok(Ok(r)) => r,
        Ok(Err(err)) => {
            persist_turn_error(state, session_id, response_id, &err.to_string()).await;
            return false;
        }
        Err(timeout_msg) => {
            persist_turn_error(state, session_id, response_id, &timeout_msg).await;
            return false;
        }
    };

    if let Some(ref ext) = receipt.external_session_id {
        let _ = state.metadata().set_external_session_id(session_id, ext);
    }
    if let Some(ref rm) = receipt.reported_model {
        let _ = state.conversations().update_conversation(
            session_id,
            UpdateConversationParams {
                reported_model: Some(rm.clone()),
                ..Default::default()
            },
        );
        emit_session_model(state, session_id, rm).await;
    }

    let mut errs = Vec::new();
    for ev in receipt.events {
        handle_stream_event(state, session_id, response_id, ev, &mut errs).await;
    }
    if !errs.is_empty() {
        persist_turn_error(state, session_id, response_id, &errs.join("; ")).await;
        return false;
    }
    if !receipt.response_text.trim().is_empty() {
        persist_assistant_message(state, session_id, response_id, &receipt.response_text).await;
    }
    complete_turn_success(state, session_id, response_id, true).await;
    false
}

async fn handle_stream_event(
    state: &Arc<AppState>,
    session_id: &str,
    response_id: &str,
    ev: HarnessEvent,
    streamed_errors: &mut Vec<String>,
) {
    match ev {
        HarnessEvent::TextDelta { text } => {
            state
                .publish_sse(
                    session_id,
                    SseFrame {
                        event_name: Some("response.output_text.delta".to_string()),
                        payload: json!({
                            "type": "response.output_text.delta",
                            "delta": text,
                            "response_id": response_id,
                        }),
                        terminal: false,
                    },
                )
                .await;
        }
        HarnessEvent::ReasoningDelta { delta } => {
            state
                .publish_sse(
                    session_id,
                    SseFrame {
                        event_name: Some("response.reasoning_summary_text.delta".to_string()),
                        payload: json!({
                            "type": "response.reasoning_summary_text.delta",
                            "delta": delta,
                            "response_id": response_id,
                        }),
                        terminal: false,
                    },
                )
                .await;
        }
        HarnessEvent::ToolCallStart {
            call_id,
            name,
            args,
            ..
        } => {
            let cid = call_id.unwrap_or_else(generate_uuid_hex);
            let args_str = match args {
                JsonValue::String(s) => s,
                other => serde_json::to_string(&other).unwrap_or_else(|_| "{}".to_string()),
            };
            append_and_broadcast_item(
                state,
                session_id,
                NewConversationItem {
                    item_type: "function_call".to_string(),
                    status: Some("completed".to_string()),
                    response_id: response_id.to_string(),
                    data: json!({
                        "type": "function_call",
                        "call_id": cid,
                        "name": name,
                        "arguments": args_str,
                    }),
                    created_by: Some("runner".to_string()),
                    stable_id: None,
                    replaces_pending_id: None,
                },
            )
            .await;
        }
        HarnessEvent::ToolCallResult {
            call_id,
            name,
            success,
            output,
        } => {
            let cid = call_id.unwrap_or_else(generate_uuid_hex);
            let out_str = match output {
                JsonValue::String(s) => s,
                JsonValue::Null => String::new(),
                other => serde_json::to_string(&other).unwrap_or_default(),
            };
            append_and_broadcast_item(
                state,
                session_id,
                NewConversationItem {
                    item_type: "function_call_output".to_string(),
                    status: Some(if success { "completed" } else { "incomplete" }.to_string()),
                    response_id: response_id.to_string(),
                    data: json!({
                        "type": "function_call_output",
                        "call_id": cid,
                        "name": name,
                        "output": out_str,
                        "success": success,
                    }),
                    created_by: Some("runner".to_string()),
                    stable_id: None,
                    replaces_pending_id: None,
                },
            )
            .await;
        }
        HarnessEvent::UsageUpdate { usage, .. } => {
            if let Some(u) = usage
                && let Ok(val) = serde_json::to_value(u)
            {
                let _ = state.metadata().set_session_usage(session_id, &val);
                let mut payload = serde_json::Map::new();
                payload.insert("type".to_string(), json!("session.usage"));
                payload.insert("conversation_id".to_string(), json!(session_id));
                let mut has_metric = false;
                if let Some(tokens) = val
                    .get("total_tokens")
                    .or_else(|| val.get("input_tokens"))
                    .and_then(JsonValue::as_u64)
                {
                    payload.insert("context_tokens".to_string(), json!(tokens));
                    has_metric = true;
                }
                if let Some(cost) = val.get("total_cost_usd").and_then(JsonValue::as_f64) {
                    payload.insert("total_cost_usd".to_string(), json!(cost));
                    has_metric = true;
                }
                if has_metric {
                    state
                        .publish_sse(
                            session_id,
                            SseFrame {
                                event_name: Some("session.usage".to_string()),
                                payload: JsonValue::Object(payload),
                                terminal: false,
                            },
                        )
                        .await;
                }
            }
        }
        HarnessEvent::Error { message, .. } => {
            streamed_errors.push(message);
        }
        HarnessEvent::TurnComplete { .. }
        | HarnessEvent::ModelReported { .. }
        | HarnessEvent::EffortReported { .. } => {}
    }
}

async fn append_and_broadcast_item(
    state: &Arc<AppState>,
    session_id: &str,
    item: NewConversationItem,
) {
    if let Ok(appended) = state.conversations().append_items(session_id, &[item])
        && let Some(first) = appended.first()
    {
        publish_conversation_item_sse(state, session_id, first, None).await;
    }
}

async fn persist_assistant_message(
    state: &Arc<AppState>,
    session_id: &str,
    response_id: &str,
    text: &str,
) {
    append_and_broadcast_item(
        state,
        session_id,
        NewConversationItem {
            item_type: "message".to_string(),
            status: Some("completed".to_string()),
            response_id: response_id.to_string(),
            data: json!({
                "type": "message",
                "role": "assistant",
                "content": [{ "type": "output_text", "text": text }],
            }),
            created_by: Some("runner".to_string()),
            stable_id: None,
            replaces_pending_id: None,
        },
    )
    .await;
}

async fn complete_turn_success(
    state: &Arc<AppState>,
    session_id: &str,
    response_id: &str,
    close_stream: bool,
) {
    state
        .live_runner
        .set_active_response_id(session_id, None)
        .await;
    let _ = state.metadata().set_live_status(session_id, "idle");
    state
        .publish_sse(
            session_id,
            SseFrame {
                event_name: Some("response.completed".to_string()),
                payload: json!({
                    "type": "response.completed",
                    "response": { "id": response_id, "status": "completed" },
                }),
                terminal: false,
            },
        )
        .await;
    emit_session_status(
        state,
        session_id,
        "idle",
        Some(response_id),
        None,
        close_stream,
    )
    .await;
}

async fn persist_turn_error(
    state: &Arc<AppState>,
    session_id: &str,
    response_id: &str,
    message: &str,
) {
    state
        .live_runner
        .set_active_response_id(session_id, None)
        .await;
    append_and_broadcast_item(
        state,
        session_id,
        NewConversationItem {
            item_type: "error".to_string(),
            status: Some("failed".to_string()),
            response_id: response_id.to_string(),
            data: json!({
                "type": "error",
                "source": "runner",
                "code": "turn_error",
                "message": message,
            }),
            created_by: Some("runner".to_string()),
            stable_id: None,
            replaces_pending_id: None,
        },
    )
    .await;
    let _ = state.metadata().set_live_status(session_id, "failed");
    state
        .publish_sse(
            session_id,
            SseFrame {
                event_name: Some("response.failed".to_string()),
                payload: json!({
                    "type": "response.failed",
                    "response": {
                        "id": response_id,
                        "status": "failed",
                        "error": { "code": "turn_error", "message": message },
                    },
                }),
                terminal: false,
            },
        )
        .await;
    let keep_stream = state
        .conversations()
        .get_conversation(session_id)
        .ok()
        .flatten()
        .is_some_and(|conv| has_shared_native_terminal(state, &conv));
    emit_session_status(
        state,
        session_id,
        "failed",
        Some(response_id),
        Some(("turn_error", message)),
        !keep_stream,
    )
    .await;
}

async fn emit_session_model(state: &Arc<AppState>, session_id: &str, model: &str) {
    let trimmed = model.trim();
    if trimmed.is_empty() {
        return;
    }
    state
        .publish_sse(
            session_id,
            SseFrame {
                event_name: Some("session.model".to_string()),
                payload: json!({
                    "type": "session.model",
                    "conversation_id": session_id,
                    "model": trimmed,
                }),
                terminal: false,
            },
        )
        .await;
}

async fn emit_session_status(
    state: &Arc<AppState>,
    session_id: &str,
    status: &str,
    response_id: Option<&str>,
    error: Option<(&str, &str)>,
    terminal: bool,
) {
    let mut payload = serde_json::Map::new();
    payload.insert("type".to_string(), json!("session.status"));
    payload.insert("conversation_id".to_string(), json!(session_id));
    payload.insert("status".to_string(), json!(status));
    payload.insert("data".to_string(), json!({ "status": status }));
    if let Some(rid) = response_id {
        payload.insert("response_id".to_string(), json!(rid));
    }
    if let Some((code, msg)) = error {
        payload.insert("error".to_string(), json!({ "code": code, "message": msg }));
    }
    state
        .publish_sse(
            session_id,
            SseFrame {
                event_name: Some("session.status".to_string()),
                payload: JsonValue::Object(payload),
                terminal,
            },
        )
        .await;
    publish_child_session_update(state, session_id, Some(status)).await;
    state.broadcast_session_update(json!({
        "type": "session.updated",
        "session_id": session_id,
    }));
}

fn extract_agy_user_request(raw: &str) -> String {
    if let Some(start) = raw.find("<USER_REQUEST>") {
        let after_tag = &raw[start + "<USER_REQUEST>".len()..];
        let body = if let Some(end) = after_tag.find("</USER_REQUEST>") {
            &after_tag[..end]
        } else {
            after_tag
        };
        return body.trim().to_string();
    }
    raw.trim().to_string()
}

fn deterministic_agy_step_uuid(
    ext_id: &str,
    step_index: u64,
    discriminator: &str,
    suffix: &str,
) -> String {
    let key = format!("agy_step:{ext_id}:{step_index}:{discriminator}:{suffix}");
    uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, key.as_bytes())
        .simple()
        .to_string()
}

fn norm_msg_prefix(text: &str) -> String {
    text.trim().chars().take(160).collect()
}

fn resolve_agy_transcript_path(
    bridge_dir: &Path,
    external_session_id: Option<&str>,
) -> Option<(String, PathBuf)> {
    let brain_root = bridge_dir
        .join("agy-home")
        .join(".gemini")
        .join("antigravity-cli")
        .join("brain");
    if let Some(ext) = external_session_id.map(str::trim).filter(|s| !s.is_empty()) {
        for fname in ["transcript_full.jsonl", "transcript.jsonl"] {
            let p = brain_root
                .join(ext)
                .join(".system_generated")
                .join("logs")
                .join(fname);
            if p.is_file() {
                return Some((ext.to_string(), p));
            }
        }
    }
    let entries = fs::read_dir(&brain_root).ok()?;
    let mut best: Option<(std::time::SystemTime, String, PathBuf)> = None;
    for ent in entries.flatten() {
        let dir_path = ent.path();
        if !dir_path.is_dir() {
            continue;
        }
        let dir_name = ent.file_name().to_string_lossy().into_owned();
        for fname in ["transcript_full.jsonl", "transcript.jsonl"] {
            let candidate = dir_path.join(".system_generated").join("logs").join(fname);
            if let Ok(meta) = fs::metadata(&candidate)
                && meta.is_file()
            {
                let mtime = meta.modified().unwrap_or(std::time::SystemTime::UNIX_EPOCH);
                if best.as_ref().is_none_or(|(best_t, _, _)| mtime > *best_t) {
                    best = Some((mtime, dir_name.clone(), candidate));
                }
                break;
            }
        }
    }
    best.map(|(_, ext, path)| (ext, path))
}

#[derive(Debug, Clone, Default)]
pub struct AgyTranscriptSyncResult {
    pub appended_items: usize,
    pub latest_status: Option<String>,
    pub reported_model: Option<String>,
}

/// Sync new `USER_INPUT` / `PLANNER_RESPONSE` turns from an `agy` `transcript*.jsonl` file into
/// `chat.db`, deduplicating against pre-existing items and deterministic `stable_id`s.
pub async fn sync_antigravity_transcript_once(
    state: &Arc<AppState>,
    session_id: &str,
    ext_id: &str,
    transcript_path: &Path,
    pty_alive: bool,
) -> AgyTranscriptSyncResult {
    let mut suppressed = HashSet::new();
    sync_antigravity_transcript_slice(
        state,
        session_id,
        ext_id,
        transcript_path,
        pty_alive,
        0,
        &mut suppressed,
        None,
    )
    .await
}

#[cfg(test)]
async fn sync_antigravity_transcript_from_line(
    state: &Arc<AppState>,
    session_id: &str,
    ext_id: &str,
    transcript_path: &Path,
    pty_alive: bool,
    min_line_index: usize,
) -> AgyTranscriptSyncResult {
    let mut suppressed = HashSet::new();
    sync_antigravity_transcript_slice(
        state,
        session_id,
        ext_id,
        transcript_path,
        pty_alive,
        min_line_index,
        &mut suppressed,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn sync_antigravity_transcript_slice(
    state: &Arc<AppState>,
    session_id: &str,
    ext_id: &str,
    transcript_path: &Path,
    pty_alive: bool,
    min_line_index: usize,
    suppressed_step_ids: &mut HashSet<String>,
    authoritative_cascade_status: Option<&str>,
) -> AgyTranscriptSyncResult {
    let mut result = AgyTranscriptSyncResult::default();
    let Ok(raw) = fs::read_to_string(transcript_path) else {
        return result;
    };

    let mut rows: Vec<JsonValue> = Vec::new();
    for (line_idx, line) in raw.lines().enumerate() {
        if line_idx < min_line_index {
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<JsonValue>(trimmed) {
            rows.push(v);
        }
    }
    if rows.is_empty() {
        return result;
    }

    // Collect every deterministic step UUID that could come from this slice so we can exclude
    // already-synced items when matching pre-PTY historical turns.
    let mut transcript_step_ids = HashSet::new();
    for (idx, row) in rows.iter().enumerate() {
        let step_index = row
            .get("step_index")
            .and_then(JsonValue::as_u64)
            .unwrap_or((min_line_index + idx) as u64);
        let row_type = row.get("type").and_then(JsonValue::as_str).unwrap_or("");
        let source = row.get("source").and_then(JsonValue::as_str).unwrap_or("");
        let created_at = row
            .get("created_at")
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        if row_type == "USER_INPUT" && source == "USER_EXPLICIT" {
            let text = extract_agy_user_request(
                row.get("content").and_then(JsonValue::as_str).unwrap_or(""),
            );
            let disc = format!("{created_at}|{}", norm_msg_prefix(&text));
            transcript_step_ids.insert(deterministic_agy_step_uuid(
                ext_id, step_index, &disc, "user",
            ));
        } else if row_type == "PLANNER_RESPONSE" && source == "MODEL" {
            let content = row
                .get("content")
                .and_then(JsonValue::as_str)
                .map(str::trim)
                .unwrap_or("");
            let disc = format!("{created_at}|{}", norm_msg_prefix(content));
            transcript_step_ids.insert(deterministic_agy_step_uuid(
                ext_id, step_index, &disc, "asst",
            ));
        }
    }

    let existing_items = state
        .conversations()
        .list_items(session_id, 1000, None, None, SortOrder::Asc, None)
        .map(|p| p.data)
        .unwrap_or_default();

    let mut synced_ids = HashSet::new();
    let mut historical_counts: HashMap<(&'static str, String), usize> = HashMap::new();
    for item in &existing_items {
        let norm_id = normalize_uuid(&item.id);
        if transcript_step_ids.contains(&norm_id) {
            synced_ids.insert(norm_id);
            continue;
        }
        // Only match against pre-existing non-PTY DB items when scanning from line 0.
        // When `min_line_index > 0`, every row at `line_idx >= min_line_index` is strictly
        // newer than pre-attach history — counting earlier DB turns here would swallow
        // legitimate repeated prompts typed in the Terminal (e.g. "continue", "yes", "ok").
        if min_line_index == 0
            && item.item_type == "message"
            && let Some(role) = item.data.get("role").and_then(JsonValue::as_str)
        {
            let text = extract_text_from_message_data(&item.data);
            let prefix = norm_msg_prefix(&text);
            if !prefix.is_empty() {
                let role_key = if role == "user" { "user" } else { "assistant" };
                *historical_counts.entry((role_key, prefix)).or_insert(0) += 1;
            }
        }
    }

    let mut to_append: Vec<NewConversationItem> = Vec::new();
    let mut latest_model: Option<String> = None;
    let mut latest_turn_phase: Option<&'static str> = None;
    let mut appended_assistant = false;

    for (idx, row) in rows.iter().enumerate() {
        let step_index = row
            .get("step_index")
            .and_then(JsonValue::as_u64)
            .unwrap_or((min_line_index + idx) as u64);
        let row_type = row.get("type").and_then(JsonValue::as_str).unwrap_or("");
        let source = row.get("source").and_then(JsonValue::as_str).unwrap_or("");
        let status = row.get("status").and_then(JsonValue::as_str).unwrap_or("");
        let created_at = row
            .get("created_at")
            .and_then(JsonValue::as_str)
            .unwrap_or("");

        if row_type == "USER_INPUT" && source == "USER_EXPLICIT" {
            let raw_content = row.get("content").and_then(JsonValue::as_str).unwrap_or("");
            let text = extract_agy_user_request(raw_content);
            if text.is_empty() {
                continue;
            }
            latest_turn_phase = Some("running");
            let prefix = norm_msg_prefix(&text);
            let disc = format!("{created_at}|{prefix}");
            if let Some(cnt) = historical_counts.get_mut(&("user", prefix))
                && *cnt > 0
            {
                *cnt -= 1;
                continue;
            }
            let sid = deterministic_agy_step_uuid(ext_id, step_index, &disc, "user");
            if suppressed_step_ids.contains(&sid) {
                continue;
            }
            if !synced_ids.contains(&sid) {
                // If this USER_INPUT is the transcript echo of a Chat-injected prompt,
                // Chat already persisted & broadcast `session.input.consumed` for it.
                if state
                    .live_runner
                    .consume_injected_prompt(session_id, &text)
                    .await
                {
                    suppressed_step_ids.insert(sid);
                    continue;
                }
                to_append.push(NewConversationItem {
                    item_type: "message".to_string(),
                    status: Some("completed".to_string()),
                    response_id: deterministic_agy_step_uuid(
                        ext_id,
                        step_index,
                        &disc,
                        "resp_user",
                    ),
                    data: json!({
                        "type": "message",
                        "role": "user",
                        "content": [{ "type": "input_text", "text": text }],
                    }),
                    created_by: Some("local".to_string()),
                    stable_id: Some(sid),
                    replaces_pending_id: None,
                });
            }
        } else if row_type == "PLANNER_RESPONSE" && source == "MODEL" {
            if let Some(m) = row
                .get("model")
                .and_then(JsonValue::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                latest_model = Some(m.to_string());
            }
            if !status.is_empty() && status != "DONE" {
                latest_turn_phase = Some("running");
                continue;
            }
            let content = row
                .get("content")
                .and_then(JsonValue::as_str)
                .map(str::trim)
                .unwrap_or("");
            if !content.is_empty() {
                latest_turn_phase = Some("idle");
                let prefix = norm_msg_prefix(content);
                let disc = format!("{created_at}|{prefix}");
                if let Some(cnt) = historical_counts.get_mut(&("assistant", prefix))
                    && *cnt > 0
                {
                    *cnt -= 1;
                    continue;
                }
                let asst_sid = deterministic_agy_step_uuid(ext_id, step_index, &disc, "asst");
                if !synced_ids.contains(&asst_sid) {
                    appended_assistant = true;
                    to_append.push(NewConversationItem {
                        item_type: "message".to_string(),
                        status: Some("completed".to_string()),
                        response_id: deterministic_agy_step_uuid(ext_id, step_index, &disc, "resp"),
                        data: json!({
                            "type": "message",
                            "role": "assistant",
                            "content": [{ "type": "output_text", "text": content }],
                        }),
                        created_by: Some("runner".to_string()),
                        stable_id: Some(asst_sid),
                        replaces_pending_id: None,
                    });
                }
            } else if row
                .get("tool_calls")
                .and_then(JsonValue::as_array)
                .is_some_and(|arr| !arr.is_empty())
            {
                latest_turn_phase = Some("running");
            }
        }
    }

    if let Ok(Some(conv)) = state.conversations().get_conversation(session_id) {
        if conv.external_session_id.as_deref() != Some(ext_id) {
            let _ = state.metadata().set_external_session_id(session_id, ext_id);
        }
        if let Some(ref model) = latest_model
            && conv.reported_model.as_deref() != Some(model.as_str())
        {
            let _ = state.conversations().update_conversation(
                session_id,
                UpdateConversationParams {
                    reported_model: Some(model.clone()),
                    ..Default::default()
                },
            );
            emit_session_model(state, session_id, model).await;
            result.reported_model = Some(model.clone());
        }
    }

    let mut last_asst_resp_id: Option<String> = None;
    if !to_append.is_empty()
        && let Ok(appended) = state.conversations().append_items(session_id, &to_append)
    {
        for item in &appended {
            let item_norm = normalize_uuid(&item.id);
            if synced_ids.insert(item_norm) {
                result.appended_items += 1;
                if item.item_type == "message"
                    && item.data.get("role").and_then(JsonValue::as_str) == Some("assistant")
                {
                    last_asst_resp_id = Some(item.response_id.clone());
                }
                publish_conversation_item_sse(state, session_id, item, None).await;
            }
        }
    }

    // When agy's own connect-RPC reports CASCADE_RUN_STATUS_*, defer status transitions
    // to that authoritative signal; otherwise fall back to transcript phase heuristics.
    let desired_status = match authoritative_cascade_status {
        Some("CASCADE_RUN_STATUS_RUNNING") if pty_alive => Some("running"),
        Some("CASCADE_RUN_STATUS_IDLE") => Some("idle"),
        _ => match latest_turn_phase {
            Some("running") if pty_alive => Some("running"),
            Some("idle") => Some("idle"),
            _ => None,
        },
    };
    if let Some(next_status) = desired_status
        && let Ok(Some(conv)) = state.conversations().get_conversation(session_id)
    {
        let current = conv.live_status.as_deref().unwrap_or("idle");
        let should_update = if next_status == "idle" {
            current != "idle"
        } else {
            current != "running"
                && (result.appended_items > 0
                    || authoritative_cascade_status == Some("CASCADE_RUN_STATUS_RUNNING"))
        };
        if should_update || result.appended_items > 0 || result.reported_model.is_some() {
            if should_update {
                if next_status == "idle" && (current == "running" || appended_assistant) {
                    let active_rid = state.live_runner.active_response_id(session_id).await;
                    let rid = last_asst_resp_id
                        .as_deref()
                        .or(active_rid.as_deref())
                        .unwrap_or("agy_pty_turn");
                    complete_turn_success(state, session_id, rid, false).await;
                } else {
                    let _ = state.metadata().set_live_status(session_id, next_status);
                    emit_session_status(state, session_id, next_status, None, None, false).await;
                }
                result.latest_status = Some(next_status.to_string());
            } else {
                state.broadcast_session_update(json!({
                    "type": "session.updated",
                    "session_id": session_id,
                }));
            }
        }
    }

    result
}

fn build_agy_rpc_client(timeout: Duration) -> Option<reqwest::Client> {
    reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .no_proxy()
        .timeout(timeout)
        .build()
        .ok()
}

/// Extract the latest loopback HTTPS connect-RPC port from an `agy-<session>.log` file.
fn parse_agy_https_port(log_contents: &str) -> Option<u16> {
    const MARKER: &str = "Language server listening on random port at ";
    for line in log_contents.lines().rev() {
        if let Some(after) = line.split(MARKER).nth(1)
            && let Some(port_str) = after.split(" for HTTPS").next()
            && let Ok(port) = port_str.trim().parse::<u16>()
        {
            return Some(port);
        }
    }
    None
}

async fn resolve_agy_endpoint_port(
    state: &AppState,
    session_id: &str,
    ep: &AgyRpcEndpoint,
) -> Option<u16> {
    if let Some(port) = ep.cached_https_port {
        return Some(port);
    }
    let raw = tokio::fs::read_to_string(&ep.log_file).await.ok()?;
    let port = parse_agy_https_port(&raw)?;
    state
        .live_runner
        .set_agy_rpc_port(session_id, ep.instance_id, Some(port))
        .await;
    Some(port)
}

/// Pure model-enum resolver matching upstream `omnigent/harnesses/antigravity_native/rpc.py`:
/// resolves a requested model key, `settings.json` display name (e.g. `"Orchestrator (Neon)"`),
/// reported model key, or `defaultAgentModelId` to `agy`'s version-volatile `planModel` enum.
fn resolve_agy_plan_model_from_catalog(
    catalog: &JsonValue,
    requested_model: Option<&str>,
    settings_model: Option<&str>,
    reported_model: Option<&str>,
) -> Option<String> {
    let inner = catalog.get("response").unwrap_or(catalog);
    let models = inner.get("models")?.as_object()?;
    let lookup = |needle: &str| -> Option<String> {
        let needle = needle.trim();
        if needle.is_empty() {
            return None;
        }
        if let Some(entry) = models.get(needle)
            && let Some(m) = entry
                .get("model")
                .and_then(JsonValue::as_str)
                .filter(|s| !s.trim().is_empty())
        {
            return Some(m.to_owned());
        }
        let lower = needle.to_ascii_lowercase();
        for (k, entry) in models {
            let model_enum = entry
                .get("model")
                .and_then(JsonValue::as_str)
                .filter(|s| !s.trim().is_empty());
            let Some(model_enum) = model_enum else {
                continue;
            };
            let display = entry
                .get("displayName")
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            if k.eq_ignore_ascii_case(&lower)
                || model_enum.eq_ignore_ascii_case(&lower)
                || display.eq_ignore_ascii_case(&lower)
            {
                return Some(model_enum.to_owned());
            }
        }
        None
    };

    for candidate in [
        requested_model,
        settings_model,
        reported_model,
        inner.get("defaultAgentModelId").and_then(JsonValue::as_str),
    ] {
        if let Some(c) = candidate
            && let Some(resolved) = lookup(c)
        {
            return Some(resolved);
        }
    }
    for entry in models.values() {
        if entry.get("recommended").and_then(JsonValue::as_bool) == Some(true)
            && let Some(m) = entry
                .get("model")
                .and_then(JsonValue::as_str)
                .filter(|s| !s.trim().is_empty())
        {
            return Some(m.to_owned());
        }
    }
    models.values().find_map(|entry| {
        entry
            .get("model")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned)
    })
}

async fn resolve_agy_plan_model(
    client: &reqwest::Client,
    https_port: u16,
    csrf_token: &str,
    bridge_dir: &Path,
    requested_model: Option<&str>,
    reported_model: Option<&str>,
) -> Option<String> {
    let url = format!(
        "https://127.0.0.1:{https_port}/exa.language_server_pb.LanguageServerService/GetAvailableModels"
    );
    let resp = client
        .post(&url)
        .header("Content-Type", "application/json")
        .header("x-codeium-csrf-token", csrf_token)
        .body("{}")
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let catalog: JsonValue = resp.json().await.ok()?;
    let settings_path = bridge_dir
        .join("agy-home")
        .join(".gemini")
        .join("antigravity-cli")
        .join("settings.json");
    let settings_model = tokio::fs::read_to_string(&settings_path)
        .await
        .ok()
        .and_then(|raw| serde_json::from_str::<JsonValue>(&raw).ok())
        .and_then(|v| {
            v.get("model")
                .and_then(JsonValue::as_str)
                .map(str::to_owned)
        });
    resolve_agy_plan_model_from_catalog(
        &catalog,
        requested_model,
        settings_model.as_deref(),
        reported_model,
    )
}

/// Deliver a user turn directly to `agy`'s language server via `SendUserCascadeMessage`
/// connect-RPC (matching upstream `omnigent/harnesses/antigravity_native/rpc.py`).
async fn send_agy_user_cascade_message(
    client: &reqwest::Client,
    https_port: u16,
    csrf_token: &str,
    cascade_id: &str,
    text: &str,
    plan_model: &str,
) -> Result<(), String> {
    let url = format!(
        "https://127.0.0.1:{https_port}/exa.language_server_pb.LanguageServerService/SendUserCascadeMessage"
    );
    let body = json!({
        "cascadeId": cascade_id,
        "items": [{ "text": text }],
        "cascadeConfig": {
            "plannerConfig": {
                "planModel": plan_model,
            }
        }
    });
    let resp = client
        .post(&url)
        .header("Content-Type", "application/json")
        .header("x-codeium-csrf-token", csrf_token)
        .json(&body)
        .send()
        .await
        .map_err(|e| format!("transport error contacting agy: {e}"))?;
    let status = resp.status();
    if status.is_success() {
        Ok(())
    } else {
        let err_body = resp.text().await.unwrap_or_default();
        Err(format!("HTTP {status}: {err_body}"))
    }
}

/// Request cancellation of active cascade steps via `CancelCascadeSteps` connect-RPC.
async fn cancel_agy_cascade_steps(
    client: &reqwest::Client,
    https_port: u16,
    csrf_token: &str,
    cascade_id: &str,
) -> bool {
    let url = format!(
        "https://127.0.0.1:{https_port}/exa.language_server_pb.LanguageServerService/CancelCascadeSteps"
    );
    let Ok(resp) = client
        .post(&url)
        .header("Content-Type", "application/json")
        .header("x-codeium-csrf-token", csrf_token)
        .json(&json!({ "cascadeId": cascade_id }))
        .send()
        .await
    else {
        return false;
    };
    resp.status().is_success()
}

/// Query agy's local connect-RPC `GetAllCascadeTrajectories` for the authoritative
/// `(conversation_id, cascade_run_status)` of the active cascade.
async fn fetch_agy_cascade_status(
    client: &reqwest::Client,
    https_port: u16,
    csrf_token: &str,
    ext_id: Option<&str>,
) -> Option<(String, String)> {
    let url = format!(
        "https://127.0.0.1:{https_port}/exa.language_server_pb.LanguageServerService/GetAllCascadeTrajectories"
    );
    let resp = client
        .post(&url)
        .header("Content-Type", "application/json")
        .header("x-codeium-csrf-token", csrf_token)
        .body("{}")
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body: JsonValue = resp.json().await.ok()?;
    let summaries = body.get("trajectorySummaries")?.as_object()?;
    if let Some(id) = ext_id.map(str::trim).filter(|s| !s.is_empty())
        && let Some(entry) = summaries.get(id)
        && let Some(status) = entry.get("status").and_then(JsonValue::as_str)
    {
        return Some((id.to_owned(), status.to_owned()));
    }
    // Fall back to the most recently modified root cascade summary.
    let mut best: Option<(&str, String, String)> = None;
    for (cid, entry) in summaries {
        if entry.get("trajectoryType").and_then(JsonValue::as_str)
            != Some("CORTEX_TRAJECTORY_TYPE_CASCADE")
        {
            continue;
        }
        let Some(status) = entry.get("status").and_then(JsonValue::as_str) else {
            continue;
        };
        let mtime = entry
            .get("lastModifiedTime")
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        if best
            .as_ref()
            .is_none_or(|(best_mtime, _, _)| mtime > *best_mtime)
        {
            best = Some((mtime, cid.clone(), status.to_owned()));
        }
    }
    best.map(|(_, cid, status)| (cid, status))
}

/// Self-healing resume cursor for an existing Antigravity transcript: find the last
/// `USER_INPUT` or `PLANNER_RESPONSE` line matching the last persisted DB message item
/// and start syncing from `matched_line + 1` so any CLI turns missed across reconnects
/// or server restarts are caught up without duplicating earlier history.
fn compute_agy_resume_line_index(
    transcript_raw: &str,
    existing_items: &[rh_db::ConversationItem],
) -> usize {
    let last_msg = existing_items.iter().rev().find(|it| {
        it.item_type == "message"
            && matches!(
                it.data.get("role").and_then(JsonValue::as_str),
                Some("user" | "assistant")
            )
    });
    let Some(last_msg) = last_msg else {
        return 0;
    };
    let last_role = last_msg
        .data
        .get("role")
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    let last_prefix = norm_msg_prefix(&extract_text_from_message_data(&last_msg.data));
    if last_prefix.is_empty() {
        return transcript_raw.lines().count();
    }
    let lines: Vec<&str> = transcript_raw.lines().collect();
    for (idx, line) in lines.iter().enumerate().rev() {
        let Ok(row) = serde_json::from_str::<JsonValue>(line) else {
            continue;
        };
        let row_type = row.get("type").and_then(JsonValue::as_str).unwrap_or("");
        let source = row.get("source").and_then(JsonValue::as_str).unwrap_or("");
        if last_role == "user" && row_type == "USER_INPUT" && source == "USER_EXPLICIT" {
            let text = extract_agy_user_request(
                row.get("content").and_then(JsonValue::as_str).unwrap_or(""),
            );
            if norm_msg_prefix(&text) == last_prefix {
                return idx + 1;
            }
        } else if last_role == "assistant" && row_type == "PLANNER_RESPONSE" && source == "MODEL" {
            let status = row.get("status").and_then(JsonValue::as_str).unwrap_or("");
            if !status.is_empty() && status != "DONE" {
                continue;
            }
            let content = row
                .get("content")
                .and_then(JsonValue::as_str)
                .map(str::trim)
                .unwrap_or("");
            if !content.is_empty() && norm_msg_prefix(content) == last_prefix {
                return idx + 1;
            }
        }
    }
    lines.len()
}

/// Self-healing resume cursor for an existing Codex rollout JSONL file.
fn compute_codex_resume_line_index(
    rollout_raw: &str,
    existing_items: &[rh_db::ConversationItem],
) -> usize {
    let last_msg = existing_items.iter().rev().find(|it| {
        it.item_type == "message"
            && matches!(
                it.data.get("role").and_then(JsonValue::as_str),
                Some("user" | "assistant")
            )
    });
    let Some(last_msg) = last_msg else {
        return 0;
    };
    let last_role = last_msg
        .data
        .get("role")
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    let last_prefix = norm_msg_prefix(&extract_text_from_message_data(&last_msg.data));
    if last_prefix.is_empty() {
        return rollout_raw.lines().count();
    }
    let lines: Vec<&str> = rollout_raw.lines().collect();
    for (idx, line) in lines.iter().enumerate().rev() {
        let Ok(row) = serde_json::from_str::<JsonValue>(line) else {
            continue;
        };
        if row["type"].as_str() != Some("event_msg") {
            continue;
        }
        let payload = &row["payload"];
        match payload["type"].as_str() {
            Some("item_completed")
                if last_role == "user"
                    && payload["item"]["type"].as_str() == Some("UserMessage") =>
            {
                let text = extract_codex_content_text(payload["item"].get("content"));
                if norm_msg_prefix(&text) == last_prefix {
                    return idx + 1;
                }
            }
            Some("item_completed")
                if last_role == "assistant"
                    && payload["item"]["type"].as_str() == Some("AgentMessage") =>
            {
                let text = extract_codex_content_text(payload["item"].get("content"));
                if norm_msg_prefix(&text) == last_prefix {
                    return idx + 1;
                }
            }
            Some("task_complete") if last_role == "assistant" => {
                if let Some(msg) = payload["last_agent_message"].as_str()
                    && norm_msg_prefix(msg) == last_prefix
                {
                    return idx + 1;
                }
            }
            _ => {}
        }
    }
    lines.len()
}

fn deterministic_codex_turn_uuid(ext_id: &str, turn_key: &str, suffix: &str) -> String {
    let key = format!("codex_pty:{ext_id}:{turn_key}:{suffix}");
    uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, key.as_bytes())
        .simple()
        .to_string()
}

#[allow(clippy::too_many_arguments)]
fn spawn_antigravity_transcript_sync(
    state: Arc<AppState>,
    session_id: String,
    bridge_dir: PathBuf,
    external_session_id: Option<String>,
    csrf_token: Option<String>,
    log_file: Option<PathBuf>,
    terminal_key: TerminalKey,
    expected_instance_id: uuid::Uuid,
) {
    tokio::spawn(async move {
        let existing_items = state
            .conversations()
            .list_items(&session_id, 1000, None, None, SortOrder::Asc, None)
            .map(|p| p.data)
            .unwrap_or_default();
        let min_line_index = if !existing_items.is_empty() {
            resolve_agy_transcript_path(&bridge_dir, external_session_id.as_deref())
                .and_then(|(_, path)| fs::read_to_string(path).ok())
                .map(|raw| compute_agy_resume_line_index(&raw, &existing_items))
                .unwrap_or(0)
        } else {
            0
        };
        let rpc_client = build_agy_rpc_client(Duration::from_millis(1200));
        let mut cached_https_port: Option<u16> = None;
        let mut tracked_ext_id = external_session_id.filter(|s| !s.trim().is_empty());
        let mut suppressed_step_ids: HashSet<String> = HashSet::new();
        let mut last_path: Option<PathBuf> = None;
        let mut last_len: Option<u64> = None;
        let mut consecutive_idle_polls: u32 = 0;
        let mut saw_assistant_since_inject = false;

        loop {
            tokio::time::sleep(Duration::from_millis(350)).await;
            let Some(term) = state.terminals.get(&terminal_key) else {
                break;
            };
            if term.id != expected_instance_id {
                break;
            }
            let alive = term.is_alive();

            // Discover agy's loopback connect-RPC HTTPS port from its startup log and query
            // authoritative cascade run status (matching upstream reader.py).
            let mut cascade_status: Option<String> = None;
            if alive
                && let (Some(client), Some(token), Some(log_path)) = (
                    rpc_client.as_ref(),
                    csrf_token.as_deref(),
                    log_file.as_deref(),
                )
            {
                if cached_https_port.is_none()
                    && let Ok(log_raw) = tokio::fs::read_to_string(log_path).await
                    && let Some(parsed_port) = parse_agy_https_port(&log_raw)
                {
                    cached_https_port = Some(parsed_port);
                    state
                        .live_runner
                        .set_agy_rpc_port(&session_id, expected_instance_id, Some(parsed_port))
                        .await;
                }
                if let Some(port) = cached_https_port {
                    if let Some((cid, status)) =
                        fetch_agy_cascade_status(client, port, token, tracked_ext_id.as_deref())
                            .await
                    {
                        if tracked_ext_id.as_deref() != Some(cid.as_str()) {
                            tracked_ext_id = Some(cid.clone());
                            let _ = state.metadata().set_external_session_id(&session_id, &cid);
                        }
                        cascade_status = Some(status);
                    } else {
                        // Never stay pinned to a stale/dead port: clear cache so the next tick
                        // re-reads `log_path` once `agy` finishes binding its live HTTPS port.
                        cached_https_port = None;
                        state
                            .live_runner
                            .set_agy_rpc_port(&session_id, expected_instance_id, None)
                            .await;
                    }
                }
            }

            if let Some((ext_id, path)) =
                resolve_agy_transcript_path(&bridge_dir, tracked_ext_id.as_deref())
            {
                if tracked_ext_id.as_deref() != Some(ext_id.as_str()) {
                    tracked_ext_id = Some(ext_id.clone());
                }
                let cur_len = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                let changed =
                    last_path.as_ref() != Some(&path) || last_len != Some(cur_len) || !alive;
                if changed {
                    let sync_res = sync_antigravity_transcript_slice(
                        &state,
                        &session_id,
                        &ext_id,
                        &path,
                        alive,
                        min_line_index,
                        &mut suppressed_step_ids,
                        cascade_status.as_deref(),
                    )
                    .await;
                    if sync_res.appended_items > 0 {
                        saw_assistant_since_inject = true;
                        consecutive_idle_polls = 0;
                    }
                    last_path = Some(path);
                    last_len = Some(cur_len);
                }
            }

            // Reconcile authoritative RPC status even when no new JSONL bytes arrived on this tick
            // (e.g. a turn finished tools and transitioned CASCADE_RUN_STATUS_RUNNING -> IDLE).
            if let Some(ref cstatus) = cascade_status {
                if cstatus == "CASCADE_RUN_STATUS_RUNNING" {
                    consecutive_idle_polls = 0;
                    if let Ok(Some(conv)) = state.conversations().get_conversation(&session_id)
                        && conv.live_status.as_deref() != Some("running")
                    {
                        let _ = state.metadata().set_live_status(&session_id, "running");
                        emit_session_status(&state, &session_id, "running", None, None, false)
                            .await;
                    }
                } else if cstatus == "CASCADE_RUN_STATUS_IDLE" {
                    let recently_injected = state
                        .live_runner
                        .last_inject_elapsed(&session_id)
                        .await
                        .is_some_and(|el| el < Duration::from_secs(4));
                    if !recently_injected || saw_assistant_since_inject {
                        consecutive_idle_polls = consecutive_idle_polls.saturating_add(1);
                    }
                    if consecutive_idle_polls >= 2
                        && let Ok(Some(conv)) = state.conversations().get_conversation(&session_id)
                        && conv.live_status.as_deref() == Some("running")
                    {
                        saw_assistant_since_inject = false;
                        let rid = generate_uuid_hex();
                        complete_turn_success(&state, &session_id, &rid, false).await;
                    }
                }
            }

            if !alive {
                break;
            }
        }
    });
}

fn spawn_codex_transcript_sync(
    state: Arc<AppState>,
    session_id: String,
    cwd: Option<PathBuf>,
    external_session_id: Option<String>,
    terminal_key: TerminalKey,
    expected_instance_id: uuid::Uuid,
) {
    tokio::spawn(async move {
        let Some(codex_home) = codex_home_dir() else {
            return;
        };
        let pre_existing: std::collections::HashSet<PathBuf> =
            list_codex_rollout_files(&codex_home).into_iter().collect();
        let existing_items = state
            .conversations()
            .list_items(&session_id, 1000, None, None, SortOrder::Asc, None)
            .map(|p| p.data)
            .unwrap_or_default();
        let mut tracked_ext = external_session_id.filter(|s| !s.trim().is_empty());
        let mut tracked_path = tracked_ext
            .as_deref()
            .and_then(|ext| find_codex_rollout_by_id(&codex_home, ext));
        let mut synced_lines = tracked_path
            .as_deref()
            .and_then(|p| fs::read_to_string(p).ok())
            .map(|raw| {
                if existing_items.is_empty() {
                    0
                } else {
                    compute_codex_resume_line_index(&raw, &existing_items)
                }
            })
            .unwrap_or(0);
        let mut last_len: Option<u64> = None;
        let mut last_agent_msg_by_turn: HashMap<String, String> = HashMap::new();

        loop {
            tokio::time::sleep(Duration::from_millis(350)).await;
            let Some(term) = state.terminals.get(&terminal_key) else {
                break;
            };
            if term.id != expected_instance_id {
                break;
            }
            let alive = term.is_alive();
            if tracked_path.is_none() {
                if let Ok(Some(conv)) = state.conversations().get_conversation(&session_id)
                    && let Some(ext) = conv.external_session_id.filter(|s| !s.trim().is_empty())
                    && let Some(p) = find_codex_rollout_by_id(&codex_home, &ext)
                {
                    tracked_ext = Some(ext);
                    tracked_path = Some(p);
                } else if let Some((tid, p)) =
                    discover_new_codex_rollout(&codex_home, &pre_existing, cwd.as_deref(), "")
                {
                    let _ = state.metadata().set_external_session_id(&session_id, &tid);
                    tracked_ext = Some(tid);
                    tracked_path = Some(p);
                }
            }
            if let (Some(ext_id), Some(path)) = (tracked_ext.as_deref(), tracked_path.as_deref()) {
                let cur_len = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
                if last_len != Some(cur_len) || !alive {
                    if let Ok(raw) = tokio::fs::read_to_string(path).await {
                        let lines: Vec<&str> = raw.lines().collect();
                        for (idx, line) in lines.iter().enumerate().skip(synced_lines) {
                            let Ok(row) = serde_json::from_str::<JsonValue>(line) else {
                                continue;
                            };
                            if row["type"].as_str() != Some("event_msg") {
                                continue;
                            }
                            let payload = &row["payload"];
                            let turn_key = payload["turn_id"]
                                .as_str()
                                .or_else(|| payload["turn_attribution"]["turn_id"].as_str())
                                .filter(|s| !s.trim().is_empty())
                                .map(str::to_owned)
                                .unwrap_or_else(|| format!("line-{idx}"));
                            match payload["type"].as_str() {
                                Some("thread_settings_applied") => {
                                    if let Some(m) = payload["thread_settings"]["model"].as_str()
                                        && !m.trim().is_empty()
                                    {
                                        let _ = state.conversations().update_conversation(
                                            &session_id,
                                            UpdateConversationParams {
                                                reported_model: Some(m.to_owned()),
                                                ..Default::default()
                                            },
                                        );
                                        emit_session_model(&state, &session_id, m).await;
                                    }
                                }
                                Some("task_started") => {
                                    if alive {
                                        let resp_id = deterministic_codex_turn_uuid(
                                            ext_id, &turn_key, "resp",
                                        );
                                        let _ = state
                                            .metadata()
                                            .set_live_status(&session_id, "running");
                                        emit_session_status(
                                            &state,
                                            &session_id,
                                            "running",
                                            Some(&resp_id),
                                            None,
                                            false,
                                        )
                                        .await;
                                    }
                                }
                                Some("item_completed")
                                    if payload["item"]["type"].as_str() == Some("UserMessage") =>
                                {
                                    let text =
                                        extract_codex_content_text(payload["item"].get("content"));
                                    if !text.is_empty() {
                                        // If this UserMessage is the rollout echo of a Chat-injected
                                        // prompt, Chat already persisted & emitted it.
                                        if !state
                                            .live_runner
                                            .consume_injected_prompt(&session_id, &text)
                                            .await
                                        {
                                            let sid = deterministic_codex_turn_uuid(
                                                ext_id,
                                                &format!("{turn_key}:{idx}"),
                                                "user",
                                            );
                                            let resp_id = deterministic_codex_turn_uuid(
                                                ext_id,
                                                &format!("{turn_key}:{idx}"),
                                                "resp_user",
                                            );
                                            append_and_broadcast_item(
                                                &state,
                                                &session_id,
                                                NewConversationItem {
                                                    item_type: "message".to_string(),
                                                    status: Some("completed".to_string()),
                                                    response_id: resp_id,
                                                    data: json!({
                                                        "type": "message",
                                                        "role": "user",
                                                        "content": [{ "type": "input_text", "text": text }],
                                                    }),
                                                    created_by: Some("local".to_string()),
                                                    stable_id: Some(sid),
                                                    replaces_pending_id: None,
                                                },
                                            )
                                            .await;
                                        }
                                        if alive {
                                            let turn_resp_id = deterministic_codex_turn_uuid(
                                                ext_id, &turn_key, "resp",
                                            );
                                            let _ = state
                                                .metadata()
                                                .set_live_status(&session_id, "running");
                                            emit_session_status(
                                                &state,
                                                &session_id,
                                                "running",
                                                Some(&turn_resp_id),
                                                None,
                                                false,
                                            )
                                            .await;
                                        }
                                    }
                                }
                                Some("item_completed")
                                    if payload["item"]["type"].as_str() == Some("AgentMessage") =>
                                {
                                    let text =
                                        extract_codex_content_text(payload["item"].get("content"));
                                    if !text.is_empty() {
                                        let resp_id = deterministic_codex_turn_uuid(
                                            ext_id, &turn_key, "resp",
                                        );
                                        let item_key = payload["item"]["id"]
                                            .as_str()
                                            .filter(|s| !s.trim().is_empty())
                                            .map(str::to_owned)
                                            .unwrap_or_else(|| format!("{turn_key}:{idx}"));
                                        let sid = deterministic_codex_turn_uuid(
                                            ext_id, &item_key, "asst",
                                        );
                                        last_agent_msg_by_turn
                                            .insert(turn_key.clone(), norm_msg_prefix(&text));
                                        append_and_broadcast_item(
                                            &state,
                                            &session_id,
                                            NewConversationItem {
                                                item_type: "message".to_string(),
                                                status: Some("completed".to_string()),
                                                response_id: resp_id,
                                                data: json!({
                                                    "type": "message",
                                                    "role": "assistant",
                                                    "content": [{ "type": "output_text", "text": text }],
                                                }),
                                                created_by: Some("runner".to_string()),
                                                stable_id: Some(sid),
                                                replaces_pending_id: None,
                                            },
                                        )
                                        .await;
                                    }
                                }
                                Some("task_complete") => {
                                    let resp_id =
                                        deterministic_codex_turn_uuid(ext_id, &turn_key, "resp");
                                    let already_emitted = last_agent_msg_by_turn.remove(&turn_key);
                                    if let Some(err_msg) = payload["error"]["message"]
                                        .as_str()
                                        .or_else(|| payload["error"].as_str())
                                        .filter(|s| !s.trim().is_empty())
                                    {
                                        persist_turn_error(&state, &session_id, &resp_id, err_msg)
                                            .await;
                                    } else {
                                        if let Some(msg) = payload["last_agent_message"]
                                            .as_str()
                                            .map(str::trim)
                                            .filter(|s| !s.is_empty())
                                            && already_emitted.as_deref()
                                                != Some(norm_msg_prefix(msg).as_str())
                                        {
                                            let sid = deterministic_codex_turn_uuid(
                                                ext_id,
                                                &format!("{turn_key}:{idx}"),
                                                "asst",
                                            );
                                            append_and_broadcast_item(
                                                &state,
                                                &session_id,
                                                NewConversationItem {
                                                    item_type: "message".to_string(),
                                                    status: Some("completed".to_string()),
                                                    response_id: resp_id.clone(),
                                                    data: json!({
                                                        "type": "message",
                                                        "role": "assistant",
                                                        "content": [{ "type": "output_text", "text": msg }],
                                                    }),
                                                    created_by: Some("runner".to_string()),
                                                    stable_id: Some(sid),
                                                    replaces_pending_id: None,
                                                },
                                            )
                                            .await;
                                        }
                                        complete_turn_success(&state, &session_id, &resp_id, false)
                                            .await;
                                    }
                                }
                                Some("turn_aborted") => {
                                    last_agent_msg_by_turn.remove(&turn_key);
                                    let resp_id =
                                        deterministic_codex_turn_uuid(ext_id, &turn_key, "resp");
                                    complete_turn_success(&state, &session_id, &resp_id, false)
                                        .await;
                                }
                                _ => {}
                            }
                        }
                        synced_lines = lines.len();
                    }
                    last_len = Some(cur_len);
                }
            }
            if !alive {
                break;
            }
        }
    });
}

async fn terminate_guard_blocking(tree_guard: &Arc<StdMutex<Option<ProcessTreeGuard>>>) {
    let tg = Arc::clone(tree_guard);
    let _ = tokio::task::spawn_blocking(move || {
        if let Ok(mut slot) = tg.lock()
            && let Some(ref mut guard) = *slot
        {
            let _ = terminate_tree(guard, Duration::from_secs(CANCEL_GRACE_SECS));
        }
    })
    .await;
}

async fn reap_guard_blocking(tree_guard: &Arc<StdMutex<Option<ProcessTreeGuard>>>) -> i32 {
    let tg = Arc::clone(tree_guard);
    tokio::task::spawn_blocking(move || {
        let taken = tg.lock().ok().and_then(|mut s| s.take());
        let Some(mut guard) = taken else {
            return -1;
        };
        guard.wait().ok().and_then(|st| st.code()).unwrap_or(-1)
    })
    .await
    .unwrap_or(-1)
}

async fn resolve_local_server_url(state: &AppState) -> String {
    if let Ok(url) = env::var("RH_SERVER_URL")
        && !url.trim().is_empty()
    {
        return url;
    }
    if let Some(addr) = state.bound_addr.read().await.as_deref() {
        let normalized = if let Some(rest) = addr.strip_prefix("0.0.0.0:") {
            format!("127.0.0.1:{rest}")
        } else if let Some(rest) = addr.strip_prefix("[::]:") {
            format!("[::1]:{rest}")
        } else {
            addr.to_string()
        };
        return format!("http://{normalized}");
    }
    let host = match state.config.host.as_str() {
        "0.0.0.0" => "127.0.0.1",
        "::" | "[::]" => "[::1]",
        other => other,
    };
    format!("http://{host}:{}", state.config.port)
}

fn resolve_harness_executable(default_bin: &str, harness: &str) -> Option<String> {
    let suffix = harness
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect::<String>();
    let env_key = format!("RH_HARNESS_BIN_{suffix}");
    if let Ok(override_path) = env::var(&env_key)
        && !override_path.trim().is_empty()
    {
        return Some(override_path);
    }
    if let Some(found) = resolve_cli_binary(default_bin, None) {
        return Some(found.to_string_lossy().into_owned());
    }
    if let Ok(home) = env::var("HOME") {
        let local_bin = PathBuf::from(home).join(".local/bin").join(default_bin);
        if local_bin.is_file() {
            return Some(local_bin.to_string_lossy().into_owned());
        }
    }
    None
}

fn ensure_local_bin_in_path(env_map: &mut BTreeMap<String, String>) {
    let Ok(home) = env::var("HOME") else {
        return;
    };
    let local_bin = PathBuf::from(home).join(".local/bin");
    if !local_bin.is_dir() {
        return;
    }
    let current = env_map
        .get("PATH")
        .cloned()
        .or_else(|| env::var("PATH").ok())
        .unwrap_or_default();
    let local_str = local_bin.to_string_lossy();
    let sep = if cfg!(windows) { ';' } else { ':' };
    if !current.split(sep).any(|p| p == local_str.as_ref()) {
        let updated = if current.is_empty() {
            local_str.into_owned()
        } else {
            format!("{local_str}{sep}{current}")
        };
        env_map.insert("PATH".to_string(), updated);
    }
}

fn extract_text_from_message_data(data: &JsonValue) -> String {
    if let Some(text) = data.get("text").and_then(JsonValue::as_str) {
        return text.to_string();
    }
    if let Some(content) = data.get("content").and_then(JsonValue::as_array) {
        let parts: Vec<&str> = content
            .iter()
            .filter_map(|b| b.get("text").and_then(JsonValue::as_str))
            .collect();
        if !parts.is_empty() {
            return parts.join("\n");
        }
    }
    if let Some(s) = data.get("content").and_then(JsonValue::as_str) {
        return s.to_string();
    }
    String::new()
}

fn find_legacy_bridge_dir(state: &AppState, kind: NativeCliKind, ext_id: &str) -> Option<PathBuf> {
    let data_dir = state
        .config
        .data_dir
        .clone()
        .or_else(|| state.artifact_dir.parent().map(Path::to_path_buf))?;
    match kind {
        NativeCliKind::Antigravity => {
            let root = data_dir.join("antigravity-native");
            let rd = fs::read_dir(&root).ok()?;
            for ent in rd.flatten() {
                let p = ent.path();
                if p.is_dir()
                    && p.join("agy-home/.gemini/antigravity-cli/conversations")
                        .join(format!("{ext_id}.db"))
                        .is_file()
                {
                    return Some(p);
                }
            }
            None
        }
        NativeCliKind::Codex => {
            let root = data_dir.join("codex-native");
            let rd = fs::read_dir(&root).ok()?;
            for ent in rd.flatten() {
                let p = ent.path();
                let sessions_dir = p.join("codex-home/sessions");
                if sessions_dir.is_dir() && dir_contains_filename_token(&sessions_dir, ext_id, 4) {
                    return Some(p);
                }
            }
            None
        }
        _ => None,
    }
}

fn dir_contains_filename_token(dir: &Path, token: &str, depth: usize) -> bool {
    if depth == 0 {
        return false;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return false;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if p.is_dir() {
            if dir_contains_filename_token(&p, token, depth - 1) {
                return true;
            }
        } else if p
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n.contains(token))
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_agy_https_port_uses_latest_https_listener() {
        let log = [
            "I1207 20:00:01.000 1 server.go:1419] Language server listening on random port at 31111 for HTTPS (gRPC)",
            "I1207 20:00:01.005 1 server.go:1427] Language server listening on random port at 32222 for HTTP",
            "I1207 20:39:06.885 66 server.go:1419] Language server listening on random port at 44139 for HTTPS (gRPC)",
            "I1207 20:39:06.885 66 server.go:1427] Language server listening on random port at 34065 for HTTP",
        ]
        .join("\n");
        assert_eq!(parse_agy_https_port(&log), Some(44139));
        assert_eq!(parse_agy_https_port("no ports here"), None);
    }

    #[tokio::test]
    async fn simultaneous_agy_sync_mirrors_cli_nudge_and_intermediate_replies_without_duplicating_chat_prompt()
     {
        use rh_db::CreateConversationParams;

        let dir = env::temp_dir().join(format!("rh-agy-simul-{}", generate_uuid_hex()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = crate::ServerConfig {
            host: "127.0.0.1".to_string(),
            port: 0,
            database_uri: Some(format!("sqlite:///{}/chat.db", dir.display())),
            artifact_dir: Some(dir.join("artifacts")),
            config_home: Some(dir.join("config")),
            data_dir: Some(dir.join("data")),
            web_ui_dir: None,
            base_path: String::new(),
            auth_mode: "none".to_string(),
            scheduler_enabled: false,
            hide_cost: false,
        };
        let state = Arc::new(AppState::from_config(cfg).unwrap());
        let conv = state
            .conversations()
            .create_conversation(CreateConversationParams {
                title: Some("Simultaneous Sync".to_string()),
                ..Default::default()
            })
            .unwrap();

        // Chat persists user prompt #1 and injects it into PTY.
        state
            .conversations()
            .append_items(
                &conv.id,
                &[NewConversationItem {
                    item_type: "message".to_string(),
                    status: Some("completed".to_string()),
                    response_id: generate_uuid_hex(),
                    data: json!({
                        "type": "message",
                        "role": "user",
                        "content": [{ "type": "input_text", "text": "update notion with codex child" }],
                    }),
                    created_by: Some("local".to_string()),
                    stable_id: None,
                    replaces_pending_id: None,
                }],
            )
            .unwrap();
        state
            .live_runner
            .record_injected_prompt(&conv.id, "update notion with codex child")
            .await;
        let _ = state.metadata().set_live_status(&conv.id, "running");

        let transcript_path = dir.join("transcript_full.jsonl");
        let lines_tick1 = [
            json!({
                "step_index": 10, "source": "USER_EXPLICIT", "type": "USER_INPUT",
                "status": "DONE", "created_at": "2026-12-08T14:40:00Z",
                "content": "<USER_REQUEST>\nupdate notion with codex child\n</USER_REQUEST>"
            }),
            json!({
                "step_index": 11, "source": "USER_EXPLICIT", "type": "USER_INPUT",
                "status": "DONE", "created_at": "2026-12-08T14:40:17Z",
                "content": "<USER_REQUEST>\nuse codex gpt luna high\n</USER_REQUEST>"
            }),
            json!({
                "step_index": 12, "source": "MODEL", "type": "PLANNER_RESPONSE",
                "status": "DONE", "created_at": "2026-12-08T14:41:00Z",
                "model": "gemini-4-hydrogen-high",
                "content": "Dispatched Codex child worker."
            }),
        ];
        let body1 = lines_tick1
            .iter()
            .map(|v| serde_json::to_string(v).unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::write(&transcript_path, format!("{body1}\n")).unwrap();

        let mut suppressed = HashSet::new();
        // Tick 1 while RPC still reports CASCADE_RUN_STATUS_RUNNING:
        // must mirror CLI nudge + intermediate reply IMMEDIATELY while staying running,
        // and must NOT duplicate the Chat-injected prompt.
        let r1 = sync_antigravity_transcript_slice(
            &state,
            &conv.id,
            "ext-simul-1",
            &transcript_path,
            true,
            0,
            &mut suppressed,
            Some("CASCADE_RUN_STATUS_RUNNING"),
        )
        .await;
        assert_eq!(r1.appended_items, 2);
        let c1 = state
            .conversations()
            .get_conversation(&conv.id)
            .unwrap()
            .unwrap();
        assert_eq!(c1.live_status.as_deref(), Some("running"));

        // Tick 2: final reply lands + RPC reports CASCADE_RUN_STATUS_IDLE ->
        // must mirror final reply, still NOT duplicate Chat prompt, and transition to idle.
        let mut lines_tick2 = lines_tick1.to_vec();
        lines_tick2.push(json!({
            "step_index": 13, "source": "MODEL", "type": "PLANNER_RESPONSE",
            "status": "DONE", "created_at": "2026-12-08T14:47:27Z",
            "model": "gemini-4-hydrogen-high",
            "content": "Notion was updated cleanly."
        }));
        let body2 = lines_tick2
            .iter()
            .map(|v| serde_json::to_string(v).unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::write(&transcript_path, format!("{body2}\n")).unwrap();

        let r2 = sync_antigravity_transcript_slice(
            &state,
            &conv.id,
            "ext-simul-1",
            &transcript_path,
            true,
            0,
            &mut suppressed,
            Some("CASCADE_RUN_STATUS_IDLE"),
        )
        .await;
        assert_eq!(r2.appended_items, 1);
        let c2 = state
            .conversations()
            .get_conversation(&conv.id)
            .unwrap()
            .unwrap();
        assert_eq!(c2.live_status.as_deref(), Some("idle"));

        let items = state
            .conversations()
            .list_items(&conv.id, 20, None, None, SortOrder::Asc, None)
            .unwrap()
            .data;
        assert_eq!(items.len(), 4);
        assert_eq!(
            extract_text_from_message_data(&items[0].data),
            "update notion with codex child"
        );
        assert_eq!(
            extract_text_from_message_data(&items[1].data),
            "use codex gpt luna high"
        );
        assert_eq!(
            extract_text_from_message_data(&items[2].data),
            "Dispatched Codex child worker."
        );
        assert_eq!(
            extract_text_from_message_data(&items[3].data),
            "Notion was updated cleanly."
        );

        // Verify self-healing resume cursor skips already-persisted lines and catches up newer ones.
        let resume_idx = compute_agy_resume_line_index(&body2, &items[..1]);
        assert_eq!(resume_idx, 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn extract_agy_user_request_parses_tagged_and_plain_inputs() {
        let tagged = "<USER_REQUEST>\n  spawn child worker\n</USER_REQUEST>\n<ADDITIONAL_METADATA>\nt=1\n</ADDITIONAL_METADATA>";
        assert_eq!(extract_agy_user_request(tagged), "spawn child worker");
        assert_eq!(extract_agy_user_request("  plain text  "), "plain text");
    }

    #[test]
    fn codex_rollout_turn_parser_extracts_model_progress_reply_and_errors() {
        let ok_rollout = [
            r#"{"type":"session_meta","payload":{"id":"01a246e6-70e3-7f13-9f06-0283f348b785","cwd":"/tmp/work"}}"#,
            r#"{"type":"event_msg","payload":{"type":"thread_settings_applied","thread_id":"01a246e6-70e3-7f13-9f06-0283f348b785","thread_settings":{"model":"gpt-6-luna","reasoning_effort":"high"}}}"#,
            r#"{"type":"event_msg","payload":{"type":"item_completed","turn_id":"t1","item":{"type":"UserMessage","id":"u1","content":[{"type":"text","text":"Audit Track A"}]}}}"#,
            r#"{"type":"event_msg","payload":{"type":"item_completed","turn_id":"t1","item":{"type":"AgentMessage","id":"a1","content":[{"type":"Text","text":"Checking workspace..."}]}}}"#,
            r#"{"type":"event_msg","payload":{"type":"task_complete","turn_id":"t1","last_agent_message":"Final audit report.","error":null}}"#,
        ]
        .join("\n");
        let parsed = parse_codex_rollout_turn(&ok_rollout, 0, "Audit Track A");
        assert_eq!(
            parsed.thread_id.as_deref(),
            Some("01a246e6-70e3-7f13-9f06-0283f348b785")
        );
        assert_eq!(parsed.model.as_deref(), Some("gpt-6-luna"));
        assert_eq!(parsed.effort.as_deref(), Some("high"));
        assert_eq!(parsed.matched_turn_id.as_deref(), Some("t1"));
        assert_eq!(parsed.agent_messages.len(), 1);
        assert_eq!(parsed.agent_messages[0].1, "Checking workspace...");
        assert_eq!(
            parsed.outcome,
            Some(CodexTurnOutcome::Completed(
                "Final audit report.".to_string()
            ))
        );

        let err_rollout = [
            r#"{"type":"event_msg","payload":{"type":"item_completed","turn_id":"t2","item":{"type":"UserMessage","id":"u2","content":[{"type":"text","text":"Run check"}]}}}"#,
            r#"{"type":"event_msg","payload":{"type":"task_complete","turn_id":"t2","last_agent_message":null,"error":{"message":"You've hit your usage limit"}}}"#,
        ]
        .join("\n");
        let parsed_err = parse_codex_rollout_turn(&err_rollout, 0, "Run check");
        assert_eq!(
            parsed_err.outcome,
            Some(CodexTurnOutcome::Error(
                "You've hit your usage limit".to_string()
            ))
        );
    }

    #[cfg(unix)]
    #[test]
    fn shared_terminal_eligibility_includes_native_children_and_excludes_subagent_mirrors() {
        use crate::ServerConfig;
        use rh_db::CreateConversationParams;
        let dir =
            std::env::temp_dir().join(format!("rh-shared-elig-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = ServerConfig {
            host: "127.0.0.1".to_string(),
            port: 0,
            database_uri: Some(format!("sqlite:///{}/chat.db", dir.display())),
            artifact_dir: Some(dir.join("artifacts")),
            config_home: Some(dir.join("config")),
            data_dir: Some(dir.join("data")),
            web_ui_dir: None,
            base_path: String::new(),
            auth_mode: "none".to_string(),
            scheduler_enabled: false,
            hide_cost: false,
        };
        let state = AppState::from_config(cfg).unwrap();
        let mut codex_labels = std::collections::BTreeMap::new();
        codex_labels.insert("omnigent.ui".to_string(), "terminal".to_string());
        codex_labels.insert(
            "omnigent.wrapper".to_string(),
            "codex-native-ui".to_string(),
        );
        let ws = Some(dir.to_string_lossy().into_owned());
        let host_id = Some(generate_uuid_hex());
        let codex_agent_id = Some(generate_uuid_hex());
        let agy_agent_id = Some(generate_uuid_hex());
        let parent = state
            .conversations()
            .create_conversation(CreateConversationParams {
                agent_id: agy_agent_id.clone(),
                host_id: host_id.clone(),
                workspace: ws.clone(),
                ..Default::default()
            })
            .unwrap();
        let parent_id = Some(parent.id.clone());
        let codex_child = state
            .conversations()
            .create_conversation(CreateConversationParams {
                kind: Some("sub_agent".to_string()),
                agent_id: codex_agent_id.clone(),
                parent_conversation_id: parent_id.clone(),
                host_id: host_id.clone(),
                workspace: ws.clone(),
                labels: codex_labels,
                ..Default::default()
            })
            .unwrap();
        assert!(uses_shared_codex_terminal(&state, &codex_child));

        let mut agy_labels = std::collections::BTreeMap::new();
        agy_labels.insert("omnigent.ui".to_string(), "terminal".to_string());
        agy_labels.insert(
            "omnigent.wrapper".to_string(),
            "antigravity-native-ui".to_string(),
        );
        let agy_child = state
            .conversations()
            .create_conversation(CreateConversationParams {
                kind: Some("sub_agent".to_string()),
                agent_id: agy_agent_id,
                parent_conversation_id: parent_id.clone(),
                host_id: host_id.clone(),
                workspace: ws.clone(),
                labels: agy_labels,
                ..Default::default()
            })
            .unwrap();
        assert!(uses_shared_antigravity_terminal(&state, &agy_child));

        // Internal read-only subagent mirror must NOT claim a shared terminal.
        let mut mirror_labels = std::collections::BTreeMap::new();
        mirror_labels.insert("omnigent.ui".to_string(), "terminal".to_string());
        mirror_labels.insert(
            "omnigent.wrapper".to_string(),
            "codex-native-ui-subagent".to_string(),
        );
        let mirror_child = state
            .conversations()
            .create_conversation(CreateConversationParams {
                kind: Some("sub_agent".to_string()),
                agent_id: codex_agent_id,
                parent_conversation_id: parent_id,
                host_id,
                workspace: ws,
                labels: mirror_labels,
                ..Default::default()
            })
            .unwrap();
        assert!(!uses_shared_codex_terminal(&state, &mirror_child));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn execute_native_turn_resets_inactivity_deadline_on_stdout_and_times_out_when_silent() {
        use crate::ServerConfig;
        use rh_db::CreateConversationParams;
        use std::os::unix::fs::PermissionsExt;
        let dir =
            std::env::temp_dir().join(format!("rh-inactivity-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = ServerConfig {
            host: "127.0.0.1".to_string(),
            port: 0,
            database_uri: Some(format!("sqlite:///{}/chat.db", dir.display())),
            artifact_dir: Some(dir.join("artifacts")),
            config_home: Some(dir.join("config")),
            data_dir: Some(dir.join("data")),
            web_ui_dir: None,
            base_path: String::new(),
            auth_mode: "none".to_string(),
            scheduler_enabled: true,
            hide_cost: false,
        };
        let state = Arc::new(AppState::from_config(cfg).unwrap());

        // 1. Active script emits lines every 0.6s (total ~1.2s > 1s inactivity timeout) -> succeeds
        let active_script = dir.join("mock-active.sh");
        std::fs::write(
            &active_script,
            r#"#!/bin/sh
sleep 0.6
echo '{"method":"item/agentMessage/delta","params":{"delta":"part1 "}}'
sleep 0.6
echo '{"method":"item/agentMessage/delta","params":{"delta":"part2"}}'
echo '{"method":"turn/completed","params":{}}'
"#,
        )
        .unwrap();
        let mut perms = std::fs::metadata(&active_script).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&active_script, perms).unwrap();
        state
            .live_runner
            .set_executable_override("codex-native", active_script.to_string_lossy());

        let conv1 = state
            .conversations()
            .create_conversation(CreateConversationParams {
                title: Some("Active Turn".to_string()),
                workspace: Some(dir.to_string_lossy().into_owned()),
                harness_override: Some("codex-native".to_string()),
                ..Default::default()
            })
            .unwrap();
        let req1 = HarnessLaunchRequest::new("codex-native", "hi");
        let tree1 = Arc::new(StdMutex::new(None));
        let (_tx1, mut cancel1) = watch::channel(false);
        let ok1 = execute_native_turn(
            &state,
            &conv1.id,
            "resp1",
            "codex-native",
            NativeCliKind::Codex,
            &req1,
            None,
            &conv1,
            None,
            &tree1,
            &mut cancel1,
            Duration::from_secs(1),
            Duration::from_secs(5),
        )
        .await;
        assert!(!ok1);
        let items1 = state
            .conversations()
            .list_items(&conv1.id, 10, None, None, SortOrder::Asc, None)
            .unwrap()
            .data;
        assert!(
            items1
                .iter()
                .any(|it| it.data.to_string().contains("part1 part2")),
            "expected completed active turn output: {items1:?}"
        );

        // 2. Silent script hangs > 1s -> times out with inactivity message
        let silent_script = dir.join("mock-silent.sh");
        std::fs::write(&silent_script, "#!/bin/sh\nsleep 5\n").unwrap();
        let mut perms2 = std::fs::metadata(&silent_script).unwrap().permissions();
        perms2.set_mode(0o755);
        std::fs::set_permissions(&silent_script, perms2).unwrap();
        state
            .live_runner
            .set_executable_override("codex-native", silent_script.to_string_lossy());

        let conv2 = state
            .conversations()
            .create_conversation(CreateConversationParams {
                title: Some("Silent Turn".to_string()),
                workspace: Some(dir.to_string_lossy().into_owned()),
                harness_override: Some("codex-native".to_string()),
                ..Default::default()
            })
            .unwrap();
        let req2 = HarnessLaunchRequest::new("codex-native", "hi");
        let tree2 = Arc::new(StdMutex::new(None));
        let (_tx2, mut cancel2) = watch::channel(false);
        let ok2 = execute_native_turn(
            &state,
            &conv2.id,
            "resp2",
            "codex-native",
            NativeCliKind::Codex,
            &req2,
            None,
            &conv2,
            None,
            &tree2,
            &mut cancel2,
            Duration::from_secs(1),
            Duration::from_secs(5),
        )
        .await;
        assert!(!ok2);
        let items2 = state
            .conversations()
            .list_items(&conv2.id, 10, None, None, SortOrder::Asc, None)
            .unwrap()
            .data;
        assert!(
            items2
                .iter()
                .any(|it| it.data.to_string().contains("of inactivity")),
            "expected inactivity timeout error: {items2:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn incremental_antigravity_sync_preserves_repeated_terminal_prompts() {
        use rh_db::CreateConversationParams;

        let dir = env::temp_dir().join(format!("rh-agy-repeat-{}", generate_uuid_hex()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = crate::ServerConfig {
            host: "127.0.0.1".to_string(),
            port: 0,
            database_uri: Some(format!("sqlite:///{}/chat.db", dir.display())),
            artifact_dir: Some(dir.join("artifacts")),
            config_home: Some(dir.join("config")),
            data_dir: Some(dir.join("data")),
            web_ui_dir: None,
            base_path: String::new(),
            auth_mode: "none".to_string(),
            scheduler_enabled: false,
            hide_cost: false,
        };
        let state = Arc::new(AppState::from_config(cfg).unwrap());
        let conv = state
            .conversations()
            .create_conversation(CreateConversationParams {
                title: Some("Repeated Continue".to_string()),
                ..Default::default()
            })
            .unwrap();

        // Pre-existing historical "continue" turn already persisted in SQLite.
        state
            .conversations()
            .append_items(
                &conv.id,
                &[
                    NewConversationItem {
                        item_type: "message".to_string(),
                        status: Some("completed".to_string()),
                        response_id: generate_uuid_hex(),
                        data: json!({
                            "type": "message",
                            "role": "user",
                            "content": [{ "type": "input_text", "text": "continue" }],
                        }),
                        created_by: Some("local".to_string()),
                        stable_id: None,
                        replaces_pending_id: None,
                    },
                    NewConversationItem {
                        item_type: "message".to_string(),
                        status: Some("completed".to_string()),
                        response_id: generate_uuid_hex(),
                        data: json!({
                            "type": "message",
                            "role": "assistant",
                            "content": [{ "type": "output_text", "text": "Done." }],
                        }),
                        created_by: Some("runner".to_string()),
                        stable_id: None,
                        replaces_pending_id: None,
                    },
                ],
            )
            .unwrap();

        // Transcript has lines 0..2 from before attach, and lines 2..4 typed in Terminal
        // repeating the exact same "continue" prompt and "Done." reply.
        let transcript_path = dir.join("transcript_full.jsonl");
        let lines = [
            json!({
                "step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT",
                "status": "DONE", "created_at": "2026-12-06T16:00:00Z",
                "content": "<USER_REQUEST>\ncontinue\n</USER_REQUEST>"
            }),
            json!({
                "step_index": 1, "source": "MODEL", "type": "PLANNER_RESPONSE",
                "status": "DONE", "created_at": "2026-12-06T16:00:05Z",
                "content": "Done."
            }),
            json!({
                "step_index": 2, "source": "USER_EXPLICIT", "type": "USER_INPUT",
                "status": "DONE", "created_at": "2026-12-06T16:01:00Z",
                "content": "<USER_REQUEST>\ncontinue\n</USER_REQUEST>"
            }),
            json!({
                "step_index": 3, "source": "MODEL", "type": "PLANNER_RESPONSE",
                "status": "DONE", "created_at": "2026-12-06T16:01:05Z",
                "content": "Done."
            }),
        ];
        let body = lines
            .iter()
            .map(|v| serde_json::to_string(v).unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::write(&transcript_path, format!("{body}\n")).unwrap();

        let tx = state.get_or_create_stream(&conv.id).await;
        let mut rx = tx.subscribe();

        // Incremental sync starting at min_line_index = 2 MUST NOT swallow the repeated "continue".
        let res = sync_antigravity_transcript_from_line(
            &state,
            &conv.id,
            "conv-ext-repeat",
            &transcript_path,
            true,
            2,
        )
        .await;
        assert_eq!(res.appended_items, 2);

        // Re-running with the same min_line_index is still idempotent via deterministic step UUIDs.
        let res2 = sync_antigravity_transcript_from_line(
            &state,
            &conv.id,
            "conv-ext-repeat",
            &transcript_path,
            true,
            2,
        )
        .await;
        assert_eq!(res2.appended_items, 0);

        let first_frame = rx.try_recv().unwrap();
        assert_eq!(
            first_frame.event_name.as_deref(),
            Some("session.input.consumed")
        );
        assert_eq!(
            first_frame.payload["data"]["data"]["content"][0]["text"],
            "continue"
        );
        let second_frame = rx.try_recv().unwrap();
        assert_eq!(
            second_frame.event_name.as_deref(),
            Some("response.output_item.done")
        );
        assert_eq!(second_frame.payload["item"]["content"][0]["text"], "Done.");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn compute_resume_cursors_catch_up_missed_turns_without_duplicating_history() {
        let make_item = |role: &str, text: &str| rh_db::ConversationItem {
            id: generate_uuid_hex(),
            conversation_id: "c1".to_string(),
            position: 1,
            item_type: "message".to_string(),
            status: "completed".to_string(),
            response_id: generate_uuid_hex(),
            data: json!({
                "type": "message",
                "role": role,
                "content": [{
                    "type": if role == "user" { "input_text" } else { "output_text" },
                    "text": text,
                }],
            }),
            created_at: 0,
            created_by: Some("local".to_string()),
            deduplicated: false,
        };

        let agy_lines = [
            json!({"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "status": "DONE", "content": "<USER_REQUEST>\ninitial prompt\n</USER_REQUEST>"}),
            json!({"step_index": 1, "source": "MODEL", "type": "PLANNER_RESPONSE", "status": "DONE", "content": "initial reply"}),
            json!({"step_index": 2, "source": "USER_EXPLICIT", "type": "USER_INPUT", "status": "DONE", "content": "<USER_REQUEST>\ncli nudge while disconnected\n</USER_REQUEST>"}),
            json!({"step_index": 3, "source": "MODEL", "type": "PLANNER_RESPONSE", "status": "DONE", "content": "missed final answer"}),
        ];
        let agy_raw = agy_lines
            .iter()
            .map(|v| serde_json::to_string(v).unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        let agy_existing = vec![
            make_item("user", "initial prompt"),
            make_item("assistant", "initial reply"),
        ];
        assert_eq!(compute_agy_resume_line_index(&agy_raw, &agy_existing), 2);

        let codex_lines = [
            json!({"type": "event_msg", "payload": {"type": "item_completed", "item": {"type": "UserMessage", "content": [{"type": "text", "text": "hello codex"}]}}}),
            json!({"type": "event_msg", "payload": {"type": "task_complete", "last_agent_message": "codex reply 1"}}),
            json!({"type": "event_msg", "payload": {"type": "item_completed", "item": {"type": "UserMessage", "content": [{"type": "text", "text": "missed codex cli turn"}]}}}),
            json!({"type": "event_msg", "payload": {"type": "task_complete", "last_agent_message": "missed codex reply"}}),
        ];
        let codex_raw = codex_lines
            .iter()
            .map(|v| serde_json::to_string(v).unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        let codex_existing = vec![
            make_item("user", "hello codex"),
            make_item("assistant", "codex reply 1"),
        ];
        assert_eq!(
            compute_codex_resume_line_index(&codex_raw, &codex_existing),
            2
        );
    }

    #[test]
    fn resolve_agy_plan_model_prefers_override_then_settings_display_name_then_default() {
        let catalog = json!({
            "response": {
                "defaultAgentModelId": "gemini-4-neon-high",
                "models": {
                    "gemini-4-hydrogen-high": {
                        "displayName": "Gemini 4 Hydrogen (High)",
                        "model": "MODEL_PLACEHOLDER_M525",
                        "recommended": true
                    },
                    "gemini-4-neon-high": {
                        "displayName": "Gemini 4 Neon (High)",
                        "model": "MODEL_PLACEHOLDER_M532",
                        "recommended": true
                    },
                    "gemini-pro-orchestrator-neon": {
                        "displayName": "Orchestrator (Neon)",
                        "model": "MODEL_PLACEHOLDER_M537",
                        "recommended": true
                    }
                }
            }
        });
        assert_eq!(
            resolve_agy_plan_model_from_catalog(
                &catalog,
                Some("gemini-4-hydrogen-high"),
                Some("Orchestrator (Neon)"),
                Some("gemini-4-neon-high"),
            )
            .as_deref(),
            Some("MODEL_PLACEHOLDER_M525")
        );
        assert_eq!(
            resolve_agy_plan_model_from_catalog(
                &catalog,
                None,
                Some("Orchestrator (Neon)"),
                Some("gemini-4-neon-high"),
            )
            .as_deref(),
            Some("MODEL_PLACEHOLDER_M537")
        );
        assert_eq!(
            resolve_agy_plan_model_from_catalog(&catalog, None, None, None).as_deref(),
            Some("MODEL_PLACEHOLDER_M532")
        );
    }
}
