//! Live CLI and ACP turn execution manager, bundle loader, streaming persistence, and cancellation.

use std::collections::{BTreeMap, HashMap};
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
use rh_db::{NewConversationItem, UpdateConversationParams, generate_uuid_hex, now_epoch};
use rh_harnesses::acp::{AcpAdapter, AcpAgentConfig, split_command_tokens};
use rh_harnesses::native::{
    NativeCliKind, NativeLaunchOptions, NativeStreamParser, build_native_launch,
};
use rh_harnesses::sdk_bridge::{SdkAdapter, SdkBridgeConfig, SdkHarnessKind, SdkWireProtocol};
use rh_harnesses::{HarnessAdapter, HarnessEvent, HarnessLaunchRequest, HarnessTurnReceipt};
use rh_policy::PolicyEngine;
use rh_pty::{ProcessTreeGuard, PtySessionConfig, TerminalKey, terminate_tree};
use serde_json::{Value as JsonValue, json};
use tokio::sync::{Mutex, mpsc, oneshot, watch};

use crate::routes_core::item_to_json;
use crate::routes_resources::session_workspace_path;
use crate::routes_sessions::publish_child_session_update;
use crate::state::{AppState, PendingInputEntry, SseFrame};
use crate::{ServerError, ServerResult};

const DEFAULT_TURN_TIMEOUT_SECS: u64 = 600;
const CANCEL_GRACE_SECS: u64 = 2;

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
}

/// Coordinates live harness subprocess/ACP execution for all sessions.
#[derive(Default)]
pub struct LiveRunnerManager {
    active: Mutex<HashMap<String, ActiveTurnHandle>>,
    executable_overrides: StdMutex<HashMap<String, String>>,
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

                let mut item_data = entry.content.clone();
                if let Some(obj) = item_data.as_object_mut() {
                    obj.entry("type".to_string())
                        .or_insert_with(|| json!("message"));
                    obj.entry("role".to_string())
                        .or_insert_with(|| json!("user"));
                }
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
                        replaces_pending_id: Some(entry.pending_id),
                    }],
                ) && let Some(first) = appended.first()
                {
                    state
                        .publish_sse(
                            &key,
                            SseFrame {
                                event_name: Some("response.output_item.done".to_string()),
                                payload: json!({
                                    "type": "response.output_item.done",
                                    "item": item_to_json(first),
                                }),
                                terminal: false,
                            },
                        )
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
    if state
        .terminals
        .get(&key)
        .is_some_and(|terminal| terminal.is_alive())
    {
        return Ok(json!({ "queued": false, "recovered": true, "recovery": "already_connected" }));
    }
    if state.live_runner.is_running(&conv.id).await {
        return Err(ServerError::conflict(
            "a turn is already running for this session",
        ));
    }

    let mut req = HarnessLaunchRequest::new(&harness, "");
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
        .or_else(|| profile.as_ref().and_then(|p| p.permission_mode.clone()));

    let mut opts = NativeLaunchOptions::from_request(kind, &req);
    opts.bridge_dir = req
        .resume_id
        .as_deref()
        .and_then(|id| find_legacy_bridge_dir(state, kind, id));
    configure_codex_delegation(state, conv, profile.as_ref(), &mut opts).await;
    opts.executable_override = state
        .live_runner
        .resolve_override(&harness)
        .or_else(|| resolve_harness_executable(kind.default_binary(), &harness));
    let mut command =
        build_native_launch(&opts).map_err(|error| ServerError::bad_request(error.to_string()))?;
    if kind == NativeCliKind::OpenCode {
        // The existing adapter's server form serves the headless bridge; the PTY needs its TUI.
        command.argv.clear();
        if let Some(id) = req.resume_id {
            command.argv.extend(["--session".to_owned(), id]);
        }
        if let Some(pin) = req.model_pin {
            command
                .argv
                .extend(["--model".to_owned(), pin.requested_model]);
        }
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
    let registry = state.terminals.clone();
    let started = tokio::task::spawn_blocking(move || registry.launch(key, config))
        .await
        .map_err(|error| ServerError::conflict(format!("terminal launch failed: {error}")))??;
    if !started.is_alive() {
        return Err(ServerError::conflict(
            "the harness exited before its terminal was ready",
        ));
    }
    Ok(json!({ "queued": false, "recovered": true, "recovery": "native_terminal_ready" }))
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

    let _ = state.metadata().set_live_status(session_id, "running");
    emit_session_status(state, session_id, "running", false).await;

    let response_id = generate_uuid_hex();
    let model = conv
        .model_override
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| profile.as_ref().and_then(|p| p.model.clone()));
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

    let timeout_secs = env::var("RH_TURN_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(DEFAULT_TURN_TIMEOUT_SECS);
    let turn_timeout = Duration::from_secs(timeout_secs);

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
            turn_timeout,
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
            turn_timeout,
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
            turn_timeout,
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

async fn configure_codex_delegation(
    state: &AppState,
    conv: &rh_db::Conversation,
    profile: Option<&ParsedAgentProfile>,
    opts: &mut NativeLaunchOptions,
) {
    let spawn_enabled = profile.is_some_and(|p| p.spawn || !p.tools_agents.is_empty())
        || conv.labels.get("spawn").is_some_and(|v| v == "true")
        || env::var("RH_ENABLE_PARENT_MCP").ok().as_deref() == Some("1");
    if opts.kind == NativeCliKind::Codex && spawn_enabled {
        let mcp_bin = env::var("RH_MCP_BINARY")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                env::current_exe()
                    .ok()
                    .map(|p| p.to_string_lossy().into_owned())
            });
        if let Some(bin_path) = mcp_bin {
            let server_url = resolve_local_server_url(state).await;
            let mcp_args = vec![
                "mcp-serve".to_string(),
                "--server".to_string(),
                server_url,
                "--session-id".to_string(),
                conv.id.clone(),
            ];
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
    }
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
    turn_timeout: Duration,
) -> bool {
    let mut opts = NativeLaunchOptions::from_request(kind, req);
    // Preserve owner's WSL `~/.gemini` auth for Antigravity by keeping `bridge_dir = None`.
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

    configure_codex_delegation(state, conv, profile, &mut opts).await;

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
    let deadline = tokio::time::sleep(turn_timeout);
    tokio::pin!(deadline);

    let mut cancelled = false;
    let mut timed_out = false;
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
            _ = &mut deadline => {
                timed_out = true;
                terminate_guard_blocking(tree_guard).await;
                break;
            }
            maybe_line = line_rx.recv() => {
                let Some(line) = maybe_line else {
                    break;
                };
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
                            _ = &mut deadline => {
                                timed_out = true;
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
                    if !timed_out {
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

    if timed_out {
        persist_turn_error(
            state,
            session_id,
            response_id,
            &format!("harness turn timed out after {}s", turn_timeout.as_secs()),
        )
        .await;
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
    complete_turn_success(state, session_id, response_id).await;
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
    complete_turn_success(state, session_id, response_id).await;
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
    complete_turn_success(state, session_id, response_id).await;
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
        state
            .publish_sse(
                session_id,
                SseFrame {
                    event_name: Some("response.output_item.done".to_string()),
                    payload: json!({
                        "type": "response.output_item.done",
                        "item": item_to_json(first),
                    }),
                    terminal: false,
                },
            )
            .await;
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

async fn complete_turn_success(state: &Arc<AppState>, session_id: &str, response_id: &str) {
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
    emit_session_status(state, session_id, "idle", true).await;
}

async fn persist_turn_error(
    state: &Arc<AppState>,
    session_id: &str,
    response_id: &str,
    message: &str,
) {
    append_and_broadcast_item(
        state,
        session_id,
        NewConversationItem {
            item_type: "message".to_string(),
            status: Some("incomplete".to_string()),
            response_id: response_id.to_string(),
            data: json!({
                "type": "message",
                "role": "assistant",
                "content": [{ "type": "output_text", "text": format!("[error] {message}") }],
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
                event_name: Some("error".to_string()),
                payload: json!({
                    "type": "error",
                    "error": { "message": message },
                    "timestamp": now_epoch(),
                }),
                terminal: false,
            },
        )
        .await;
    emit_session_status(state, session_id, "failed", true).await;
}

async fn emit_session_status(
    state: &Arc<AppState>,
    session_id: &str,
    status: &str,
    terminal: bool,
) {
    state
        .publish_sse(
            session_id,
            SseFrame {
                event_name: Some("session.status".to_string()),
                payload: json!({
                    "type": "session.status",
                    "conversation_id": session_id,
                    "status": status,
                    "data": { "status": status },
                }),
                terminal,
            },
        )
        .await;
    publish_child_session_update(state, session_id, Some(status)).await;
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
        return format!("http://{addr}");
    }
    format!("http://{}:{}", state.config.host, state.config.port)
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
