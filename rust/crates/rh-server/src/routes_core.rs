//! Core discovery, branding, SPA serving, agent management, and conversation CRUD routes.

use std::collections::{BTreeMap, HashMap};
use std::path::{Component, Path};
use std::process::Stdio;
use std::sync::Arc;

use axum::Json;
use axum::Router;
use axum::body::Body;
use axum::extract::{Multipart, Path as AxumPath, Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{any, get, post};
use rh_core::{
    AgentSpec, UPSTREAM_COMPAT_VERSION, brand_metadata, parse_agent_bundle, validate_agent_spec,
};
use rh_db::{
    Agent, Conversation, ConversationSortBy, CreateAgentParams, FieldUpdate,
    ListConversationsParams, SortOrder, UpdateConversationParams, generate_uuid_hex,
    normalize_uuid, rusqlite, search as db_search, uuid_to_bytes,
};
use serde::Deserialize;
use serde_json::{Value as JsonValue, json};
use tokio::process::Command;
use tower_http::services::{ServeDir, ServeFile};

use crate::error::{ServerError, ServerResult};
use crate::state::AppState;

const INSTALLABLE_HARNESSES: &[&str] = &[
    "antigravity",
    "antigravity-native",
    "claude",
    "claude-native",
    "codex",
    "codex-native",
    "copilot",
    "cursor",
    "cursor-native",
    "devin",
    "devin-native",
    "goose",
    "goose-native",
    "hermes",
    "hermes-native",
    "kimi",
    "kimi-native",
    "kiro",
    "kiro-native",
    "opencode",
    "opencode-native",
    "pi",
    "pi-native",
    "qwen",
    "qwen-native",
];

const CLIENT_SESSION_EVENT_TYPES: &[&str] = &[
    "clear",
    "compact",
    "external_background_work",
    "external_codex_collaboration_mode_change",
    "external_compaction_status",
    "external_conversation_item",
    "external_output_text_delta",
    "external_reasoning_effort_change",
    "external_session_status",
    "external_session_todos",
    "external_session_usage",
    "function_call",
    "function_call_output",
    "interrupt",
    "mcp_elicitation",
    "message",
    "reasoning",
    "stop_session",
    "subagent.status",
    "tool_result",
];

/// Register core discovery, branding, agent, conversation, and static SPA routes.
pub fn core_routes(state: &Arc<AppState>) -> Router<Arc<AppState>> {
    let mut router = Router::new()
        .route("/health", get(health))
        .route("/api/version", get(api_version))
        .route("/.well-known/omnigent.json", get(well_known_manifest))
        .route("/v1/info", get(server_info))
        .route("/v1/branding/logo/{variant}", get(branding_logo))
        .route("/v1/me", get(me))
        .route("/api/agents", post(create_agent).get(list_agents))
        .route("/api/agents/{id}", get(get_agent).delete(delete_agent))
        .route("/v1/agents", get(list_agents).post(create_agent))
        .route(
            "/v1/agents/{id}",
            get(get_agent).patch(patch_agent).delete(delete_agent),
        )
        .route("/v1/agents/{id}/config", get(get_agent_config))
        .route("/v1/conversations", get(list_conversations))
        .route("/v1/conversations/search", get(search_conversations))
        .route(
            "/v1/conversations/{id}",
            get(get_conversation)
                .patch(patch_conversation)
                .delete(delete_conversation),
        )
        .route("/v1/conversations/{id}/items", get(list_conversation_items))
        .route("/v1", any(missing_api_route))
        .route("/v1/{*path}", any(missing_api_route))
        .route("/api", any(missing_api_route))
        .route("/api/{*path}", any(missing_api_route));

    if let Some(ref web_dir) = state.config.web_ui_dir
        && web_dir.join("index.html").is_file()
    {
        let index_file = web_dir.join("index.html");
        let spa = ServeDir::new(web_dir).fallback(ServeFile::new(index_file));
        router = router
            .route("/", get(root_spa_or_fallback))
            .fallback_service(spa);
    } else {
        router = router
            .route("/", get(root_spa_or_fallback))
            .fallback(get(root_spa_or_fallback));
    }
    router
}

async fn missing_api_route() -> ServerError {
    ServerError::not_found("API route not found")
}

pub(crate) async fn root_spa_or_fallback(State(state): State<Arc<AppState>>) -> Response {
    if let Some(ref web_dir) = state.config.web_ui_dir {
        let index = web_dir.join("index.html");
        if let Ok(bytes) = tokio::fs::read(&index).await {
            let mut resp = Response::new(Body::from(bytes));
            *resp.status_mut() = StatusCode::OK;
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            );
            return resp;
        }
    }
    fallback_spa_html().await.into_response()
}

#[derive(Debug, Deserialize)]
pub struct HealthQuery {
    pub session_id: Option<String>,
    pub session_ids: Option<String>,
}

async fn health(
    State(state): State<Arc<AppState>>,
    Query(query): Query<HealthQuery>,
) -> ServerResult<Json<JsonValue>> {
    let mut resp = json!({
        "status": "ok",
        "service": "rust-harness",
        "version": UPSTREAM_COMPAT_VERSION,
    });
    let obj = resp.as_object_mut().expect("json object");

    if let Some(ref sid) = query.session_id {
        let liveness = compute_session_liveness(&state, sid).await;
        obj.insert(
            "session".to_string(),
            json!({
                "id": sid,
                "runner_online": liveness.runner_online,
                "host_online": liveness.host_online,
                "host_version": liveness.host_version,
            }),
        );
    }

    if let Some(ref sids) = query.session_ids {
        let mut map = serde_json::Map::new();
        for raw_id in sids.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let liveness = compute_session_liveness(&state, raw_id).await;
            map.insert(
                raw_id.to_string(),
                json!({
                    "runner_online": liveness.runner_online,
                    "host_online": liveness.host_online,
                    "host_version": liveness.host_version,
                }),
            );
        }
        obj.insert("sessions".to_string(), JsonValue::Object(map));
    }

    Ok(Json(resp))
}

pub(crate) struct ComputedLiveness {
    pub runner_online: bool,
    pub host_online: Option<bool>,
    pub host_version: Option<String>,
}

pub(crate) async fn compute_session_liveness(
    state: &Arc<AppState>,
    session_id: &str,
) -> ComputedLiveness {
    let runners = state.runners.read().await;
    let supervisor_handle = state.supervisor.get_handle(session_id).await;
    let norm = normalize_uuid(session_id);
    let conv = state.conversations().get_conversation(&norm).ok().flatten();

    let has_live_terminal = state
        .terminals
        .list_for_conversation(&norm)
        .iter()
        .any(|t| t.alive);
    let local_host_id = state.host_daemon.read().await.identity().host_id.clone();
    let is_local_host_bound = conv
        .as_ref()
        .is_some_and(|c| c.host_id.as_deref() == Some(local_host_id.as_str()));

    let runner_online = if conv.is_none() {
        true
    } else {
        supervisor_handle.is_some()
            || state.live_runner.is_running(&norm).await
            || has_live_terminal
            || is_local_host_bound
            || conv
                .as_ref()
                .and_then(|c| c.runner_id.as_ref())
                .is_some_and(|rid| runners.get(rid).map(|r| r.connected).unwrap_or(true))
    };

    let (host_online, host_version) = match conv.as_ref().and_then(|c| c.host_id.as_ref()) {
        Some(_) => (Some(true), Some(UPSTREAM_COMPAT_VERSION.to_string())),
        None => (None, None),
    };

    ComputedLiveness {
        runner_online,
        host_online,
        host_version,
    }
}

async fn api_version() -> Json<JsonValue> {
    let meta = brand_metadata();
    Json(json!({
        "version": meta.upstream_compat_version,
        "product_name": meta.product_name,
        "product_slug": meta.product_slug,
    }))
}

async fn well_known_manifest(State(state): State<Arc<AppState>>) -> Json<JsonValue> {
    let meta = brand_metadata();
    Json(json!({
        "manifest_version": 1,
        "server_version": meta.upstream_compat_version,
        "min_desktop_version": JsonValue::Null,
        "ui": { "server_picker": "sidebar" },
        "auth": {
            "mode": state.config.auth_mode,
            "session_cookie": JsonValue::Null,
            "native_redirect_uris": JsonValue::Null,
        },
        "server_name": meta.product_name,
        "base_path": state.config.normalized_base_path(),
    }))
}

async fn server_info(State(state): State<Arc<AppState>>) -> Json<JsonValue> {
    let meta = brand_metadata();
    let installable: Vec<&str> = INSTALLABLE_HARNESSES.to_vec();
    let base_path = state.config.normalized_base_path();
    Json(json!({
        "accounts_enabled": state.config.auth_mode == "accounts",
        "single_user": state.config.auth_mode == "none",
        "login_url": JsonValue::Null,
        "needs_setup": false,
        "databricks_features": false,
        "managed_sandboxes_enabled": false,
        "durable_initial_input": true,
        "sandbox_provider": JsonValue::Null,
        "sandbox_providers": [],
        "sandbox_provider_capabilities": {},
        "sandbox_provider_automation_notices": {},
        "enabled_connections": ["mcp"],
        "sharing_mode": "on",
        "public_sharing_enabled": false,
        "public_sharing_max_level": "read",
        "sibling_session_destinations": "all",
        "server_version": meta.upstream_compat_version,
        "product_name": meta.product_name,
        "product_slug": meta.product_slug,
        "brand_metadata": {
            "product_name": meta.product_name,
            "product_slug": meta.product_slug,
            "upstream_compat_version": meta.upstream_compat_version,
            "cli_aliases": meta.cli_aliases,
            "config_dir_name": meta.config_dir_name,
        },
        "smart_routing_enabled": false,
        "smart_routing_sources": { "external": false, "oss": false },
        "features": {
            "automations_v2": state.config.scheduler_enabled,
            "local_chat_turns": true,
            "codex_plan_at_launch": true,
            "grid_sessions_display_ui": true,
            "project_kanban": true,
            "project_repository_creation": true,
            "session_orchestration": true,
            "sidebar_grouping_ui": true,
            "harness_install": true,
            "gadgets": true,
            "workflows": true,
            "sibling_sessions": true,
            "scheduled_tasks": state.config.scheduler_enabled,
        },
        "harness_install_enabled": true,
        "installable_harnesses": installable,
        "dictation_available": false,
        "scheduled_task_worktrees": true,
        "archive_worktree_cleanup": true,
        "session_search_scope": true,
        "session_mute": true,
        "project_mute": true,
        "session_list_scoped_archives": true,
        "scripted_sessions": true,
        "sibling_sessions": true,
        "session_nest_moves": true,
        "request_managed_sandbox_host_id": true,
        "session_fork_workspaces": true,
        "session_bundle_model_override": true,
        "move_to_managed_sandbox": false,
        "agent_install": true,
        "agent_detail": true,
        "agent_config_edit": true,
        "session_event_types": CLIENT_SESSION_EVENT_TYPES,
        "session_claude_sdk_clear": true,
        "codex_nonblocking_decline": true,
        "session_rewind": true,
        "session_pull_requests": true,
        "scheduled_task_run_pull_requests": true,
        "session_journal": true,
        "workflows": true,
        "workflow_sharing": false,
        "gadgets": true,
        "gadget_sharing": false,
        "gadget_copy": true,
        "gadget_templates": false,
        "gadget_template_links": false,
        "gadget_shared_listing": true,
        "gadget_shared_list": false,
        "session_title_instructions": true,
        "comment_anchor_metadata": true,
        "admin_view": false,
        "filesystem_attachments": {
            "extensions": [],
            "all_types": true,
        },
        "scheduled_task_projects": state.config.scheduler_enabled,
        "scheduled_task_inbox": state.config.scheduler_enabled,
        "scheduled_task_one_time": state.config.scheduler_enabled,
        "scheduled_task_sharing": false,
        "scheduled_task_shared_with_me": false,
        "scheduled_task_clone": state.config.scheduler_enabled,
        "session_timers": true,
        "session_move_source_checks": true,
        "session_organize_source_checks": true,
        "session_archive_runner_checks": true,
        "sibling_other_project_standalone": true,
        "memory": true,
        "automations_enabled": state.config.scheduler_enabled,
        "inbox_items_available": true,
        "inbox_mark_all_read": true,
        "proactive_agent_available": true,
        "automation_trigger_poll_minutes": 10,
        "base_path": base_path,
        "branding": {
            "app_name": meta.product_name,
            "server_name": meta.product_name,
            "product_slug": meta.product_slug,
            "heading": meta.product_name,
            "powered_by": meta.product_name,
            "logos": {
                "favicon": format!("{base_path}/v1/branding/logo/favicon"),
                "loading": format!("{base_path}/v1/branding/logo/dark"),
                "main": format!("{base_path}/v1/branding/logo/light"),
            },
        },
        "picker": {},
    }))
}

async fn branding_logo(AxumPath(variant): AxumPath<String>) -> ServerResult<Response> {
    let (bg, fg, accent) = match variant.as_str() {
        "dark" => ("#111827", "#F9FAFB", "#F97316"),
        "light" | "icon" | "favicon" => ("#FFF7ED", "#111827", "#EA580C"),
        other
            if other
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') =>
        {
            ("#18181B", "#FAFAFA", "#F97316")
        }
        _ => return Err(ServerError::not_found("Branding logo variant not found")),
    };
    let svg = format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" width="128" height="128" role="img" aria-label="Rust Harness">
  <rect width="128" height="128" rx="24" fill="{bg}"/>
  <path d="M36 92V36h34c13 0 22 8 22 20 0 9-5 15-13 18l15 18H78L65 76H52v16H36zm16-30h16c5 0 8-3 8-7s-3-7-8-7H52v14z" fill="{fg}"/>
  <circle cx="96" cy="34" r="10" fill="{accent}"/>
</svg>"##
    );
    let mut resp = Response::new(Body::from(svg));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("image/svg+xml"),
    );
    resp.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    Ok(resp)
}

async fn me(State(state): State<Arc<AppState>>) -> Json<JsonValue> {
    let user_id = if state.config.auth_mode == "none" {
        JsonValue::String("local".to_string())
    } else {
        JsonValue::Null
    };
    Json(json!({
        "user_id": user_id,
        "is_admin": state.config.auth_mode == "none",
    }))
}

async fn fallback_spa_html() -> Html<String> {
    let meta = brand_metadata();
    Html(format!(
        r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{name}</title>
  <link rel="icon" href="/v1/branding/logo/icon" type="image/svg+xml" />
</head>
<body>
  <main data-product="{slug}">
    <h1>{name}</h1>
    <p>Rust-native server runtime (compat v{ver})</p>
  </main>
</body>
</html>"#,
        name = meta.product_name,
        slug = meta.product_slug,
        ver = meta.upstream_compat_version,
    ))
}

pub(crate) fn agent_to_json(agent: &Agent) -> JsonValue {
    json!({
        "id": agent.id,
        "object": "agent",
        "name": agent.name,
        "description": agent.description,
        "created_at": agent.created_at,
        "updated_at": agent.updated_at,
        "kind": agent.kind,
        "version": agent.version,
        "bundle_location": agent.bundle_location,
        "created_by": agent.created_by,
        "session_id": agent.session_id,
    })
}

pub(crate) fn infer_builtin_harness(agent_name: &str) -> Option<&'static str> {
    match agent_name {
        "antigravity-native-ui" => Some("antigravity-native"),
        "claude-code-native-ui" => Some("claude-native"),
        "codex-native-ui" => Some("codex-native"),
        "opencode-native-ui" => Some("opencode-native"),
        "pi-native-ui" => Some("pi-native"),
        "cursor-native-ui" => Some("cursor-native"),
        "kiro-native-ui" => Some("kiro-native"),
        "goose-native-ui" => Some("goose-native"),
        "qwen-native-ui" => Some("qwen-native"),
        "kimi-native-ui" => Some("kimi-native"),
        "devin-native-ui" => Some("devin-native"),
        "hermes-native-ui" => Some("hermes-native"),
        "copilot" => Some("copilot"),
        "grok" => Some("grok"),
        "jcode" => Some("jcode"),
        _ => None,
    }
}

pub(crate) fn native_wrapper_for_harness(harness: &str) -> Option<&'static str> {
    match harness {
        "antigravity-native" => Some("antigravity-native-ui"),
        "codex-native" => Some("codex-native-ui"),
        "claude-native" => Some("claude-code-native-ui"),
        "opencode-native" => Some("opencode-native-ui"),
        "cursor-native" => Some("cursor-native-ui"),
        "pi-native" => Some("pi-native-ui"),
        "devin-native" => Some("devin-native-ui"),
        "kiro-native" => Some("kiro-native-ui"),
        "goose-native" => Some("goose-native-ui"),
        "hermes-native" => Some("hermes-native-ui"),
        "qwen-native" => Some("qwen-native-ui"),
        "kimi-native" => Some("kimi-native-ui"),
        _ => None,
    }
}

fn agent_catalog_entry(artifact_dir: &Path, agent: &Agent) -> JsonValue {
    let mut entry = agent_to_json(agent);
    let harness = crate::live_runner::load_agent_bundle(artifact_dir, agent)
        .and_then(|bundle| bundle.primary.harness)
        .or_else(|| infer_builtin_harness(&agent.name).map(str::to_string));
    entry["harness"] = json!(harness);
    entry["builtin"] = json!(
        agent.session_id.is_none() && agent.id == crate::state::builtin_agent_id(&agent.name)
    );
    entry
}

/// Safely validate and extract a `.tar.gz` or `.tar` agent bundle into `dest_dir`,
/// returning the parsed [`AgentSpec`].
pub(crate) async fn extract_and_validate_bundle(
    archive_bytes: &[u8],
    dest_dir: &Path,
) -> ServerResult<AgentSpec> {
    if archive_bytes.is_empty() {
        return Err(ServerError::bad_request("bundle archive is empty"));
    }
    tokio::fs::create_dir_all(dest_dir).await?;
    let archive_path = dest_dir.join("_upload_bundle.tar");
    tokio::fs::write(&archive_path, archive_bytes).await?;

    let is_gzip = archive_bytes.len() >= 2 && archive_bytes[0] == 0x1f && archive_bytes[1] == 0x8b;
    let list_flag = if is_gzip { "-tzf" } else { "-tf" };
    let extract_flag = if is_gzip { "-xzf" } else { "-xf" };

    let list_out = Command::new("tar")
        .arg(list_flag)
        .arg(&archive_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .map_err(|e| ServerError::bad_request(format!("failed to inspect tarball: {e}")))?;

    if !list_out.status.success() {
        let stderr = String::from_utf8_lossy(&list_out.stderr);
        let _ = tokio::fs::remove_file(&archive_path).await;
        return Err(ServerError::bad_request(format!(
            "corrupt tarball: {}",
            stderr.trim()
        )));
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
            let _ = tokio::fs::remove_file(&archive_path).await;
            return Err(ServerError::bad_request(format!(
                "path traversal rejected in tarball entry {entry:?}"
            )));
        }
    }

    let bundle_root = dest_dir.join("bundle");
    tokio::fs::create_dir_all(&bundle_root).await?;
    let extract_out = Command::new("tar")
        .arg(extract_flag)
        .arg(&archive_path)
        .arg("-C")
        .arg(&bundle_root)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .map_err(|e| ServerError::bad_request(format!("failed to extract tarball: {e}")))?;
    let _ = tokio::fs::remove_file(&archive_path).await;

    if !extract_out.status.success() {
        let stderr = String::from_utf8_lossy(&extract_out.stderr);
        return Err(ServerError::bad_request(format!(
            "failed to extract tarball: {}",
            stderr.trim()
        )));
    }

    // Handle tarballs that wrap files inside a single top-level directory.
    let effective_root = if bundle_root.join("config.yaml").is_file() {
        bundle_root.clone()
    } else {
        let mut subdirs = Vec::new();
        let mut rd = tokio::fs::read_dir(&bundle_root).await?;
        while let Some(ent) = rd.next_entry().await? {
            if ent.file_type().await?.is_dir() {
                subdirs.push(ent.path());
            }
        }
        if subdirs.len() == 1 && subdirs[0].join("config.yaml").is_file() {
            subdirs.remove(0)
        } else {
            bundle_root.clone()
        }
    };

    let spec = parse_agent_bundle(&effective_root, false)
        .map_err(|e| ServerError::bad_request(format!("invalid agent bundle: {e}")))?;
    let validation = validate_agent_spec(&spec);
    if !validation.valid() {
        let msgs: Vec<String> = validation
            .errors
            .iter()
            .map(|e| e.message.clone())
            .collect();
        return Err(ServerError::bad_request(format!(
            "agent spec validation failed: {}",
            msgs.join("; ")
        )));
    }
    Ok(spec)
}

async fn create_agent(
    State(state): State<Arc<AppState>>,
    request: axum::extract::Request,
) -> ServerResult<(StatusCode, Json<JsonValue>)> {
    let content_type = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();

    let (name, description, bundle_location, kind) = if content_type
        .starts_with("multipart/form-data")
    {
        let mut multipart =
            <Multipart as axum::extract::FromRequest<Arc<AppState>>>::from_request(request, &state)
                .await
                .map_err(|e| ServerError::unprocessable(format!("invalid multipart body: {e}")))?;

        let mut bundle_bytes: Option<Vec<u8>> = None;
        while let Some(field) = multipart
            .next_field()
            .await
            .map_err(|e| ServerError::bad_request(format!("multipart error: {e}")))?
        {
            if field.name() == Some("bundle") {
                let bytes = field
                    .bytes()
                    .await
                    .map_err(|e| ServerError::bad_request(format!("failed reading bundle: {e}")))?;
                bundle_bytes = Some(bytes.to_vec());
            }
        }
        let bytes = bundle_bytes
            .ok_or_else(|| ServerError::unprocessable("missing required 'bundle' part"))?;
        let agent_id = generate_uuid_hex();
        let dest = state.artifact_dir.join("agents").join(&agent_id);
        let spec = extract_and_validate_bundle(&bytes, &dest).await?;
        let name = spec
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ServerError::bad_request("config.yaml missing agent name"))?
            .to_string();
        let agent = state.agents().create(CreateAgentParams {
            agent_id,
            name,
            bundle_location: dest.to_string_lossy().into_owned(),
            description: spec.description.clone(),
            kind: Some("user".to_string()),
            created_by: Some("local".to_string()),
        })?;
        return Ok((StatusCode::CREATED, Json(agent_to_json(&agent))));
    } else {
        let bytes = axum::body::to_bytes(request.into_body(), 10 * 1024 * 1024)
            .await
            .map_err(|e| ServerError::bad_request(format!("failed reading request body: {e}")))?;
        let body: JsonValue = serde_json::from_slice(&bytes)?;
        let name = body
            .get("name")
            .and_then(JsonValue::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ServerError::unprocessable("missing required 'name' field"))?
            .to_string();
        let description = body
            .get("description")
            .and_then(JsonValue::as_str)
            .map(str::to_string);
        let bundle_location = body
            .get("bundle_location")
            .and_then(JsonValue::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| {
                state
                    .artifact_dir
                    .join("agents")
                    .join(&name)
                    .to_string_lossy()
                    .into_owned()
            });
        let kind = body
            .get("kind")
            .and_then(JsonValue::as_str)
            .map(str::to_string)
            .or_else(|| Some("user".to_string()));
        (name, description, bundle_location, kind)
    };

    let agent_id = generate_uuid_hex();
    let agent = state.agents().create(CreateAgentParams {
        agent_id,
        name,
        bundle_location,
        description,
        kind,
        created_by: Some("local".to_string()),
    })?;
    Ok((StatusCode::CREATED, Json(agent_to_json(&agent))))
}

#[derive(Debug, Deserialize)]
pub struct ListQuery {
    pub limit: Option<usize>,
    pub after: Option<String>,
    pub before: Option<String>,
    pub order: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ListAgentsQuery {
    pub limit: Option<usize>,
    pub after: Option<String>,
    pub before: Option<String>,
    pub order: Option<String>,
    pub scope: Option<String>,
}

async fn list_agents(
    State(state): State<Arc<AppState>>,
    Query(query): Query<ListAgentsQuery>,
) -> ServerResult<Json<JsonValue>> {
    let limit = query.limit.unwrap_or(20).clamp(1, 1000);
    let page = match query.scope.as_deref() {
        Some("user") => {
            if query.before.is_some()
                || matches!(query.order.as_deref(), Some(o) if !o.eq_ignore_ascii_case("desc"))
            {
                return Err(ServerError::bad_request(
                    "scope=user lists newest first and pages with 'after' only",
                ));
            }
            let created_by = if state.config.auth_mode == "none" {
                None
            } else {
                Some("local")
            };
            state
                .agents()
                .list_user_agents(created_by, limit.min(50), query.after.as_deref())?
        }
        Some(other) => {
            return Err(ServerError::bad_request(format!("invalid scope: {other}")));
        }
        None => {
            let order = parse_sort_order(query.order.as_deref())?;
            state.agents().list(
                limit,
                query.after.as_deref(),
                query.before.as_deref(),
                order,
            )?
        }
    };
    let artifact_dir = state.artifact_dir.clone();
    let data = tokio::task::spawn_blocking(move || {
        page.data
            .iter()
            .map(|agent| agent_catalog_entry(&artifact_dir, agent))
            .collect::<Vec<_>>()
    })
    .await
    .map_err(std::io::Error::other)?;
    Ok(Json(json!({
        "object": "list",
        "data": data,
        "first_id": page.first_id,
        "last_id": page.last_id,
        "has_more": page.has_more,
    })))
}

async fn get_agent(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> ServerResult<Json<JsonValue>> {
    let agent = state
        .agents()
        .get(&id)?
        .ok_or_else(|| ServerError::not_found(format!("agent {id} not found")))?;
    let artifact_dir = state.artifact_dir.clone();
    let entry = tokio::task::spawn_blocking(move || agent_catalog_entry(&artifact_dir, &agent))
        .await
        .map_err(std::io::Error::other)?;
    Ok(Json(entry))
}

async fn patch_agent(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<JsonValue>,
) -> ServerResult<Json<JsonValue>> {
    let _existing = state
        .agents()
        .get(&id)?
        .ok_or_else(|| ServerError::not_found(format!("agent {id} not found")))?;
    let name = body
        .get("name")
        .and_then(JsonValue::as_str)
        .map(str::to_string);
    let description = body
        .get("description")
        .and_then(JsonValue::as_str)
        .map(str::to_string);
    let id_bytes = uuid_to_bytes(&id)?;
    state.db.with_immediate_tx("patch_agent", |tx| {
        if let Some(ref n) = name {
            tx.execute(
                "UPDATE agents SET name = ?1, updated_at = strftime('%s','now') WHERE id = ?2",
                rusqlite::params![n, id_bytes.as_slice()],
            )?;
        }
        if let Some(ref d) = description {
            tx.execute(
                "UPDATE agents SET description = ?1, updated_at = strftime('%s','now') WHERE id = ?2",
                rusqlite::params![d, id_bytes.as_slice()],
            )?;
        }
        Ok(())
    })?;
    let updated = state
        .agents()
        .get(&id)?
        .ok_or_else(|| ServerError::not_found(format!("agent {id} not found")))?;
    Ok(Json(agent_to_json(&updated)))
}

async fn delete_agent(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> ServerResult<Json<JsonValue>> {
    let deleted = state.agents().delete(&id)?;
    if !deleted {
        return Err(ServerError::not_found(format!("agent {id} not found")));
    }
    Ok(Json(json!({
        "id": normalize_uuid(&id),
        "object": "agent.deleted",
        "deleted": true,
    })))
}

async fn get_agent_config(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> ServerResult<Json<JsonValue>> {
    let agent = state
        .agents()
        .get(&id)?
        .ok_or_else(|| ServerError::not_found(format!("agent {id} not found")))?;
    let spec_json =
        if let Some(loaded) = crate::live_runner::load_agent_bundle(&state.artifact_dir, &agent) {
            loaded.to_config_json(&agent.name, agent.description.as_deref())
        } else {
            json!({
                "spec_version": 1,
                "name": agent.name,
                "description": agent.description,
            })
        };
    Ok(Json(json!({
        "agent_id": agent.id,
        "name": agent.name,
        "config": spec_json,
    })))
}

pub(crate) fn conversation_to_json(c: &Conversation) -> JsonValue {
    json!({
        "id": c.id,
        "object": "conversation",
        "title": c.title,
        "kind": c.kind,
        "agent_id": c.agent_id,
        "runner_id": c.runner_id,
        "host_id": c.host_id,
        "parent_conversation_id": c.parent_conversation_id,
        "root_conversation_id": c.root_conversation_id,
        "workspace": c.workspace,
        "git_branch": c.git_branch,
        "archived": c.archived,
        "labels": c.labels,
        "reasoning_effort": c.reasoning_effort,
        "model_override": c.model_override,
        "reported_model": c.reported_model,
        "cost_control_mode_override": c.cost_control_mode_override,
        "subagent_routing_override": c.subagent_routing_override,
        "harness_override": c.harness_override,
        "created_at": c.created_at,
        "updated_at": c.updated_at,
    })
}

#[derive(Debug, Deserialize)]
pub struct ListConversationsQuery {
    pub limit: Option<usize>,
    pub after: Option<String>,
    pub before: Option<String>,
    pub order: Option<String>,
    pub sort_by: Option<String>,
    pub search_query: Option<String>,
    pub include_archived: Option<bool>,
}

async fn list_conversations(
    State(state): State<Arc<AppState>>,
    Query(query): Query<ListConversationsQuery>,
) -> ServerResult<Json<JsonValue>> {
    let limit = query.limit.unwrap_or(20).clamp(1, 1000);
    let order = parse_sort_order(query.order.as_deref())?;
    let sort_by = match query.sort_by.as_deref().unwrap_or("created_at") {
        "created_at" => ConversationSortBy::CreatedAt,
        "updated_at" => ConversationSortBy::UpdatedAt,
        "id" => ConversationSortBy::Id,
        other => {
            return Err(ServerError::bad_request(format!(
                "invalid sort_by: {other}"
            )));
        }
    };
    let page = state
        .conversations()
        .list_conversations(ListConversationsParams {
            limit,
            after: query.after,
            before: query.before,
            order,
            sort_by,
            search_query: query.search_query,
            include_archived: query.include_archived.unwrap_or(false),
            ..Default::default()
        })?;
    let data: Vec<JsonValue> = page.data.iter().map(conversation_to_json).collect();
    Ok(Json(json!({
        "object": "list",
        "data": data,
        "first_id": page.first_id,
        "last_id": page.last_id,
        "has_more": page.has_more,
    })))
}

#[derive(Debug, Deserialize)]
pub struct SearchQuery {
    pub q: String,
    pub conversation_id: Option<String>,
    pub limit: Option<usize>,
}

async fn search_conversations(
    State(state): State<Arc<AppState>>,
    Query(query): Query<SearchQuery>,
) -> ServerResult<Json<JsonValue>> {
    let limit = query.limit.unwrap_or(20).clamp(1, 200);
    let hits = db_search(&state.db, &query.q, query.conversation_id.as_deref(), limit)?;
    Ok(Json(json!({
        "object": "list",
        "data": hits,
    })))
}

async fn get_conversation(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> ServerResult<Json<JsonValue>> {
    let conv = state
        .conversations()
        .get_conversation(&id)?
        .ok_or_else(|| ServerError::not_found(format!("conversation {id} not found")))?;
    Ok(Json(conversation_to_json(&conv)))
}

async fn patch_conversation(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<JsonValue>,
) -> ServerResult<Json<JsonValue>> {
    let title = body
        .get("title")
        .and_then(JsonValue::as_str)
        .map(str::to_string);
    let archived = body.get("archived").and_then(JsonValue::as_bool);
    let model_override = match body.get("model_override") {
        None => FieldUpdate::Unchanged,
        Some(JsonValue::Null) => FieldUpdate::Clear,
        Some(JsonValue::String(s)) if s.is_empty() => FieldUpdate::Clear,
        Some(JsonValue::String(s)) => FieldUpdate::Set(s.clone()),
        _ => return Err(ServerError::bad_request("invalid model_override")),
    };
    let reasoning_effort = match body.get("reasoning_effort") {
        None => FieldUpdate::Unchanged,
        Some(JsonValue::Null) => FieldUpdate::Clear,
        Some(JsonValue::String(s)) if s.is_empty() => FieldUpdate::Clear,
        Some(JsonValue::String(s)) => FieldUpdate::Set(s.clone()),
        _ => return Err(ServerError::bad_request("invalid reasoning_effort")),
    };
    let label_updates: BTreeMap<String, String> = body
        .get("labels")
        .and_then(JsonValue::as_object)
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect()
        })
        .unwrap_or_default();

    let updated = state
        .conversations()
        .update_conversation(
            &id,
            UpdateConversationParams {
                title,
                archived,
                model_override,
                reasoning_effort,
                label_updates,
                ..Default::default()
            },
        )?
        .ok_or_else(|| ServerError::not_found(format!("conversation {id} not found")))?;
    Ok(Json(conversation_to_json(&updated)))
}

async fn delete_conversation(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> ServerResult<Json<JsonValue>> {
    let deleted = state.conversations().delete_conversation(&id)?;
    if !deleted {
        return Err(ServerError::not_found(format!(
            "conversation {id} not found"
        )));
    }
    Ok(Json(json!({
        "id": normalize_uuid(&id),
        "object": "conversation.deleted",
        "deleted": true,
    })))
}

#[derive(Debug, Deserialize)]
pub struct ItemsQuery {
    pub limit: Option<usize>,
    pub after: Option<String>,
    pub before: Option<String>,
    pub order: Option<String>,
    #[serde(rename = "type")]
    pub item_type: Option<String>,
}

async fn list_conversation_items(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    Query(query): Query<ItemsQuery>,
) -> ServerResult<Json<JsonValue>> {
    if state.conversations().get_conversation(&id)?.is_none() {
        return Err(ServerError::not_found(format!(
            "conversation {id} not found"
        )));
    }
    let limit = query.limit.unwrap_or(50).clamp(1, 1000);
    let order = parse_sort_order(query.order.as_deref().or(Some("asc")))?;
    let page = state.conversations().list_items(
        &id,
        limit,
        query.after.as_deref(),
        query.before.as_deref(),
        order,
        query.item_type.as_deref(),
    )?;
    let data: Vec<JsonValue> = page.data.iter().map(item_to_json).collect();
    Ok(Json(json!({
        "object": "list",
        "data": data,
        "first_id": page.first_id,
        "last_id": page.last_id,
        "has_more": page.has_more,
    })))
}

pub(crate) fn item_to_json(item: &rh_db::ConversationItem) -> JsonValue {
    let mut obj = match &item.data {
        JsonValue::Object(map) => map.clone(),
        _ => serde_json::Map::new(),
    };
    obj.insert("id".to_string(), json!(item.id));
    obj.insert("type".to_string(), json!(item.item_type));
    obj.insert("status".to_string(), json!(item.status));
    obj.insert("response_id".to_string(), json!(item.response_id));
    obj.insert("created_at".to_string(), json!(item.created_at));
    obj.insert("position".to_string(), json!(item.position));
    if let Some(ref cb) = item.created_by {
        obj.insert("created_by".to_string(), json!(cb));
    }
    JsonValue::Object(obj)
}

/// Normalize a user message payload so `content` is always a `MessageContentBlock[]`
/// array (`input_text` / `input_image` / `input_file`), matching the web UI's
/// `itemsToBlocks` and `session.input.consumed` parsers.
pub(crate) fn normalize_user_message_data(data: &JsonValue) -> JsonValue {
    let mut obj = match data {
        JsonValue::Object(map) => map.clone(),
        JsonValue::String(text) => {
            let mut m = serde_json::Map::new();
            m.insert(
                "content".to_string(),
                json!([{ "type": "input_text", "text": text }]),
            );
            m
        }
        _ => serde_json::Map::new(),
    };
    obj.entry("type".to_string())
        .or_insert_with(|| json!("message"));
    obj.entry("role".to_string())
        .or_insert_with(|| json!("user"));

    let normalized_content = match obj.get("content") {
        Some(JsonValue::Array(arr)) => Some(JsonValue::Array(arr.clone())),
        Some(JsonValue::String(text)) => Some(json!([{ "type": "input_text", "text": text }])),
        _ => obj
            .get("text")
            .and_then(JsonValue::as_str)
            .map(|text| json!([{ "type": "input_text", "text": text }])),
    };
    if let Some(content) = normalized_content {
        obj.insert("content".to_string(), content);
    }
    JsonValue::Object(obj)
}

/// Extract the `MessageContentBlock[]` array for `SessionResponse.pending_inputs`.
pub(crate) fn extract_pending_content_blocks(data: &JsonValue) -> JsonValue {
    match data {
        JsonValue::Array(arr) => JsonValue::Array(arr.clone()),
        JsonValue::Object(map) => match map.get("content") {
            Some(JsonValue::Array(arr)) => JsonValue::Array(arr.clone()),
            Some(JsonValue::String(text)) => json!([{ "type": "input_text", "text": text }]),
            _ => map
                .get("text")
                .and_then(JsonValue::as_str)
                .map(|text| json!([{ "type": "input_text", "text": text }]))
                .unwrap_or_else(|| json!([])),
        },
        JsonValue::String(text) => json!([{ "type": "input_text", "text": text }]),
        _ => json!([]),
    }
}

/// Broadcast a newly persisted conversation item over the session's live SSE stream
/// using the exact upstream Omnigent wire contract:
/// - User `message` items emit `session.input.consumed` so live ChatPage tabs render
///   Terminal-typed, MCP-sent, and cross-tab user queries immediately and promote
///   optimistic composer bubbles without duplication.
/// - All other items (assistant messages, tool calls/results, reasoning, errors, etc.)
///   emit `response.output_item.done`.
pub(crate) async fn publish_conversation_item_sse(
    state: &AppState,
    session_id: &str,
    item: &rh_db::ConversationItem,
    cleared_pending_id: Option<&str>,
) {
    let is_user_message = item.item_type == "message"
        && item.data.get("role").and_then(JsonValue::as_str) == Some("user");
    if is_user_message {
        let mut inner = serde_json::Map::new();
        inner.insert("item_id".to_string(), json!(item.id));
        inner.insert("type".to_string(), json!(item.item_type));
        inner.insert("data".to_string(), normalize_user_message_data(&item.data));
        if let Some(ref cb) = item.created_by {
            inner.insert("created_by".to_string(), json!(cb));
        }
        if let Some(pid) = cleared_pending_id {
            inner.insert("cleared_pending_id".to_string(), json!(pid));
        }
        state
            .publish_sse(
                session_id,
                crate::state::SseFrame {
                    event_name: Some("session.input.consumed".to_string()),
                    payload: json!({
                        "type": "session.input.consumed",
                        "data": JsonValue::Object(inner),
                    }),
                    terminal: false,
                },
            )
            .await;
    } else {
        state
            .publish_sse(
                session_id,
                crate::state::SseFrame {
                    event_name: Some("response.output_item.done".to_string()),
                    payload: json!({
                        "type": "response.output_item.done",
                        "item": item_to_json(item),
                    }),
                    terminal: false,
                },
            )
            .await;
    }
}

pub(crate) fn parse_sort_order(raw: Option<&str>) -> ServerResult<SortOrder> {
    match raw.unwrap_or("desc") {
        "asc" => Ok(SortOrder::Asc),
        "desc" => Ok(SortOrder::Desc),
        other => Err(ServerError::bad_request(format!("invalid order: {other}"))),
    }
}

/// Helper to build a JSON response for unknown/unimplemented optional endpoints if needed.
#[allow(dead_code)]
pub(crate) fn json_map_to_labels(raw: &JsonValue) -> HashMap<String, String> {
    raw.as_object()
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect()
        })
        .unwrap_or_default()
}
