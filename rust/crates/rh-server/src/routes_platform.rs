//! Platform routes: projects, comments, permissions, sharing, inbox, preferences,
//! settings, imports, usage, memories, workflows, scheduled tasks, policies, MCP,
//! gadgets, browser bridge, UI actions, dictation, and auth/device grants.

use std::sync::Arc;

use axum::Json;
use axum::Router;
use axum::extract::ws::{Message as WsMessage, WebSocket, WebSocketUpgrade};
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{delete, get, patch, post};
use rh_db::{
    CreateConversationParams, CreatePolicyParams, CreateScheduledTaskParams,
    CreateScheduledTaskRunParams, DEFAULT_WORKSPACE_ID, NewConversationItem, decode_opt_uuid_ref,
    decode_sqlite_value, decode_uuid_ref, encode as compress_encode, generate_uuid_hex,
    normalize_uuid, now_epoch, rusqlite, uuid_to_bytes,
};
use rh_policy::DevicePollOutcome;
use serde::Deserialize;
use serde_json::{Value as JsonValue, json};

use crate::error::{ServerError, ServerResult};
use crate::state::{AppState, BrowserActionRecord, GadgetRecord, McpRegistryEntry};

/// Register platform, governance, scheduling, auth, and integration routes.
pub fn platform_routes() -> Router<Arc<AppState>> {
    Router::new()
        // Projects
        .route("/v1/projects", get(list_projects).post(create_project))
        .route(
            "/v1/projects/{id}",
            get(get_project).patch(patch_project).delete(delete_project),
        )
        // Session comments, permissions, owner, sharing, journal
        .route(
            "/v1/sessions/{id}/comments",
            get(list_comments).post(create_comment),
        )
        .route(
            "/v1/sessions/{id}/comments/{cid}",
            patch(patch_comment).delete(delete_comment),
        )
        .route(
            "/v1/sessions/{id}/permissions",
            get(list_session_permissions).put(put_session_permission),
        )
        .route(
            "/v1/sessions/{id}/permissions/{user_id}",
            delete(delete_session_permission),
        )
        .route("/v1/sessions/{id}/owner", get(get_session_owner))
        .route("/v1/sessions/{id}/journal", get(get_session_journal))
        .route("/v1/sharing", get(get_sharing_settings))
        // Inbox
        .route("/v1/inbox/items", get(list_inbox_items))
        .route("/v1/inbox/items/mark-all-read", post(mark_all_inbox_read))
        .route(
            "/v1/inbox/items/{id}",
            patch(patch_inbox_item).delete(delete_inbox_item),
        )
        // Preferences & user settings
        .route("/v1/preferences/shared", get(list_shared_preferences))
        .route(
            "/v1/preferences/shared/operations",
            post(apply_shared_preference),
        )
        .route(
            "/v1/preferences/configuration",
            get(get_configuration_snapshot).put(save_configuration_snapshot),
        )
        .route(
            "/v1/settings/session-title-instructions",
            get(get_title_instructions).put(put_title_instructions),
        )
        // Imports & Usage
        .route("/v1/imports", post(import_session))
        .route("/v1/usage", get(get_usage))
        // Memories
        .route("/v1/memory", get(list_memories).post(upsert_memory))
        .route("/v1/memory/search", get(search_memories))
        .route("/v1/memory/delete", post(delete_memory))
        // Workflows
        .route("/v1/workflows", get(list_workflows).post(create_workflow))
        .route(
            "/v1/workflows/{id}",
            get(get_workflow)
                .patch(patch_workflow)
                .delete(delete_workflow),
        )
        // Scheduled tasks
        .route(
            "/v1/scheduled-tasks",
            get(list_scheduled_tasks).post(create_scheduled_task),
        )
        .route(
            "/v1/scheduled-tasks/failures",
            get(list_scheduled_task_failures),
        )
        .route(
            "/v1/scheduled-tasks/{id}",
            get(get_scheduled_task)
                .patch(patch_scheduled_task)
                .delete(delete_scheduled_task),
        )
        .route("/v1/scheduled-tasks/{id}/fire", post(fire_scheduled_task))
        .route(
            "/v1/scheduled-tasks/{id}/runs",
            get(list_scheduled_task_runs),
        )
        // Policies CRUD & registry
        .route(
            "/v1/policies",
            get(list_default_policies).post(create_default_policy),
        )
        .route("/v1/policies/{pid}", get(get_policy).delete(delete_policy))
        .route(
            "/v1/sessions/{id}/policies",
            get(list_session_policies).post(create_session_policy),
        )
        .route(
            "/v1/sessions/{id}/policies/{pid}",
            delete(delete_session_policy),
        )
        .route("/v1/policy-registry", get(list_policy_registry))
        // MCP registry / gateway / per-session
        .route(
            "/v1/mcp/registry",
            get(list_mcp_registry).post(register_mcp_entry),
        )
        .route(
            "/v1/mcp/gateway",
            get(mcp_gateway_status).post(mcp_gateway_call),
        )
        .route(
            "/v1/sessions/{id}/mcp-servers",
            get(list_session_mcp_servers).post(add_session_mcp_server),
        )
        .route(
            "/v1/sessions/{id}/mcp-servers/{name}/reconnect",
            post(reconnect_session_mcp_server),
        )
        // Gadgets
        .route("/v1/gadgets", get(list_gadgets).post(create_gadget))
        .route(
            "/v1/gadgets/{id}",
            get(get_gadget).patch(patch_gadget).delete(delete_gadget),
        )
        .route("/v1/gadgets/{id}/publish", post(publish_gadget))
        .route(
            "/v1/gadgets/{id}/comments",
            get(list_gadget_comments).post(add_gadget_comment),
        )
        // Sandbox profiles, proactive agent, extensions
        .route("/v1/sandbox-profiles", get(list_sandbox_profiles))
        .route(
            "/v1/proactive-agent/settings",
            get(get_proactive_settings).put(put_proactive_settings),
        )
        .route("/v1/proactive-agent/runs", get(list_proactive_runs))
        .route("/v1/extensions", get(list_extensions))
        // Browser action bridge, UI open-file, dictation WS
        .route(
            "/v1/sessions/{id}/browser/action_request",
            post(create_browser_action),
        )
        .route(
            "/v1/sessions/{id}/browser/action_claim/{aid}",
            post(claim_browser_action),
        )
        .route(
            "/v1/sessions/{id}/browser/action_result/{aid}",
            post(submit_browser_action_result),
        )
        .route("/v1/sessions/{id}/ui/open-file", post(ui_open_file))
        .route("/v1/dictation/stream", get(ws_dictation_stream))
        // Auth & OAuth device flow
        .route("/oauth/device", post(oauth_device_code))
        .route("/oauth/token", post(oauth_device_token))
        .route("/oauth/device/approve", post(oauth_device_approve))
        .route("/v1/auth/me", get(auth_me))
        .route("/auth/me", get(auth_me))
        .route("/auth/login", post(auth_login))
}

// ── Projects ──────────────────────────────────────────────────────────────────

async fn list_projects(State(state): State<Arc<AppState>>) -> ServerResult<Json<JsonValue>> {
    let items = state.db.with_read_tx("list_projects", |conn| {
        let mut stmt = conn.prepare(
            "SELECT id, name, user_id, created_at, updated_at, config
             FROM projects WHERE workspace_id = ?1 ORDER BY created_at DESC",
        )?;
        let rows = stmt
            .query_map([DEFAULT_WORKSPACE_ID], |r| {
                let id = decode_uuid_ref(r.get_ref(0)?)?;
                let name: String = r.get(1)?;
                let user_id: Option<String> = r.get(2)?;
                let created_at: i64 = r.get(3)?;
                let updated_at: Option<i64> = r.get(4)?;
                let cfg_raw = decode_sqlite_value(r.get_ref(5)?, None, None)?;
                let config: JsonValue = cfg_raw
                    .as_deref()
                    .and_then(|s| serde_json::from_str(s).ok())
                    .unwrap_or_else(|| json!({}));
                Ok(json!({
                    "id": id,
                    "name": name,
                    "user_id": user_id,
                    "created_at": created_at,
                    "updated_at": updated_at,
                    "config": config,
                }))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    })?;
    Ok(Json(json!({ "object": "list", "data": items })))
}

async fn create_project(
    State(state): State<Arc<AppState>>,
    Json(body): Json<JsonValue>,
) -> ServerResult<(StatusCode, Json<JsonValue>)> {
    let name = body
        .get("name")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ServerError::unprocessable("missing project name"))?
        .to_string();
    let id = generate_uuid_hex();
    let id_bytes = uuid_to_bytes(&id)?;
    let now = now_epoch();
    let config_val = body.get("config").cloned().unwrap_or_else(|| json!({}));
    let encoded_cfg = compress_encode(Some(&serde_json::to_string(&config_val)?))?;

    state.db.with_immediate_tx("create_project", |tx| {
        tx.execute(
            "INSERT INTO projects (workspace_id, id, name, user_id, created_at, updated_at, config)
             VALUES (?1, ?2, ?3, 'local', ?4, ?4, ?5)",
            rusqlite::params![
                DEFAULT_WORKSPACE_ID,
                id_bytes.as_slice(),
                name,
                now,
                encoded_cfg.as_deref(),
            ],
        )?;
        Ok(())
    })?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": id,
            "name": name,
            "user_id": "local",
            "created_at": now,
            "updated_at": now,
            "config": config_val,
        })),
    ))
}

async fn get_project(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> ServerResult<Json<JsonValue>> {
    let id_bytes = uuid_to_bytes(&id)?;
    let proj = state.db.with_read_tx("get_project", |conn| {
        conn.query_row(
            "SELECT id, name, user_id, created_at, updated_at, config
             FROM projects WHERE workspace_id = ?1 AND id = ?2",
            rusqlite::params![DEFAULT_WORKSPACE_ID, id_bytes.as_slice()],
            |r| {
                let pid = decode_uuid_ref(r.get_ref(0)?)?;
                let name: String = r.get(1)?;
                let user_id: Option<String> = r.get(2)?;
                let created_at: i64 = r.get(3)?;
                let updated_at: Option<i64> = r.get(4)?;
                let cfg_raw = decode_sqlite_value(r.get_ref(5)?, None, None)?;
                let config: JsonValue = cfg_raw
                    .as_deref()
                    .and_then(|s| serde_json::from_str(s).ok())
                    .unwrap_or_else(|| json!({}));
                Ok(json!({
                    "id": pid,
                    "name": name,
                    "user_id": user_id,
                    "created_at": created_at,
                    "updated_at": updated_at,
                    "config": config,
                }))
            },
        )
        .map_err(|_| rh_db::DbError::NotFound(format!("project {id} not found")))
    })?;
    Ok(Json(proj))
}

async fn patch_project(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<JsonValue>,
) -> ServerResult<Json<JsonValue>> {
    let id_bytes = uuid_to_bytes(&id)?;
    let now = now_epoch();
    state.db.with_immediate_tx("patch_project", |tx| {
        if let Some(name) = body.get("name").and_then(JsonValue::as_str) {
            tx.execute(
                "UPDATE projects SET name = ?1, updated_at = ?2 WHERE workspace_id = ?3 AND id = ?4",
                rusqlite::params![name, now, DEFAULT_WORKSPACE_ID, id_bytes.as_slice()],
            )?;
        }
        if let Some(cfg) = body.get("config") {
            let encoded = compress_encode(Some(&serde_json::to_string(cfg)?))?;
            tx.execute(
                "UPDATE projects SET config = ?1, updated_at = ?2 WHERE workspace_id = ?3 AND id = ?4",
                rusqlite::params![encoded.as_deref(), now, DEFAULT_WORKSPACE_ID, id_bytes.as_slice()],
            )?;
        }
        Ok(())
    })?;
    get_project(State(state), AxumPath(id)).await
}

async fn delete_project(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> ServerResult<Json<JsonValue>> {
    let id_bytes = uuid_to_bytes(&id)?;
    let deleted = state.db.with_immediate_tx("delete_project", |tx| {
        let count = tx.execute(
            "DELETE FROM projects WHERE workspace_id = ?1 AND id = ?2",
            rusqlite::params![DEFAULT_WORKSPACE_ID, id_bytes.as_slice()],
        )?;
        Ok(count > 0)
    })?;
    if !deleted {
        return Err(ServerError::not_found(format!("project {id} not found")));
    }
    Ok(Json(json!({ "id": normalize_uuid(&id), "deleted": true })))
}

// ── Comments, Permissions, Sharing, Journal ───────────────────────────────────

async fn list_comments(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> ServerResult<Json<JsonValue>> {
    let conv_bytes = uuid_to_bytes(&id)?;
    let items = state.db.with_read_tx("list_comments", |conn| {
        let mut stmt = conn.prepare(
            "SELECT id, path, start_index, end_index, body, status, created_at, updated_at, created_by
             FROM comments WHERE workspace_id = ?1 AND conversation_id = ?2 ORDER BY created_at ASC",
        )?;
        let rows = stmt
            .query_map(
                rusqlite::params![DEFAULT_WORKSPACE_ID, conv_bytes.as_slice()],
                |r| {
                    let cid = decode_uuid_ref(r.get_ref(0)?)?;
                    let path: String = r.get(1)?;
                    let start_index: i64 = r.get(2)?;
                    let end_index: i64 = r.get(3)?;
                    let body_text = decode_sqlite_value(r.get_ref(4)?, None, None)?.unwrap_or_default();
                    let status_code: i64 = r.get(5)?;
                    let created_at: i64 = r.get(6)?;
                    let updated_at: i64 = r.get(7)?;
                    let created_by: Option<String> = r.get(8)?;
                    Ok(json!({
                        "id": cid,
                        "path": path,
                        "start_index": start_index,
                        "end_index": end_index,
                        "body": body_text,
                        "status": if status_code == 2 { "resolved" } else { "open" },
                        "created_at": created_at,
                        "updated_at": updated_at,
                        "created_by": created_by,
                    }))
                },
            )?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    })?;
    Ok(Json(json!({ "comments": items })))
}

async fn create_comment(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<JsonValue>,
) -> ServerResult<(StatusCode, Json<JsonValue>)> {
    let conv_bytes = uuid_to_bytes(&id)?;
    let cid = generate_uuid_hex();
    let cid_bytes = uuid_to_bytes(&cid)?;
    let path = body
        .get("path")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let start_idx = body
        .get("start_index")
        .and_then(JsonValue::as_i64)
        .unwrap_or(0);
    let end_idx = body
        .get("end_index")
        .and_then(JsonValue::as_i64)
        .unwrap_or(0);
    let text = body
        .get("body")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let encoded_body = compress_encode(Some(&text))?.unwrap_or_default();
    let now = now_epoch();

    state.db.with_immediate_tx("create_comment", |tx| {
        tx.execute(
            "INSERT INTO comments (workspace_id, conversation_id, id, path, start_index, end_index, body, status, created_at, updated_at, created_by)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1, ?8, ?8, 'local')",
            rusqlite::params![
                DEFAULT_WORKSPACE_ID,
                conv_bytes.as_slice(),
                cid_bytes.as_slice(),
                path,
                start_idx,
                end_idx,
                encoded_body.as_slice(),
                now,
            ],
        )?;
        Ok(())
    })?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": cid,
            "path": path,
            "start_index": start_idx,
            "end_index": end_idx,
            "body": text,
            "status": "open",
            "created_at": now,
            "updated_at": now,
            "created_by": "local",
        })),
    ))
}

async fn patch_comment(
    State(state): State<Arc<AppState>>,
    AxumPath((id, cid)): AxumPath<(String, String)>,
    Json(body): Json<JsonValue>,
) -> ServerResult<Json<JsonValue>> {
    let conv_bytes = uuid_to_bytes(&id)?;
    let cid_bytes = uuid_to_bytes(&cid)?;
    let now = now_epoch();
    let status_code = match body.get("status").and_then(JsonValue::as_str) {
        Some("resolved") => Some(2i64),
        Some("open") => Some(1i64),
        _ => None,
    };
    state.db.with_immediate_tx("patch_comment", |tx| {
        if let Some(sc) = status_code {
            tx.execute(
                "UPDATE comments SET status = ?1, updated_at = ?2
                 WHERE workspace_id = ?3 AND conversation_id = ?4 AND id = ?5",
                rusqlite::params![
                    sc,
                    now,
                    DEFAULT_WORKSPACE_ID,
                    conv_bytes.as_slice(),
                    cid_bytes.as_slice()
                ],
            )?;
        }
        if let Some(text) = body.get("body").and_then(JsonValue::as_str) {
            let enc = compress_encode(Some(text))?.unwrap_or_default();
            tx.execute(
                "UPDATE comments SET body = ?1, updated_at = ?2
                 WHERE workspace_id = ?3 AND conversation_id = ?4 AND id = ?5",
                rusqlite::params![
                    enc.as_slice(),
                    now,
                    DEFAULT_WORKSPACE_ID,
                    conv_bytes.as_slice(),
                    cid_bytes.as_slice()
                ],
            )?;
        }
        Ok(())
    })?;
    Ok(Json(json!({ "id": normalize_uuid(&cid), "updated": true })))
}

async fn delete_comment(
    State(state): State<Arc<AppState>>,
    AxumPath((id, cid)): AxumPath<(String, String)>,
) -> ServerResult<Json<JsonValue>> {
    let conv_bytes = uuid_to_bytes(&id)?;
    let cid_bytes = uuid_to_bytes(&cid)?;
    state.db.with_immediate_tx("delete_comment", |tx| {
        tx.execute(
            "DELETE FROM comments WHERE workspace_id = ?1 AND conversation_id = ?2 AND id = ?3",
            rusqlite::params![
                DEFAULT_WORKSPACE_ID,
                conv_bytes.as_slice(),
                cid_bytes.as_slice()
            ],
        )?;
        Ok(())
    })?;
    Ok(Json(json!({ "id": normalize_uuid(&cid), "deleted": true })))
}

async fn list_session_permissions(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> ServerResult<Json<JsonValue>> {
    let conv_bytes = uuid_to_bytes(&id)?;
    let grants = state.db.with_read_tx("list_permissions", |conn| {
        let mut stmt = conn.prepare(
            "SELECT user_id, level FROM session_permissions
             WHERE workspace_id = ?1 AND conversation_id = ?2 ORDER BY user_id ASC",
        )?;
        let rows = stmt
            .query_map(
                rusqlite::params![DEFAULT_WORKSPACE_ID, conv_bytes.as_slice()],
                |r| {
                    let user_id: String = r.get(0)?;
                    let level: i64 = r.get(1)?;
                    Ok(json!({ "user_id": user_id, "level": level }))
                },
            )?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    })?;
    Ok(Json(json!({ "permissions": grants })))
}

async fn put_session_permission(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<JsonValue>,
) -> ServerResult<Json<JsonValue>> {
    let conv_bytes = uuid_to_bytes(&id)?;
    let user_id = body
        .get("user_id")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ServerError::unprocessable("missing user_id"))?
        .to_string();
    let level = body
        .get("level")
        .and_then(JsonValue::as_i64)
        .unwrap_or(1)
        .clamp(1, 4);

    state.db.with_immediate_tx("upsert_permission", |tx| {
        tx.execute(
            "INSERT INTO session_permissions (workspace_id, user_id, conversation_id, level)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (workspace_id, user_id, conversation_id) DO UPDATE SET level = excluded.level",
            rusqlite::params![DEFAULT_WORKSPACE_ID, user_id, conv_bytes.as_slice(), level],
        )?;
        Ok(())
    })?;
    Ok(Json(json!({ "user_id": user_id, "level": level })))
}

async fn delete_session_permission(
    State(state): State<Arc<AppState>>,
    AxumPath((id, user_id)): AxumPath<(String, String)>,
) -> ServerResult<Json<JsonValue>> {
    let conv_bytes = uuid_to_bytes(&id)?;
    state.db.with_immediate_tx("delete_permission", |tx| {
        tx.execute(
            "DELETE FROM session_permissions
             WHERE workspace_id = ?1 AND conversation_id = ?2 AND user_id = ?3",
            rusqlite::params![DEFAULT_WORKSPACE_ID, conv_bytes.as_slice(), user_id],
        )?;
        Ok(())
    })?;
    Ok(Json(json!({ "deleted": true })))
}

async fn get_session_owner(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> ServerResult<Json<JsonValue>> {
    if state.conversations().get_conversation(&id)?.is_none() {
        return Err(ServerError::not_found(format!("session {id} not found")));
    }
    Ok(Json(json!({ "owner": "local" })))
}

async fn get_session_journal(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> ServerResult<Json<JsonValue>> {
    let conv_bytes = uuid_to_bytes(&id)?;
    let entries = state.db.with_read_tx("get_session_journal", |conn| {
        let mut stmt = conn.prepare(
            "SELECT id, position, created_at, kind, step, content
             FROM session_journal_entries
             WHERE workspace_id = ?1 AND conversation_id = ?2
             ORDER BY position ASC",
        )?;
        let rows = stmt
            .query_map(
                rusqlite::params![DEFAULT_WORKSPACE_ID, conv_bytes.as_slice()],
                |r| {
                    let eid = decode_uuid_ref(r.get_ref(0)?)?;
                    let pos: i64 = r.get(1)?;
                    let created_at: i64 = r.get(2)?;
                    let kind: i64 = r.get(3)?;
                    let step: Option<String> = r.get(4)?;
                    let content =
                        decode_sqlite_value(r.get_ref(5)?, None, None)?.unwrap_or_default();
                    Ok(json!({
                        "id": eid,
                        "position": pos,
                        "created_at": created_at,
                        "kind": kind,
                        "step": step,
                        "content": content,
                    }))
                },
            )?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    })?;
    Ok(Json(json!({ "entries": entries })))
}

async fn get_sharing_settings() -> Json<JsonValue> {
    Json(json!({
        "sharing_mode": "on",
        "public_sharing_enabled": false,
        "public_sharing_max_level": "read",
    }))
}

// ── Inbox ─────────────────────────────────────────────────────────────────────

async fn list_inbox_items(State(state): State<Arc<AppState>>) -> ServerResult<Json<JsonValue>> {
    let items = state.db.with_read_tx("list_inbox_items", |conn| {
        let mut stmt = conn.prepare(
            "SELECT id, user_id, source_session_id, agent_id, dedupe_key, status, content, created_at, resolved_at
             FROM inbox_items WHERE workspace_id = ?1 ORDER BY created_at DESC LIMIT 200",
        )?;
        let rows = stmt
            .query_map([DEFAULT_WORKSPACE_ID], |r| {
                let id = decode_uuid_ref(r.get_ref(0)?)?;
                let user_id: String = r.get(1)?;
                let source_session_id = decode_uuid_ref(r.get_ref(2)?)?;
                let agent_id = decode_uuid_ref(r.get_ref(3)?)?;
                let dedupe_key: String = r.get(4)?;
                let status: i64 = r.get(5)?;
                let content = decode_sqlite_value(r.get_ref(6)?, None, None)?.unwrap_or_default();
                let created_at: i64 = r.get(7)?;
                let resolved_at: Option<i64> = r.get(8)?;
                Ok(json!({
                    "id": id,
                    "user_id": user_id,
                    "source_session_id": source_session_id,
                    "agent_id": agent_id,
                    "dedupe_key": dedupe_key,
                    "status": status,
                    "content": content,
                    "created_at": created_at,
                    "resolved_at": resolved_at,
                }))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    })?;
    Ok(Json(json!({ "items": items })))
}

async fn mark_all_inbox_read(State(state): State<Arc<AppState>>) -> ServerResult<Json<JsonValue>> {
    let now = now_epoch();
    let updated = state.db.with_immediate_tx("mark_all_inbox_read", |tx| {
        let count = tx.execute(
            "UPDATE inbox_items SET status = 2, resolved_at = ?1 WHERE workspace_id = ?2 AND status = 1",
            rusqlite::params![now, DEFAULT_WORKSPACE_ID],
        )?;
        Ok(count)
    })?;
    Ok(Json(json!({ "updated": updated })))
}

async fn patch_inbox_item(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<JsonValue>,
) -> ServerResult<Json<JsonValue>> {
    let id_bytes = uuid_to_bytes(&id)?;
    let status = body.get("status").and_then(JsonValue::as_i64).unwrap_or(2);
    let now = now_epoch();
    state.db.with_immediate_tx("patch_inbox_item", |tx| {
        tx.execute(
            "UPDATE inbox_items SET status = ?1, resolved_at = ?2 WHERE workspace_id = ?3 AND id = ?4",
            rusqlite::params![status, now, DEFAULT_WORKSPACE_ID, id_bytes.as_slice()],
        )?;
        Ok(())
    })?;
    Ok(Json(json!({ "id": normalize_uuid(&id), "status": status })))
}

async fn delete_inbox_item(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> ServerResult<Json<JsonValue>> {
    let id_bytes = uuid_to_bytes(&id)?;
    state.db.with_immediate_tx("delete_inbox_item", |tx| {
        tx.execute(
            "DELETE FROM inbox_items WHERE workspace_id = ?1 AND id = ?2",
            rusqlite::params![DEFAULT_WORKSPACE_ID, id_bytes.as_slice()],
        )?;
        Ok(())
    })?;
    Ok(Json(json!({ "id": normalize_uuid(&id), "deleted": true })))
}

// ── Preferences, Settings, Imports, Usage ─────────────────────────────────────

async fn list_shared_preferences(
    State(state): State<Arc<AppState>>,
) -> ServerResult<Json<JsonValue>> {
    let entries = state.preferences().list("local")?;
    let items: Vec<JsonValue> = entries
        .into_iter()
        .map(|e| json!({ "key": e.key, "value": e.value }))
        .collect();
    Ok(Json(json!({
        "items": items,
        "next_cursor": JsonValue::Null,
    })))
}

async fn apply_shared_preference(
    State(state): State<Arc<AppState>>,
    Json(body): Json<JsonValue>,
) -> ServerResult<Json<JsonValue>> {
    let key = body
        .get("key")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ServerError::unprocessable("missing key"))?;
    let op = body.get("op").and_then(JsonValue::as_str).unwrap_or("set");
    if op == "delete" || body.get("value").is_some_and(JsonValue::is_null) {
        state.preferences().delete("local", key)?;
        return Ok(Json(json!({ "key": key, "deleted": true })));
    }
    let val_str = match body.get("value") {
        Some(JsonValue::String(s)) => s.clone(),
        Some(other) => serde_json::to_string(other)?,
        None => String::new(),
    };
    state.preferences().set("local", key, &val_str)?;
    Ok(Json(json!({ "key": key, "value": val_str })))
}

async fn get_configuration_snapshot(
    State(state): State<Arc<AppState>>,
) -> ServerResult<Json<JsonValue>> {
    let raw = state.preferences().get("local", "configuration.snapshot")?;
    let snapshot: JsonValue = raw
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_else(|| json!({}));
    Ok(Json(json!({ "configuration": snapshot })))
}

async fn save_configuration_snapshot(
    State(state): State<Arc<AppState>>,
    Json(body): Json<JsonValue>,
) -> ServerResult<Json<JsonValue>> {
    let cfg = body.get("configuration").cloned().unwrap_or(body);
    state.preferences().set(
        "local",
        "configuration.snapshot",
        &serde_json::to_string(&cfg)?,
    )?;
    Ok(Json(json!({ "configuration": cfg })))
}

async fn get_title_instructions(
    State(state): State<Arc<AppState>>,
) -> ServerResult<Json<JsonValue>> {
    let val = state
        .preferences()
        .get("local", "session_title_instructions")?;
    Ok(Json(json!({ "instructions": val })))
}

async fn put_title_instructions(
    State(state): State<Arc<AppState>>,
    Json(body): Json<JsonValue>,
) -> ServerResult<Json<JsonValue>> {
    let val = body
        .get("instructions")
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    state
        .preferences()
        .set("local", "session_title_instructions", val)?;
    Ok(Json(json!({ "instructions": val })))
}

async fn import_session(
    State(state): State<Arc<AppState>>,
    Json(body): Json<JsonValue>,
) -> ServerResult<(StatusCode, Json<JsonValue>)> {
    let title = body
        .get("title")
        .and_then(JsonValue::as_str)
        .map(str::to_string);
    let conv = state
        .conversations()
        .create_conversation(CreateConversationParams {
            title,
            workspace: body
                .get("workspace")
                .and_then(JsonValue::as_str)
                .map(str::to_string),
            ..Default::default()
        })?;
    if let Some(items) = body.get("items").and_then(JsonValue::as_array)
        && !items.is_empty()
    {
        let converted: Vec<NewConversationItem> = items
            .iter()
            .map(|raw| NewConversationItem {
                item_type: raw
                    .get("type")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("message")
                    .to_string(),
                status: Some("completed".to_string()),
                response_id: generate_uuid_hex(),
                data: raw.clone(),
                created_by: Some("import".to_string()),
                stable_id: None,
                replaces_pending_id: None,
            })
            .collect();
        state.conversations().append_items(&conv.id, &converted)?;
    }
    Ok((
        StatusCode::CREATED,
        Json(json!({ "session_id": conv.id, "imported": true })),
    ))
}

async fn get_usage(State(state): State<Arc<AppState>>) -> ServerResult<Json<JsonValue>> {
    let session_count: i64 = state.db.with_read_tx("usage_count", |conn| {
        conn.query_row("SELECT COUNT(*) FROM conversations", [], |r| r.get(0))
            .map_err(Into::into)
    })?;
    Ok(Json(json!({
        "object": "usage_report",
        "cost_today": 0.0,
        "cost_last_7d": 0.0,
        "cost_last_30d": 0.0,
        "total_cost_usd": 0.0,
        "daily_costs": [],
        "sessions": [],
        "sessions_count": session_count,
        "cost_hidden": state.config.hide_cost,
    })))
}

// ── Memories ──────────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct MemoryQuery {
    pub q: Option<String>,
}

async fn list_memories(State(state): State<Arc<AppState>>) -> ServerResult<Json<JsonValue>> {
    let rows = state.db.with_read_tx("list_memories", |conn| {
        let mut stmt = conn.prepare(
            "SELECT path, content, description, created_at, updated_at
             FROM memories WHERE workspace_id = ?1 AND actor_type = 1 AND actor_id = 'local'
             ORDER BY updated_at DESC",
        )?;
        let items = stmt
            .query_map([DEFAULT_WORKSPACE_ID], |r| {
                let path: String = r.get(0)?;
                let content = decode_sqlite_value(r.get_ref(1)?, None, None)?.unwrap_or_default();
                let description = decode_sqlite_value(r.get_ref(2)?, None, None)?;
                let created_at: i64 = r.get(3)?;
                let updated_at: i64 = r.get(4)?;
                Ok(json!({
                    "path": path,
                    "content": content,
                    "description": description,
                    "created_at": created_at,
                    "updated_at": updated_at,
                }))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(items)
    })?;
    Ok(Json(json!({ "memories": rows })))
}

async fn upsert_memory(
    State(state): State<Arc<AppState>>,
    Json(body): Json<JsonValue>,
) -> ServerResult<(StatusCode, Json<JsonValue>)> {
    let path = body
        .get("path")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ServerError::unprocessable("missing path"))?
        .to_string();
    let content = body
        .get("content")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let description = body
        .get("description")
        .and_then(JsonValue::as_str)
        .map(str::to_string);
    let enc_content = compress_encode(Some(&content))?.unwrap_or_default();
    let enc_desc = compress_encode(description.as_deref())?;
    let now = now_epoch();

    state.db.with_immediate_tx("upsert_memory", |tx| {
        tx.execute(
            "INSERT INTO memories (workspace_id, actor_type, actor_id, path, content, description, created_at, updated_at)
             VALUES (?1, 1, 'local', ?2, ?3, ?4, ?5, ?5)
             ON CONFLICT (workspace_id, actor_type, actor_id, path) DO UPDATE SET
               content = excluded.content,
               description = excluded.description,
               updated_at = excluded.updated_at",
            rusqlite::params![
                DEFAULT_WORKSPACE_ID,
                path,
                enc_content.as_slice(),
                enc_desc.as_deref(),
                now,
            ],
        )?;
        Ok(())
    })?;
    Ok((
        StatusCode::CREATED,
        Json(json!({ "path": path, "content": content, "description": description })),
    ))
}

async fn search_memories(
    State(state): State<Arc<AppState>>,
    Query(query): Query<MemoryQuery>,
) -> ServerResult<Json<JsonValue>> {
    let needle = query.q.unwrap_or_default().to_ascii_lowercase();
    let Json(all) = list_memories(State(state)).await?;
    let filtered: Vec<JsonValue> = all
        .get("memories")
        .and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter(|m| {
                    needle.is_empty()
                        || m.get("path")
                            .and_then(JsonValue::as_str)
                            .is_some_and(|p| p.to_ascii_lowercase().contains(&needle))
                        || m.get("content")
                            .and_then(JsonValue::as_str)
                            .is_some_and(|c| c.to_ascii_lowercase().contains(&needle))
                })
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    Ok(Json(json!({ "memories": filtered })))
}

async fn delete_memory(
    State(state): State<Arc<AppState>>,
    Json(body): Json<JsonValue>,
) -> ServerResult<Json<JsonValue>> {
    let path = body
        .get("path")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ServerError::unprocessable("missing path"))?;
    let deleted = state.db.with_immediate_tx("delete_memory", |tx| {
        let cnt = tx.execute(
            "DELETE FROM memories WHERE workspace_id = ?1 AND actor_type = 1 AND actor_id = 'local' AND path = ?2",
            rusqlite::params![DEFAULT_WORKSPACE_ID, path],
        )?;
        Ok(cnt > 0)
    })?;
    Ok(Json(json!({ "path": path, "deleted": deleted })))
}

// ── Workflows ─────────────────────────────────────────────────────────────────

async fn list_workflows(State(state): State<Arc<AppState>>) -> ServerResult<Json<JsonValue>> {
    let items = state.db.with_read_tx("list_workflows", |conn| {
        let mut stmt = conn.prepare(
            "SELECT id, user_id, name, description, plan, created_at, updated_at
             FROM workflows WHERE workspace_id = ?1 ORDER BY updated_at DESC",
        )?;
        let rows = stmt
            .query_map([DEFAULT_WORKSPACE_ID], |r| {
                let id = decode_uuid_ref(r.get_ref(0)?)?;
                let user_id: String = r.get(1)?;
                let name: String = r.get(2)?;
                let description =
                    decode_sqlite_value(r.get_ref(3)?, None, None)?.unwrap_or_default();
                let plan = decode_sqlite_value(r.get_ref(4)?, None, None)?.unwrap_or_default();
                let created_at: i64 = r.get(5)?;
                let updated_at: i64 = r.get(6)?;
                Ok(json!({
                    "id": id,
                    "user_id": user_id,
                    "name": name,
                    "description": description,
                    "plan": plan,
                    "created_at": created_at,
                    "updated_at": updated_at,
                }))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    })?;
    Ok(Json(json!({ "object": "list", "data": items })))
}

async fn create_workflow(
    State(state): State<Arc<AppState>>,
    Json(body): Json<JsonValue>,
) -> ServerResult<(StatusCode, Json<JsonValue>)> {
    let name = body
        .get("name")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ServerError::unprocessable("missing workflow name"))?
        .to_string();
    let description = body
        .get("description")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let plan = body
        .get("plan")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let id = generate_uuid_hex();
    let id_bytes = uuid_to_bytes(&id)?;
    let enc_desc = compress_encode(Some(&description))?.unwrap_or_default();
    let enc_plan = compress_encode(Some(&plan))?.unwrap_or_default();
    let now = now_epoch();

    state.db.with_immediate_tx("create_workflow", |tx| {
        tx.execute(
            "INSERT INTO workflows (workspace_id, id, user_id, name, description, plan, created_at, updated_at)
             VALUES (?1, ?2, 'local', ?3, ?4, ?5, ?6, ?6)",
            rusqlite::params![
                DEFAULT_WORKSPACE_ID,
                id_bytes.as_slice(),
                name,
                enc_desc.as_slice(),
                enc_plan.as_slice(),
                now,
            ],
        )?;
        Ok(())
    })?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": id,
            "user_id": "local",
            "name": name,
            "description": description,
            "plan": plan,
            "created_at": now,
            "updated_at": now,
        })),
    ))
}

async fn get_workflow(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> ServerResult<Json<JsonValue>> {
    let id_bytes = uuid_to_bytes(&id)?;
    let wf = state.db.with_read_tx("get_workflow", |conn| {
        conn.query_row(
            "SELECT id, user_id, name, description, plan, created_at, updated_at
             FROM workflows WHERE workspace_id = ?1 AND id = ?2",
            rusqlite::params![DEFAULT_WORKSPACE_ID, id_bytes.as_slice()],
            |r| {
                let wid = decode_uuid_ref(r.get_ref(0)?)?;
                let user_id: String = r.get(1)?;
                let name: String = r.get(2)?;
                let description =
                    decode_sqlite_value(r.get_ref(3)?, None, None)?.unwrap_or_default();
                let plan = decode_sqlite_value(r.get_ref(4)?, None, None)?.unwrap_or_default();
                let created_at: i64 = r.get(5)?;
                let updated_at: i64 = r.get(6)?;
                Ok(json!({
                    "id": wid,
                    "user_id": user_id,
                    "name": name,
                    "description": description,
                    "plan": plan,
                    "created_at": created_at,
                    "updated_at": updated_at,
                }))
            },
        )
        .map_err(|_| rh_db::DbError::NotFound(format!("workflow {id} not found")))
    })?;
    Ok(Json(wf))
}

async fn patch_workflow(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<JsonValue>,
) -> ServerResult<Json<JsonValue>> {
    let id_bytes = uuid_to_bytes(&id)?;
    let now = now_epoch();
    state.db.with_immediate_tx("patch_workflow", |tx| {
        if let Some(name) = body.get("name").and_then(JsonValue::as_str) {
            tx.execute(
                "UPDATE workflows SET name = ?1, updated_at = ?2 WHERE workspace_id = ?3 AND id = ?4",
                rusqlite::params![name, now, DEFAULT_WORKSPACE_ID, id_bytes.as_slice()],
            )?;
        }
        if let Some(plan) = body.get("plan").and_then(JsonValue::as_str) {
            let enc = compress_encode(Some(plan))?.unwrap_or_default();
            tx.execute(
                "UPDATE workflows SET plan = ?1, updated_at = ?2 WHERE workspace_id = ?3 AND id = ?4",
                rusqlite::params![enc.as_slice(), now, DEFAULT_WORKSPACE_ID, id_bytes.as_slice()],
            )?;
        }
        Ok(())
    })?;
    get_workflow(State(state), AxumPath(id)).await
}

async fn delete_workflow(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> ServerResult<Json<JsonValue>> {
    let id_bytes = uuid_to_bytes(&id)?;
    let deleted = state.db.with_immediate_tx("delete_workflow", |tx| {
        let count = tx.execute(
            "DELETE FROM workflows WHERE workspace_id = ?1 AND id = ?2",
            rusqlite::params![DEFAULT_WORKSPACE_ID, id_bytes.as_slice()],
        )?;
        Ok(count > 0)
    })?;
    if !deleted {
        return Err(ServerError::not_found(format!("workflow {id} not found")));
    }
    Ok(Json(json!({ "id": normalize_uuid(&id), "deleted": true })))
}

// ── Scheduled Tasks (SCHED-01..02) ────────────────────────────────────────────

/// Validate an RRULE string, enforcing the upstream 10-minute minimum interval floor
/// (except explicit `COUNT=1` one-time reminders).
pub fn validate_rrule_min_interval(rrule: &str) -> Result<(), String> {
    let trimmed = rrule.trim();
    if trimmed.is_empty() {
        return Err("rrule cannot be empty".to_string());
    }
    let mut freq: Option<&str> = None;
    let mut interval: u64 = 1;
    let mut count: Option<u64> = None;
    for part in trimmed.split(';') {
        let Some((k, v)) = part.split_once('=') else {
            return Err(format!("malformed RRULE segment {part:?}"));
        };
        match k.trim().to_ascii_uppercase().as_str() {
            "FREQ" => freq = Some(v.trim()),
            "INTERVAL" => {
                interval = v
                    .trim()
                    .parse::<u64>()
                    .map_err(|_| format!("invalid INTERVAL {v:?}"))?;
                if interval == 0 {
                    return Err("INTERVAL must be >= 1".to_string());
                }
            }
            "COUNT" => {
                count = Some(
                    v.trim()
                        .parse::<u64>()
                        .map_err(|_| format!("invalid COUNT {v:?}"))?,
                );
            }
            _ => {}
        }
    }
    let Some(f) = freq else {
        return Err("RRULE missing FREQ".to_string());
    };
    if count == Some(1) {
        return Ok(());
    }
    let approx_minutes = match f.to_ascii_uppercase().as_str() {
        "SECONDLY" => 0,
        "MINUTELY" => interval,
        "HOURLY" => interval * 60,
        "DAILY" => interval * 1440,
        "WEEKLY" => interval * 10080,
        "MONTHLY" => interval * 43200,
        "YEARLY" => interval * 525600,
        other => return Err(format!("unsupported FREQ {other:?}")),
    };
    if approx_minutes < 10 {
        return Err("RRULE interval must be at least 10 minutes".to_string());
    }
    Ok(())
}

async fn list_scheduled_tasks(State(state): State<Arc<AppState>>) -> ServerResult<Json<JsonValue>> {
    let ids = state.db.with_read_tx("list_scheduled_task_ids", |conn| {
        let mut stmt = conn.prepare(
            "SELECT id FROM scheduled_tasks WHERE workspace_id = ?1 ORDER BY created_at DESC",
        )?;
        let rows = stmt
            .query_map([DEFAULT_WORKSPACE_ID], |r| decode_uuid_ref(r.get_ref(0)?))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    })?;
    let mut tasks = Vec::with_capacity(ids.len());
    for id in ids {
        if let Some(t) = state.scheduler().get_task(&id)? {
            tasks.push(serde_json::to_value(t)?);
        }
    }
    Ok(Json(json!({ "object": "list", "data": tasks })))
}

async fn create_scheduled_task(
    State(state): State<Arc<AppState>>,
    Json(body): Json<JsonValue>,
) -> ServerResult<(StatusCode, Json<JsonValue>)> {
    let name = body
        .get("name")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ServerError::unprocessable("missing task name"))?
        .to_string();
    let prompt = body
        .get("prompt")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let rrule = body
        .get("rrule")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ServerError::unprocessable("missing rrule"))?
        .to_string();
    validate_rrule_min_interval(&rrule).map_err(ServerError::bad_request)?;
    let agent_id = body
        .get("agent_id")
        .and_then(JsonValue::as_str)
        .map(str::to_string)
        .unwrap_or_else(generate_uuid_hex);

    let task = state.scheduler().create_task(CreateScheduledTaskParams {
        task_id: None,
        name,
        prompt,
        rrule,
        user_id: Some("local".to_string()),
        agent_id,
        model_override: body
            .get("model_override")
            .and_then(JsonValue::as_str)
            .map(str::to_string),
        reasoning_effort: body
            .get("reasoning_effort")
            .and_then(JsonValue::as_str)
            .map(str::to_string),
        permission_mode: body
            .get("permission_mode")
            .and_then(JsonValue::as_str)
            .map(str::to_string),
        workspace: body
            .get("workspace")
            .and_then(JsonValue::as_str)
            .map(str::to_string),
        base_branch: body
            .get("base_branch")
            .and_then(JsonValue::as_str)
            .map(str::to_string),
        execution_target: body
            .get("execution_target")
            .and_then(JsonValue::as_str)
            .map(str::to_string),
        host_id: body
            .get("host_id")
            .and_then(JsonValue::as_str)
            .map(str::to_string),
        timezone: body
            .get("timezone")
            .and_then(JsonValue::as_str)
            .map(str::to_string),
        session_mode: body
            .get("session_mode")
            .and_then(JsonValue::as_str)
            .map(str::to_string),
        session_id: body
            .get("session_id")
            .and_then(JsonValue::as_str)
            .map(str::to_string),
        source_session_id: None,
        workflow_id: None,
        kind: None,
        smart_routing: None,
        next_run_at: Some(now_epoch() + 600),
        project_id: None,
    })?;
    Ok((StatusCode::CREATED, Json(serde_json::to_value(task)?)))
}

async fn get_scheduled_task(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> ServerResult<Json<JsonValue>> {
    let task = state
        .scheduler()
        .get_task(&id)?
        .ok_or_else(|| ServerError::not_found(format!("scheduled task {id} not found")))?;
    Ok(Json(serde_json::to_value(task)?))
}

async fn patch_scheduled_task(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<JsonValue>,
) -> ServerResult<Json<JsonValue>> {
    let id_bytes = uuid_to_bytes(&id)?;
    let now = now_epoch();
    if let Some(rrule) = body.get("rrule").and_then(JsonValue::as_str) {
        validate_rrule_min_interval(rrule).map_err(ServerError::bad_request)?;
        state.db.with_immediate_tx("patch_task_rrule", |tx| {
            tx.execute(
                "UPDATE scheduled_tasks SET rrule = ?1, updated_at = ?2 WHERE workspace_id = ?3 AND id = ?4",
                rusqlite::params![rrule, now, DEFAULT_WORKSPACE_ID, id_bytes.as_slice()],
            )?;
            Ok(())
        })?;
    }
    if let Some(name) = body.get("name").and_then(JsonValue::as_str) {
        state.db.with_immediate_tx("patch_task_name", |tx| {
            tx.execute(
                "UPDATE scheduled_tasks SET name = ?1, updated_at = ?2 WHERE workspace_id = ?3 AND id = ?4",
                rusqlite::params![name, now, DEFAULT_WORKSPACE_ID, id_bytes.as_slice()],
            )?;
            Ok(())
        })?;
    }
    get_scheduled_task(State(state), AxumPath(id)).await
}

async fn delete_scheduled_task(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> ServerResult<Json<JsonValue>> {
    let id_bytes = uuid_to_bytes(&id)?;
    let deleted = state.db.with_immediate_tx("delete_scheduled_task", |tx| {
        let count = tx.execute(
            "DELETE FROM scheduled_tasks WHERE workspace_id = ?1 AND id = ?2",
            rusqlite::params![DEFAULT_WORKSPACE_ID, id_bytes.as_slice()],
        )?;
        Ok(count > 0)
    })?;
    if !deleted {
        return Err(ServerError::not_found(format!(
            "scheduled task {id} not found"
        )));
    }
    Ok(Json(json!({ "id": normalize_uuid(&id), "deleted": true })))
}

async fn fire_scheduled_task(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> ServerResult<(StatusCode, Json<JsonValue>)> {
    let task = state
        .scheduler()
        .get_task(&id)?
        .ok_or_else(|| ServerError::not_found(format!("scheduled task {id} not found")))?;
    let conv = state
        .conversations()
        .create_conversation(CreateConversationParams {
            title: Some(format!("Scheduled: {}", task.name)),
            workspace: task.workspace.clone(),
            ..Default::default()
        })?;
    let run = state.scheduler().create_run(CreateScheduledTaskRunParams {
        run_id: None,
        scheduled_task_id: task.id.clone(),
        conversation_id: Some(conv.id.clone()),
        status: Some("running".to_string()),
        scheduled_at: now_epoch(),
        trigger_key: Some(format!("manual-{}", now_epoch())),
        host_id: task.host_id.clone(),
        lease_expires_at: Some(now_epoch() + 600),
    })?;
    state.conversations().append_items(
        &conv.id,
        &[NewConversationItem {
            item_type: "message".to_string(),
            status: Some("completed".to_string()),
            response_id: generate_uuid_hex(),
            data: json!({
                "type": "message",
                "role": "user",
                "content": [{ "type": "input_text", "text": task.prompt }],
            }),
            created_by: Some("scheduler".to_string()),
            stable_id: None,
            replaces_pending_id: None,
        }],
    )?;
    let finished = state
        .scheduler()
        .update_run_status(&run.id, "succeeded", None, None)?
        .unwrap_or(run);
    Ok((StatusCode::CREATED, Json(serde_json::to_value(finished)?)))
}

async fn list_scheduled_task_runs(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> ServerResult<Json<JsonValue>> {
    let task_bytes = uuid_to_bytes(&id)?;
    let runs = state.db.with_read_tx("list_task_runs", |conn| {
        let mut stmt = conn.prepare(
            "SELECT id, conversation_id, status, scheduled_at, finished_at, error_code
             FROM scheduled_task_runs
             WHERE workspace_id = ?1 AND scheduled_task_id = ?2
             ORDER BY scheduled_at DESC",
        )?;
        let rows = stmt
            .query_map(
                rusqlite::params![DEFAULT_WORKSPACE_ID, task_bytes.as_slice()],
                |r| {
                    let rid = decode_uuid_ref(r.get_ref(0)?)?;
                    let cid = decode_opt_uuid_ref(r.get_ref(1)?)?;
                    let status_code: i64 = r.get(2)?;
                    let scheduled_at: i64 = r.get(3)?;
                    let finished_at: Option<i64> = r.get(4)?;
                    let error_code: Option<String> = r.get(5)?;
                    Ok(json!({
                        "id": rid,
                        "conversation_id": cid,
                        "status": status_code,
                        "scheduled_at": scheduled_at,
                        "finished_at": finished_at,
                        "error_code": error_code,
                    }))
                },
            )?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    })?;
    Ok(Json(json!({ "runs": runs })))
}

async fn list_scheduled_task_failures() -> Json<JsonValue> {
    Json(json!({ "data": [], "next_cursor": JsonValue::Null }))
}

// ── Policies CRUD & Registry (POL-04) ─────────────────────────────────────────

async fn list_default_policies(
    State(state): State<Arc<AppState>>,
) -> ServerResult<Json<JsonValue>> {
    let list = state.policies().list_defaults()?;
    Ok(Json(json!({ "policies": list })))
}

async fn create_default_policy(
    State(state): State<Arc<AppState>>,
    Json(body): Json<JsonValue>,
) -> ServerResult<(StatusCode, Json<JsonValue>)> {
    let name = body
        .get("name")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ServerError::unprocessable("missing policy name"))?
        .to_string();
    let policy_type = match body
        .get("type")
        .or_else(|| body.get("policy_type"))
        .and_then(JsonValue::as_str)
        .unwrap_or("python")
    {
        "cel" => "python",
        other => other,
    }
    .to_string();
    let handler = body
        .get("handler")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let policy = state.policies().create_default(CreatePolicyParams {
        policy_id: None,
        name,
        policy_type,
        handler,
        factory_params: body.get("factory_params").cloned(),
        enabled: body
            .get("enabled")
            .and_then(JsonValue::as_bool)
            .unwrap_or(true),
        created_by: Some("local".to_string()),
    })?;
    Ok((StatusCode::CREATED, Json(serde_json::to_value(policy)?)))
}

async fn get_policy(
    State(state): State<Arc<AppState>>,
    AxumPath(pid): AxumPath<String>,
) -> ServerResult<Json<JsonValue>> {
    let policy = state
        .policies()
        .get(&pid, None)?
        .ok_or_else(|| ServerError::not_found(format!("policy {pid} not found")))?;
    Ok(Json(serde_json::to_value(policy)?))
}

async fn delete_policy(
    State(state): State<Arc<AppState>>,
    AxumPath(pid): AxumPath<String>,
) -> ServerResult<Json<JsonValue>> {
    let deleted = state.policies().delete(&pid, None)?;
    if !deleted {
        return Err(ServerError::not_found(format!("policy {pid} not found")));
    }
    Ok(Json(json!({ "id": normalize_uuid(&pid), "deleted": true })))
}

async fn list_session_policies(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> ServerResult<Json<JsonValue>> {
    let list = state.policies().list_for_session(&id)?;
    Ok(Json(json!({ "policies": list })))
}

async fn create_session_policy(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<JsonValue>,
) -> ServerResult<(StatusCode, Json<JsonValue>)> {
    let name = body
        .get("name")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ServerError::unprocessable("missing policy name"))?
        .to_string();
    let policy_type = match body
        .get("type")
        .or_else(|| body.get("policy_type"))
        .and_then(JsonValue::as_str)
        .unwrap_or("python")
    {
        "cel" => "python",
        other => other,
    }
    .to_string();
    let handler = body
        .get("handler")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let policy = state.policies().create(
        &id,
        CreatePolicyParams {
            policy_id: None,
            name,
            policy_type,
            handler,
            factory_params: body.get("factory_params").cloned(),
            enabled: body
                .get("enabled")
                .and_then(JsonValue::as_bool)
                .unwrap_or(true),
            created_by: Some("local".to_string()),
        },
    )?;
    Ok((StatusCode::CREATED, Json(serde_json::to_value(policy)?)))
}

async fn delete_session_policy(
    State(state): State<Arc<AppState>>,
    AxumPath((id, pid)): AxumPath<(String, String)>,
) -> ServerResult<Json<JsonValue>> {
    let deleted = state.policies().delete(&pid, Some(&id))?;
    if !deleted {
        return Err(ServerError::not_found(format!("policy {pid} not found")));
    }
    Ok(Json(json!({ "id": normalize_uuid(&pid), "deleted": true })))
}

async fn list_policy_registry() -> Json<JsonValue> {
    Json(json!({
        "builtins": [
            { "name": "blast_radius", "path": "omnigent.policies.builtins.orchestration.blast_radius" },
            { "name": "cost_budget", "path": "omnigent.policies.builtins.cost.cost_budget" },
            { "name": "report_only", "path": "omnigent.policies.builtins.report_only.report_only" },
            { "name": "working_dir", "path": "omnigent.policies.builtins.working_dir.working_dir" },
            { "name": "deny_pii", "path": "omnigent.policies.builtins.safety.deny_pii_in_llm_request" },
            { "name": "block_skills", "path": "omnigent.policies.builtins.safety.block_skills" },
        ]
    }))
}

// ── MCP Registry / Gateway / Session MCP ──────────────────────────────────────

async fn list_mcp_registry(State(state): State<Arc<AppState>>) -> Json<JsonValue> {
    let entries: Vec<McpRegistryEntry> =
        state.mcp_registry.read().await.values().cloned().collect();
    Json(json!({ "servers": entries }))
}

async fn register_mcp_entry(
    State(state): State<Arc<AppState>>,
    Json(body): Json<JsonValue>,
) -> ServerResult<(StatusCode, Json<JsonValue>)> {
    let name = body
        .get("name")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ServerError::unprocessable("missing server name"))?
        .to_string();
    let id = generate_uuid_hex();
    let entry = McpRegistryEntry {
        id: id.clone(),
        name,
        transport: body
            .get("transport")
            .and_then(JsonValue::as_str)
            .unwrap_or("http")
            .to_string(),
        url: body
            .get("url")
            .and_then(JsonValue::as_str)
            .map(str::to_string),
        command: body
            .get("command")
            .and_then(JsonValue::as_str)
            .map(str::to_string),
        args: body
            .get("args")
            .and_then(JsonValue::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(JsonValue::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default(),
        enabled: body
            .get("enabled")
            .and_then(JsonValue::as_bool)
            .unwrap_or(true),
        created_at: now_epoch(),
    };
    state.mcp_registry.write().await.insert(id, entry.clone());
    Ok((StatusCode::CREATED, Json(serde_json::to_value(entry)?)))
}

async fn mcp_gateway_status(State(state): State<Arc<AppState>>) -> Json<JsonValue> {
    let tools = state.mcp.all_tools().await;
    Json(json!({ "status": "ok", "tools": tools }))
}

async fn mcp_gateway_call(
    State(state): State<Arc<AppState>>,
    Json(body): Json<JsonValue>,
) -> ServerResult<Json<JsonValue>> {
    let server_name = body
        .get("server")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ServerError::unprocessable("missing server"))?;
    let tool_name = body
        .get("tool")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ServerError::unprocessable("missing tool"))?;
    let arguments = body.get("arguments").cloned().unwrap_or_else(|| json!({}));
    let res = state
        .mcp
        .call_tool(server_name, tool_name, arguments, None)
        .await
        .map_err(|e| ServerError::bad_request(e.to_string()))?;
    Ok(Json(serde_json::to_value(res)?))
}

async fn list_session_mcp_servers(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> Json<JsonValue> {
    let norm = normalize_uuid(&id);
    let list = state
        .session_mcp_servers
        .read()
        .await
        .get(&norm)
        .cloned()
        .unwrap_or_default();
    Json(json!({ "servers": list }))
}

async fn add_session_mcp_server(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<JsonValue>,
) -> (StatusCode, Json<JsonValue>) {
    let norm = normalize_uuid(&id);
    state
        .session_mcp_servers
        .write()
        .await
        .entry(norm)
        .or_default()
        .push(body.clone());
    (StatusCode::CREATED, Json(body))
}

async fn reconnect_session_mcp_server(
    AxumPath((id, name)): AxumPath<(String, String)>,
) -> Json<JsonValue> {
    Json(json!({
        "session_id": normalize_uuid(&id),
        "server": name,
        "reconnected": true,
    }))
}

// ── Gadgets, Sandbox Profiles, Proactive Agent, Extensions ────────────────────

async fn list_gadgets(State(state): State<Arc<AppState>>) -> Json<JsonValue> {
    let items: Vec<GadgetRecord> = state.gadgets.read().await.values().cloned().collect();
    Json(json!({ "gadgets": items }))
}

async fn create_gadget(
    State(state): State<Arc<AppState>>,
    Json(body): Json<JsonValue>,
) -> ServerResult<(StatusCode, Json<JsonValue>)> {
    let name = body
        .get("name")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ServerError::unprocessable("missing gadget name"))?
        .to_string();
    let id = generate_uuid_hex();
    let now = now_epoch();
    let rec = GadgetRecord {
        id: id.clone(),
        name,
        description: body
            .get("description")
            .and_then(JsonValue::as_str)
            .map(str::to_string),
        code: body
            .get("code")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string(),
        revision: 1,
        published: false,
        owner_id: "local".to_string(),
        share_mode: "private".to_string(),
        created_at: now,
        updated_at: now,
        comments: Vec::new(),
    };
    state.gadgets.write().await.insert(id, rec.clone());
    Ok((StatusCode::CREATED, Json(serde_json::to_value(rec)?)))
}

async fn get_gadget(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> ServerResult<Json<JsonValue>> {
    let g = state
        .gadgets
        .read()
        .await
        .get(&id)
        .cloned()
        .ok_or_else(|| ServerError::not_found(format!("gadget {id} not found")))?;
    Ok(Json(serde_json::to_value(g)?))
}

async fn patch_gadget(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<JsonValue>,
) -> ServerResult<Json<JsonValue>> {
    let mut guard = state.gadgets.write().await;
    let g = guard
        .get_mut(&id)
        .ok_or_else(|| ServerError::not_found(format!("gadget {id} not found")))?;
    if let Some(code) = body.get("code").and_then(JsonValue::as_str) {
        g.code = code.to_string();
        g.revision += 1;
    }
    if let Some(name) = body.get("name").and_then(JsonValue::as_str) {
        g.name = name.to_string();
    }
    g.updated_at = now_epoch();
    Ok(Json(serde_json::to_value(g.clone())?))
}

async fn delete_gadget(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> ServerResult<Json<JsonValue>> {
    if state.gadgets.write().await.remove(&id).is_none() {
        return Err(ServerError::not_found(format!("gadget {id} not found")));
    }
    Ok(Json(json!({ "id": id, "deleted": true })))
}

async fn publish_gadget(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> ServerResult<Json<JsonValue>> {
    let mut guard = state.gadgets.write().await;
    let g = guard
        .get_mut(&id)
        .ok_or_else(|| ServerError::not_found(format!("gadget {id} not found")))?;
    g.published = true;
    g.updated_at = now_epoch();
    Ok(Json(serde_json::to_value(g.clone())?))
}

async fn list_gadget_comments(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> ServerResult<Json<JsonValue>> {
    let guard = state.gadgets.read().await;
    let g = guard
        .get(&id)
        .ok_or_else(|| ServerError::not_found(format!("gadget {id} not found")))?;
    Ok(Json(json!({ "comments": g.comments })))
}

async fn add_gadget_comment(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<JsonValue>,
) -> ServerResult<(StatusCode, Json<JsonValue>)> {
    let mut guard = state.gadgets.write().await;
    let g = guard
        .get_mut(&id)
        .ok_or_else(|| ServerError::not_found(format!("gadget {id} not found")))?;
    let comment = json!({
        "id": generate_uuid_hex(),
        "body": body.get("body").and_then(JsonValue::as_str).unwrap_or(""),
        "created_at": now_epoch(),
    });
    g.comments.push(comment.clone());
    Ok((StatusCode::CREATED, Json(comment)))
}

async fn list_sandbox_profiles(State(state): State<Arc<AppState>>) -> Json<JsonValue> {
    let profiles = state.sandbox_profiles.read().await.clone();
    Json(json!({ "profiles": profiles }))
}

async fn get_proactive_settings(State(state): State<Arc<AppState>>) -> Json<JsonValue> {
    Json(state.proactive_settings.read().await.clone())
}

async fn put_proactive_settings(
    State(state): State<Arc<AppState>>,
    Json(body): Json<JsonValue>,
) -> Json<JsonValue> {
    *state.proactive_settings.write().await = body.clone();
    Json(body)
}

async fn list_proactive_runs() -> Json<JsonValue> {
    Json(json!({ "runs": [] }))
}

async fn list_extensions() -> Json<JsonValue> {
    Json(json!({ "extensions": [] }))
}

// ── Browser Bridge, UI Actions, Dictation ─────────────────────────────────────

async fn create_browser_action(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<JsonValue>,
) -> (StatusCode, Json<JsonValue>) {
    let aid = format!("ba_{}", generate_uuid_hex());
    let rec = BrowserActionRecord {
        action_id: aid.clone(),
        session_id: normalize_uuid(&id),
        action: body
            .get("action")
            .and_then(JsonValue::as_str)
            .unwrap_or("navigate")
            .to_string(),
        payload: body,
        status: "pending".to_string(),
        claimed_by: None,
        result: None,
        created_at: now_epoch(),
    };
    state.browser_actions.write().await.insert(aid.clone(), rec);
    (
        StatusCode::CREATED,
        Json(json!({ "action_id": aid, "status": "pending" })),
    )
}

async fn claim_browser_action(
    State(state): State<Arc<AppState>>,
    AxumPath((_id, aid)): AxumPath<(String, String)>,
) -> ServerResult<Json<JsonValue>> {
    let mut guard = state.browser_actions.write().await;
    let rec = guard
        .get_mut(&aid)
        .ok_or_else(|| ServerError::not_found(format!("browser action {aid} not found")))?;
    rec.status = "claimed".to_string();
    rec.claimed_by = Some("local".to_string());
    Ok(Json(serde_json::to_value(rec.clone())?))
}

async fn submit_browser_action_result(
    State(state): State<Arc<AppState>>,
    AxumPath((_id, aid)): AxumPath<(String, String)>,
    Json(body): Json<JsonValue>,
) -> ServerResult<Json<JsonValue>> {
    let mut guard = state.browser_actions.write().await;
    let rec = guard
        .get_mut(&aid)
        .ok_or_else(|| ServerError::not_found(format!("browser action {aid} not found")))?;
    rec.status = "completed".to_string();
    rec.result = Some(body.clone());
    Ok(Json(serde_json::to_value(rec.clone())?))
}

async fn ui_open_file(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<JsonValue>,
) -> Json<JsonValue> {
    let norm = normalize_uuid(&id);
    let path = body
        .get("path")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    state
        .publish_sse(
            &norm,
            crate::state::SseFrame {
                event_name: Some("ui.open_file".to_string()),
                payload: json!({ "type": "ui.open_file", "path": path }),
                terminal: false,
            },
        )
        .await;
    Json(json!({ "ok": true, "path": path }))
}

async fn ws_dictation_stream(ws: WebSocketUpgrade) -> Response {
    ws.on_upgrade(|mut socket: WebSocket| async move {
        let _ = socket
            .send(WsMessage::Text(
                json!({"type": "dictation.ready"}).to_string().into(),
            ))
            .await;
    })
}

// ── Auth & OAuth Device Flow ──────────────────────────────────────────────────

async fn oauth_device_code(
    State(state): State<Arc<AppState>>,
    Json(body): Json<JsonValue>,
) -> ServerResult<(StatusCode, Json<JsonValue>)> {
    let client_id = body
        .get("client_id")
        .and_then(JsonValue::as_str)
        .map(str::to_string);
    let generated = state.auth_service.generate_device_code();
    let now = now_epoch();
    state.device_grants.create_grant(
        &generated.grant_id,
        &generated.device_code_hash,
        &generated.user_code,
        client_id,
        now,
        now + 600,
    )?;
    Ok((
        StatusCode::OK,
        Json(json!({
            "grant_id": generated.grant_id,
            "device_code": generated.device_code,
            "user_code": generated.user_code,
            "interval": 5,
            "expires_in": 600,
        })),
    ))
}

async fn oauth_device_approve(
    State(state): State<Arc<AppState>>,
    Json(body): Json<JsonValue>,
) -> ServerResult<Json<JsonValue>> {
    let grant_id = body
        .get("grant_id")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ServerError::unprocessable("missing grant_id"))?;
    let user_id = body
        .get("user_id")
        .and_then(JsonValue::as_str)
        .unwrap_or("alice@example.com");
    let approved = state
        .device_grants
        .approve(grant_id, user_id, None, now_epoch());
    if approved.is_none() {
        return Err(ServerError::not_found(format!(
            "grant {grant_id} not found"
        )));
    }
    Ok(Json(json!({ "approved": true, "grant_id": grant_id })))
}

async fn oauth_device_token(
    State(state): State<Arc<AppState>>,
    Json(body): Json<JsonValue>,
) -> ServerResult<Json<JsonValue>> {
    let device_code = body
        .get("device_code")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ServerError::bad_request("missing device_code"))?;
    let hash = state.auth_service.hash_secret(device_code);
    match state.device_grants.poll_for_token(&hash, now_epoch(), 0) {
        DevicePollOutcome::Approved(grant) => {
            let user = grant.user_id.as_deref().unwrap_or("alice@example.com");
            let token =
                state
                    .auth_service
                    .sign_jwt_at(user, now_epoch(), 3600, Default::default())?;
            Ok(Json(json!({
                "access_token": token,
                "token_type": "Bearer",
                "expires_in": 3600,
                "user_id": user,
            })))
        }
        DevicePollOutcome::Pending(_) => Err(ServerError::bad_request("authorization_pending")),
        DevicePollOutcome::SlowDown(_) => Err(ServerError::bad_request("slow_down")),
        DevicePollOutcome::Expired(_) => Err(ServerError::bad_request("expired_token")),
        DevicePollOutcome::Denied(_) => Err(ServerError::forbidden("access_denied")),
        DevicePollOutcome::NotFound
        | DevicePollOutcome::Revoked(_)
        | DevicePollOutcome::Redeemed(_) => Err(ServerError::bad_request("invalid_grant")),
    }
}

async fn auth_me(State(state): State<Arc<AppState>>) -> Json<JsonValue> {
    Json(json!({
        "user_id": if state.config.auth_mode == "none" { json!("local") } else { JsonValue::Null },
        "auth_mode": state.config.auth_mode,
        "is_admin": state.config.auth_mode == "none",
    }))
}

async fn auth_login() -> Json<JsonValue> {
    Json(json!({ "authenticated": true, "user_id": "local" }))
}
