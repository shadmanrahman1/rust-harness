//! Session file resources, workspace FS/search/git, terminals, WebSockets, hosts, and harnesses.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;

use axum::Json;
use axum::Router;
use axum::body::Body;
use axum::extract::ws::{Message as WsMessage, WebSocket, WebSocketUpgrade};
use axum::extract::{Multipart, Path as AxumPath, Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::Response;
use axum::routing::{delete, get, post};
use futures::{SinkExt, StreamExt};
use rh_core::{ResolvePathOptions, canonicalize_harness, resolve_paths};
use rh_db::{
    CreateFileParams, SortOrder, StoredFile, generate_uuid_hex, normalize_uuid, now_epoch,
    rusqlite, uuid_to_bytes,
};
use rh_harnesses::registry::DefaultAuthCheckHook;
use rh_pty::{PtySessionConfig, TerminalKey, TerminalOutputChunk};
use rh_runner::{
    ContentSearchOptions, FuzzySearchOptions, ListDirectoryOptions, ReadFileOptions,
    RunnerTunnelFrame, WorkspaceFs, content_search_with_options, fuzzy_file_search_with_options,
    git_diff, git_status, git_worktree_list,
};
use serde::Deserialize;
use serde_json::{Value as JsonValue, json};
use tokio::process::Command;

use crate::error::{ServerError, ServerResult};
use crate::routes_core::{ListQuery, parse_sort_order};
use crate::state::{AppState, RegisteredRunner};

/// Register resource, terminal, WebSocket, host, and harness routes.
pub fn resource_routes() -> Router<Arc<AppState>> {
    Router::new()
        // Session file resources
        .route(
            "/v1/sessions/{id}/resources/files",
            post(upload_session_file).get(list_session_files),
        )
        .route(
            "/v1/sessions/{id}/resources/files:copy",
            post(copy_session_files),
        )
        .route(
            "/v1/sessions/{id}/resources/files/{file_id}",
            get(get_session_file).delete(delete_session_file),
        )
        .route(
            "/v1/sessions/{id}/resources/files/{file_id}/content",
            get(get_session_file_content),
        )
        // Session workspace environments & operations
        .route(
            "/v1/sessions/{id}/resources/environments",
            get(get_environments)
                .put(put_environments)
                .patch(put_environments)
                .delete(delete_environments),
        )
        .route(
            "/v1/sessions/{id}/filesystem",
            get(session_fs_list)
                .put(session_fs_write)
                .delete(session_fs_delete),
        )
        .route(
            "/v1/sessions/{id}/filesystem/file",
            get(session_fs_read).put(session_fs_write),
        )
        .route("/v1/sessions/{id}/search", get(session_fuzzy_search))
        .route(
            "/v1/sessions/{id}/content-search",
            get(session_content_search),
        )
        .route("/v1/sessions/{id}/changes", get(session_git_changes))
        .route("/v1/sessions/{id}/diff", get(session_git_diff))
        .route("/v1/sessions/{id}/shell", post(session_shell))
        .route(
            "/v1/sessions/{id}/workspace/direct-access",
            post(workspace_direct_access),
        )
        .route(
            "/v1/sessions/{id}/workspace/{service}/{method}",
            post(workspace_connect_rpc),
        )
        // Session terminals & WS attach
        .route(
            "/v1/sessions/{id}/resources/terminals",
            get(list_terminals).post(create_terminal),
        )
        .route(
            "/v1/sessions/{id}/resources/terminals/{tid}",
            delete(delete_terminal),
        )
        .route(
            "/v1/sessions/{id}/resources/terminals/{tid}/shell",
            get(get_terminal_shell),
        )
        .route(
            "/v1/sessions/{id}/resources/terminals/{tid}/transfer",
            post(transfer_terminal),
        )
        .route(
            "/v1/sessions/{id}/resources/terminals/{tid}/attach",
            get(ws_attach_terminal),
        )
        // Global updates, tunnels, runners
        .route("/v1/sessions/updates", get(ws_session_updates))
        .route("/v1/hosts/{host_id}/tunnel", get(ws_host_tunnel))
        .route("/v1/runners/{runner_id}/tunnel", get(ws_runner_tunnel))
        .route("/v1/runners", get(list_runners))
        .route("/v1/runners/{id}/status", get(get_runner_status))
        .route("/v1/runners/{id}/token", post(mint_runner_token))
        // Hosts, harnesses, skills
        .route("/v1/hosts", get(list_hosts))
        .route("/v1/hosts/{id}", get(get_host))
        .route("/v1/hosts/{id}/runners", post(launch_host_runner))
        .route("/v1/hosts/{id}/filesystem", get(host_filesystem))
        .route("/v1/hosts/{id}/directories", post(host_create_directory))
        .route(
            "/v1/hosts/{id}/repositories/clone",
            post(host_clone_repository),
        )
        .route(
            "/v1/hosts/{id}/harnesses/refresh",
            post(host_refresh_harnesses),
        )
        .route(
            "/v1/hosts/{id}/harnesses/{h}/login",
            post(host_harness_login)
                .get(host_harness_login_status)
                .delete(host_harness_login_cancel),
        )
        .route(
            "/v1/hosts/{id}/harnesses/{h}/logout",
            post(host_harness_logout),
        )
        .route(
            "/v1/hosts/{id}/harnesses/{h}/install",
            post(host_harness_install),
        )
        .route(
            "/v1/hosts/{id}/harnesses/{h}/credential",
            post(host_harness_credential),
        )
        .route(
            "/v1/hosts/{id}/credentials/detected",
            get(host_detected_credentials),
        )
        .route("/v1/hosts/{id}/worktrees", get(host_worktrees))
        .route("/v1/hosts/{id}/startup", get(host_startup))
        .route("/v1/hosts/{id}/plugins", get(host_plugins))
        .route("/v1/hosts/{id}/skills/{name}", get(host_skill_detail))
        .route("/v1/harnesses", get(list_harnesses))
        .route("/v1/skills", get(list_skills))
}

fn file_to_json(file: &StoredFile) -> JsonValue {
    json!({
        "id": file.id,
        "object": "session.resource",
        "type": "file",
        "session_id": file.session_id,
        "name": file.filename,
        "metadata": {
            "filename": file.filename,
            "bytes": file.bytes,
            "content_type": file.content_type,
            "created_at": file.created_at,
        }
    })
}

async fn upload_session_file(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    mut multipart: Multipart,
) -> ServerResult<(StatusCode, Json<JsonValue>)> {
    let norm_id = normalize_uuid(&id);
    if state.conversations().get_conversation(&norm_id)?.is_none() {
        return Err(ServerError::not_found(format!("session {id} not found")));
    }
    let mut filename = None;
    let mut content_type = None;
    let mut data: Option<Vec<u8>> = None;

    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| ServerError::bad_request(format!("multipart error: {e}")))?
    {
        if field.name() == Some("file") {
            filename = field.file_name().map(str::to_string);
            content_type = field.content_type().map(str::to_string);
            data = Some(
                field
                    .bytes()
                    .await
                    .map_err(|e| ServerError::bad_request(format!("failed reading file: {e}")))?
                    .to_vec(),
            );
        }
    }

    let bytes = data.ok_or_else(|| ServerError::bad_request("missing 'file' multipart part"))?;
    let fname = filename.unwrap_or_else(|| "upload.bin".to_string());
    let file_id = generate_uuid_hex();
    let blob_key = file_id.clone();
    let blob_path = state.artifact_dir.join(&blob_key);
    if let Some(parent) = blob_path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    tokio::fs::write(&blob_path, &bytes).await?;

    let stored = state.files().create(CreateFileParams {
        file_id: Some(file_id),
        filename: fname,
        bytes: bytes.len() as i64,
        content_type: content_type.or_else(|| Some("application/octet-stream".to_string())),
        session_id: Some(norm_id),
        blob_key: Some(blob_key),
        source_metadata: None,
    })?;

    Ok((StatusCode::CREATED, Json(file_to_json(&stored))))
}

async fn list_session_files(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    Query(query): Query<ListQuery>,
) -> ServerResult<Json<JsonValue>> {
    let norm_id = normalize_uuid(&id);
    if state.conversations().get_conversation(&norm_id)?.is_none() {
        return Err(ServerError::not_found(format!("session {id} not found")));
    }
    let limit = query.limit.unwrap_or(20).clamp(1, 1000);
    let order = parse_sort_order(query.order.as_deref())?;
    let page = state.files().list(
        &norm_id,
        limit,
        query.after.as_deref(),
        query.before.as_deref(),
        order,
        false,
    )?;
    let data: Vec<JsonValue> = page.data.iter().map(file_to_json).collect();
    Ok(Json(json!({
        "object": "list",
        "data": data,
        "first_id": page.first_id,
        "last_id": page.last_id,
        "has_more": page.has_more,
    })))
}

async fn get_session_file(
    State(state): State<Arc<AppState>>,
    AxumPath((id, file_id)): AxumPath<(String, String)>,
) -> ServerResult<Json<JsonValue>> {
    let norm_id = normalize_uuid(&id);
    let stored = state
        .files()
        .get(&file_id, Some(&norm_id))?
        .ok_or_else(|| ServerError::not_found(format!("file {file_id} not found")))?;
    Ok(Json(file_to_json(&stored)))
}

async fn delete_session_file(
    State(state): State<Arc<AppState>>,
    AxumPath((id, file_id)): AxumPath<(String, String)>,
) -> ServerResult<Json<JsonValue>> {
    let norm_id = normalize_uuid(&id);
    let existing = state.files().get(&file_id, Some(&norm_id))?;
    let deleted = state.files().delete(&file_id, Some(&norm_id))?;
    if !deleted {
        return Err(ServerError::not_found(format!("file {file_id} not found")));
    }
    if let Some(file) = existing
        && let Some(ref key) = file.blob_key
        && state.files().is_blob_key_orphaned(key).unwrap_or(false)
    {
        let _ = tokio::fs::remove_file(state.artifact_dir.join(key)).await;
    }
    Ok(Json(json!({
        "id": normalize_uuid(&file_id),
        "object": "session.resource.deleted",
        "deleted": true,
    })))
}

async fn get_session_file_content(
    State(state): State<Arc<AppState>>,
    AxumPath((id, file_id)): AxumPath<(String, String)>,
) -> ServerResult<Response> {
    let norm_id = normalize_uuid(&id);
    let stored = state
        .files()
        .get(&file_id, Some(&norm_id))?
        .ok_or_else(|| ServerError::not_found(format!("file {file_id} not found")))?;
    let blob_key = stored
        .blob_key
        .ok_or_else(|| ServerError::not_found("file has no stored blob"))?;
    let bytes = tokio::fs::read(state.artifact_dir.join(blob_key))
        .await
        .map_err(|_| ServerError::not_found("file blob missing on disk"))?;
    let ct = stored
        .content_type
        .unwrap_or_else(|| "application/octet-stream".to_string());
    let mut resp = Response::new(Body::from(bytes));
    *resp.status_mut() = StatusCode::OK;
    if let Ok(hv) = HeaderValue::from_str(&ct) {
        resp.headers_mut().insert(header::CONTENT_TYPE, hv);
    }
    Ok(resp)
}

async fn copy_session_files(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<JsonValue>,
) -> ServerResult<Json<JsonValue>> {
    let norm_target = normalize_uuid(&id);
    if state
        .conversations()
        .get_conversation(&norm_target)?
        .is_none()
    {
        return Err(ServerError::not_found(format!("session {id} not found")));
    }
    let source_id = body
        .get("source_session_id")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ServerError::unprocessable("missing source_session_id"))?;
    let norm_src = normalize_uuid(source_id);
    let list = state
        .files()
        .list(&norm_src, 1000, None, None, SortOrder::Asc, false)?;
    let mut copied = Vec::new();
    for file in list.data {
        let new_id = generate_uuid_hex();
        let new_key = new_id.clone();
        if let Some(ref old_key) = file.blob_key {
            let src_path = state.artifact_dir.join(old_key);
            let dst_path = state.artifact_dir.join(&new_key);
            if let Some(parent) = dst_path.parent() {
                tokio::fs::create_dir_all(parent).await?;
            }
            if src_path.exists() {
                tokio::fs::copy(&src_path, &dst_path).await?;
            }
        }
        let created = state.files().create(CreateFileParams {
            file_id: Some(new_id),
            filename: file.filename,
            bytes: file.bytes,
            content_type: file.content_type,
            session_id: Some(norm_target.clone()),
            blob_key: Some(new_key),
            source_metadata: file.source_metadata,
        })?;
        copied.push(file_to_json(&created));
    }
    Ok(Json(json!({ "copied": copied })))
}

async fn get_environments(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> ServerResult<Json<JsonValue>> {
    let norm = normalize_uuid(&id);
    let env = state
        .session_environments
        .read()
        .await
        .get(&norm)
        .cloned()
        .unwrap_or_else(|| json!({ "environments": [] }));
    Ok(Json(env))
}

async fn put_environments(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<JsonValue>,
) -> ServerResult<Json<JsonValue>> {
    let norm = normalize_uuid(&id);
    state
        .session_environments
        .write()
        .await
        .insert(norm, body.clone());
    Ok(Json(body))
}

async fn delete_environments(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> ServerResult<Json<JsonValue>> {
    let norm = normalize_uuid(&id);
    state.session_environments.write().await.remove(&norm);
    Ok(Json(json!({ "deleted": true })))
}

fn resolve_session_workspace(state: &AppState, id: &str) -> ServerResult<WorkspaceFs> {
    let conv = state
        .conversations()
        .get_conversation(id)?
        .ok_or_else(|| ServerError::not_found(format!("session {id} not found")))?;
    let root = conv
        .workspace
        .map(PathBuf::from)
        .unwrap_or_else(|| state.artifact_dir.join("workspaces").join(&conv.id));
    if !root.exists() {
        std::fs::create_dir_all(&root)?;
    }
    Ok(WorkspaceFs::new(root)?)
}

#[derive(Debug, Deserialize)]
pub struct FsPathQuery {
    pub path: Option<String>,
    pub offset: Option<usize>,
    pub limit: Option<usize>,
}

async fn session_fs_list(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    Query(query): Query<FsPathQuery>,
) -> ServerResult<Json<JsonValue>> {
    let fs = resolve_session_workspace(&state, &id)?;
    let rel = query.path.as_deref().unwrap_or("");
    let listing = fs.list_directory(rel, ListDirectoryOptions::default())?;
    Ok(Json(serde_json::to_value(listing)?))
}

async fn session_fs_read(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    Query(query): Query<FsPathQuery>,
) -> ServerResult<Json<JsonValue>> {
    let fs = resolve_session_workspace(&state, &id)?;
    let rel = query
        .path
        .as_deref()
        .ok_or_else(|| ServerError::bad_request("missing path query parameter"))?;
    let res = fs.read_file(
        rel,
        ReadFileOptions {
            offset: query.offset,
            limit: query.limit,
            ..Default::default()
        },
    )?;
    Ok(Json(serde_json::to_value(res)?))
}

async fn session_fs_write(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<JsonValue>,
) -> ServerResult<Json<JsonValue>> {
    let fs = resolve_session_workspace(&state, &id)?;
    let path = body
        .get("path")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ServerError::unprocessable("missing path"))?;
    let content = body
        .get("content")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ServerError::unprocessable("missing content"))?;
    let res = fs.write_file(path, content.as_bytes())?;
    Ok(Json(serde_json::to_value(res)?))
}

async fn session_fs_delete(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    Query(query): Query<FsPathQuery>,
) -> ServerResult<Json<JsonValue>> {
    let fs = resolve_session_workspace(&state, &id)?;
    let rel = query
        .path
        .as_deref()
        .ok_or_else(|| ServerError::bad_request("missing path query parameter"))?;
    let res = fs.delete_path(rel, true)?;
    Ok(Json(serde_json::to_value(res)?))
}

#[derive(Debug, Deserialize)]
pub struct WorkspaceSearchQuery {
    pub q: String,
    pub limit: Option<usize>,
    pub regex: Option<bool>,
}

async fn session_fuzzy_search(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    Query(query): Query<WorkspaceSearchQuery>,
) -> ServerResult<Json<JsonValue>> {
    let fs = resolve_session_workspace(&state, &id)?;
    let res = fuzzy_file_search_with_options(
        fs.root(),
        &query.q,
        &FuzzySearchOptions {
            limit: query.limit.unwrap_or(50),
            ..Default::default()
        },
    )?;
    Ok(Json(serde_json::to_value(res)?))
}

async fn session_content_search(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    Query(query): Query<WorkspaceSearchQuery>,
) -> ServerResult<Json<JsonValue>> {
    let fs = resolve_session_workspace(&state, &id)?;
    let res = content_search_with_options(
        fs.root(),
        &query.q,
        &ContentSearchOptions {
            limit: query.limit.unwrap_or(50),
            regex: query.regex.unwrap_or(false),
            ..Default::default()
        },
    )?;
    Ok(Json(serde_json::to_value(res)?))
}

async fn session_git_changes(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> ServerResult<Json<JsonValue>> {
    let fs = resolve_session_workspace(&state, &id)?;
    match git_status(fs.root()).await {
        Ok(report) => Ok(Json(serde_json::to_value(report)?)),
        Err(_) => Ok(Json(json!({
            "is_git_repo": false,
            "entries": [],
        }))),
    }
}

async fn session_git_diff(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> ServerResult<Json<JsonValue>> {
    let fs = resolve_session_workspace(&state, &id)?;
    let diff = git_diff(fs.root(), None, false, &[])
        .await
        .unwrap_or_default();
    Ok(Json(json!({ "diff": diff })))
}

async fn session_shell(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<JsonValue>,
) -> ServerResult<Json<JsonValue>> {
    let fs = resolve_session_workspace(&state, &id)?;
    let command = body
        .get("command")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ServerError::unprocessable("missing command"))?;
    let argv = rh_core::default_shell_argv(command);
    let out = Command::new(&argv[0])
        .args(&argv[1..])
        .current_dir(fs.root())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await?;
    Ok(Json(json!({
        "exit_code": out.status.code().unwrap_or(-1),
        "stdout": String::from_utf8_lossy(&out.stdout),
        "stderr": String::from_utf8_lossy(&out.stderr),
    })))
}

async fn workspace_direct_access(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> ServerResult<Json<JsonValue>> {
    let fs = resolve_session_workspace(&state, &id)?;
    Ok(Json(json!({
        "session_id": normalize_uuid(&id),
        "workspace": fs.root().to_string_lossy(),
        "direct_access": true,
    })))
}

async fn workspace_connect_rpc(
    State(state): State<Arc<AppState>>,
    AxumPath((id, service, method)): AxumPath<(String, String, String)>,
    Json(body): Json<JsonValue>,
) -> ServerResult<Json<JsonValue>> {
    let fs = resolve_session_workspace(&state, &id)?;
    match method.as_str() {
        "ListDirectory" | "ReadDirectory" => {
            let path = body.get("path").and_then(JsonValue::as_str).unwrap_or("");
            let res = fs.list_directory(path, ListDirectoryOptions::default())?;
            Ok(Json(serde_json::to_value(res)?))
        }
        "ReadFile" => {
            let path = body
                .get("path")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| ServerError::bad_request("missing path"))?;
            let res = fs.read_file(path, ReadFileOptions::default())?;
            Ok(Json(serde_json::to_value(res)?))
        }
        "WriteFile" => {
            let path = body
                .get("path")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| ServerError::bad_request("missing path"))?;
            let content = body
                .get("content")
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            let res = fs.write_file(path, content.as_bytes())?;
            Ok(Json(serde_json::to_value(res)?))
        }
        "Stat" => {
            let path = body.get("path").and_then(JsonValue::as_str).unwrap_or("");
            let res = fs.stat_path(path)?;
            Ok(Json(serde_json::to_value(res)?))
        }
        "SearchFiles" => {
            let q = body.get("query").and_then(JsonValue::as_str).unwrap_or("");
            let res = fuzzy_file_search_with_options(fs.root(), q, &FuzzySearchOptions::default())?;
            Ok(Json(serde_json::to_value(res)?))
        }
        _ => Ok(Json(json!({
            "service": service,
            "method": method,
            "ok": true,
        }))),
    }
}

async fn list_terminals(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> ServerResult<Json<JsonValue>> {
    let norm = normalize_uuid(&id);
    if state.conversations().get_conversation(&norm)?.is_none() {
        return Err(ServerError::not_found(format!("session {id} not found")));
    }
    let entries = state.terminals.list_for_conversation(&norm);
    let terminals: Vec<JsonValue> = entries
        .into_iter()
        .map(|e| {
            json!({
                "id": e.key.terminal_name,
                "terminal_name": e.key.terminal_name,
                "session_key": e.key.session_key,
                "instance_id": e.instance_id.to_string(),
                "program": e.program,
                "alive": e.alive,
                "pid": e.pid,
                "cols": e.size.cols,
                "rows": e.size.rows,
            })
        })
        .collect();
    Ok(Json(json!({ "terminals": terminals })))
}

async fn create_terminal(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<JsonValue>,
) -> ServerResult<(StatusCode, Json<JsonValue>)> {
    let norm = normalize_uuid(&id);
    let conv = state
        .conversations()
        .get_conversation(&norm)?
        .ok_or_else(|| ServerError::not_found(format!("session {id} not found")))?;
    let tid = body
        .get("terminal_name")
        .or_else(|| body.get("id"))
        .and_then(JsonValue::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| format!("term_{}", &generate_uuid_hex()[..8]));
    let session_key = body
        .get("session_key")
        .and_then(JsonValue::as_str)
        .unwrap_or("default")
        .to_string();
    let cols = body.get("cols").and_then(JsonValue::as_u64).unwrap_or(80) as u16;
    let rows = body.get("rows").and_then(JsonValue::as_u64).unwrap_or(24) as u16;

    let mut cfg = PtySessionConfig {
        cols,
        rows,
        cwd: conv.workspace.map(PathBuf::from),
        ..PtySessionConfig::default()
    };
    if let Some(program) = body.get("program").and_then(JsonValue::as_str) {
        cfg.program = program.to_string();
    }
    if let Some(args) = body.get("args").and_then(JsonValue::as_array) {
        cfg.args = args
            .iter()
            .filter_map(JsonValue::as_str)
            .map(str::to_string)
            .collect();
    }

    let key = TerminalKey::new(norm.clone(), tid.clone(), session_key.clone());
    let session = state.terminals.launch(key, cfg)?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": tid,
            "terminal_name": tid,
            "session_key": session_key,
            "session_id": norm,
            "alive": session.is_alive(),
            "pid": session.pid(),
        })),
    ))
}

async fn delete_terminal(
    State(state): State<Arc<AppState>>,
    AxumPath((id, tid)): AxumPath<(String, String)>,
) -> ServerResult<Json<JsonValue>> {
    let norm = normalize_uuid(&id);
    let key = TerminalKey::new(norm, tid.clone(), "default");
    let closed = state.terminals.close(&key)?;
    if !closed {
        return Err(ServerError::not_found(format!("terminal {tid} not found")));
    }
    Ok(Json(json!({ "id": tid, "deleted": true })))
}

async fn get_terminal_shell(
    State(state): State<Arc<AppState>>,
    AxumPath((id, tid)): AxumPath<(String, String)>,
) -> ServerResult<Json<JsonValue>> {
    let norm = normalize_uuid(&id);
    let key = TerminalKey::new(norm, tid.clone(), "default");
    let term = state
        .terminals
        .get(&key)
        .ok_or_else(|| ServerError::not_found(format!("terminal {tid} not found")))?;
    Ok(Json(json!({
        "id": tid,
        "alive": term.is_alive(),
        "pid": term.pid(),
    })))
}

async fn transfer_terminal(
    State(state): State<Arc<AppState>>,
    AxumPath((id, tid)): AxumPath<(String, String)>,
    Json(body): Json<JsonValue>,
) -> ServerResult<Json<JsonValue>> {
    let norm = normalize_uuid(&id);
    let target_session_id = body
        .get("target_session_id")
        .and_then(JsonValue::as_str)
        .map(normalize_uuid)
        .unwrap_or_else(|| norm.clone());
    let session_key = body
        .get("session_key")
        .and_then(JsonValue::as_str)
        .unwrap_or("default");
    let transferred = state
        .terminals
        .transfer(&norm, &target_session_id, &tid, session_key)?;
    Ok(Json(json!({
        "id": tid,
        "transferred": transferred,
    })))
}

async fn ws_attach_terminal(
    State(state): State<Arc<AppState>>,
    AxumPath((id, tid)): AxumPath<(String, String)>,
    ws: WebSocketUpgrade,
) -> ServerResult<Response> {
    let norm = normalize_uuid(&id);
    let key = TerminalKey::new(norm, tid.clone(), "default");
    if state.terminals.get(&key).is_none() {
        return Err(ServerError::not_found(format!("terminal {tid} not found")));
    }
    Ok(ws.on_upgrade(move |socket| handle_terminal_ws(state, key, socket)))
}

async fn handle_terminal_ws(state: Arc<AppState>, key: TerminalKey, socket: WebSocket) {
    let Ok((scrollback, _end_offset, mut rx)) = state.terminals.attach(&key) else {
        return;
    };
    let (mut sender, mut receiver) = socket.split();

    if !scrollback.is_empty() {
        let _ = sender.send(WsMessage::Binary(scrollback.into())).await;
    }

    let send_task = tokio::spawn(async move {
        loop {
            match rx.recv().await {
                Ok(TerminalOutputChunk { data, .. }) => {
                    if !data.is_empty()
                        && sender.send(WsMessage::Binary(data.into())).await.is_err()
                    {
                        break;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    });

    while let Some(Ok(msg)) = receiver.next().await {
        match msg {
            WsMessage::Text(text) => {
                if let Ok(val) = serde_json::from_str::<JsonValue>(&text)
                    && val.get("type").and_then(JsonValue::as_str) == Some("resize")
                    && let (Some(cols), Some(rows)) = (
                        val.get("cols").and_then(JsonValue::as_u64),
                        val.get("rows").and_then(JsonValue::as_u64),
                    )
                {
                    let _ = state.terminals.resize(&key, cols as u16, rows as u16);
                    continue;
                }
                let _ = state.terminals.write_input(&key, text.as_bytes());
            }
            WsMessage::Binary(bytes) => {
                let _ = state.terminals.write_input(&key, &bytes);
            }
            WsMessage::Close(_) => break,
            _ => {}
        }
    }

    send_task.abort();
}

async fn ws_session_updates(State(state): State<Arc<AppState>>, ws: WebSocketUpgrade) -> Response {
    ws.on_upgrade(move |socket| handle_updates_ws(state, socket))
}

async fn handle_updates_ws(state: Arc<AppState>, mut socket: WebSocket) {
    let mut rx = state.updates_tx.subscribe();
    while let Ok(ev) = rx.recv().await {
        let txt = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".to_string());
        if socket.send(WsMessage::Text(txt.into())).await.is_err() {
            break;
        }
    }
}

async fn ws_host_tunnel(
    State(state): State<Arc<AppState>>,
    AxumPath(host_id): AxumPath<String>,
    ws: WebSocketUpgrade,
) -> Response {
    ws.on_upgrade(move |mut socket| async move {
        let hello = RunnerTunnelFrame::Hello {
            runner_version: rh_core::UPSTREAM_COMPAT_VERSION.to_string(),
            frame_protocol_version: rh_runner::RUNNER_TUNNEL_PROTOCOL_VERSION,
            harnesses: Vec::new(),
            envs: Vec::new(),
            telemetry_opt_out: false,
            direct_attach_port: None,
            direct_attach_token: None,
            capabilities: vec!["long_session_messages".to_string()],
            connection_id: Some(host_id),
        };
        if let Ok(encoded) = hello.encode() {
            let _ = socket.send(WsMessage::Text(encoded.into())).await;
        }
        while let Some(Ok(msg)) = socket.next().await {
            if let WsMessage::Text(txt) = msg
                && let Ok(frame) = RunnerTunnelFrame::decode(&txt)
                && let RunnerTunnelFrame::Ping { ts } = frame
            {
                let ack = RunnerTunnelFrame::Pong {
                    ts,
                    keep_warm: None,
                };
                if let Ok(encoded) = ack.encode() {
                    let _ = socket.send(WsMessage::Text(encoded.into())).await;
                }
            }
            let _ = &state;
        }
    })
}

async fn ws_runner_tunnel(
    State(state): State<Arc<AppState>>,
    AxumPath(runner_id): AxumPath<String>,
    ws: WebSocketUpgrade,
) -> Response {
    ws.on_upgrade(move |mut socket| async move {
        {
            let mut runners = state.runners.write().await;
            runners
                .entry(runner_id.clone())
                .and_modify(|r| {
                    r.connected = true;
                    r.status = "online".to_string();
                    r.last_seen_at = now_epoch();
                })
                .or_insert(RegisteredRunner {
                    id: runner_id.clone(),
                    host_id: None,
                    session_id: None,
                    status: "online".to_string(),
                    connected: true,
                    registered_at: now_epoch(),
                    last_seen_at: now_epoch(),
                    token: generate_uuid_hex(),
                    capabilities: Vec::new(),
                });
        }
        while let Some(Ok(msg)) = socket.next().await {
            if matches!(msg, WsMessage::Close(_)) {
                break;
            }
            if let WsMessage::Text(txt) = msg
                && let Ok(frame) = RunnerTunnelFrame::decode(&txt)
                && let RunnerTunnelFrame::Ping { ts } = frame
            {
                let ack = RunnerTunnelFrame::Pong {
                    ts,
                    keep_warm: None,
                };
                if let Ok(encoded) = ack.encode() {
                    let _ = socket.send(WsMessage::Text(encoded.into())).await;
                }
            }
        }
        if let Some(r) = state.runners.write().await.get_mut(&runner_id) {
            r.connected = false;
            r.status = "offline".to_string();
        }
    })
}

async fn list_runners(State(state): State<Arc<AppState>>) -> Json<JsonValue> {
    let runners: Vec<RegisteredRunner> = state.runners.read().await.values().cloned().collect();
    Json(json!({ "runners": runners }))
}

async fn get_runner_status(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> ServerResult<Json<JsonValue>> {
    let runner = state
        .runners
        .read()
        .await
        .get(&id)
        .cloned()
        .ok_or_else(|| ServerError::not_found(format!("runner {id} not found")))?;
    Ok(Json(serde_json::to_value(runner)?))
}

async fn mint_runner_token(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> Json<JsonValue> {
    let token = format!("rtok_{}", generate_uuid_hex());
    let mut runners = state.runners.write().await;
    let entry = runners
        .entry(id.clone())
        .or_insert_with(|| RegisteredRunner {
            id: id.clone(),
            host_id: None,
            session_id: None,
            status: "registered".to_string(),
            connected: false,
            registered_at: now_epoch(),
            last_seen_at: now_epoch(),
            token: token.clone(),
            capabilities: Vec::new(),
        });
    entry.token = token.clone();
    Json(json!({ "runner_id": id, "token": token }))
}

fn row_to_host_json(
    r: &rh_db::rusqlite::Row<'_>,
    harnesses: &serde_json::Value,
) -> rh_db::rusqlite::Result<JsonValue> {
    let id_hex = rh_db::decode_uuid_ref(r.get_ref(0)?)?;
    let name: String = r.get(1)?;
    let user_id: String = r.get(2)?;
    let status_code: i64 = r.get(3)?;
    let created_at: i64 = r.get(4)?;
    let updated_at: i64 = r.get(5)?;
    let configured_raw: Option<Vec<u8>> = r.get(6)?;
    let configured = configured_raw
        .as_deref()
        .and_then(|bytes| serde_json::from_slice::<JsonValue>(bytes).ok());
    let caps = configured
        .as_ref()
        .and_then(|v| v.get("capabilities").cloned())
        .unwrap_or_else(|| json!(["long_session_messages", "refresh_harnesses"]));
    let version = configured
        .as_ref()
        .and_then(|v| v.get("version").and_then(JsonValue::as_str))
        .unwrap_or(rh_core::UPSTREAM_COMPAT_VERSION);
    Ok(json!({
        "id": id_hex,
        "host_id": id_hex,
        "name": name,
        "user_id": user_id,
        "status": if status_code == 1 { "online" } else { "offline" },
        "created_at": created_at,
        "updated_at": updated_at,
        "last_seen": updated_at,
        "version": version,
        "capabilities": caps,
        "harnesses": harnesses,
    }))
}

async fn list_hosts(State(state): State<Arc<AppState>>) -> ServerResult<Json<JsonValue>> {
    let harnesses_json = state.cached_or_trigger_harnesses().await;
    let rows = state.db.with_read_tx("list_hosts", |conn| {
        let mut stmt = conn.prepare(
            "SELECT host_id, name, user_id, status, created_at, updated_at, configured_harnesses
             FROM hosts WHERE deleted_at IS NULL ORDER BY created_at DESC",
        )?;
        let items = stmt
            .query_map([], |r| row_to_host_json(r, &harnesses_json))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(items)
    })?;
    Ok(Json(json!({ "hosts": rows })))
}

async fn get_host(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> ServerResult<Json<JsonValue>> {
    let id_bytes = uuid_to_bytes(&id)?;
    let harnesses_json = state.cached_or_trigger_harnesses().await;
    let host = state.db.with_read_tx("get_host", |conn| {
        conn.query_row(
            "SELECT host_id, name, user_id, status, created_at, updated_at, configured_harnesses
             FROM hosts WHERE host_id = ?1 AND deleted_at IS NULL",
            rusqlite::params![id_bytes.as_slice()],
            |r| row_to_host_json(r, &harnesses_json),
        )
        .map_err(|_| rh_db::DbError::NotFound(format!("host {id} not found")))
    })?;
    Ok(Json(host))
}

async fn launch_host_runner(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<JsonValue>,
) -> ServerResult<(StatusCode, Json<JsonValue>)> {
    let runner_id = format!("runner_{}", generate_uuid_hex());
    let session_id = body
        .get("session_id")
        .and_then(JsonValue::as_str)
        .map(normalize_uuid);
    let token = format!("rtok_{}", generate_uuid_hex());
    let runner = RegisteredRunner {
        id: runner_id.clone(),
        host_id: Some(normalize_uuid(&id)),
        session_id: session_id.clone(),
        status: "online".to_string(),
        connected: true,
        registered_at: now_epoch(),
        last_seen_at: now_epoch(),
        token,
        capabilities: vec!["long_session_messages".to_string()],
    };
    state
        .runners
        .write()
        .await
        .insert(runner_id.clone(), runner.clone());

    if let Some(ref sid) = session_id
        && let Ok(sid_bytes) = uuid_to_bytes(sid)
    {
        let _ = state.db.with_immediate_tx("bind_launched_runner", |tx| {
            tx.execute(
                "UPDATE omnigent_conversation_metadata SET runner_id = ?1 WHERE id = ?2",
                rusqlite::params![runner_id, sid_bytes.as_slice()],
            )?;
            Ok(())
        });
    }

    Ok((StatusCode::CREATED, Json(serde_json::to_value(runner)?)))
}

async fn host_filesystem(
    AxumPath(_id): AxumPath<String>,
    Query(query): Query<FsPathQuery>,
) -> ServerResult<Json<JsonValue>> {
    let base = query.path.map(PathBuf::from).unwrap_or_else(|| {
        resolve_paths(&ResolvePathOptions::default())
            .map(|p| p.data_dir)
            .unwrap_or_else(|_| PathBuf::from("."))
    });
    let target = if base.exists() {
        base
    } else {
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"))
    };
    let fs = WorkspaceFs::new(&target)?;
    let listing = fs.list_directory("", ListDirectoryOptions::default())?;
    Ok(Json(json!({
        "path": target.to_string_lossy(),
        "entries": listing.entries,
    })))
}

async fn host_create_directory(
    AxumPath(_id): AxumPath<String>,
    Json(body): Json<JsonValue>,
) -> ServerResult<(StatusCode, Json<JsonValue>)> {
    let path = body
        .get("path")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ServerError::unprocessable("missing path"))?;
    let p = Path::new(path);
    tokio::fs::create_dir_all(p).await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({ "path": path, "created": true })),
    ))
}

async fn host_clone_repository(
    AxumPath(_id): AxumPath<String>,
    Json(body): Json<JsonValue>,
) -> ServerResult<Json<JsonValue>> {
    let url = body
        .get("url")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ServerError::unprocessable("missing url"))?;
    let dest = body
        .get("destination")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ServerError::unprocessable("missing destination"))?;
    let branch = body.get("branch").and_then(JsonValue::as_str);
    rh_runner::git_clone(url, dest, branch, None, None)
        .await
        .map_err(|e| ServerError::bad_request(e.to_string()))?;
    Ok(Json(json!({ "cloned": true, "destination": dest })))
}

async fn host_refresh_harnesses(
    State(state): State<Arc<AppState>>,
    AxumPath(_id): AxumPath<String>,
) -> Json<JsonValue> {
    let readiness = state.refresh_harnesses().await;
    Json(json!({ "harnesses": readiness }))
}

async fn host_harness_login(AxumPath((_id, h)): AxumPath<(String, String)>) -> Json<JsonValue> {
    Json(json!({
        "harness": canonicalize_harness(Some(&h)).unwrap_or(h),
        "status": "pending",
        "login_url": JsonValue::Null,
    }))
}

async fn host_harness_login_status(
    AxumPath((_id, h)): AxumPath<(String, String)>,
) -> Json<JsonValue> {
    Json(json!({
        "harness": canonicalize_harness(Some(&h)).unwrap_or(h),
        "status": "idle",
    }))
}

async fn host_harness_login_cancel(
    AxumPath((_id, h)): AxumPath<(String, String)>,
) -> Json<JsonValue> {
    Json(json!({
        "harness": canonicalize_harness(Some(&h)).unwrap_or(h),
        "cancelled": true,
    }))
}

async fn host_harness_logout(AxumPath((_id, h)): AxumPath<(String, String)>) -> Json<JsonValue> {
    Json(json!({
        "harness": canonicalize_harness(Some(&h)).unwrap_or(h),
        "logged_out": true,
    }))
}

async fn host_harness_install(AxumPath((_id, h)): AxumPath<(String, String)>) -> Json<JsonValue> {
    Json(json!({
        "harness": canonicalize_harness(Some(&h)).unwrap_or(h),
        "installed": false,
        "status": "unsupported_in_isolated_server",
    }))
}

async fn host_harness_credential(
    AxumPath((_id, h)): AxumPath<(String, String)>,
) -> Json<JsonValue> {
    Json(json!({
        "harness": canonicalize_harness(Some(&h)).unwrap_or(h),
        "stored": true,
    }))
}

async fn host_detected_credentials(
    State(state): State<Arc<AppState>>,
    AxumPath(_id): AxumPath<String>,
) -> Json<JsonValue> {
    let daemon = state.host_daemon.read().await;
    let hook = DefaultAuthCheckHook::new();
    let list: Vec<JsonValue> = daemon
        .harness_readiness(&hook)
        .into_iter()
        .map(|r| {
            json!({
                "harness": r.harness,
                "authenticated": r.auth_status.is_authenticated(),
                "status": r.auth_status,
            })
        })
        .collect();
    Json(json!({ "credentials": list }))
}

async fn host_worktrees(
    AxumPath(_id): AxumPath<String>,
    Query(query): Query<FsPathQuery>,
) -> Json<JsonValue> {
    if let Some(ref repo) = query.path
        && let Ok(list) = git_worktree_list(repo).await
    {
        return Json(json!({ "worktrees": list }));
    }
    Json(json!({ "worktrees": [] }))
}

async fn host_startup(
    State(state): State<Arc<AppState>>,
    AxumPath(_id): AxumPath<String>,
) -> Json<JsonValue> {
    let daemon = state.host_daemon.read().await;
    Json(json!({
        "status": daemon.status(None),
    }))
}

async fn host_plugins(AxumPath(_id): AxumPath<String>) -> Json<JsonValue> {
    Json(json!({ "plugins": [] }))
}

async fn host_skill_detail(
    State(state): State<Arc<AppState>>,
    AxumPath((_id, name)): AxumPath<(String, String)>,
) -> ServerResult<Json<JsonValue>> {
    let cfg_dir = resolve_paths(&ResolvePathOptions::default())
        .map(|p| p.config_home)
        .unwrap_or_else(|_| PathBuf::from("."));
    let daemon = state.host_daemon.read().await;
    let skills = daemon.discover_skills(&cfg_dir, &[]);
    if let Some(found) = skills.into_iter().find(|s| s.name == name) {
        let content = tokio::fs::read_to_string(&found.path)
            .await
            .unwrap_or_default();
        return Ok(Json(json!({
            "name": found.name,
            "description": found.description,
            "content": content,
        })));
    }
    Err(ServerError::not_found(format!("skill {name} not found")))
}

async fn list_harnesses(State(state): State<Arc<AppState>>) -> Json<JsonValue> {
    let entries: Vec<JsonValue> = state
        .harness_registry
        .list_all()
        .into_iter()
        .map(|e| {
            json!({
                "id": e.id,
                "display_name": e.display_name,
                "category": e.category,
                "binary": e.binary,
                "aliases": e.aliases,
                "capabilities": e.capabilities,
            })
        })
        .collect();
    Json(json!({ "harnesses": entries }))
}

async fn list_skills(State(state): State<Arc<AppState>>) -> Json<JsonValue> {
    let cfg_dir = resolve_paths(&ResolvePathOptions::default())
        .map(|p| p.config_home)
        .unwrap_or_else(|_| PathBuf::from("."));
    let daemon = state.host_daemon.read().await;
    let skills = daemon.discover_skills(&cfg_dir, &[]);
    Json(json!({ "skills": skills }))
}
