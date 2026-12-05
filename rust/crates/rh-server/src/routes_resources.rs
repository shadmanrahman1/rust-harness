//! Session file resources, workspace FS/search/git, terminals, WebSockets, hosts, and harnesses.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;

use axum::Json;
use axum::Router;
use axum::body::Body;
use axum::extract::ws::{Message as WsMessage, WebSocket, WebSocketUpgrade};
use axum::extract::{Multipart, Path as AxumPath, Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use futures::{SinkExt, StreamExt};
use rh_core::platform::home_dir;
use rh_core::{ResolvePathOptions, canonicalize_harness, resolve_paths};
use rh_db::{
    CreateFileParams, SortOrder, StoredFile, generate_uuid_hex, normalize_uuid, now_epoch,
    rusqlite, uuid_to_bytes,
};
use rh_harnesses::registry::DefaultAuthCheckHook;
use rh_pty::{PtySessionConfig, TerminalKey, TerminalOutputChunk};
use rh_runner::{
    ContentSearchOptions, EntryType, FuzzySearchOptions, ListDirectoryOptions, ReadFileOptions,
    RunnerTunnelFrame, WorkspaceFs, WorkspaceFsError, content_search_with_options,
    fuzzy_file_search_with_options, git_diff, git_status, git_worktree_list,
};
use serde::Deserialize;
use serde_json::{Value as JsonValue, json};
use tokio::{io::AsyncReadExt, process::Command};

use crate::error::{ServerError, ServerResult};
use crate::routes_core::{ListQuery, parse_sort_order};
use crate::state::{AppState, RegisteredRunner, SseFrame};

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
            "/v1/sessions/{id}/resources/environments/{environment}",
            get(get_workspace_environment),
        )
        .route(
            "/v1/sessions/{id}/resources/environments/{environment}/filesystem",
            get(get_environment_root),
        )
        .route(
            "/v1/sessions/{id}/resources/environments/{environment}/filesystem/{*path}",
            get(get_environment_path),
        )
        .route(
            "/v1/sessions/{id}/resources/environments/{environment}/search",
            get(search_environment_root),
        )
        .route(
            "/v1/sessions/{id}/resources/environments/{environment}/search/{*path}",
            get(search_environment_path),
        )
        .route(
            "/v1/sessions/{id}/resources/environments/{environment}/changes",
            get(list_environment_changes),
        )
        .route(
            "/v1/sessions/{id}/resources/github",
            get(get_session_github_info),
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
            get(get_terminal).delete(delete_terminal),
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
        .route("/v1/hosts/{id}/filesystem/", get(host_filesystem_root))
        .route(
            "/v1/hosts/{id}/filesystem/{*path}",
            get(host_filesystem_path),
        )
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
            "/v1/hosts/{id}/harnesses/{h}/model-options",
            get(host_harness_model_options),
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
    let root = match session_workspace_path(state, &conv)? {
        Some(root) => root,
        None => {
            let root = state.artifact_dir.join("workspaces").join(&conv.id);
            std::fs::create_dir_all(&root)?;
            root
        }
    };
    Ok(WorkspaceFs::new(root)?)
}

/// Find a saved workspace or inherit the parent's workspace for a legacy child.
pub(crate) fn session_workspace_path(
    state: &AppState,
    conv: &rh_db::Conversation,
) -> ServerResult<Option<PathBuf>> {
    let path = |conv: &rh_db::Conversation| {
        conv.workspace
            .as_deref()
            .filter(|value| !value.trim().is_empty())
            .map(PathBuf::from)
    };
    if let Some(root) = path(conv) {
        return Ok(Some(root));
    }
    let mut parent = conv.parent_conversation_id.clone();
    let mut visited = HashSet::from([conv.id.clone()]);
    while let Some(id) = parent {
        if !visited.insert(id.clone()) {
            return Err(ServerError::bad_request("invalid session ancestry"));
        }
        let Some(ancestor) = state.conversations().get_conversation(&id)? else {
            break;
        };
        if let Some(root) = path(&ancestor) {
            return Ok(Some(root));
        }
        parent = ancestor.parent_conversation_id;
    }
    Ok(None)
}

fn workspace_environment(
    state: &AppState,
    id: &str,
    environment: &str,
) -> ServerResult<WorkspaceFs> {
    if environment != "default" {
        return Err(ServerError::not_found("environment not found"));
    }
    let conv = state
        .conversations()
        .get_conversation(id)?
        .ok_or_else(|| ServerError::not_found("session not found"))?;
    let root = session_workspace_path(state, &conv)?
        .ok_or_else(|| ServerError::not_found("no workspace is assigned to this session"))?;
    if !root.is_absolute() {
        return Err(ServerError::bad_request(
            "the saved workspace must be an absolute path",
        ));
    }
    Ok(WorkspaceFs::new(root)?)
}

async fn get_workspace_environment(
    State(state): State<Arc<AppState>>,
    AxumPath((id, environment)): AxumPath<(String, String)>,
) -> ServerResult<Json<JsonValue>> {
    let fs = workspace_environment(&state, &id, &environment)?;
    Ok(Json(json!({
        "id": environment,
        "type": "environment",
        "metadata": {
            "root": fs.root(),
            "reachable": {
                "unconfined": false,
                "roots": [{ "path": fs.root(), "access": "read", "origin": "cwd" }],
            },
        },
    })))
}

#[derive(Debug, Deserialize)]
struct EnvironmentBrowseQuery {
    base: Option<String>,
    limit: Option<usize>,
    after: Option<String>,
    order: Option<String>,
    download: Option<bool>,
    q: Option<String>,
    include: Option<String>,
    exclude: Option<String>,
}

fn environment_relative_path(
    fs: &WorkspaceFs,
    path: &str,
    base: Option<&str>,
) -> ServerResult<String> {
    match base {
        None => Ok(WorkspaceFs::validate_relative_path(path)?),
        Some("host") => {
            if path.trim().is_empty() {
                return Err(ServerError::forbidden(
                    "path is outside this session's workspace",
                ));
            }
            let absolute = if cfg!(windows) || path.starts_with('/') {
                PathBuf::from(path)
            } else {
                Path::new("/").join(path)
            };
            if let Ok(relative) = absolute.strip_prefix(fs.root()) {
                return Ok(WorkspaceFs::validate_relative_path(
                    &relative.to_string_lossy(),
                )?);
            }
            if !absolute.exists() {
                return Err(ServerError::not_found("path not found on host"));
            }
            Err(ServerError::forbidden(
                "path is outside this session's workspace",
            ))
        }
        Some(_) => Err(ServerError::bad_request("invalid filesystem base")),
    }
}

async fn get_environment_root(
    State(state): State<Arc<AppState>>,
    AxumPath((id, environment)): AxumPath<(String, String)>,
    Query(query): Query<EnvironmentBrowseQuery>,
) -> ServerResult<Response> {
    read_environment_path(&state, &id, &environment, "", query).await
}

async fn get_environment_path(
    State(state): State<Arc<AppState>>,
    AxumPath((id, environment, path)): AxumPath<(String, String, String)>,
    Query(query): Query<EnvironmentBrowseQuery>,
) -> ServerResult<Response> {
    read_environment_path(&state, &id, &environment, &path, query).await
}

async fn read_environment_path(
    state: &AppState,
    id: &str,
    environment: &str,
    path: &str,
    query: EnvironmentBrowseQuery,
) -> ServerResult<Response> {
    let fs = workspace_environment(state, id, environment)?;
    let rel = environment_relative_path(&fs, path, query.base.as_deref())?;
    let (_, target) = fs.resolve_existing(&rel)?;
    if target.is_dir() {
        if query.download == Some(true) {
            return Err(ServerError::bad_request("cannot download a directory"));
        }
        let order = match parse_sort_order(query.order.as_deref())? {
            SortOrder::Asc => rh_runner::SortOrder::Asc,
            SortOrder::Desc => rh_runner::SortOrder::Desc,
        };
        let mut page = fs.list_directory(
            &rel,
            ListDirectoryOptions {
                order,
                limit: Some(query.limit.unwrap_or(20).clamp(1, 1000)),
                after: query.after,
                ..Default::default()
            },
        )?;
        if query.base.as_deref() == Some("host") {
            for entry in &mut page.entries {
                entry.path.clone_from(&entry.name);
            }
        }
        return Ok(Json(json!({
            "object": "list",
            "data": page.entries,
            "first_id": page.first_id,
            "last_id": page.last_id,
            "has_more": page.has_more,
        }))
        .into_response());
    }
    if query.download == Some(true) {
        if !target.is_file() {
            return Err(ServerError::bad_request("path is not a regular file"));
        }
        let file = tokio::fs::File::open(target).await?;
        let length = file.metadata().await?.len();
        let chunks = futures::stream::try_unfold(file, |mut file| async move {
            let mut bytes = vec![0; 64 * 1024];
            let size = file.read(&mut bytes).await?;
            bytes.truncate(size);
            Ok::<_, std::io::Error>((size != 0).then_some((bytes, file)))
        });
        let mut response = Response::new(Body::from_stream(chunks));
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        response
            .headers_mut()
            .insert(header::CONTENT_LENGTH, HeaderValue::from(length));
        return Ok(response);
    }
    let file = fs.read_file(&rel, ReadFileOptions::default())?;
    let (encoding, content_type) = match file.encoding {
        rh_runner::FileEncoding::Utf8 => ("utf-8", "text/plain"),
        rh_runner::FileEncoding::Base64 => ("base64", "application/octet-stream"),
    };
    Ok(Json(json!({
        "object": "session.environment.filesystem.file_content",
        "path": file.path,
        "encoding": encoding,
        "content_type": content_type,
        "content": file.content,
        "bytes": file.bytes,
        "truncated": file.truncated,
    }))
    .into_response())
}

async fn search_environment_root(
    State(state): State<Arc<AppState>>,
    AxumPath((id, environment)): AxumPath<(String, String)>,
    Query(query): Query<EnvironmentBrowseQuery>,
) -> ServerResult<Json<JsonValue>> {
    search_environment(&state, &id, &environment, "", query)
}

async fn search_environment_path(
    State(state): State<Arc<AppState>>,
    AxumPath((id, environment, path)): AxumPath<(String, String, String)>,
    Query(query): Query<EnvironmentBrowseQuery>,
) -> ServerResult<Json<JsonValue>> {
    search_environment(&state, &id, &environment, &path, query)
}

fn search_environment(
    state: &AppState,
    id: &str,
    environment: &str,
    path: &str,
    query: EnvironmentBrowseQuery,
) -> ServerResult<Json<JsonValue>> {
    let fs = workspace_environment(state, id, environment)?;
    let rel = environment_relative_path(&fs, path, query.base.as_deref())?;
    let (_, target) = fs.resolve_existing(&rel)?;
    let patterns = |raw: Option<String>| {
        raw.unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|pattern| !pattern.is_empty())
            .map(str::to_owned)
            .collect()
    };
    let result = fuzzy_file_search_with_options(
        &target,
        query.q.as_deref().unwrap_or(""),
        &FuzzySearchOptions {
            limit: query.limit.unwrap_or(500).clamp(1, 1000),
            include_globs: patterns(query.include),
            exclude_globs: patterns(query.exclude),
            ..Default::default()
        },
    )?;
    let entries = result.matches.iter().map(|found| {
        let path = if rel.is_empty() || query.base.as_deref() == Some("host") {
            found.path.clone()
        } else {
            format!("{rel}/{}", found.path)
        };
        json!({ "id": path, "path": path, "type": "file", "name": found.name, "bytes": found.bytes, "modified_at": found.modified_at })
    }).collect::<Vec<_>>();
    Ok(Json(
        json!({ "object": "list", "data": entries, "has_more": false, "truncated": result.truncated }),
    ))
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

async fn list_environment_changes(
    State(state): State<Arc<AppState>>,
    AxumPath((id, environment)): AxumPath<(String, String)>,
) -> ServerResult<Json<JsonValue>> {
    let fs = workspace_environment(&state, &id, &environment)?;
    let data = match git_status(fs.root()).await {
        Ok(report) => report
            .entries
            .into_iter()
            .map(|entry| {
                let status = if entry.worktree_status == '?' || entry.index_status == '?' {
                    "untracked"
                } else if entry.worktree_status == 'D' || entry.index_status == 'D' {
                    "deleted"
                } else if entry.index_status == 'A' {
                    "added"
                } else {
                    "modified"
                };
                json!({
                    "path": entry.path,
                    "status": status,
                    "kind": "file",
                })
            })
            .collect::<Vec<_>>(),
        Err(_) => Vec::new(),
    };
    Ok(Json(json!({
        "object": "list",
        "data": data,
        "has_more": false,
    })))
}

async fn get_session_github_info(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> ServerResult<Json<JsonValue>> {
    let fs = resolve_session_workspace(&state, &id)?;
    match git_status(fs.root()).await {
        Ok(report) => Ok(Json(json!({
            "object": "session.github.info",
            "available": true,
            "branch": report.branch,
            "base_ref": JsonValue::Null,
            "repo": JsonValue::Null,
            "pr": JsonValue::Null,
            "prs": [],
            "gh_available": false,
            "authenticated": false,
        }))),
        Err(_) => Ok(Json(json!({
            "object": "session.github.info",
            "available": false,
            "reason": "not_a_git_repo",
        }))),
    }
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
        .iter()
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
    let data = entries
        .iter()
        .map(|entry| terminal_resource(&entry.key, entry.alive))
        .collect::<Vec<_>>();
    Ok(Json(
        json!({ "object": "list", "data": data, "terminals": terminals, "has_more": false }),
    ))
}

fn terminal_resource_id(key: &TerminalKey) -> String {
    let clean = |value: &str| {
        let mut clean = String::new();
        for ch in value.trim().chars() {
            if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.') {
                clean.push(ch);
            } else if !clean.ends_with('_') {
                clean.push('_');
            }
        }
        let clean = clean.trim_matches('_');
        if clean.is_empty() {
            "resource".to_owned()
        } else {
            clean.to_owned()
        }
    };
    format!(
        "terminal_{}_{}",
        clean(&key.terminal_name),
        clean(&key.session_key)
    )
}

fn terminal_resource(key: &TerminalKey, running: bool) -> JsonValue {
    json!({
        "id": terminal_resource_id(key),
        "object": "session.resource",
        "type": "terminal",
        "session_id": key.conversation_id,
        "name": key.terminal_name,
        "metadata": {
            "terminal_name": key.terminal_name,
            "session_key": key.session_key,
            "running": running,
        },
    })
}

pub(crate) async fn publish_terminal_ready(state: &AppState, key: &TerminalKey) {
    const EVENT: &str = "session.resource.created";
    state
        .publish_sse(
            &key.conversation_id,
            SseFrame {
                event_name: Some(EVENT.to_owned()),
                payload: json!({ "type": EVENT, "resource": terminal_resource(key, true) }),
                terminal: false,
            },
        )
        .await;
}

fn find_terminal_key(state: &AppState, id: &str, terminal: &str) -> TerminalKey {
    let norm = normalize_uuid(id);
    state
        .terminals
        .list_for_conversation(&norm)
        .into_iter()
        .find(|entry| terminal_resource_id(&entry.key) == terminal)
        .map_or_else(
            || TerminalKey::new(norm, terminal, "default"),
            |entry| entry.key,
        )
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
        .or_else(|| body.get("terminal"))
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
        cwd: session_workspace_path(&state, &conv)?,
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
    let resource_id = if body.get("terminal").is_some() {
        terminal_resource_id(&key)
    } else {
        tid.clone()
    };
    let session = state.terminals.launch(key, cfg)?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": resource_id,
            "type": "terminal",
            "name": tid,
            "terminal_name": tid,
            "session_key": session_key,
            "metadata": { "terminal_name": tid, "session_key": session_key, "running": session.is_alive() },
            "session_id": norm,
            "alive": session.is_alive(),
            "pid": session.pid(),
        })),
    ))
}

async fn get_terminal(
    State(state): State<Arc<AppState>>,
    AxumPath((id, tid)): AxumPath<(String, String)>,
) -> ServerResult<Json<JsonValue>> {
    let norm = normalize_uuid(&id);
    let key = find_terminal_key(&state, &id, &tid);
    let entry = state
        .terminals
        .list_for_conversation(&norm)
        .into_iter()
        .find(|e| e.key == key)
        .ok_or_else(|| ServerError::not_found(format!("terminal {tid} not found")))?;
    Ok(Json(terminal_resource(&entry.key, entry.alive)))
}

async fn delete_terminal(
    State(state): State<Arc<AppState>>,
    AxumPath((id, tid)): AxumPath<(String, String)>,
) -> ServerResult<Json<JsonValue>> {
    let key = find_terminal_key(&state, &id, &tid);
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
    let key = find_terminal_key(&state, &id, &tid);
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
    Query(query): Query<TerminalAttachQuery>,
    ws: WebSocketUpgrade,
) -> ServerResult<Response> {
    let key = find_terminal_key(&state, &id, &tid);
    if state.terminals.get(&key).is_none() {
        return Err(ServerError::not_found(format!("terminal {tid} not found")));
    }
    Ok(ws.on_upgrade(move |socket| handle_terminal_ws(state, key, socket, query.read_only)))
}

#[derive(Deserialize)]
struct TerminalAttachQuery {
    #[serde(default)]
    read_only: bool,
}

async fn handle_terminal_ws(
    state: Arc<AppState>,
    key: TerminalKey,
    socket: WebSocket,
    read_only: bool,
) {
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
            WsMessage::Close(_) => break,
            _ if read_only => continue,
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
            _ => {}
        }
    }

    send_task.abort();
}

async fn ws_session_updates(State(state): State<Arc<AppState>>, ws: WebSocketUpgrade) -> Response {
    ws.on_upgrade(move |socket| handle_updates_ws(state, socket))
}

async fn build_updates_items(state: &Arc<AppState>, ids: &[String]) -> Vec<JsonValue> {
    let mut items = Vec::with_capacity(ids.len());
    for raw_id in ids {
        let norm = normalize_uuid(raw_id);
        if let Ok(Some(conv)) = state.conversations().get_conversation(&norm)
            && let Ok(row) =
                crate::routes_sessions::session_to_response(state, &conv, false, false, false).await
        {
            items.push(row);
        }
    }
    items
}

async fn send_updates_frame(socket: &mut WebSocket, frame: &JsonValue) -> bool {
    let txt = serde_json::to_string(frame).unwrap_or_else(|_| "{}".to_string());
    socket.send(WsMessage::Text(txt.into())).await.is_ok()
}

async fn handle_updates_ws(state: Arc<AppState>, mut socket: WebSocket) {
    let mut rx = state.updates_tx.subscribe();
    let mut watched: Vec<String> = Vec::new();
    let heartbeat_interval = std::time::Duration::from_secs(25);
    let mut heartbeat = tokio::time::interval(heartbeat_interval);
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    heartbeat.tick().await;

    loop {
        tokio::select! {
            incoming = socket.next() => {
                let Some(Ok(msg)) = incoming else {
                    break;
                };
                match msg {
                    WsMessage::Close(_) => break,
                    WsMessage::Text(txt) => {
                        if let Ok(parsed) = serde_json::from_str::<JsonValue>(&txt)
                            && parsed.get("type").and_then(JsonValue::as_str) == Some("watch")
                        {
                            let raw_ids = parsed
                                .get("session_ids")
                                .or_else(|| parsed.get("ids"))
                                .and_then(JsonValue::as_array)
                                .cloned()
                                .unwrap_or_default();
                            let mut next_watched = Vec::with_capacity(raw_ids.len());
                            let mut seen = HashSet::new();
                            for entry in raw_ids {
                                if let Some(sid) = entry.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                                    let norm = normalize_uuid(sid);
                                    if seen.insert(norm.clone()) {
                                        next_watched.push(norm);
                                    }
                                }
                            }
                            watched = next_watched;
                            let items = build_updates_items(&state, &watched).await;
                            let snapshot = json!({ "type": "snapshot", "items": items });
                            if !send_updates_frame(&mut socket, &snapshot).await {
                                break;
                            }
                            heartbeat.reset();
                        }
                    }
                    _ => {}
                }
            }
            recv = rx.recv() => {
                match recv {
                    Ok(ev) => {
                        let ev_type = ev.get("type").and_then(JsonValue::as_str).unwrap_or("");
                        let outgoing: Option<JsonValue> = match ev_type {
                            "session.created" | "session.updated" => {
                                if let Some(sid) = ev.get("session_id").and_then(JsonValue::as_str) {
                                    let items = build_updates_items(&state, &[sid.to_string()]).await;
                                    if items.is_empty() {
                                        None
                                    } else {
                                        Some(json!({ "type": "changed", "items": items }))
                                    }
                                } else {
                                    None
                                }
                            }
                            "session.deleted" => ev
                                .get("session_id")
                                .and_then(JsonValue::as_str)
                                .map(|sid| json!({ "type": "removed", "ids": [normalize_uuid(sid)] })),
                            "snapshot"
                            | "changed"
                            | "removed"
                            | "access_changed"
                            | "hosts_changed"
                            | "projects_changed"
                            | "heartbeat" => Some(ev),
                            _ => None,
                        };
                        if let Some(frame) = outgoing {
                            if !send_updates_frame(&mut socket, &frame).await {
                                break;
                            }
                            heartbeat.reset();
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        let items = build_updates_items(&state, &watched).await;
                        let snapshot = json!({ "type": "snapshot", "items": items });
                        if !send_updates_frame(&mut socket, &snapshot).await {
                            break;
                        }
                        heartbeat.reset();
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
            _ = heartbeat.tick() => {
                if !send_updates_frame(&mut socket, &json!({ "type": "heartbeat" })).await {
                    break;
                }
            }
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
    let mut val = serde_json::to_value(&runner)?;
    if let Some(obj) = val.as_object_mut() {
        obj.insert("online".to_string(), json!(runner.connected));
    }
    Ok(Json(val))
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

fn configured_harnesses(harnesses: &JsonValue) -> Option<serde_json::Map<String, JsonValue>> {
    let entries = harnesses.as_array()?;
    if entries.is_empty() {
        return None;
    }

    Some(
        entries
            .iter()
            .filter_map(|entry| {
                let id = entry.get("harness")?.as_str()?;
                let availability = match entry.get("available")?.as_bool()? {
                    true => json!(true),
                    false => match entry["unavailable_reason"].as_str() {
                        Some("binary_missing") => json!("binary-missing"),
                        Some("needs_auth") => json!("needs-auth"),
                        _ => json!(false),
                    },
                };
                Some((id.to_owned(), availability))
            })
            .collect(),
    )
}

fn row_to_host_json(
    r: &rh_db::rusqlite::Row<'_>,
    harnesses: &JsonValue,
    local: &rh_runner::HostIdentity,
    local_readiness: Option<&serde_json::Map<String, JsonValue>>,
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
    let is_local = id_hex == local.host_id || (user_id == "local" && name == local.name);
    let readiness = if is_local {
        local_readiness.cloned()
    } else {
        configured
            .as_ref()
            .and_then(JsonValue::as_object)
            .map(|fields| {
                fields
                    .iter()
                    .filter(|(name, value)| {
                        name.as_str() != "version" && (value.is_boolean() || value.is_string())
                    })
                    .map(|(name, value)| (name.clone(), value.clone()))
                    .collect()
            })
    };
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
        "configured_harnesses": readiness.filter(|entries| !entries.is_empty()),
        "harnesses": harnesses,
    }))
}

async fn list_hosts(State(state): State<Arc<AppState>>) -> ServerResult<Json<JsonValue>> {
    let harnesses_json = state.cached_or_trigger_harnesses().await;
    let local = state.host_daemon.read().await.identity().clone();
    let readiness = configured_harnesses(&harnesses_json);
    let rows = state.db.with_read_tx("list_hosts", |conn| {
        let mut stmt = conn.prepare(
            "SELECT host_id, name, user_id, status, created_at, updated_at, configured_harnesses
             FROM hosts WHERE deleted_at IS NULL ORDER BY created_at DESC",
        )?;
        let items = stmt
            .query_map([], |r| {
                row_to_host_json(r, &harnesses_json, &local, readiness.as_ref())
            })?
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
    let local = state.host_daemon.read().await.identity().clone();
    let readiness = configured_harnesses(&harnesses_json);
    let host = state.db.with_read_tx("get_host", |conn| {
        conn.query_row(
            "SELECT host_id, name, user_id, status, created_at, updated_at, configured_harnesses
             FROM hosts WHERE host_id = ?1 AND deleted_at IS NULL",
            rusqlite::params![id_bytes.as_slice()],
            |r| row_to_host_json(r, &harnesses_json, &local, readiness.as_ref()),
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

#[derive(Deserialize)]
struct HostDirectoryQuery {
    path: Option<String>,
    limit: Option<usize>,
    after: Option<String>,
    before: Option<String>,
}

async fn host_filesystem(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    Query(query): Query<HostDirectoryQuery>,
) -> ServerResult<Json<JsonValue>> {
    let path = query.path.as_deref().unwrap_or("~");
    browse_host_directory(&state, &id, path, &query).await
}

async fn host_filesystem_root(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    Query(query): Query<HostDirectoryQuery>,
) -> ServerResult<Json<JsonValue>> {
    browse_host_directory(&state, &id, "/", &query).await
}

async fn host_filesystem_path(
    State(state): State<Arc<AppState>>,
    AxumPath((id, path)): AxumPath<(String, String)>,
    Query(query): Query<HostDirectoryQuery>,
) -> ServerResult<Json<JsonValue>> {
    let path = if path.starts_with('~') || Path::new(&path).has_root() {
        path
    } else {
        format!("/{path}")
    };
    browse_host_directory(&state, &id, &path, &query).await
}

async fn browse_host_directory(
    state: &AppState,
    host_id: &str,
    path: &str,
    query: &HostDirectoryQuery,
) -> ServerResult<Json<JsonValue>> {
    if normalize_uuid(host_id) != state.host_daemon.read().await.identity().host_id {
        return Err(ServerError::not_found("local host not found"));
    }
    if path.contains('\0') {
        return Err(ServerError::bad_request("path must not contain NUL bytes"));
    }
    let limit = query.limit.unwrap_or(20);
    if !(1..=1000).contains(&limit) {
        return Err(ServerError::unprocessable(
            "limit must be between 1 and 1000",
        ));
    }
    let path = match path {
        "~" => home_dir().ok_or_else(|| ServerError::not_found("host home directory not found"))?,
        path if path.starts_with("~/") || path.starts_with("~\\") => {
            let home = home_dir()
                .ok_or_else(|| ServerError::not_found("host home directory not found"))?;
            home.join(path[2..].trim_start_matches(['/', '\\']))
        }
        path => PathBuf::from(path),
    };
    let target = std::path::absolute(path)?;
    let fs = match WorkspaceFs::new(&target) {
        Err(WorkspaceFsError::NotADirectory(_)) => {
            return Err(ServerError::not_found("path is not a directory"));
        }
        result => result?,
    };
    let listing = fs.list_directory("", ListDirectoryOptions::default())?;
    let cursor_index = |cursor: Option<&str>| {
        cursor.and_then(|value| {
            listing
                .entries
                .iter()
                .position(|entry| target.join(&entry.name).to_str() == Some(value))
        })
    };
    let start = cursor_index(query.after.as_deref()).map_or(0, |index| index + 1);
    let end = cursor_index(query.before.as_deref()).unwrap_or(listing.entries.len());
    let (start, end, has_more) = if query.before.is_some() {
        let page_start = start.max(end.saturating_sub(limit));
        (page_start, end.max(page_start), page_start > start)
    } else {
        let page_end = end.min(start + limit);
        (start, page_end, page_end < end)
    };
    let page = &listing.entries[start..end];
    let data: Vec<_> = page
        .iter()
        .map(|entry| {
            let path = target.join(&entry.name);
            let (entry_type, bytes) = if entry.entry_type == EntryType::Symlink {
                match std::fs::metadata(&path) {
                    Ok(target) if target.is_dir() => (EntryType::Directory, None),
                    Ok(target) if target.is_file() => (EntryType::File, Some(target.len())),
                    _ => (EntryType::Other, None),
                }
            } else {
                (entry.entry_type, entry.bytes)
            };
            json!({
                "name": entry.name,
                "path": path,
                "type": entry_type,
                "bytes": bytes,
                "modified_at": entry.modified_at,
            })
        })
        .collect();
    Ok(Json(json!({
        "object": "list",
        "data": data,
        "has_more": has_more,
        "path": target.to_string_lossy(),
        "entries": page,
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
    AxumPath(id): AxumPath<String>,
) -> ServerResult<Json<JsonValue>> {
    let local = state.host_daemon.read().await.identity().clone();
    if normalize_uuid(&id) != local.host_id {
        return Err(ServerError::not_found("local host not found"));
    }
    let readiness = state.refresh_harnesses().await;
    Ok(Json(json!({
        "harnesses": readiness,
        "configured_harnesses": configured_harnesses(&readiness).unwrap_or_default(),
        "gateway_inference": null,
    })))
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

async fn host_harness_model_options(
    AxumPath((_id, h)): AxumPath<(String, String)>,
) -> Json<JsonValue> {
    let canonical = canonicalize_harness(Some(&h)).unwrap_or_else(|| h.clone());
    let models: Vec<JsonValue> = match canonical.as_str() {
        "codex-native" | "codex" => vec![
            json!({"id": "gpt-5.4", "label": "GPT-5.4", "default": true}),
            json!({"id": "gpt-5.4-mini", "label": "GPT-5.4 Mini"}),
            json!({"id": "gpt-5.3-codex", "label": "GPT-5.3 Codex"}),
        ],
        "antigravity-native" | "antigravity" => vec![
            json!({"id": "gemini-4-neon-high", "label": "Gemini 4 Neon (High)", "default": true}),
            json!({"id": "gemini-4-neon-xhigh", "label": "Gemini 4 Neon (XHigh)"}),
            json!({"id": "gemini-4-neon-medium", "label": "Gemini 4 Neon (Medium)"}),
            json!({"id": "gemini-4-neon-low", "label": "Gemini 4 Neon (Low)"}),
            json!({"id": "gemini-4-hydrogen-high", "label": "Gemini 4 Hydrogen (High)"}),
            json!({"id": "gemini-4-hydrogen-xhigh", "label": "Gemini 4 Hydrogen (XHigh)"}),
            json!({"id": "gemini-4-hydrogen-medium", "label": "Gemini 4 Hydrogen (Medium)"}),
            json!({"id": "gemini-4-hydrogen-low", "label": "Gemini 4 Hydrogen (Low)"}),
            json!({"id": "gemini-4-carbon-high", "label": "Gemini 4 Carbon (High)"}),
            json!({"id": "gemini-4-carbon-medium", "label": "Gemini 4 Carbon (Medium)"}),
            json!({"id": "gemini-4-carbon-low", "label": "Gemini 4 Carbon (Low)"}),
        ],
        "opencode-native" | "opencode" => vec![
            json!({"id": "opencode/big-pickle", "label": "Big Pickle", "default": true}),
            json!({"id": "opencode/minimax-m2.5-free", "label": "MiniMax M2.5 Free"}),
            json!({"id": "opencode/nemotron-3-super-free", "label": "Nemotron 3 Super Free"}),
        ],
        "claude-native" | "claude-sdk" | "claude" => vec![
            json!({"id": "claude-sonnet-4-6", "label": "Claude Sonnet 4.6", "default": true}),
            json!({"id": "claude-opus-4-6", "label": "Claude Opus 4.6"}),
            json!({"id": "claude-haiku-4-5", "label": "Claude Haiku 4.5"}),
        ],
        "copilot" | "acp:github-copilot-cli" => vec![
            json!({"id": "gpt-5.4", "label": "GPT-5.4", "default": true}),
            json!({"id": "claude-sonnet-4.6", "label": "Claude Sonnet 4.6"}),
        ],
        _ => vec![],
    };
    Json(json!({
        "status": "ok",
        "harness": canonical,
        "models": models,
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
) -> ServerResult<Json<JsonValue>> {
    let path = query
        .path
        .filter(|path| !path.trim().is_empty() && !path.contains('\0'))
        .ok_or_else(|| ServerError::bad_request("invalid worktree path"))?;
    let worktrees = git_worktree_list(&path)
        .await
        .map_err(|error| ServerError::bad_request(error.to_string()))?;
    Ok(Json(json!({ "object": "list", "data": worktrees })))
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
                "label": e.display_name,
                "display_name": e.display_name,
                "category": e.category,
                "binary": e.binary,
                "aliases": e.aliases,
                "capabilities": e.capabilities,
            })
        })
        .collect();
    Json(json!({
        "data": entries,
        "setup_steps": {},
    }))
}

async fn list_skills(State(state): State<Arc<AppState>>) -> Json<JsonValue> {
    let cfg_dir = resolve_paths(&ResolvePathOptions::default())
        .map(|p| p.config_home)
        .unwrap_or_else(|_| PathBuf::from("."));
    let daemon = state.host_daemon.read().await;
    let skills = daemon.discover_skills(&cfg_dir, &[]);
    Json(json!({ "skills": skills }))
}
