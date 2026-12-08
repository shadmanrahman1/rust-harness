//! Session lifecycle, items, events, live-tail SSE streaming, elicitations, policy hooks, and Codex Goal routes.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Multipart, Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::routing::{get, patch, post, put};
use futures::stream::{self, Stream};
use rh_core::{Phase, SharePolicy, canonicalize_harness};
use rh_db::{
    Conversation, ConversationItem, ConversationSortBy, CreateAgentParams,
    CreateConversationParams, DEFAULT_WORKSPACE_ID, DbError, FieldUpdate, ListConversationsParams,
    LiveStateUpdate, NewConversationItem, SortOrder, UpdateConversationParams, generate_uuid_hex,
    normalize_uuid, now_epoch, rusqlite, search as db_search, uuid_to_bytes,
};
use rh_policy::{EvaluationContext, PolicyDecision, PolicyEngine};
use rh_runner::{ChildSessionStatus, SubagentMessageKind, SubagentSpawnSpec, validate_branch_name};
use rh_wire::{
    MAX_SESSION_EVENT_BATCH_EVENTS, MAX_SESSION_EVENT_REQUEST_BYTES,
    encode_session_event_batch_checked,
};
use serde::Deserialize;
use serde_json::{Value as JsonValue, json};
use tokio::sync::broadcast;

use crate::error::{ServerError, ServerResult};
use crate::routes_core::{
    ItemsQuery, ListQuery, compute_session_liveness, extract_and_validate_bundle,
    extract_pending_content_blocks, infer_builtin_harness, item_to_json,
    native_wrapper_for_harness, normalize_user_message_data, parse_sort_order,
    publish_conversation_item_sse,
};
use crate::state::{AppState, ElicitationVerdict, PendingElicitation, PendingInputEntry, SseFrame};

/// Register `/v1/sessions*` routes.
pub fn session_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/v1/sessions", post(create_session).get(list_sessions))
        .route("/v1/sessions/projects", get(list_session_projects))
        .route("/v1/sessions/search", get(search_sessions))
        .route(
            "/v1/sessions/orchestrated",
            post(create_orchestrated_session),
        )
        .route(
            "/v1/sessions/orchestrated/host",
            post(create_orchestrated_session),
        )
        .route(
            "/v1/sessions/{id}",
            get(get_session).patch(patch_session).delete(delete_session),
        )
        .route("/v1/sessions/{id}/fork", post(fork_session))
        .route("/v1/sessions/{id}/rewind", post(rewind_session))
        .route("/v1/sessions/{id}/managed-host", post(managed_host_move))
        .route("/v1/sessions/{id}/switch-agent", post(switch_agent))
        .route("/v1/sessions/{id}/read-state", put(put_read_state))
        .route("/v1/sessions/{id}/agent-title", post(post_agent_title))
        .route("/v1/sessions/{id}/auto-title", post(post_auto_title))
        .route(
            "/v1/sessions/{id}/model-override/reset",
            post(reset_model_override),
        )
        .route("/v1/sessions/{id}/items", get(list_session_items))
        .route("/v1/sessions/{id}/agent", get(get_session_agent))
        .route("/v1/sessions/{id}/agent_costs", get(get_agent_costs))
        .route("/v1/sessions/{id}/child_sessions", get(list_child_sessions))
        .route(
            "/v1/sessions/{id}/pull-requests",
            get(list_session_pull_requests),
        )
        .route("/v1/sessions/{id}/side_chats", get(list_side_chats))
        .route(
            "/v1/sessions/{id}/labels",
            get(get_labels).put(put_labels).delete(delete_labels),
        )
        .route(
            "/v1/sessions/{id}/resources/repository-branches",
            get(get_repository_branches),
        )
        .route("/v1/sessions/{id}/events", post(post_events))
        .route("/v1/sessions/{id}/stream", get(stream_session))
        .route("/v1/sessions/{id}/recovery/admit", post(recovery_admit))
        .route("/v1/sessions/{id}/elicitations/{eid}", get(get_elicitation))
        .route(
            "/v1/sessions/{id}/elicitations/{eid}/resolve",
            post(resolve_elicitation),
        )
        .route("/v1/sessions/{id}/hooks/{hook_name}", post(invoke_hook))
        .route(
            "/v1/sessions/{id}/policies/evaluate",
            post(evaluate_session_policy),
        )
        .route(
            "/v1/sessions/{id}/codex_goal",
            get(get_codex_goal)
                .put(put_codex_goal)
                .delete(delete_codex_goal),
        )
        .route(
            "/v1/sessions/{id}/codex_goal/status",
            patch(patch_codex_goal_status),
        )
}

pub(crate) async fn session_to_response(
    state: &Arc<AppState>,
    conv: &Conversation,
    include_items: bool,
    include_liveness: bool,
    include_usage: bool,
) -> ServerResult<JsonValue> {
    let items = if include_items {
        let page =
            state
                .conversations()
                .list_items(&conv.id, 1000, None, None, SortOrder::Asc, None)?;
        page.data.iter().map(item_to_json).collect::<Vec<_>>()
    } else {
        Vec::new()
    };

    let (agent_name, resolved_harness) = match conv.agent_id.as_deref() {
        Some(aid) => match state.agents().get(aid).ok().flatten() {
            Some(agent) => {
                let bundle_harness =
                    crate::live_runner::load_agent_bundle(&state.artifact_dir, &agent)
                        .and_then(|b| b.primary.harness);
                let harness = conv
                    .harness_override
                    .clone()
                    .or(bundle_harness)
                    .or_else(|| infer_builtin_harness(&agent.name).map(str::to_string));
                (Some(agent.name), harness)
            }
            None => (None, conv.harness_override.clone()),
        },
        None => (None, conv.harness_override.clone()),
    };

    let status = conv
        .live_status
        .clone()
        .unwrap_or_else(|| "idle".to_string());
    let active_response_id = state.live_runner.active_response_id(&conv.id).await;

    let pending_elicitations: Vec<JsonValue> = {
        let guard = state.elicitations.read().await;
        let norm_conv = normalize_uuid(&conv.id);
        guard
            .values()
            .filter(|e| e.session_id == norm_conv && e.resolved.is_none())
            .map(|e| {
                json!({
                    "elicitation_id": e.id,
                    "message": e.message,
                    "requested_schema": e.requested_schema,
                    "created_at": e.created_at,
                })
            })
            .collect()
    };

    let pending_inputs: Vec<JsonValue> = {
        let guard = state.pending_inputs.read().await;
        guard
            .get(&normalize_uuid(&conv.id))
            .map(|entries| {
                entries
                    .iter()
                    .map(|p| {
                        json!({
                            "pending_id": p.pending_id,
                            "content": extract_pending_content_blocks(&p.content),
                            "created_by": p.created_by,
                        })
                    })
                    .collect()
            })
            .unwrap_or_default()
    };

    let todos = conv
        .session_state
        .as_ref()
        .and_then(|s| s.get("todos"))
        .cloned()
        .unwrap_or_else(|| json!([]));

    let mut obj = serde_json::Map::new();
    obj.insert("id".to_string(), json!(conv.id));
    obj.insert("agent_id".to_string(), json!(conv.agent_id));
    obj.insert("agent_name".to_string(), json!(agent_name));
    obj.insert("status".to_string(), json!(status));
    obj.insert("created_at".to_string(), json!(conv.created_at));
    obj.insert("updated_at".to_string(), json!(conv.updated_at));
    obj.insert("title".to_string(), json!(conv.title));
    obj.insert("kind".to_string(), json!(conv.kind));
    obj.insert("runner_id".to_string(), json!(conv.runner_id));
    obj.insert("host_id".to_string(), json!(conv.host_id));
    obj.insert("workspace".to_string(), json!(conv.workspace));
    obj.insert("git_branch".to_string(), json!(conv.git_branch));
    obj.insert(
        "external_session_id".to_string(),
        json!(conv.external_session_id),
    );
    obj.insert("model_override".to_string(), json!(conv.model_override));
    obj.insert("reasoning_effort".to_string(), json!(conv.reasoning_effort));
    obj.insert("reported_model".to_string(), json!(conv.reported_model));
    obj.insert(
        "llm_model".to_string(),
        json!(
            conv.reported_model
                .as_deref()
                .or(conv.model_override.as_deref())
        ),
    );
    obj.insert("harness".to_string(), json!(resolved_harness));
    obj.insert("sub_agent_name".to_string(), json!(conv.sub_agent_name));
    obj.insert("active_response_id".to_string(), json!(active_response_id));
    obj.insert(
        "cost_control_mode_override".to_string(),
        json!(conv.cost_control_mode_override),
    );
    obj.insert("harness_override".to_string(), json!(conv.harness_override));
    obj.insert("labels".to_string(), json!(conv.labels));
    obj.insert("archived".to_string(), json!(conv.archived));
    // The SDK uses the session field to resolve the active conversation's root.
    obj.insert(
        "parent_session_id".to_string(),
        json!(conv.parent_conversation_id),
    );
    obj.insert(
        "parent_conversation_id".to_string(),
        json!(conv.parent_conversation_id),
    );
    obj.insert(
        "root_conversation_id".to_string(),
        json!(conv.root_conversation_id),
    );
    obj.insert("project_id".to_string(), json!(conv.project_id));
    obj.insert("items".to_string(), JsonValue::Array(items));
    obj.insert(
        "pending_elicitations".to_string(),
        JsonValue::Array(pending_elicitations),
    );
    obj.insert(
        "pending_inputs".to_string(),
        JsonValue::Array(pending_inputs),
    );
    obj.insert("failed_inputs".to_string(), json!([]));
    obj.insert("todos".to_string(), todos);
    obj.insert("terminal_pending".to_string(), json!(false));

    if include_liveness {
        let live = compute_session_liveness(state, &conv.id).await;
        obj.insert("runner_online".to_string(), json!(live.runner_online));
        obj.insert("host_online".to_string(), json!(live.host_online));
    }

    if include_usage {
        obj.insert("usage_included".to_string(), json!(true));
        if state.config.hide_cost {
            obj.insert("cost_hidden".to_string(), json!(true));
            obj.insert("total_cost_usd".to_string(), JsonValue::Null);
        } else {
            let cost = conv
                .session_usage
                .as_ref()
                .and_then(|u| u.get("total_cost_usd"))
                .cloned()
                .unwrap_or(JsonValue::Null);
            obj.insert("total_cost_usd".to_string(), cost);
        }
        let by_model = conv
            .session_usage
            .as_ref()
            .and_then(|u| u.get("usage_by_model"))
            .cloned()
            .unwrap_or(JsonValue::Null);
        obj.insert("usage_by_model".to_string(), by_model);
    } else {
        obj.insert("usage_included".to_string(), json!(false));
        obj.insert("total_cost_usd".to_string(), JsonValue::Null);
        obj.insert("usage_by_model".to_string(), JsonValue::Null);
    }

    Ok(JsonValue::Object(obj))
}

async fn create_session(
    State(state): State<Arc<AppState>>,
    request: axum::extract::Request,
) -> ServerResult<(StatusCode, Json<JsonValue>)> {
    let content_type = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();

    if content_type.starts_with("multipart/form-data") {
        let mut multipart =
            <Multipart as axum::extract::FromRequest<Arc<AppState>>>::from_request(request, &state)
                .await
                .map_err(|e| ServerError::unprocessable(format!("invalid multipart body: {e}")))?;

        let mut metadata_raw: Option<String> = None;
        let mut bundle_bytes: Option<Vec<u8>> = None;
        while let Some(field) = multipart
            .next_field()
            .await
            .map_err(|e| ServerError::bad_request(format!("multipart error: {e}")))?
        {
            match field.name() {
                Some("metadata") => {
                    metadata_raw =
                        Some(field.text().await.map_err(|e| {
                            ServerError::bad_request(format!("metadata error: {e}"))
                        })?);
                }
                Some("bundle") => {
                    bundle_bytes = Some(
                        field
                            .bytes()
                            .await
                            .map_err(|e| ServerError::bad_request(format!("bundle error: {e}")))?
                            .to_vec(),
                    );
                }
                _ => {}
            }
        }
        let meta_str = metadata_raw
            .ok_or_else(|| ServerError::unprocessable("missing 'metadata' multipart field"))?;
        let bundle = bundle_bytes
            .ok_or_else(|| ServerError::unprocessable("missing 'bundle' multipart field"))?;
        let meta: JsonValue = serde_json::from_str(&meta_str)
            .map_err(|e| ServerError::bad_request(format!("invalid metadata JSON: {e}")))?;

        let agent_id = generate_uuid_hex();
        let dest = state.artifact_dir.join("session_agents").join(&agent_id);
        let spec = extract_and_validate_bundle(&bundle, &dest).await?;
        let agent = state.agents().create(CreateAgentParams {
            agent_id: agent_id.clone(),
            name: spec
                .name
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| format!("agent-{}", &agent_id[..8])),
            bundle_location: dest.to_string_lossy().into_owned(),
            description: spec.description.clone(),
            kind: Some("user".to_string()),
            created_by: Some("local".to_string()),
        })?;

        let labels = parse_string_map(meta.get("labels"));
        let conv = state
            .conversations()
            .create_conversation(CreateConversationParams {
                agent_id: Some(agent.id.clone()),
                title: meta
                    .get("title")
                    .and_then(JsonValue::as_str)
                    .map(str::to_string),
                workspace: meta
                    .get("workspace")
                    .and_then(JsonValue::as_str)
                    .map(str::to_string),
                model_override: meta
                    .get("model_override")
                    .and_then(JsonValue::as_str)
                    .map(str::to_string),
                reasoning_effort: meta
                    .get("reasoning_effort")
                    .and_then(JsonValue::as_str)
                    .map(str::to_string),
                terminal_launch_args: parse_string_vec(meta.get("terminal_launch_args")),
                labels,
                ..Default::default()
            })?;
        state
            .session_specs
            .write()
            .await
            .insert(conv.id.clone(), spec);
        state.broadcast_session_update(json!({
            "type": "session.created",
            "session_id": conv.id,
        }));
        return Ok((
            StatusCode::CREATED,
            Json(json!({ "session_id": conv.id, "id": conv.id })),
        ));
    }

    let bytes = axum::body::to_bytes(request.into_body(), 10 * 1024 * 1024)
        .await
        .map_err(|e| ServerError::bad_request(format!("failed reading body: {e}")))?;
    let body: JsonValue = serde_json::from_slice(&bytes)?;

    let agent_id = body
        .get("agent_id")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    if let Some(ref aid) = agent_id
        && state.agents().get(aid)?.is_none()
    {
        return Err(ServerError::not_found(format!("agent {aid} not found")));
    }

    let git_branch = body
        .get("git")
        .and_then(|g| g.get("branch_name"))
        .and_then(JsonValue::as_str)
        .map(str::to_string);
    if let Some(ref branch) = git_branch {
        validate_branch_name(branch)
            .map_err(|e| ServerError::bad_request(format!("invalid git branch_name: {e}")))?;
    }

    let terminal_launch_args = parse_string_vec(body.get("terminal_launch_args"));
    if let Some(ref args) = terminal_launch_args
        && (args.len() > 64 || args.iter().any(|a| a.len() > 4096))
    {
        return Err(ServerError::bad_request(
            "terminal_launch_args exceeds bounds",
        ));
    }

    let parent_id = body
        .get("parent_session_id")
        .or_else(|| body.get("parent_conversation_id"))
        .and_then(JsonValue::as_str)
        .map(str::to_string);
    let sub_agent_name = body
        .get("sub_agent_name")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let parent_conv = parent_id
        .as_deref()
        .and_then(|pid| state.conversations().get_conversation(pid).ok().flatten());
    let agent_id = match agent_id {
        Some(aid) => Some(aid),
        None => parent_conv
            .as_ref()
            .and_then(|parent| parent.agent_id.clone()),
    };
    let workspace = body
        .get("workspace")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            parent_conv
                .as_ref()
                .and_then(|parent| parent.workspace.clone())
        });
    let host_id = match body
        .get("host_id")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(hid) => Some(hid.to_string()),
        None if workspace.is_some() => match parent_conv
            .as_ref()
            .and_then(|parent| parent.host_id.clone())
        {
            Some(hid) => Some(hid),
            None => Some(state.host_daemon.read().await.identity().host_id.clone()),
        },
        None => None,
    };
    let kind = if parent_id.is_some() {
        Some("sub_agent".to_string())
    } else {
        body.get("kind")
            .and_then(JsonValue::as_str)
            .map(str::to_string)
    };

    let harness_override = body
        .get("harness_override")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let resolved_harness = harness_override
        .as_deref()
        .and_then(|h| canonicalize_harness(Some(h)))
        .or_else(|| {
            agent_id
                .as_deref()
                .and_then(|aid| state.agents().get(aid).ok().flatten())
                .and_then(|a| {
                    crate::live_runner::load_agent_bundle(&state.artifact_dir, &a)
                        .and_then(|b| b.primary.harness)
                        .or_else(|| infer_builtin_harness(&a.name).map(str::to_string))
                })
        });
    let mut labels = parse_string_map(body.get("labels"));
    if let Some(wrapper) = resolved_harness
        .as_deref()
        .and_then(native_wrapper_for_harness)
    {
        labels
            .entry("omnigent.ui".to_string())
            .or_insert_with(|| "terminal".to_string());
        labels
            .entry("omnigent.wrapper".to_string())
            .or_insert_with(|| wrapper.to_string());
    }

    let conv = state
        .conversations()
        .create_conversation(CreateConversationParams {
            kind,
            agent_id,
            sub_agent_name,
            title: body
                .get("title")
                .and_then(JsonValue::as_str)
                .map(str::to_string),
            parent_conversation_id: parent_id,
            runner_id: body
                .get("runner_id")
                .and_then(JsonValue::as_str)
                .map(str::to_string),
            host_id,
            workspace,
            git_branch,
            terminal_launch_args,
            project_id: body
                .get("project_id")
                .and_then(JsonValue::as_str)
                .map(str::to_string),
            labels,
            reasoning_effort: body
                .get("reasoning_effort")
                .and_then(JsonValue::as_str)
                .map(str::to_string),
            model_override: body
                .get("model_override")
                .and_then(JsonValue::as_str)
                .map(str::to_string),
            cost_control_mode_override: body
                .get("cost_control_mode_override")
                .and_then(JsonValue::as_str)
                .map(str::to_string),
            subagent_routing_override: body
                .get("subagent_routing_override")
                .and_then(JsonValue::as_str)
                .map(str::to_string),
            harness_override,
            side_chat_parent_id: body
                .get("side_chat_parent_id")
                .and_then(JsonValue::as_str)
                .map(str::to_string),
            ..Default::default()
        })?;

    if let Some(initial_items) = body.get("initial_items").and_then(JsonValue::as_array)
        && !initial_items.is_empty()
    {
        let mut items = Vec::with_capacity(initial_items.len());
        for raw in initial_items {
            let item_type = raw
                .get("type")
                .and_then(JsonValue::as_str)
                .unwrap_or("message")
                .to_string();
            let resp_id = raw
                .get("response_id")
                .and_then(JsonValue::as_str)
                .map(str::to_string)
                .unwrap_or_else(generate_uuid_hex);
            items.push(NewConversationItem {
                item_type,
                status: raw
                    .get("status")
                    .and_then(JsonValue::as_str)
                    .map(str::to_string),
                response_id: resp_id,
                data: raw.clone(),
                created_by: Some("local".to_string()),
                stable_id: raw
                    .get("id")
                    .and_then(JsonValue::as_str)
                    .map(str::to_string),
                replaces_pending_id: None,
            });
        }
        state.conversations().append_items(&conv.id, &items)?;
    }

    if let Some(initial_input) = body.get("initial_input")
        && initial_input.is_object()
    {
        let _ = ingest_single_event(&state, &conv, initial_input).await?;
    }

    if let Some(ref parent) = conv.parent_conversation_id {
        state
            .publish_sse(
                parent,
                SseFrame {
                    event_name: Some("session.created".to_string()),
                    payload: json!({
                        "type": "session.created",
                        "conversation_id": parent,
                        "child_session_id": conv.id,
                        "agent_id": conv.agent_id,
                        "parent_session_id": parent,
                    }),
                    terminal: false,
                },
            )
            .await;
    }

    state.broadcast_session_update(json!({
        "type": "session.created",
        "session_id": conv.id,
    }));

    let resp = session_to_response(&state, &conv, true, true, true).await?;
    Ok((StatusCode::CREATED, Json(resp)))
}

#[derive(Debug, Deserialize)]
pub struct ListSessionsQuery {
    pub limit: Option<usize>,
    pub after: Option<String>,
    pub before: Option<String>,
    pub order: Option<String>,
    pub sort_by: Option<String>,
    pub search_query: Option<String>,
    pub include_archived: Option<bool>,
    pub visibility: Option<String>,
    pub kind: Option<String>,
}

async fn list_sessions(
    State(state): State<Arc<AppState>>,
    Query(query): Query<ListSessionsQuery>,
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
    let (include_archived, archived_only, shared_only) =
        match query.visibility.as_deref().unwrap_or("all") {
            "archived" => (true, true, false),
            "shared" => (query.include_archived.unwrap_or(false), false, true),
            _ => (query.include_archived.unwrap_or(false), false, false),
        };
    let kind = match query.kind.as_deref() {
        Some("any") => None,
        Some(k) => Some(k.to_string()),
        None => Some("default".to_string()),
    };

    let page = state
        .conversations()
        .list_conversations(ListConversationsParams {
            limit,
            after: query.after,
            before: query.before,
            kind,
            order,
            sort_by,
            search_query: query.search_query,
            accessible_by: if shared_only {
                Some("local".to_string())
            } else {
                None
            },
            shared_only,
            include_archived,
            archived_only,
            ..Default::default()
        })?;

    let mut data = Vec::with_capacity(page.data.len());
    for conv in &page.data {
        let mut item = session_to_response(&state, conv, false, true, false).await?;
        if let Some(obj) = item.as_object_mut() {
            obj.remove("items");
            obj.remove("pending_elicitations");
            obj.remove("pending_inputs");
        }
        data.push(item);
    }

    Ok(Json(json!({
        "object": "list",
        "data": data,
        "first_id": page.first_id,
        "last_id": page.last_id,
        "has_more": page.has_more,
        "page_boundary": JsonValue::Null,
    })))
}

#[derive(Debug, Deserialize)]
pub struct GetSessionQuery {
    pub include_items: Option<bool>,
    pub include_liveness: Option<bool>,
    pub include_usage: Option<bool>,
}

async fn get_session(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    Query(query): Query<GetSessionQuery>,
) -> ServerResult<(HeaderMap, Json<JsonValue>)> {
    let conv = state
        .conversations()
        .get_conversation(&id)?
        .ok_or_else(|| ServerError::not_found(format!("session {id} not found")))?;
    let body = session_to_response(
        &state,
        &conv,
        query.include_items.unwrap_or(true),
        query.include_liveness.unwrap_or(true),
        query.include_usage.unwrap_or(true),
    )
    .await?;
    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    Ok((headers, Json(body)))
}

async fn patch_session(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<JsonValue>,
) -> ServerResult<Json<JsonValue>> {
    let norm_id = normalize_uuid(&id);
    if state.conversations().get_conversation(&norm_id)?.is_none() {
        return Err(ServerError::not_found(format!("session {id} not found")));
    }

    if let Some(runner_val) = body.get("runner_id") {
        let new_runner = runner_val
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let id_bytes = uuid_to_bytes(&norm_id)?;
        state.db.with_immediate_tx("bind_runner", |tx| {
            tx.execute(
                "UPDATE omnigent_conversation_metadata SET runner_id = ?1 WHERE id = ?2",
                rusqlite::params![new_runner, id_bytes.as_slice()],
            )?;
            Ok(())
        })?;
    }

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
    let cost_control = match body.get("cost_control_mode_override") {
        None => FieldUpdate::Unchanged,
        Some(JsonValue::Null) => FieldUpdate::Clear,
        Some(JsonValue::String(s)) => FieldUpdate::Set(s.clone()),
        _ => {
            return Err(ServerError::bad_request(
                "invalid cost_control_mode_override",
            ));
        }
    };
    let harness_override = match body.get("harness_override") {
        None => FieldUpdate::Unchanged,
        Some(JsonValue::Null) => FieldUpdate::Clear,
        Some(JsonValue::String(s)) => FieldUpdate::Set(s.clone()),
        _ => return Err(ServerError::bad_request("invalid harness_override")),
    };

    let updated = state
        .conversations()
        .update_conversation(
            &norm_id,
            UpdateConversationParams {
                title: body
                    .get("title")
                    .and_then(JsonValue::as_str)
                    .map(str::to_string),
                archived: body.get("archived").and_then(JsonValue::as_bool),
                model_override,
                reasoning_effort,
                cost_control_mode_override: cost_control,
                harness_override,
                terminal_launch_args: parse_string_vec(body.get("terminal_launch_args")),
                label_updates: parse_string_map(body.get("labels")),
                ..Default::default()
            },
        )?
        .ok_or_else(|| ServerError::not_found(format!("session {id} not found")))?;

    let resp = session_to_response(&state, &updated, true, true, true).await?;
    Ok(Json(resp))
}

async fn delete_session(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> ServerResult<Json<JsonValue>> {
    let _ = state.supervisor.stop_session(&id, Some("deleted")).await;
    state.terminals.cleanup_conversation(&id);
    let deleted = state.conversations().delete_conversation(&id)?;
    if !deleted {
        return Err(ServerError::not_found(format!("session {id} not found")));
    }
    state.broadcast_session_update(json!({
        "type": "session.deleted",
        "session_id": normalize_uuid(&id),
    }));
    Ok(Json(json!({
        "id": normalize_uuid(&id),
        "deleted": true,
    })))
}

async fn fork_session(
    State(state): State<Arc<AppState>>,
    AxumPath(source_id): AxumPath<String>,
    Json(body): Json<JsonValue>,
) -> ServerResult<(StatusCode, Json<JsonValue>)> {
    let source = state
        .conversations()
        .get_conversation(&source_id)?
        .ok_or_else(|| ServerError::not_found(format!("session {source_id} not found")))?;
    if source.kind == "sub_agent" {
        return Err(ServerError::bad_request(
            "cannot fork a sub-agent session directly",
        ));
    }

    let new_agent_id = if let Some(ref aid) = source.agent_id {
        if let Some(orig) = state.agents().get(aid)? {
            let cloned_id = generate_uuid_hex();
            let cloned = state.agents().create(CreateAgentParams {
                agent_id: cloned_id,
                name: format!("{}-fork-{}", orig.name, &generate_uuid_hex()[..8]),
                bundle_location: orig.bundle_location,
                description: orig.description,
                kind: Some("user".to_string()),
                created_by: Some("local".to_string()),
            })?;
            Some(cloned.id)
        } else {
            None
        }
    } else {
        None
    };

    let all_items = state
        .conversations()
        .list_items(&source.id, 1000, None, None, SortOrder::Asc, None)?
        .data;
    let up_to_resp = body.get("up_to_response_id").and_then(JsonValue::as_str);
    let up_to_item = body.get("up_to_item_id").and_then(JsonValue::as_str);

    let kept_items: Vec<_> = if let Some(target_resp) = up_to_resp {
        let last_idx = all_items
            .iter()
            .rposition(|i| i.response_id == target_resp)
            .ok_or_else(|| {
                ServerError::bad_request(format!(
                    "up_to_response_id {target_resp:?} not found in session"
                ))
            })?;
        all_items.into_iter().take(last_idx + 1).collect()
    } else if let Some(target_item) = up_to_item {
        let norm_target = normalize_uuid(target_item);
        let last_idx = all_items
            .iter()
            .rposition(|i| i.id == norm_target || i.id == target_item)
            .ok_or_else(|| {
                ServerError::bad_request(format!(
                    "up_to_item_id {target_item:?} not found in session"
                ))
            })?;
        all_items.into_iter().take(last_idx + 1).collect()
    } else {
        all_items
    };

    let title = body
        .get("title")
        .and_then(JsonValue::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| match source.title {
            Some(ref t) if !t.is_empty() => format!("Fork of {t}"),
            _ => "Forked session".to_string(),
        });

    let fork = state
        .conversations()
        .create_conversation(CreateConversationParams {
            title: Some(title),
            agent_id: new_agent_id,
            reasoning_effort: source.reasoning_effort,
            model_override: source.model_override,
            cost_control_mode_override: source.cost_control_mode_override,
            harness_override: source.harness_override,
            terminal_launch_args: source.terminal_launch_args,
            ..Default::default()
        })?;

    if !kept_items.is_empty() {
        let new_items: Vec<NewConversationItem> = kept_items
            .into_iter()
            .map(|it| NewConversationItem {
                item_type: it.item_type,
                status: Some(it.status),
                response_id: generate_uuid_hex(),
                data: it.data,
                created_by: it.created_by,
                stable_id: None,
                replaces_pending_id: None,
            })
            .collect();
        state.conversations().append_items(&fork.id, &new_items)?;
    }

    let resp = session_to_response(&state, &fork, true, true, true).await?;
    Ok((StatusCode::CREATED, Json(resp)))
}

async fn rewind_session(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<JsonValue>,
) -> ServerResult<Json<JsonValue>> {
    let item_id = body
        .get("item_id")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ServerError::unprocessable("missing item_id"))?;
    let norm_target = normalize_uuid(item_id);

    let source = state
        .conversations()
        .get_conversation(&id)?
        .ok_or_else(|| ServerError::not_found(format!("session {id} not found")))?;
    let all_items = state
        .conversations()
        .list_items(&source.id, 1000, None, None, SortOrder::Asc, None)?
        .data;
    let idx = all_items
        .iter()
        .position(|i| i.id == norm_target || i.id == item_id)
        .ok_or_else(|| ServerError::bad_request(format!("item_id {item_id:?} not found")))?;

    let target_item = &all_items[idx];
    let prompt_text = extract_prompt_text(&target_item.data);

    let fork = state
        .conversations()
        .create_conversation(CreateConversationParams {
            title: source.title.clone(),
            agent_id: source.agent_id.clone(),
            host_id: source.host_id.clone(),
            workspace: source.workspace.clone(),
            model_override: source.model_override.clone(),
            reasoning_effort: source.reasoning_effort.clone(),
            terminal_launch_args: source.terminal_launch_args.clone(),
            labels: source.labels.clone(),
            ..Default::default()
        })?;

    if idx > 0 {
        let copied: Vec<NewConversationItem> = all_items[..idx]
            .iter()
            .map(|it| NewConversationItem {
                item_type: it.item_type.clone(),
                status: Some(it.status.clone()),
                response_id: generate_uuid_hex(),
                data: it.data.clone(),
                created_by: it.created_by.clone(),
                stable_id: None,
                replaces_pending_id: None,
            })
            .collect();
        state.conversations().append_items(&fork.id, &copied)?;
    }

    state
        .publish_sse(
            &source.id,
            SseFrame {
                event_name: Some("session.superseded".to_string()),
                payload: json!({
                    "type": "session.superseded",
                    "conversation_id": source.id,
                    "new_session_id": fork.id,
                    "reason": "rewind",
                }),
                terminal: false,
            },
        )
        .await;

    Ok(Json(json!({
        "session_id": fork.id,
        "prompt": prompt_text,
        "attachments": [],
        "attachments_incomplete": false,
    })))
}

async fn managed_host_move(
    State(_state): State<Arc<AppState>>,
    AxumPath(_id): AxumPath<String>,
) -> ServerResult<Json<JsonValue>> {
    Err(ServerError::bad_request(
        "managed sandbox provider is not configured on this server",
    ))
}

async fn switch_agent(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<JsonValue>,
) -> ServerResult<Json<JsonValue>> {
    let agent_id = body
        .get("agent_id")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ServerError::unprocessable("missing agent_id"))?;
    if state.agents().get(agent_id)?.is_none() {
        return Err(ServerError::not_found(format!(
            "agent {agent_id} not found"
        )));
    }
    let norm = normalize_uuid(&id);
    if state.conversations().get_conversation(&norm)?.is_none() {
        return Err(ServerError::not_found(format!("session {id} not found")));
    }
    let conv_bytes = uuid_to_bytes(&norm)?;
    let agent_bytes = uuid_to_bytes(agent_id)?;
    state.db.with_immediate_tx("switch_agent", |tx| {
        tx.execute(
            "UPDATE conversations SET agent_id = ?1, updated_at = ?2 WHERE id = ?3",
            rusqlite::params![agent_bytes.as_slice(), now_epoch(), conv_bytes.as_slice()],
        )?;
        Ok(())
    })?;
    let updated = state
        .conversations()
        .get_conversation(&norm)?
        .ok_or_else(|| ServerError::not_found(format!("session {id} not found")))?;
    Ok(Json(
        session_to_response(&state, &updated, false, true, false).await?,
    ))
}

async fn create_orchestrated_session(
    State(state): State<Arc<AppState>>,
    Json(body): Json<JsonValue>,
) -> ServerResult<(StatusCode, Json<JsonValue>)> {
    let parent_id = body
        .get("parent_session_id")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ServerError::unprocessable("missing parent_session_id"))?;
    let agent_name = body
        .get("agent_name")
        .or_else(|| body.get("sub_agent_name"))
        .and_then(JsonValue::as_str)
        .unwrap_or("worker");
    let harness = body
        .get("harness")
        .and_then(JsonValue::as_str)
        .unwrap_or("claude-sdk");

    let child_conv = state
        .conversations()
        .create_conversation(CreateConversationParams {
            kind: Some("sub_agent".to_string()),
            parent_conversation_id: Some(parent_id.to_string()),
            sub_agent_name: Some(agent_name.to_string()),
            title: body
                .get("title")
                .and_then(JsonValue::as_str)
                .map(str::to_string),
            agent_id: body
                .get("agent_id")
                .and_then(JsonValue::as_str)
                .map(str::to_string),
            host_id: body
                .get("host_id")
                .and_then(JsonValue::as_str)
                .map(str::to_string),
            workspace: body
                .get("workspace")
                .and_then(JsonValue::as_str)
                .map(str::to_string),
            ..Default::default()
        })?;

    let spec = SubagentSpawnSpec {
        parent_session_id: normalize_uuid(parent_id),
        child_session_id: Some(child_conv.id.clone()),
        agent_name: agent_name.to_string(),
        title: child_conv.title.clone(),
        harness: Some(harness.to_string()),
        instructions: body
            .get("prompt")
            .and_then(JsonValue::as_str)
            .map(str::to_string),
        share_policy: if body
            .get("shared")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false)
        {
            SharePolicy::NonPublic
        } else {
            SharePolicy::None
        },
        pass_history: false,
        isolated_workspace: None,
        can_spawn_children: true,
        declared_agents: Vec::new(),
    };
    let record = state.orchestrator.spawn_child(spec).await?;

    state
        .publish_sse(
            parent_id,
            SseFrame {
                event_name: Some("session.created".to_string()),
                payload: json!({
                    "type": "session.created",
                    "conversation_id": normalize_uuid(parent_id),
                    "child_conversation_id": child_conv.id,
                    "agent_id": child_conv.agent_id,
                    "sub_agent_name": agent_name,
                }),
                terminal: false,
            },
        )
        .await;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "session": session_to_response(&state, &child_conv, false, true, false).await?,
            "orchestration": record,
        })),
    ))
}

async fn list_session_projects(
    State(state): State<Arc<AppState>>,
) -> ServerResult<Json<JsonValue>> {
    let mut projects = BTreeMap::new();
    for project in crate::routes_platform::project_records(&state)? {
        if let Some(name) = project["name"].as_str() {
            projects.entry(name.to_owned()).or_insert_with(|| {
                json!({
                    "id": project["id"],
                    "name": name,
                    "icon": project["config"]["icon"].as_str(),
                    "muted": project["config"]["muted"].as_bool().unwrap_or(false),
                })
            });
        }
    }

    let legacy_names = state.db.with_read_tx("list_session_projects", |conn| {
        let mut stmt = conn.prepare(
            "SELECT DISTINCT labels.value
             FROM conversation_labels AS labels
             JOIN conversations AS sessions
               ON sessions.workspace_id = labels.workspace_id AND sessions.id = labels.conversation_id
             WHERE labels.workspace_id = ?1 AND labels.key = 'omni_project' AND sessions.archived = 0",
        )?;
        let rows = stmt
            .query_map([DEFAULT_WORKSPACE_ID], |row| row.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    })?;
    for name in legacy_names {
        projects
            .entry(name.clone())
            .or_insert_with(|| json!({ "id": null, "name": name, "icon": null, "muted": false }));
    }

    Ok(Json(json!(projects.into_values().collect::<Vec<_>>())))
}

#[derive(Debug, Deserialize)]
pub struct SessionSearchQuery {
    pub q: Option<String>,
    pub query: Option<String>,
    pub conversation_id: Option<String>,
    pub limit: Option<usize>,
}

async fn search_sessions(
    State(state): State<Arc<AppState>>,
    Query(query): Query<SessionSearchQuery>,
) -> ServerResult<Json<JsonValue>> {
    let q = query.q.or(query.query).unwrap_or_default();
    let limit = query.limit.unwrap_or(20).clamp(1, 200);
    let hits = db_search(&state.db, &q, query.conversation_id.as_deref(), limit)?;
    Ok(Json(json!({
        "object": "list",
        "data": hits,
    })))
}

async fn put_read_state(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<JsonValue>,
) -> ServerResult<Json<JsonValue>> {
    let ts = body
        .get("read_at")
        .and_then(JsonValue::as_i64)
        .unwrap_or_else(now_epoch);
    state
        .session_read_states
        .write()
        .await
        .insert(normalize_uuid(&id), ts);
    Ok(Json(
        json!({ "session_id": normalize_uuid(&id), "read_at": ts }),
    ))
}

async fn post_agent_title(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<JsonValue>,
) -> ServerResult<Json<JsonValue>> {
    let title = body
        .get("title")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ServerError::unprocessable("missing title"))?
        .to_string();
    let updated = state
        .conversations()
        .update_conversation(
            &id,
            UpdateConversationParams {
                title: Some(title.clone()),
                ..Default::default()
            },
        )?
        .ok_or_else(|| ServerError::not_found(format!("session {id} not found")))?;
    Ok(Json(
        json!({ "session_id": updated.id, "title": updated.title }),
    ))
}

async fn post_auto_title(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> ServerResult<Json<JsonValue>> {
    let conv = state
        .conversations()
        .get_conversation(&id)?
        .ok_or_else(|| ServerError::not_found(format!("session {id} not found")))?;
    let items = state
        .conversations()
        .list_items(&conv.id, 10, None, None, SortOrder::Asc, None)?
        .data;
    let derived = items
        .iter()
        .map(|i| extract_prompt_text(&i.data))
        .find(|s| !s.trim().is_empty())
        .map(|s| s.chars().take(60).collect::<String>())
        .or_else(|| conv.title.clone())
        .unwrap_or_else(|| "Untitled session".to_string());
    let updated = state
        .conversations()
        .update_conversation(
            &conv.id,
            UpdateConversationParams {
                title: Some(derived),
                ..Default::default()
            },
        )?
        .ok_or_else(|| ServerError::not_found(format!("session {id} not found")))?;
    Ok(Json(
        json!({ "session_id": updated.id, "title": updated.title }),
    ))
}

async fn reset_model_override(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> ServerResult<Json<JsonValue>> {
    let updated = state
        .conversations()
        .update_conversation(
            &id,
            UpdateConversationParams {
                model_override: FieldUpdate::Clear,
                ..Default::default()
            },
        )?
        .ok_or_else(|| ServerError::not_found(format!("session {id} not found")))?;
    Ok(Json(
        session_to_response(&state, &updated, false, true, false).await?,
    ))
}

async fn list_session_items(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    Query(query): Query<ItemsQuery>,
) -> ServerResult<Json<JsonValue>> {
    if state.conversations().get_conversation(&id)?.is_none() {
        return Err(ServerError::not_found(format!("session {id} not found")));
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

async fn get_agent_costs(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> ServerResult<Json<JsonValue>> {
    let conv = state
        .conversations()
        .get_conversation(&id)?
        .ok_or_else(|| ServerError::not_found(format!("session {id} not found")))?;
    let total = if state.config.hide_cost {
        JsonValue::Null
    } else {
        conv.session_usage
            .as_ref()
            .and_then(|u| u.get("total_cost_usd"))
            .cloned()
            .unwrap_or_else(|| json!(0.0))
    };
    Ok(Json(json!({
        "session_id": conv.id,
        "cost_hidden": state.config.hide_cost,
        "total_cost_usd": total,
        "agents": [],
    })))
}

async fn list_child_sessions(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    Query(query): Query<ListQuery>,
) -> ServerResult<Json<JsonValue>> {
    if state.conversations().get_conversation(&id)?.is_none() {
        return Err(ServerError::not_found(format!("session {id} not found")));
    }
    let page = state
        .conversations()
        .list_conversations(ListConversationsParams {
            limit: query.limit.unwrap_or(100).clamp(1, 1000),
            after: query.after,
            before: query.before,
            order: parse_sort_order(query.order.as_deref())?,
            kind: Some("sub_agent".to_owned()),
            parent_conversation_id: Some(id.clone()),
            include_archived: true,
            ..Default::default()
        })
        .map_err(|error| match error {
            DbError::StaleCursor(cursor) => ServerError::with_code(
                rh_core::ErrorCode::StaleCursor,
                format!("child-session cursor {cursor} is stale"),
            ),
            other => other.into(),
        })?;
    let ids = page
        .data
        .iter()
        .map(|child| child.id.as_str())
        .collect::<Vec<_>>();
    let previews = state
        .conversations()
        .latest_messages_for_conversations(&ids, 10)?;
    let mut data = Vec::with_capacity(page.data.len());
    for conv in &page.data {
        let mut row = session_to_response(&state, conv, false, true, false).await?;
        let pending = row["pending_elicitations"].as_array().map_or(0, Vec::len);
        let summary = child_session_summary(
            conv,
            conv.live_status.as_deref(),
            pending,
            previews
                .get(&conv.id)
                .map(Vec::as_slice)
                .unwrap_or_default(),
        );
        if let JsonValue::Object(fields) = summary
            && let JsonValue::Object(existing) = &mut row
        {
            existing.extend(fields);
        }
        data.push(row);
    }
    Ok(Json(json!({
        "object": "list",
        "data": data,
        "first_id": page.first_id,
        "last_id": page.last_id,
        "has_more": page.has_more,
    })))
}

fn child_session_summary(
    conv: &Conversation,
    live_status: Option<&str>,
    pending_count: usize,
    messages: &[ConversationItem],
) -> JsonValue {
    let (busy, task_status) = match live_status {
        Some("running" | "waiting") => (true, Some("in_progress")),
        Some("idle") => (false, Some("completed")),
        Some("failed") => (false, Some("failed")),
        _ => (false, None),
    };
    let label = |key| conv.labels.get(key).filter(|value| !value.is_empty());
    let last_error = label("omnigent.last_task_error_code")
        .zip(label("omnigent.last_task_error_message"))
        .map(|(code, message)| json!({ "code": code, "message": message }));
    let (tool, session_name) = if let Some(title) = conv.title.as_deref() {
        let parsed = title.strip_prefix("ui:").unwrap_or(title);
        parsed
            .split_once(':')
            .map_or((Some(title), None), |(agent, name)| {
                (Some(agent), Some(name))
            })
    } else {
        (conv.sub_agent_name.as_deref(), None)
    };
    let decision = label("omnigent.routing.decision_id");
    json!({
        "object": "child_session",
        "id": conv.id,
        "parent_session_id": conv.parent_conversation_id,
        "title": conv.title,
        "labels": conv.labels,
        "tool": tool,
        "session_name": session_name,
        "task_summary": conv.task_summary,
        "busy": busy,
        "current_task_status": if last_error.is_some() { Some("failed") } else { task_status },
        "last_task_error": last_error,
        "last_message_preview": child_message_preview(messages),
        "pending_elicitations_count": pending_count,
        "routing_decision_id": decision,
        "routed_model": decision.and(conv.model_override.as_ref()),
    })
}

/// Mirror a child's lifecycle edge onto its parent's Agents panel stream.
pub(crate) async fn publish_child_session_update(
    state: &AppState,
    child_id: &str,
    status: Option<&str>,
) {
    let store = state.conversations();
    let Ok(Some(conv)) = store.get_conversation(child_id) else {
        return;
    };
    let Some(parent) = conv.parent_conversation_id.as_deref() else {
        return;
    };
    let messages = match store.latest_messages_for_conversations(&[&conv.id], 10) {
        Ok(messages) => messages,
        Err(error) => {
            tracing::warn!(%error, "could not read child session preview for live update");
            Default::default()
        }
    };
    let pending_count = state
        .elicitations
        .read()
        .await
        .values()
        .filter(|entry| entry.session_id == conv.id && entry.resolved.is_none())
        .count();
    let summary = child_session_summary(
        &conv,
        status.or(conv.live_status.as_deref()),
        pending_count,
        messages
            .get(&conv.id)
            .map(Vec::as_slice)
            .unwrap_or_default(),
    );
    state
        .publish_sse(
            parent,
            SseFrame {
                event_name: Some("session.child_session.updated".to_owned()),
                payload: json!({
                    "type": "session.child_session.updated",
                    "conversation_id": parent,
                    "child_session_id": conv.id,
                    "child": summary,
                }),
                terminal: false,
            },
        )
        .await;
}

fn child_message_preview(items: &[ConversationItem]) -> Option<String> {
    const PREVIEW_LIMIT: usize = 150;
    items.iter().find_map(|item| {
        if item.data["is_meta"].as_bool().unwrap_or(false) {
            return None;
        }
        let text = item.data["content"]
            .as_array()?
            .iter()
            .filter(|block| matches!(block["type"].as_str(), Some("input_text" | "output_text")))
            .filter_map(|block| block["text"].as_str())
            .flat_map(str::split_whitespace)
            .collect::<Vec<_>>()
            .join(" ");
        if text.is_empty() {
            return None;
        }
        if let Some((end, _)) = text.char_indices().nth(PREVIEW_LIMIT) {
            let mut preview = text[..end].trim_end().to_owned();
            preview.push('…');
            return Some(preview);
        }
        Some(text)
    })
}

async fn list_side_chats(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> ServerResult<Json<JsonValue>> {
    let norm = normalize_uuid(&id);
    let page = state
        .conversations()
        .list_conversations(ListConversationsParams {
            limit: 100,
            kind: None,
            include_archived: true,
            ..Default::default()
        })?;
    let mut data = Vec::new();
    for conv in &page.data {
        if conv.side_chat_parent_id.as_deref() == Some(norm.as_str()) {
            data.push(session_to_response(&state, conv, false, true, false).await?);
        }
    }
    Ok(Json(json!({
        "object": "list",
        "data": data,
    })))
}

async fn get_labels(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> ServerResult<Json<JsonValue>> {
    let conv = state
        .conversations()
        .get_conversation(&id)?
        .ok_or_else(|| ServerError::not_found(format!("session {id} not found")))?;
    Ok(Json(json!({ "labels": conv.labels })))
}

async fn put_labels(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<JsonValue>,
) -> ServerResult<Json<JsonValue>> {
    let label_updates = parse_string_map(body.get("labels").or(Some(&body)));
    let updated = state
        .conversations()
        .update_conversation(
            &id,
            UpdateConversationParams {
                label_updates,
                ..Default::default()
            },
        )?
        .ok_or_else(|| ServerError::not_found(format!("session {id} not found")))?;
    Ok(Json(json!({ "labels": updated.labels })))
}

async fn delete_labels(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> ServerResult<Json<JsonValue>> {
    let norm = normalize_uuid(&id);
    let conv_bytes = uuid_to_bytes(&norm)?;
    state.db.with_immediate_tx("delete_labels", |tx| {
        tx.execute(
            "DELETE FROM conversation_labels WHERE conversation_id = ?1",
            rusqlite::params![conv_bytes.as_slice()],
        )?;
        Ok(())
    })?;
    Ok(Json(json!({ "labels": {} })))
}

async fn get_repository_branches(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> ServerResult<Json<JsonValue>> {
    let conv = state
        .conversations()
        .get_conversation(&id)?
        .ok_or_else(|| ServerError::not_found(format!("session {id} not found")))?;
    let mut repos = Vec::new();
    if let Some(ref ws) = conv.workspace {
        repos.push(json!({
            "url": ws,
            "branch": conv.git_branch,
            "pushed": JsonValue::Null,
        }));
    }
    Ok(Json(json!({ "repositories": repos })))
}

async fn post_events(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    body_bytes: Bytes,
) -> ServerResult<(StatusCode, Json<JsonValue>)> {
    if body_bytes.len() > MAX_SESSION_EVENT_REQUEST_BYTES {
        return Err(ServerError::payload_too_large(format!(
            "request body {} bytes exceeds {} byte limit",
            body_bytes.len(),
            MAX_SESSION_EVENT_REQUEST_BYTES
        )));
    }
    let conv = state
        .conversations()
        .get_conversation(&id)?
        .ok_or_else(|| ServerError::not_found(format!("session {id} not found")))?;

    let payload: JsonValue = serde_json::from_slice(&body_bytes)?;
    match payload {
        JsonValue::Array(events) => {
            if events.is_empty() || events.len() > MAX_SESSION_EVENT_BATCH_EVENTS {
                return Err(ServerError::bad_request(format!(
                    "event batch length must be 1..={MAX_SESSION_EVENT_BATCH_EVENTS}"
                )));
            }
            encode_session_event_batch_checked(&events)?;
            let mut acks = Vec::with_capacity(events.len());
            for ev in &events {
                acks.push(ingest_single_event(&state, &conv, ev).await?);
            }
            Ok((StatusCode::ACCEPTED, Json(JsonValue::Array(acks))))
        }
        JsonValue::Object(_) => {
            encode_session_event_batch_checked(std::slice::from_ref(&payload))?;
            let ack = ingest_single_event(&state, &conv, &payload).await?;
            Ok((StatusCode::ACCEPTED, Json(ack)))
        }
        _ => Err(ServerError::unprocessable(
            "event body must be a JSON object or array of events",
        )),
    }
}

async fn ingest_single_event(
    state: &Arc<AppState>,
    conv: &Conversation,
    ev: &JsonValue,
) -> ServerResult<JsonValue> {
    let event_type = ev
        .get("type")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ServerError::bad_request("event missing required 'type' field"))?;
    let data = ev.get("data").cloned().unwrap_or_else(|| json!({}));
    if !data.is_object() {
        return Err(ServerError::bad_request("event 'data' must be an object"));
    }

    match event_type {
        "message" | "function_call" | "function_call_output" | "reasoning" | "tool_result" => {
            let item_type = if event_type == "tool_result" {
                "function_call_output"
            } else {
                event_type
            };
            if item_type == "message" && state.live_runner.is_running(&conv.id).await {
                let pending_id = format!("pending_{}", generate_uuid_hex());
                let entry = PendingInputEntry {
                    pending_id: pending_id.clone(),
                    content: normalize_user_message_data(&data),
                    created_by: Some("local".to_string()),
                    created_at: now_epoch(),
                };
                state
                    .pending_inputs
                    .write()
                    .await
                    .entry(rh_db::normalize_uuid(&conv.id))
                    .or_default()
                    .push(entry);
                return Ok(json!({ "queued": true, "pending_id": pending_id }));
            }

            let response_id = data
                .get("response_id")
                .and_then(JsonValue::as_str)
                .map(str::to_string)
                .unwrap_or_else(generate_uuid_hex);
            let mut item_data = data.clone();
            if let Some(obj) = item_data.as_object_mut() {
                obj.entry("type".to_string())
                    .or_insert_with(|| json!(item_type));
                if item_type == "message" {
                    obj.entry("role".to_string())
                        .or_insert_with(|| json!("user"));
                }
            }
            let is_user_msg = item_type == "message"
                && item_data.get("role").and_then(JsonValue::as_str) == Some("user");
            if is_user_msg {
                item_data = normalize_user_message_data(&item_data);
            }
            let prompt_text = if is_user_msg {
                extract_prompt_text(&item_data)
            } else {
                String::new()
            };
            let appended = state.conversations().append_items(
                &conv.id,
                &[NewConversationItem {
                    item_type: item_type.to_string(),
                    status: Some("completed".to_string()),
                    response_id,
                    data: item_data,
                    created_by: Some("local".to_string()),
                    stable_id: ev.get("id").and_then(JsonValue::as_str).map(str::to_string),
                    replaces_pending_id: ev
                        .get("replaces_pending_id")
                        .and_then(JsonValue::as_str)
                        .map(str::to_string),
                }],
            )?;
            let first = &appended[0];
            publish_conversation_item_sse(state, &conv.id, first, None).await;
            if is_user_msg && !prompt_text.trim().is_empty() {
                state
                    .live_runner
                    .enqueue_or_start_turn(Arc::clone(state), conv.id.clone(), prompt_text)
                    .await;
            }
            Ok(json!({ "queued": true, "item_id": first.id }))
        }
        "external_conversation_item" => {
            let data = if data.is_null() {
                ev.get("item").unwrap_or(&JsonValue::Null)
            } else {
                &data
            };
            let item_type = data
                .get("type")
                .and_then(JsonValue::as_str)
                .unwrap_or("message")
                .to_string();
            let response_id = data
                .get("response_id")
                .and_then(JsonValue::as_str)
                .map(str::to_string)
                .unwrap_or_else(generate_uuid_hex);
            let stable_id = data
                .get("source_id")
                .or_else(|| data.get("id"))
                .and_then(JsonValue::as_str)
                .map(str::to_string);
            let is_user_msg = item_type == "message"
                && data.get("role").and_then(JsonValue::as_str) == Some("user");
            let normalized_data = if is_user_msg {
                normalize_user_message_data(data)
            } else {
                data.clone()
            };
            let appended = state.conversations().append_items(
                &conv.id,
                &[NewConversationItem {
                    item_type,
                    status: Some("completed".to_string()),
                    response_id,
                    data: normalized_data,
                    created_by: Some(if is_user_msg { "local" } else { "runner" }.to_string()),
                    stable_id,
                    replaces_pending_id: None,
                }],
            )?;
            let first = &appended[0];
            publish_conversation_item_sse(state, &conv.id, first, None).await;
            Ok(json!({ "queued": false, "item_id": first.id }))
        }
        "external_output_text_delta" => {
            let delta = data
                .get("delta")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| {
                    ServerError::bad_request("external_output_text_delta requires delta")
                })?;
            state
                .publish_sse(
                    &conv.id,
                    SseFrame {
                        event_name: Some("response.output_text.delta".to_string()),
                        payload: json!({
                            "type": "response.output_text.delta",
                            "delta": delta,
                        }),
                        terminal: false,
                    },
                )
                .await;
            Ok(json!({ "queued": false }))
        }
        "external_session_status" => {
            let status = data
                .get("status")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| {
                    ServerError::bad_request("external_session_status requires status")
                })?;
            if !matches!(status, "idle" | "running" | "waiting" | "failed") {
                return Err(ServerError::bad_request(format!(
                    "invalid status: {status}"
                )));
            }
            state.metadata().set_live_status(&conv.id, status)?;
            let is_terminal = data
                .get("done")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
            state
                .publish_sse(
                    &conv.id,
                    SseFrame {
                        event_name: Some("session.status".to_string()),
                        payload: json!({
                            "type": "session.status",
                            "conversation_id": conv.id,
                            "status": status,
                            "data": { "status": status },
                        }),
                        terminal: is_terminal,
                    },
                )
                .await;
            publish_child_session_update(state, &conv.id, Some(status)).await;
            Ok(json!({ "queued": false }))
        }
        "retry_session" => crate::live_runner::recover_native_terminal(state, conv).await,
        "interrupt" => {
            let keep_stream = crate::live_runner::has_shared_native_terminal(state, conv);
            let _ = state.live_runner.cancel(&conv.id).await;
            let _ = crate::live_runner::interrupt_shared_native_terminal(state, conv);
            let _ = state
                .supervisor
                .interrupt_turn(&conv.id, Some("user_interrupt"))
                .await;
            state.pending_inputs.write().await.remove(&conv.id);
            state.metadata().set_live_status(&conv.id, "idle")?;
            let now = now_epoch();
            state
                .publish_sse(
                    &conv.id,
                    SseFrame {
                        event_name: Some("response.incomplete".to_string()),
                        payload: json!({
                            "type": "response.incomplete",
                            "reason": "user_interrupt",
                        }),
                        terminal: false,
                    },
                )
                .await;
            state
                .publish_sse(
                    &conv.id,
                    SseFrame {
                        event_name: Some("session.interrupted".to_string()),
                        payload: json!({
                            "type": "session.interrupted",
                            "data": { "requested_at": now },
                        }),
                        terminal: !keep_stream,
                    },
                )
                .await;
            publish_child_session_update(state, &conv.id, Some("idle")).await;
            Ok(json!({ "queued": false }))
        }
        "stop_session" => {
            let _ = state.live_runner.cancel(&conv.id).await;
            let _ = state
                .supervisor
                .stop_session(&conv.id, Some("stop_session"))
                .await;
            state.pending_inputs.write().await.remove(&conv.id);
            state.terminals.cleanup_conversation(&conv.id);
            state.metadata().set_live_status(&conv.id, "idle")?;
            state
                .publish_sse(
                    &conv.id,
                    SseFrame {
                        event_name: Some("session.status".to_string()),
                        payload: json!({
                            "type": "session.status",
                            "conversation_id": conv.id,
                            "status": "idle",
                            "data": { "status": "idle" },
                        }),
                        terminal: true,
                    },
                )
                .await;
            publish_child_session_update(state, &conv.id, Some("idle")).await;
            Ok(json!({ "queued": false }))
        }
        "compact" => {
            let resp_id = generate_uuid_hex();
            state.conversations().append_items(
                &conv.id,
                &[NewConversationItem {
                    item_type: "compaction".to_string(),
                    status: Some("completed".to_string()),
                    response_id: resp_id,
                    data: json!({"type": "compaction", "summary": "Session context compacted"}),
                    created_by: Some("server".to_string()),
                    stable_id: None,
                    replaces_pending_id: None,
                }],
            )?;
            Ok(json!({ "queued": false }))
        }
        "clear" => {
            let new_conv = state
                .conversations()
                .create_conversation(CreateConversationParams {
                    title: conv.title.clone(),
                    agent_id: conv.agent_id.clone(),
                    host_id: conv.host_id.clone(),
                    workspace: conv.workspace.clone(),
                    model_override: conv.model_override.clone(),
                    reasoning_effort: conv.reasoning_effort.clone(),
                    ..Default::default()
                })?;
            state
                .publish_sse(
                    &conv.id,
                    SseFrame {
                        event_name: Some("session.superseded".to_string()),
                        payload: json!({
                            "type": "session.superseded",
                            "conversation_id": conv.id,
                            "new_session_id": new_conv.id,
                            "reason": "clear",
                        }),
                        terminal: true,
                    },
                )
                .await;
            Ok(json!({ "queued": false, "session_id": new_conv.id }))
        }
        "mcp_elicitation" => {
            let elicitation_id = format!("elic_{}", generate_uuid_hex());
            let message = data
                .get("message")
                .and_then(JsonValue::as_str)
                .unwrap_or("Approval requested")
                .to_string();
            let requested_schema = data.get("requestedSchema").cloned();
            let entry = PendingElicitation {
                id: elicitation_id.clone(),
                session_id: conv.id.clone(),
                message: message.clone(),
                requested_schema: requested_schema.clone(),
                created_at: now_epoch(),
                resolved: None,
                waiters: Vec::new(),
            };
            state
                .elicitations
                .write()
                .await
                .insert(elicitation_id.clone(), entry);
            state
                .metadata()
                .set_pending_elicitation_count(&conv.id, Some(1))?;
            state
                .publish_sse(
                    &conv.id,
                    SseFrame {
                        event_name: Some("response.elicitation_request".to_string()),
                        payload: json!({
                            "type": "response.elicitation_request",
                            "elicitation_id": elicitation_id,
                            "params": {
                                "message": message,
                                "requestedSchema": requested_schema,
                                "target_session_id": conv.id,
                            }
                        }),
                        terminal: false,
                    },
                )
                .await;
            publish_child_session_update(state, &conv.id, None).await;
            Ok(json!({ "queued": false, "elicitation_id": elicitation_id }))
        }
        "external_background_work" => {
            let running = data.get("running").and_then(JsonValue::as_bool);
            state.metadata().update_live_state(
                &conv.id,
                LiveStateUpdate {
                    background_work_running: match running {
                        Some(b) => FieldUpdate::Set(b),
                        None => FieldUpdate::Unchanged,
                    },
                    ..Default::default()
                },
            )?;
            Ok(json!({ "queued": false }))
        }
        "subagent.status" => {
            if data.get("idle").and_then(JsonValue::as_bool) != Some(true) {
                return Err(ServerError::bad_request(
                    "subagent.status requires idle: true",
                ));
            }
            state.metadata().set_live_status(&conv.id, "idle")?;
            let _ = state
                .orchestrator
                .update_child_status(&conv.id, ChildSessionStatus::Completed, None)
                .await;
            if let Some(ref parent_id) = conv.parent_conversation_id {
                let _ = state
                    .orchestrator
                    .send_message(
                        &conv.id,
                        parent_id,
                        SubagentMessageKind::StatusUpdate,
                        "subagent idle",
                        data.clone(),
                    )
                    .await;
            }
            publish_child_session_update(state, &conv.id, Some("idle")).await;
            Ok(json!({ "queued": false }))
        }
        "external_session_usage" => {
            let conv_bytes = uuid_to_bytes(&conv.id)?;
            let encoded = rh_db::encode(Some(&serde_json::to_string(&data)?))?;
            state.db.with_immediate_tx("save_usage", |tx| {
                tx.execute(
                    "UPDATE omnigent_conversation_metadata SET session_usage = ?1 WHERE id = ?2",
                    rusqlite::params![encoded.as_deref(), conv_bytes.as_slice()],
                )?;
                Ok(())
            })?;
            state
                .publish_sse(
                    &conv.id,
                    SseFrame {
                        event_name: Some("session.usage".to_string()),
                        payload: json!({
                            "type": "session.usage",
                            "conversation_id": conv.id,
                            "data": data,
                        }),
                        terminal: false,
                    },
                )
                .await;
            Ok(json!({ "queued": false }))
        }
        "external_reasoning_effort_change" => {
            let effort = data
                .get("reasoning_effort")
                .and_then(JsonValue::as_str)
                .map(str::to_string);
            state.conversations().update_conversation(
                &conv.id,
                UpdateConversationParams {
                    reasoning_effort: match effort {
                        Some(ref s) => FieldUpdate::Set(s.clone()),
                        None => FieldUpdate::Clear,
                    },
                    ..Default::default()
                },
            )?;
            state
                .publish_sse(
                    &conv.id,
                    SseFrame {
                        event_name: Some("session.reasoning_effort".to_string()),
                        payload: json!({
                            "type": "session.reasoning_effort",
                            "conversation_id": conv.id,
                            "reasoning_effort": effort,
                        }),
                        terminal: false,
                    },
                )
                .await;
            Ok(json!({ "queued": false }))
        }
        "external_codex_collaboration_mode_change" => {
            let mode = data
                .get("mode")
                .and_then(JsonValue::as_str)
                .unwrap_or("default")
                .to_string();
            let mut labels = BTreeMap::new();
            labels.insert(
                "omnigent.codex_native.collaboration_mode".to_string(),
                mode.clone(),
            );
            state.conversations().update_conversation(
                &conv.id,
                UpdateConversationParams {
                    label_updates: labels,
                    ..Default::default()
                },
            )?;
            state
                .publish_sse(
                    &conv.id,
                    SseFrame {
                        event_name: Some("session.collaboration_mode".to_string()),
                        payload: json!({
                            "type": "session.collaboration_mode",
                            "conversation_id": conv.id,
                            "mode": mode,
                        }),
                        terminal: false,
                    },
                )
                .await;
            Ok(json!({ "queued": false }))
        }
        "external_compaction_status" => {
            let status = data
                .get("status")
                .and_then(JsonValue::as_str)
                .unwrap_or("completed");
            let event_name = format!("response.compaction.{status}");
            state
                .publish_sse(
                    &conv.id,
                    SseFrame {
                        event_name: Some(event_name.clone()),
                        payload: json!({ "type": event_name, "status": status }),
                        terminal: false,
                    },
                )
                .await;
            Ok(json!({ "queued": false }))
        }
        "external_session_todos" => {
            let mut next_state = conv.session_state.clone().unwrap_or_else(|| json!({}));
            if let Some(obj) = next_state.as_object_mut() {
                obj.insert(
                    "todos".to_string(),
                    data.get("todos").cloned().unwrap_or_else(|| json!([])),
                );
            }
            state.metadata().set_session_state(&conv.id, &next_state)?;
            state
                .publish_sse(
                    &conv.id,
                    SseFrame {
                        event_name: Some("session.todos".to_string()),
                        payload: json!({
                            "type": "session.todos",
                            "conversation_id": conv.id,
                            "todos": next_state.get("todos").cloned().unwrap_or_else(|| json!([])),
                        }),
                        terminal: false,
                    },
                )
                .await;
            Ok(json!({ "queued": false }))
        }
        other => Err(ServerError::bad_request(format!(
            "unknown session event type: {other:?}"
        ))),
    }
}

async fn stream_session(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> ServerResult<Sse<impl Stream<Item = Result<Event, Infallible>>>> {
    if state.conversations().get_conversation(&id)?.is_none() {
        return Err(ServerError::not_found(format!("session {id} not found")));
    }
    // Live-tail ONLY: subscribe without replaying historical DB items.
    let tx = state.get_or_create_stream(&id).await;
    let rx = tx.subscribe();

    enum StreamState {
        Live(broadcast::Receiver<SseFrame>),
        EmitDone,
        Closed,
    }

    let s = stream::unfold(StreamState::Live(rx), |st| async move {
        match st {
            StreamState::Closed => None,
            StreamState::EmitDone => {
                let ev = Event::default().data("[DONE]");
                Some((Ok(ev), StreamState::Closed))
            }
            StreamState::Live(mut rx) => loop {
                match rx.recv().await {
                    Ok(frame) => {
                        let json_str = serde_json::to_string(&frame.payload)
                            .unwrap_or_else(|_| "{}".to_string());
                        let ev = match frame.event_name {
                            // The web stream parser dispatches from the data line.
                            Some(name) => Event::default().event(name).data(json_str),
                            None => Event::default().data(json_str),
                        };
                        let next = if frame.terminal {
                            StreamState::EmitDone
                        } else {
                            StreamState::Live(rx)
                        };
                        return Some((Ok(ev), next));
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => {
                        let ev = Event::default().data("[DONE]");
                        return Some((Ok(ev), StreamState::Closed));
                    }
                }
            },
        }
    });

    Ok(Sse::new(s).keep_alive(KeepAlive::new().interval(Duration::from_secs(15))))
}

async fn recovery_admit(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<JsonValue>,
) -> ServerResult<Json<JsonValue>> {
    if state.conversations().get_conversation(&id)?.is_none() {
        return Err(ServerError::not_found(format!("session {id} not found")));
    }
    let norm = normalize_uuid(&id);
    let record = json!({
        "admitted": true,
        "session_id": norm,
        "recovery_id": body.get("recovery_id").cloned().unwrap_or(JsonValue::Null),
        "runner_id": body.get("runner_id").cloned().unwrap_or(JsonValue::Null),
        "admitted_at": now_epoch(),
    });
    state
        .recovery_admissions
        .write()
        .await
        .insert(norm, record.clone());
    Ok(Json(record))
}

async fn get_elicitation(
    State(state): State<Arc<AppState>>,
    AxumPath((id, eid)): AxumPath<(String, String)>,
) -> ServerResult<Json<JsonValue>> {
    let norm = normalize_uuid(&id);
    let guard = state.elicitations.read().await;
    let entry = guard
        .get(&eid)
        .filter(|e| e.session_id == norm)
        .ok_or_else(|| ServerError::not_found(format!("elicitation {eid} not found")))?;
    Ok(Json(json!({
        "elicitation_id": entry.id,
        "session_id": entry.session_id,
        "message": entry.message,
        "requested_schema": entry.requested_schema,
        "created_at": entry.created_at,
        "resolved": entry.resolved,
    })))
}

async fn resolve_elicitation(
    State(state): State<Arc<AppState>>,
    AxumPath((id, eid)): AxumPath<(String, String)>,
    Json(body): Json<JsonValue>,
) -> ServerResult<(StatusCode, Json<JsonValue>)> {
    let norm = normalize_uuid(&id);
    if state.conversations().get_conversation(&norm)?.is_none() {
        return Err(ServerError::not_found(format!("session {id} not found")));
    }
    let action = body
        .get("action")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ServerError::unprocessable("missing action field"))?;
    if !matches!(action, "accept" | "decline" | "cancel") {
        return Err(ServerError::unprocessable(format!(
            "invalid action {action:?}; expected accept, decline, or cancel"
        )));
    }
    let verdict = ElicitationVerdict {
        action: action.to_string(),
        content: body.get("content").cloned(),
        resolved_at: now_epoch(),
    };

    {
        let mut guard = state.elicitations.write().await;
        if let Some(entry) = guard.get_mut(&eid) {
            if entry.session_id != norm {
                return Err(ServerError::not_found(format!(
                    "elicitation {eid} not found"
                )));
            }
            entry.resolved = Some(verdict.clone());
            for tx in entry.waiters.drain(..) {
                let _ = tx.send(verdict.clone());
            }
        }
    }

    let _ = state
        .metadata()
        .set_pending_elicitation_count(&norm, Some(0));
    state
        .publish_sse(
            &norm,
            SseFrame {
                event_name: Some("response.elicitation_resolved".to_string()),
                payload: json!({
                    "type": "response.elicitation_resolved",
                    "elicitation_id": eid,
                    "action": action,
                    "content": body.get("content").cloned().unwrap_or(JsonValue::Null),
                }),
                terminal: false,
            },
        )
        .await;

    publish_child_session_update(&state, &norm, None).await;
    Ok((StatusCode::ACCEPTED, Json(json!({ "queued": false }))))
}

async fn invoke_hook(
    State(state): State<Arc<AppState>>,
    AxumPath((id, hook_name)): AxumPath<(String, String)>,
    Json(body): Json<JsonValue>,
) -> ServerResult<Json<JsonValue>> {
    let norm = normalize_uuid(&id);
    if state.conversations().get_conversation(&norm)?.is_none() {
        return Err(ServerError::not_found(format!("session {id} not found")));
    }
    let tool_name = body
        .get("tool_name")
        .and_then(JsonValue::as_str)
        .unwrap_or(&hook_name);
    let tool_input = body.get("tool_input").cloned().unwrap_or_else(|| json!({}));
    let mut engines = state.session_policies.write().await;
    let engine = engines
        .entry(norm.clone())
        .or_insert_with(|| PolicyEngine::new(norm.clone()));
    let (res, cache_ttl) =
        engine.evaluate_native_pre_tool(tool_name, tool_input, now_epoch() as f64, 0.0);
    Ok(Json(json!({
        "hook": hook_name,
        "decision": format!("{:?}", res.decision).to_uppercase(),
        "reason": res.reason,
        "allow_cache_ttl": cache_ttl,
    })))
}

async fn evaluate_session_policy(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<JsonValue>,
) -> ServerResult<Json<JsonValue>> {
    let norm = normalize_uuid(&id);
    if state.conversations().get_conversation(&norm)?.is_none() {
        return Err(ServerError::not_found(format!("session {id} not found")));
    }

    let phase_str = body
        .get("phase")
        .and_then(JsonValue::as_str)
        .unwrap_or("tool_call");
    let phase = match phase_str {
        "request" => Phase::Request,
        "response" => Phase::Response,
        "tool_call" => Phase::ToolCall,
        "tool_result" => Phase::ToolResult,
        other => {
            return Err(ServerError::bad_request(format!(
                "invalid policy phase: {other}"
            )));
        }
    };
    let tool_name = body.get("tool_name").and_then(JsonValue::as_str);
    let data = body.get("data").cloned().unwrap_or_else(|| json!({}));

    let mut engines = state.session_policies.write().await;
    let engine = engines
        .entry(norm.clone())
        .or_insert_with(|| PolicyEngine::new(norm.clone()));

    let res = match phase {
        Phase::ToolCall => {
            let t = tool_name.unwrap_or("unknown");
            engine.evaluate_pre_tool(t, data)
        }
        Phase::ToolResult => {
            let t = tool_name.unwrap_or("unknown");
            engine.evaluate_post_tool(t, data, None)
        }
        Phase::Request | Phase::LlmRequest => {
            engine.evaluate(EvaluationContext::new(Phase::Request, data))
        }
        Phase::Response | Phase::LlmResponse => {
            engine.evaluate(EvaluationContext::new(Phase::Response, data))
        }
    };

    let decision_str = match res.decision {
        PolicyDecision::Allow => "ALLOW",
        PolicyDecision::Deny => "DENY",
        PolicyDecision::Ask => "ASK",
    };

    Ok(Json(json!({
        "decision": decision_str,
        "reason": res.reason,
        "deciding_policy": res.deciding_policy(),
        "labels": engine.labels(),
    })))
}

async fn get_codex_goal(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> ServerResult<Json<JsonValue>> {
    let norm = normalize_uuid(&id);
    let guard = state.codex_goals.read().await;
    let goal = guard.get(&norm).cloned().unwrap_or_else(
        || json!({ "session_id": norm, "goal": JsonValue::Null, "status": "idle" }),
    );
    Ok(Json(goal))
}

async fn put_codex_goal(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<JsonValue>,
) -> ServerResult<Json<JsonValue>> {
    let norm = normalize_uuid(&id);
    let mut goal = body;
    if let Some(obj) = goal.as_object_mut() {
        obj.insert("session_id".to_string(), json!(norm));
        obj.entry("status".to_string())
            .or_insert_with(|| json!("active"));
    }
    state.codex_goals.write().await.insert(norm, goal.clone());
    Ok(Json(goal))
}

async fn delete_codex_goal(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> ServerResult<Json<JsonValue>> {
    let norm = normalize_uuid(&id);
    state.codex_goals.write().await.remove(&norm);
    Ok(Json(json!({ "session_id": norm, "deleted": true })))
}

async fn patch_codex_goal_status(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<JsonValue>,
) -> ServerResult<Json<JsonValue>> {
    let norm = normalize_uuid(&id);
    let mut guard = state.codex_goals.write().await;
    let entry = guard
        .entry(norm.clone())
        .or_insert_with(|| json!({ "session_id": norm }));
    if let Some(obj) = entry.as_object_mut()
        && let Some(status) = body.get("status")
    {
        obj.insert("status".to_string(), status.clone());
    }
    Ok(Json(entry.clone()))
}

fn parse_string_map(raw: Option<&JsonValue>) -> BTreeMap<String, String> {
    raw.and_then(JsonValue::as_object)
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect()
        })
        .unwrap_or_default()
}

fn parse_string_vec(raw: Option<&JsonValue>) -> Option<Vec<String>> {
    raw.and_then(JsonValue::as_array).map(|arr| {
        arr.iter()
            .filter_map(JsonValue::as_str)
            .map(str::to_string)
            .collect()
    })
}

fn extract_prompt_text(data: &JsonValue) -> String {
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

async fn list_session_pull_requests(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> ServerResult<Json<JsonValue>> {
    if state.conversations().get_conversation(&id)?.is_none() {
        return Err(ServerError::not_found(format!("session {id} not found")));
    }
    Ok(Json(json!({
        "object": "list",
        "data": [],
        "has_more": false,
    })))
}

async fn get_session_agent(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> ServerResult<Json<JsonValue>> {
    let conv = state
        .conversations()
        .get_conversation(&id)?
        .ok_or_else(|| ServerError::not_found(format!("session {id} not found")))?;
    let aid = conv
        .agent_id
        .as_deref()
        .ok_or_else(|| ServerError::not_found(format!("session {id} has no assigned agent")))?;
    let agent = state
        .agents()
        .get(aid)?
        .ok_or_else(|| ServerError::not_found(format!("agent {aid} not found")))?;
    let loaded = crate::live_runner::load_agent_bundle(&state.artifact_dir, &agent);
    let config_json = loaded
        .as_ref()
        .map(|b| b.to_config_json(&agent.name, agent.description.as_deref()))
        .unwrap_or_else(|| {
            json!({
                "spec_version": 1,
                "name": agent.name,
                "description": agent.description,
            })
        });
    Ok(Json(json!({
        "id": agent.id,
        "agent_id": agent.id,
        "name": agent.name,
        "description": agent.description,
        "harness": crate::live_runner::resolve_effective_harness(&conv, loaded.as_ref()),
        "sub_agent_name": conv.sub_agent_name,
        "config": config_json,
    })))
}
