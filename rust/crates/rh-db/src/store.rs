//! Semantic operation-named persistence stores for Rust Harness.

use std::collections::{BTreeMap, HashMap, HashSet};

use rusqlite::types::Value as SqlValue;
use rusqlite::{Connection, OptionalExtension, ToSql, params};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::Db;
use crate::codecs::{
    decode_agent_kind, decode_item_status, decode_item_type, decode_opt_uuid_ref,
    decode_policy_scope, decode_policy_type, decode_scheduled_task_execution_target,
    decode_scheduled_task_kind, decode_scheduled_task_run_status,
    decode_scheduled_task_session_mode, decode_scheduled_task_state, decode_session_live_status,
    decode_uuid_ref, encode_agent_kind, encode_conversation_kind, encode_item_status,
    encode_item_type, encode_policy_scope, encode_policy_type,
    encode_scheduled_task_execution_target, encode_scheduled_task_kind,
    encode_scheduled_task_run_status, encode_scheduled_task_session_mode,
    encode_scheduled_task_state, encode_session_live_status, generate_uuid_hex, normalize_uuid,
    now_epoch, policy_name_cksum, uuid_to_bytes,
};
use crate::compression::{decode_sqlite_value, encode as compress_encode};
use crate::error::{DbError, Result};
use crate::schema::is_legacy_standalone_fts;
use crate::search::{extract_search_text_value, strip_nul_bytes};

/// Default single-tenant workspace partition ID.
pub const DEFAULT_WORKSPACE_ID: i64 = 0;

/// Reserved response ID for queued messages waiting for session startup.
pub const PENDING_INPUT_RESPONSE_ID: &str = "pending_input";

/// Maximum pending input items queued per conversation.
pub const MAX_PENDING_INPUTS: usize = 100;

/// Maximum label value length in characters/bytes.
pub const LABEL_VALUE_MAX_LEN: usize = 256;

/// Reserved label key recording when a conversation was archived.
pub const ARCHIVED_AT_LABEL_KEY: &str = "omnigent.archived_at";

/// Minimum permission level representing ownership.
pub const LEVEL_OWNER: i64 = 3;

/// Cursor-paginated list response matching upstream `PagedList`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PagedList<T> {
    /// Page items in requested sort order.
    pub data: Vec<T>,
    /// ID of the first returned item, if any.
    pub first_id: Option<String>,
    /// ID of the last returned item, if any.
    pub last_id: Option<String>,
    /// Whether additional items exist beyond this page.
    pub has_more: bool,
}

/// Sort direction for cursor-paginated queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SortOrder {
    /// Ascending order.
    Asc,
    /// Descending order.
    #[default]
    Desc,
}

impl SortOrder {
    fn is_desc(self) -> bool {
        matches!(self, Self::Desc)
    }

    fn sql_dir(self) -> &'static str {
        match self {
            Self::Asc => "ASC",
            Self::Desc => "DESC",
        }
    }
}

/// Sort column for `ConversationStore::list_conversations`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ConversationSortBy {
    /// Sort by `created_at`.
    #[default]
    CreatedAt,
    /// Sort by `updated_at`.
    UpdatedAt,
    /// Sort by `id`.
    Id,
}

// ── Domain Entities ────────────────────────────────────────────────────────────

/// Persisted conversation record combining `conversations`, `omnigent_conversation_metadata`,
/// and `conversation_labels`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Conversation {
    pub id: String,
    pub created_at: i64,
    pub updated_at: i64,
    pub title: Option<String>,
    pub kind: String,
    pub parent_conversation_id: Option<String>,
    pub root_conversation_id: String,
    pub agent_id: Option<String>,
    pub runner_id: Option<String>,
    pub host_id: Option<String>,
    pub labels: BTreeMap<String, String>,
    pub session_state: Option<Value>,
    pub session_usage: Option<Value>,
    pub reasoning_effort: Option<String>,
    pub model_override: Option<String>,
    pub inference_snapshot: Option<Value>,
    pub reported_model: Option<String>,
    pub cost_control_mode_override: Option<String>,
    pub subagent_routing_override: Option<String>,
    pub harness_override: Option<String>,
    pub share_workspace_files: bool,
    pub sub_agent_name: Option<String>,
    pub task_summary: Option<String>,
    pub external_session_id: Option<String>,
    pub terminal_launch_args: Option<Vec<String>>,
    pub workspace: Option<String>,
    pub git_branch: Option<String>,
    pub archived: bool,
    pub live_status: Option<String>,
    pub pending_elicitation_count: Option<i64>,
    pub runner_last_seen: Option<i64>,
    pub next_position: Option<i64>,
    pub background_work_running: Option<bool>,
    pub blocked_on: Option<String>,
    pub project_id: Option<String>,
    pub side_chat_parent_id: Option<String>,
    pub family_id: Option<String>,
}

/// Parameters for `ConversationStore::create_conversation`.
#[derive(Debug, Clone, Default)]
pub struct CreateConversationParams {
    pub conversation_id: Option<String>,
    pub kind: Option<String>,
    pub title: Option<String>,
    pub parent_conversation_id: Option<String>,
    pub agent_id: Option<String>,
    pub runner_id: Option<String>,
    pub sub_agent_name: Option<String>,
    pub host_id: Option<String>,
    pub workspace: Option<String>,
    pub git_branch: Option<String>,
    pub terminal_launch_args: Option<Vec<String>>,
    pub project_id: Option<String>,
    pub inference_snapshot: Option<Value>,
    pub labels: BTreeMap<String, String>,
    pub reasoning_effort: Option<String>,
    pub model_override: Option<String>,
    pub cost_control_mode_override: Option<String>,
    pub subagent_routing_override: Option<String>,
    pub harness_override: Option<String>,
    pub side_chat_parent_id: Option<String>,
}

/// Parameters for `ConversationStore::list_conversations`.
#[derive(Debug, Clone)]
pub struct ListConversationsParams {
    pub limit: usize,
    pub after: Option<String>,
    pub before: Option<String>,
    pub kind: Option<String>,
    pub parent_conversation_id: Option<String>,
    pub root_conversation_id: Option<String>,
    pub agent_id: Option<String>,
    pub has_agent_id: Option<bool>,
    pub order: SortOrder,
    pub sort_by: ConversationSortBy,
    pub search_query: Option<String>,
    pub accessible_by: Option<String>,
    pub owned_by: Option<String>,
    pub shared_only: bool,
    pub include_archived: bool,
    pub archived_only: bool,
}

impl Default for ListConversationsParams {
    fn default() -> Self {
        Self {
            limit: 20,
            after: None,
            before: None,
            kind: Some("default".to_owned()),
            parent_conversation_id: None,
            root_conversation_id: None,
            agent_id: None,
            has_agent_id: None,
            order: SortOrder::Desc,
            sort_by: ConversationSortBy::CreatedAt,
            search_query: None,
            accessible_by: None,
            owned_by: None,
            shared_only: false,
            include_archived: false,
            archived_only: false,
        }
    }
}

/// Optional tri-state field update.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum FieldUpdate<T> {
    /// Leave the field unchanged.
    #[default]
    Unchanged,
    /// Set the field to a new value.
    Set(T),
    /// Clear the field to `None` / `NULL`.
    Clear,
}

/// Parameters for `ConversationStore::update_conversation`.
#[derive(Debug, Clone, Default)]
pub struct UpdateConversationParams {
    pub title: Option<String>,
    pub reasoning_effort: FieldUpdate<String>,
    pub model_override: FieldUpdate<String>,
    pub cost_control_mode_override: FieldUpdate<String>,
    pub subagent_routing_override: FieldUpdate<String>,
    pub harness_override: FieldUpdate<String>,
    pub share_workspace_files: Option<bool>,
    pub terminal_launch_args: Option<Vec<String>>,
    pub archived: Option<bool>,
    pub reported_model: Option<String>,
    pub label_updates: BTreeMap<String, String>,
}

/// Result returned by `ConversationStore::update_conversation_with_changes`.
#[derive(Debug, Clone)]
pub struct ConversationUpdateResult {
    pub conversation: Conversation,
    pub reasoning_effort_changed: bool,
    pub model_override_changed: bool,
}

/// Persisted conversation item record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConversationItem {
    pub id: String,
    pub conversation_id: String,
    pub item_type: String,
    pub status: String,
    pub response_id: String,
    pub created_at: i64,
    pub position: i64,
    pub data: Value,
    pub created_by: Option<String>,
    pub deduplicated: bool,
}

/// Input item passed to `ConversationStore::append_items`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NewConversationItem {
    pub item_type: String,
    pub status: Option<String>,
    pub response_id: String,
    pub data: Value,
    pub created_by: Option<String>,
    pub stable_id: Option<String>,
    pub replaces_pending_id: Option<String>,
}

/// Persisted agent record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Agent {
    pub id: String,
    pub created_at: i64,
    pub name: String,
    pub bundle_location: String,
    pub version: i64,
    pub kind: String,
    pub description: Option<String>,
    pub updated_at: Option<i64>,
    pub created_by: Option<String>,
    pub session_id: Option<String>,
}

/// Parameters for `AgentStore::create`.
#[derive(Debug, Clone)]
pub struct CreateAgentParams {
    pub agent_id: String,
    pub name: String,
    pub bundle_location: String,
    pub description: Option<String>,
    pub kind: Option<String>,
    pub created_by: Option<String>,
}

/// Persisted file metadata record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoredFile {
    pub id: String,
    pub created_at: i64,
    pub filename: String,
    pub bytes: i64,
    pub content_type: Option<String>,
    pub session_id: Option<String>,
    pub blob_key: Option<String>,
    pub source_metadata: Option<Value>,
}

/// Parameters for `FileStore::create`.
#[derive(Debug, Clone)]
pub struct CreateFileParams {
    pub file_id: Option<String>,
    pub filename: String,
    pub bytes: i64,
    pub content_type: Option<String>,
    pub session_id: Option<String>,
    pub blob_key: Option<String>,
    pub source_metadata: Option<Value>,
}

/// Persisted preference key-value entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreferenceEntry {
    pub user_id: String,
    pub key: String,
    pub value: String,
}

/// Persisted operational metadata record from `omnigent_conversation_metadata`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConversationMetadata {
    pub id: String,
    pub kind: String,
    pub runner_id: Option<String>,
    pub host_id: Option<String>,
    pub sub_agent_name: Option<String>,
    pub task_summary: Option<String>,
    pub external_session_id: Option<String>,
    pub session_state: Option<Value>,
    pub session_usage: Option<Value>,
    pub inference_snapshot: Option<Value>,
    pub terminal_launch_args: Option<Vec<String>>,
    pub workspace: Option<String>,
    pub git_branch: Option<String>,
    pub runner_last_seen: Option<i64>,
    pub live_status: Option<String>,
    pub pending_elicitation_count: Option<i64>,
    pub background_work_running: Option<bool>,
    pub background_work_reported_at: Option<i64>,
    pub blocked_on: Option<String>,
    pub project_id: Option<String>,
    pub family_id: Option<String>,
    pub side_chat_parent_id: Option<String>,
}

/// Live-state update payload for `MetadataStore::update_live_state`.
#[derive(Debug, Clone, Default)]
pub struct LiveStateUpdate {
    pub live_status: FieldUpdate<String>,
    pub pending_elicitation_count: FieldUpdate<i64>,
    pub runner_last_seen: Option<i64>,
    pub background_work_running: FieldUpdate<bool>,
    pub background_work_reported_at: Option<i64>,
    pub blocked_on: FieldUpdate<String>,
}

/// Persisted policy record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Policy {
    pub id: String,
    pub name: String,
    pub session_id: Option<String>,
    pub scope: String,
    pub created_at: i64,
    pub updated_at: Option<i64>,
    pub policy_type: String,
    pub handler: String,
    pub factory_params: Option<Value>,
    pub enabled: bool,
    pub created_by: Option<String>,
    pub workspace_id: i64,
}

/// Parameters for `PolicyStore::create` and `PolicyStore::create_default`.
#[derive(Debug, Clone)]
pub struct CreatePolicyParams {
    pub policy_id: Option<String>,
    pub name: String,
    pub policy_type: String,
    pub handler: String,
    pub factory_params: Option<Value>,
    pub enabled: bool,
    pub created_by: Option<String>,
}

/// Parameters for `PolicyStore::update`.
#[derive(Debug, Clone, Default)]
pub struct UpdatePolicyParams {
    pub name: Option<String>,
    pub handler: Option<String>,
    pub enabled: Option<bool>,
    pub factory_params: FieldUpdate<Value>,
}

/// Persisted scheduled task record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScheduledTask {
    pub id: String,
    pub name: String,
    pub prompt: String,
    pub rrule: String,
    pub user_id: Option<String>,
    pub agent_id: String,
    pub model_override: Option<String>,
    pub reasoning_effort: Option<String>,
    pub permission_mode: Option<String>,
    pub workspace: Option<String>,
    pub base_branch: Option<String>,
    pub execution_target: String,
    pub host_id: Option<String>,
    pub timezone: String,
    pub state: String,
    pub last_run_at: Option<i64>,
    pub last_run_conversation_id: Option<String>,
    pub session_mode: String,
    pub session_id: Option<String>,
    pub source_session_id: Option<String>,
    pub workflow_id: Option<String>,
    pub kind: String,
    pub smart_routing: Option<i64>,
    pub next_run_at: Option<i64>,
    pub project_id: Option<String>,
    pub created_at: i64,
    pub updated_at: Option<i64>,
}

/// Parameters for `SchedulerStore::create_task`.
#[derive(Debug, Clone)]
pub struct CreateScheduledTaskParams {
    pub task_id: Option<String>,
    pub name: String,
    pub prompt: String,
    pub rrule: String,
    pub user_id: Option<String>,
    pub agent_id: String,
    pub model_override: Option<String>,
    pub reasoning_effort: Option<String>,
    pub permission_mode: Option<String>,
    pub workspace: Option<String>,
    pub base_branch: Option<String>,
    pub execution_target: Option<String>,
    pub host_id: Option<String>,
    pub timezone: Option<String>,
    pub session_mode: Option<String>,
    pub session_id: Option<String>,
    pub source_session_id: Option<String>,
    pub workflow_id: Option<String>,
    pub kind: Option<String>,
    pub smart_routing: Option<i64>,
    pub next_run_at: Option<i64>,
    pub project_id: Option<String>,
}

/// Persisted scheduled task run record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledTaskRun {
    pub id: String,
    pub scheduled_task_id: String,
    pub conversation_id: Option<String>,
    pub status: String,
    pub scheduled_at: i64,
    pub fired_at: Option<i64>,
    pub finished_at: Option<i64>,
    pub error: Option<String>,
    pub error_code: Option<String>,
    pub trigger_key: Option<String>,
    pub host_id: Option<String>,
    pub lease_expires_at: Option<i64>,
}

/// Parameters for `SchedulerStore::create_run`.
#[derive(Debug, Clone)]
pub struct CreateScheduledTaskRunParams {
    pub run_id: Option<String>,
    pub scheduled_task_id: String,
    pub conversation_id: Option<String>,
    pub status: Option<String>,
    pub scheduled_at: i64,
    pub trigger_key: Option<String>,
    pub host_id: Option<String>,
    pub lease_expires_at: Option<i64>,
}

// ── Session Overrides Helpers ──────────────────────────────────────────────────

#[derive(Debug, Clone, Default)]
struct SessionOverrides {
    reasoning_effort: Option<String>,
    model_override: Option<String>,
    reported_model: Option<String>,
    cost_control_mode_override: Option<String>,
    subagent_routing_override: Option<String>,
    harness_override: Option<String>,
    share_workspace_files: Option<String>,
}

fn decode_session_overrides(raw: Option<&str>) -> SessionOverrides {
    let Some(s) = raw else {
        return SessionOverrides::default();
    };
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(s) else {
        return SessionOverrides::default();
    };
    SessionOverrides {
        reasoning_effort: map
            .get("reasoning_effort")
            .and_then(Value::as_str)
            .map(str::to_owned),
        model_override: map
            .get("model_override")
            .and_then(Value::as_str)
            .map(str::to_owned),
        reported_model: map
            .get("reported_model")
            .and_then(Value::as_str)
            .map(str::to_owned),
        cost_control_mode_override: map
            .get("cost_control_mode_override")
            .and_then(Value::as_str)
            .map(str::to_owned),
        subagent_routing_override: map
            .get("subagent_routing_override")
            .and_then(Value::as_str)
            .map(str::to_owned),
        harness_override: map
            .get("harness_override")
            .and_then(Value::as_str)
            .map(str::to_owned),
        share_workspace_files: map
            .get("share_workspace_files")
            .and_then(Value::as_str)
            .map(str::to_owned),
    }
}

fn encode_session_overrides(overrides: &SessionOverrides) -> Option<String> {
    let mut map = Map::new();
    if let Some(ref v) = overrides.reasoning_effort {
        map.insert("reasoning_effort".to_owned(), Value::String(v.clone()));
    }
    if let Some(ref v) = overrides.model_override {
        map.insert("model_override".to_owned(), Value::String(v.clone()));
    }
    if let Some(ref v) = overrides.reported_model {
        map.insert("reported_model".to_owned(), Value::String(v.clone()));
    }
    if let Some(ref v) = overrides.cost_control_mode_override {
        map.insert(
            "cost_control_mode_override".to_owned(),
            Value::String(v.clone()),
        );
    }
    if let Some(ref v) = overrides.subagent_routing_override {
        map.insert(
            "subagent_routing_override".to_owned(),
            Value::String(v.clone()),
        );
    }
    if let Some(ref v) = overrides.harness_override {
        map.insert("harness_override".to_owned(), Value::String(v.clone()));
    }
    if let Some(ref v) = overrides.share_workspace_files {
        map.insert("share_workspace_files".to_owned(), Value::String(v.clone()));
    }
    if map.is_empty() {
        None
    } else {
        serde_json::to_string(&Value::Object(map)).ok()
    }
}

fn clamp_label_value(value: &str) -> String {
    value.chars().take(LABEL_VALUE_MAX_LEN).collect()
}

fn opt_uuid_bytes(value: Option<&str>) -> Result<Option<Vec<u8>>> {
    match value {
        None => Ok(None),
        Some(v) => Ok(Some(uuid_to_bytes(v)?.to_vec())),
    }
}

fn parse_optional_json(raw: Option<String>) -> Result<Option<Value>> {
    match raw {
        None => Ok(None),
        Some(s) if s.is_empty() => Ok(None),
        Some(s) => Ok(Some(serde_json::from_str(&s)?)),
    }
}

// ── ConversationStore ──────────────────────────────────────────────────────────

/// Store for conversations, conversation items, labels, and application-managed subtree deletion.
#[derive(Clone)]
pub struct ConversationStore {
    db: Db,
    workspace_id: i64,
}

impl ConversationStore {
    /// Create a store bound to `DEFAULT_WORKSPACE_ID` (0).
    pub fn new(db: Db) -> Self {
        Self {
            db,
            workspace_id: DEFAULT_WORKSPACE_ID,
        }
    }

    /// Create a store scoped to a specific tenant `workspace_id`.
    pub fn with_workspace(db: Db, workspace_id: i64) -> Self {
        Self { db, workspace_id }
    }

    /// Create a new conversation and its paired `omnigent_conversation_metadata` row.
    pub fn create_conversation(&self, params: CreateConversationParams) -> Result<Conversation> {
        let now = now_epoch();
        let new_id = match params.conversation_id {
            Some(ref id) => normalize_uuid(id),
            None => generate_uuid_hex(),
        };
        let id_bytes = uuid_to_bytes(&new_id)?;
        let kind_name = params.kind.as_deref().unwrap_or("default");
        let encoded_kind = encode_conversation_kind(kind_name)?;

        if params.host_id.is_some() && params.workspace.is_none() {
            return Err(DbError::InvalidInput(
                "workspace is required when host_id is set".to_owned(),
            ));
        }

        let parent_bytes = opt_uuid_bytes(params.parent_conversation_id.as_deref())?;
        let agent_bytes = opt_uuid_bytes(params.agent_id.as_deref())?;
        let host_bytes = opt_uuid_bytes(params.host_id.as_deref())?;
        let project_bytes = opt_uuid_bytes(params.project_id.as_deref())?;
        let side_chat_bytes = opt_uuid_bytes(params.side_chat_parent_id.as_deref())?;

        let encoded_overrides = encode_session_overrides(&SessionOverrides {
            reasoning_effort: params.reasoning_effort,
            model_override: params.model_override,
            reported_model: None,
            cost_control_mode_override: params.cost_control_mode_override,
            subagent_routing_override: params.subagent_routing_override,
            harness_override: params.harness_override,
            share_workspace_files: None,
        });

        let encoded_launch_args = match params.terminal_launch_args {
            Some(ref args) => compress_encode(Some(&serde_json::to_string(args)?))?,
            None => None,
        };
        let encoded_snapshot = match params.inference_snapshot {
            Some(ref snap) => compress_encode(Some(&serde_json::to_string(snap)?))?,
            None => None,
        };

        let ws = self.workspace_id;
        let result = self.db.with_immediate_tx("create_conversation", |tx| {
            // Check explicit ID collision before insert so caller gets AlreadyExists.
            let existing: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM conversations WHERE workspace_id = ?1 AND id = ?2 LIMIT 1",
                    params![ws, id_bytes.as_slice()],
                    |row| row.get(0),
                )
                .optional()?;
            if existing.is_some() {
                return Err(DbError::AlreadyExists(format!(
                    "conversation id {new_id:?} already exists"
                )));
            }

            let (root_bytes, title_str) = if let Some(ref p_bytes) = parent_bytes {
                let parent_root: Option<Vec<u8>> = tx
                    .query_row(
                        "SELECT root_conversation_id FROM conversations
                         WHERE workspace_id = ?1 AND id = ?2",
                        params![ws, p_bytes.as_slice()],
                        |row| {
                            row.get_ref(0)
                                .and_then(decode_uuid_ref)
                                .map(|h| uuid_to_bytes(&h).unwrap_or_default().to_vec())
                        },
                    )
                    .optional()?;
                let Some(root_vec) = parent_root else {
                    return Err(DbError::NotFound(format!(
                        "parent conversation {:?} does not exist",
                        params.parent_conversation_id
                    )));
                };
                let resolved_title = match params.title {
                    Some(ref t) if !t.is_empty() => t.clone(),
                    _ => format!("untitled:{new_id}"),
                };
                let dup: Option<i64> = tx
                    .query_row(
                        "SELECT 1 FROM conversations
                         WHERE workspace_id = ?1 AND parent_conversation_id = ?2 AND title = ?3
                         LIMIT 1",
                        params![ws, p_bytes.as_slice(), &resolved_title],
                        |row| row.get(0),
                    )
                    .optional()?;
                if dup.is_some() {
                    return Err(DbError::NameAlreadyExists(format!(
                        "sub-agent title {resolved_title:?} already exists under parent"
                    )));
                }
                (root_vec, resolved_title)
            } else {
                (id_bytes.to_vec(), params.title.clone().unwrap_or_default())
            };

            tx.execute(
                "INSERT INTO conversations (
                    workspace_id, id, created_at, updated_at, title,
                    parent_conversation_id, root_conversation_id, next_position,
                    agent_id, session_overrides, archived
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?9, 0)",
                params![
                    ws,
                    id_bytes.as_slice(),
                    now,
                    now,
                    title_str,
                    parent_bytes.as_deref(),
                    root_bytes.as_slice(),
                    agent_bytes.as_deref(),
                    encoded_overrides,
                ],
            )?;

            for (key, val) in &params.labels {
                upsert_label_in_tx(tx, ws, &id_bytes, key, val, now)?;
            }

            tx.execute(
                "INSERT INTO omnigent_conversation_metadata (
                    workspace_id, id, kind, runner_id, host_id, sub_agent_name,
                    inference_snapshot, terminal_launch_args, workspace, git_branch,
                    project_id, side_chat_parent_id
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                params![
                    ws,
                    id_bytes.as_slice(),
                    encoded_kind,
                    params.runner_id,
                    host_bytes.as_deref(),
                    params.sub_agent_name,
                    encoded_snapshot.as_deref(),
                    encoded_launch_args.as_deref(),
                    params.workspace,
                    params.git_branch,
                    project_bytes.as_deref(),
                    side_chat_bytes.as_deref(),
                ],
            )?;

            load_conversation_in_conn(tx, ws, &id_bytes)
        })?;

        result.ok_or_else(|| DbError::NotFound(format!("conversation {new_id} disappeared")))
    }

    /// Fetch a conversation by ID, joining metadata and labels.
    pub fn get_conversation(&self, conversation_id: &str) -> Result<Option<Conversation>> {
        let Ok(id_bytes) = uuid_to_bytes(conversation_id) else {
            return Ok(None);
        };
        let ws = self.workspace_id;
        self.db.with_read_tx("select_conversation_by_id", |conn| {
            load_conversation_in_conn(conn, ws, &id_bytes)
        })
    }

    /// List conversations with keyset cursor pagination (`limit + 1` -> `has_more`).
    pub fn list_conversations(
        &self,
        params: ListConversationsParams,
    ) -> Result<PagedList<Conversation>> {
        if params.shared_only && params.accessible_by.is_none() {
            return Err(DbError::InvalidInput(
                "shared_only=true requires accessible_by".to_owned(),
            ));
        }
        if params.limit == 0 {
            return Ok(PagedList {
                data: Vec::new(),
                first_id: None,
                last_id: None,
                has_more: false,
            });
        }

        let ws = self.workspace_id;
        self.db.with_read_tx("list_conversations", |conn| {
            let mut clauses: Vec<String> = vec!["c.workspace_id = ?".to_owned()];
            let mut bind: Vec<Box<dyn ToSql>> = vec![Box::new(ws)];

            match params.kind.as_deref() {
                Some("sub_agent") => {
                    clauses.push("c.parent_conversation_id IS NOT NULL".to_owned())
                }
                Some("default") => clauses.push("c.parent_conversation_id IS NULL".to_owned()),
                _ => {}
            }

            if let Some(ref parent_id) = params.parent_conversation_id {
                let p_bytes = uuid_to_bytes(parent_id)?;
                clauses.push("c.parent_conversation_id = ?".to_owned());
                bind.push(Box::new(p_bytes.to_vec()));
            }
            if let Some(ref root_id) = params.root_conversation_id {
                let r_bytes = uuid_to_bytes(root_id)?;
                clauses.push("c.root_conversation_id = ?".to_owned());
                bind.push(Box::new(r_bytes.to_vec()));
            }
            if let Some(ref agent_id) = params.agent_id {
                let a_bytes = uuid_to_bytes(agent_id)?;
                clauses.push("c.agent_id = ?".to_owned());
                bind.push(Box::new(a_bytes.to_vec()));
            }
            if let Some(has_agent) = params.has_agent_id {
                if has_agent {
                    clauses.push("c.agent_id IS NOT NULL".to_owned());
                } else {
                    clauses.push("c.agent_id IS NULL".to_owned());
                }
            }
            if params.archived_only {
                clauses.push("c.archived = 1".to_owned());
            } else if !params.include_archived {
                clauses.push("c.archived = 0".to_owned());
            }

            if let Some(ref user) = params.accessible_by {
                clauses.push(
                    "EXISTS (SELECT 1 FROM session_permissions sp
                             WHERE sp.workspace_id = c.workspace_id
                               AND sp.user_id = ?
                               AND sp.conversation_id = c.id)"
                        .to_owned(),
                );
                bind.push(Box::new(user.clone()));
                if params.shared_only {
                    clauses.push(
                        "NOT EXISTS (SELECT 1 FROM session_permissions sp2
                                     WHERE sp2.workspace_id = c.workspace_id
                                       AND sp2.user_id = ?
                                       AND sp2.conversation_id = c.id
                                       AND sp2.level >= ?)"
                            .to_owned(),
                    );
                    bind.push(Box::new(user.clone()));
                    bind.push(Box::new(LEVEL_OWNER));
                }
            }
            if let Some(ref owner) = params.owned_by {
                clauses.push(
                    "EXISTS (SELECT 1 FROM session_permissions sp3
                             WHERE sp3.workspace_id = c.workspace_id
                               AND sp3.user_id = ?
                               AND sp3.conversation_id = c.id
                               AND sp3.level >= ?)"
                        .to_owned(),
                );
                bind.push(Box::new(owner.clone()));
                bind.push(Box::new(LEVEL_OWNER));
            }

            if let Some(ref q) = params.search_query
                && !q.trim().is_empty()
            {
                let escaped = q
                    .to_lowercase()
                    .replace('/', "//")
                    .replace('%', "/%")
                    .replace('_', "/_");
                let pattern = format!("%{escaped}%");
                clauses.push(
                    "(LOWER(c.title) LIKE ? ESCAPE '/' OR EXISTS (
                        SELECT 1 FROM conversation_items ci
                        WHERE ci.workspace_id = c.workspace_id
                          AND ci.conversation_id = c.id
                          AND LOWER(ci.search_text) LIKE ? ESCAPE '/'
                    ))"
                    .to_owned(),
                );
                bind.push(Box::new(pattern.clone()));
                bind.push(Box::new(pattern));
            }

            let is_desc = params.order.is_desc();
            let dir = params.order.sql_dir();
            let sort_col_expr = match params.sort_by {
                ConversationSortBy::CreatedAt => "c.created_at",
                ConversationSortBy::UpdatedAt => "c.updated_at",
                ConversationSortBy::Id => "c.id",
            };

            let cursor_viewer = params
                .accessible_by
                .as_deref()
                .or(params.owned_by.as_deref());

            for (cursor_opt, forward) in [(&params.after, true), (&params.before, false)] {
                let Some(cursor_id) = cursor_opt else {
                    continue;
                };
                let c_bytes = uuid_to_bytes(cursor_id)
                    .map_err(|_| DbError::StaleCursor(cursor_id.clone()))?;
                if let Some(viewer) = cursor_viewer {
                    let granted: Option<i64> = conn
                        .query_row(
                            "SELECT 1 FROM session_permissions
                             WHERE workspace_id = ?1 AND conversation_id = ?2 AND user_id = ?3
                             LIMIT 1",
                            params![ws, c_bytes.as_slice(), viewer],
                            |row| row.get(0),
                        )
                        .optional()?;
                    if granted.is_none() {
                        return Err(DbError::StaleCursor(cursor_id.clone()));
                    }
                }

                let descending_scan = if forward { is_desc } else { !is_desc };
                let op = if descending_scan { "<" } else { ">" };
                match params.sort_by {
                    ConversationSortBy::CreatedAt | ConversationSortBy::UpdatedAt => {
                        let query = format!(
                            "SELECT {sort_col_expr}, c.rowid FROM conversations c
                             WHERE c.workspace_id = ?1 AND c.id = ?2"
                        );
                        let resolved: Option<(i64, i64)> = conn
                            .query_row(&query, params![ws, c_bytes.as_slice()], |row| {
                                Ok((row.get(0)?, row.get(1)?))
                            })
                            .optional()?;
                        let Some((sort_val, tie_rowid)) = resolved else {
                            return Err(DbError::StaleCursor(cursor_id.clone()));
                        };
                        clauses.push(format!("({sort_col_expr}, c.rowid) {op} (?, ?)"));
                        bind.push(Box::new(sort_val));
                        bind.push(Box::new(tie_rowid));
                    }
                    ConversationSortBy::Id => {
                        let exists: Option<i64> = conn
                            .query_row(
                                "SELECT 1 FROM conversations WHERE workspace_id = ?1 AND id = ?2",
                                params![ws, c_bytes.as_slice()],
                                |row| row.get(0),
                            )
                            .optional()?;
                        if exists.is_none() {
                            return Err(DbError::StaleCursor(cursor_id.clone()));
                        }
                        clauses.push(format!("c.id {op} ?"));
                        bind.push(Box::new(c_bytes.to_vec()));
                    }
                }
            }

            let order_clause = match params.sort_by {
                ConversationSortBy::Id => format!("ORDER BY c.id {dir}"),
                _ => format!("ORDER BY {sort_col_expr} {dir}, c.rowid {dir}"),
            };

            let sql = format!(
                "SELECT c.id FROM conversations c
                 WHERE {}
                 {order_clause}
                 LIMIT ?",
                clauses.join(" AND ")
            );
            bind.push(Box::new((params.limit + 1) as i64));

            let param_refs: Vec<&dyn ToSql> = bind.iter().map(|b| b.as_ref()).collect();
            let mut stmt = conn.prepare(&sql)?;
            let mut id_list: Vec<Vec<u8>> = stmt
                .query_map(param_refs.as_slice(), |row| {
                    let hex = decode_uuid_ref(row.get_ref(0)?)?;
                    Ok(uuid_to_bytes(&hex).unwrap_or_default().to_vec())
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;

            let has_more = id_list.len() > params.limit;
            if has_more {
                id_list.truncate(params.limit);
            }

            let mut data = Vec::with_capacity(id_list.len());
            for id_bytes in &id_list {
                if let Some(conv) = load_conversation_in_conn(conn, ws, id_bytes)? {
                    data.push(conv);
                }
            }

            Ok(PagedList {
                first_id: data.first().map(|c| c.id.clone()),
                last_id: data.last().map(|c| c.id.clone()),
                has_more,
                data,
            })
        })
    }

    /// Update mutable fields on a conversation and return the updated `Conversation`.
    pub fn update_conversation(
        &self,
        conversation_id: &str,
        params: UpdateConversationParams,
    ) -> Result<Option<Conversation>> {
        self.update_conversation_with_changes(conversation_id, params)
            .map(|opt| opt.map(|r| r.conversation))
    }

    /// Update mutable fields on a conversation and report whether model/effort overrides changed.
    pub fn update_conversation_with_changes(
        &self,
        conversation_id: &str,
        params: UpdateConversationParams,
    ) -> Result<Option<ConversationUpdateResult>> {
        let Ok(id_bytes) = uuid_to_bytes(conversation_id) else {
            return Ok(None);
        };
        let now = now_epoch();
        let ws = self.workspace_id;

        let encoded_launch_args = match params.terminal_launch_args {
            Some(ref args) => compress_encode(Some(&serde_json::to_string(args)?))?,
            None => None,
        };

        self.db.with_immediate_tx("update_conversation", |tx| {
            let row: Option<(Option<String>, i64, Option<Vec<u8>>)> = tx
                .query_row(
                    "SELECT session_overrides, archived, parent_conversation_id
                     FROM conversations
                     WHERE workspace_id = ?1 AND id = ?2",
                    params![ws, id_bytes.as_slice()],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get_ref(2)?.as_blob_or_null()?.map(|b| b.to_vec()),
                        ))
                    },
                )
                .optional()?;

            let Some((raw_overrides, was_archived_int, parent_bytes)) = row else {
                return Ok(None);
            };
            let was_archived = was_archived_int != 0;
            let mut changed = false;

            if let Some(ref title) = params.title {
                tx.execute(
                    "UPDATE conversations SET title = ?1 WHERE workspace_id = ?2 AND id = ?3",
                    params![title, ws, id_bytes.as_slice()],
                )?;
                changed = true;
            }

            let mut overrides = decode_session_overrides(raw_overrides.as_deref());
            let mut overrides_changed = false;
            let mut reasoning_effort_changed = false;
            let mut model_override_changed = false;

            match params.reasoning_effort {
                FieldUpdate::Unchanged => {}
                FieldUpdate::Clear => {
                    reasoning_effort_changed = overrides.reasoning_effort.is_some();
                    overrides.reasoning_effort = None;
                    overrides_changed = true;
                }
                FieldUpdate::Set(v) => {
                    reasoning_effort_changed = overrides.reasoning_effort.as_deref() != Some(&v);
                    overrides.reasoning_effort = Some(v);
                    overrides_changed = true;
                }
            }

            match params.model_override {
                FieldUpdate::Unchanged => {}
                FieldUpdate::Clear => {
                    model_override_changed = overrides.model_override.is_some();
                    overrides.model_override = None;
                    overrides_changed = true;
                }
                FieldUpdate::Set(v) => {
                    model_override_changed = overrides.model_override.as_deref() != Some(&v);
                    overrides.model_override = Some(v);
                    overrides_changed = true;
                }
            }

            if let Some(rm) = params.reported_model {
                overrides.reported_model = Some(rm);
                overrides_changed = true;
            }
            apply_field_update(
                &mut overrides.cost_control_mode_override,
                params.cost_control_mode_override,
                &mut overrides_changed,
            );
            apply_field_update(
                &mut overrides.subagent_routing_override,
                params.subagent_routing_override,
                &mut overrides_changed,
            );
            apply_field_update(
                &mut overrides.harness_override,
                params.harness_override,
                &mut overrides_changed,
            );
            if let Some(share) = params.share_workspace_files {
                overrides.share_workspace_files = if share { Some("on".to_owned()) } else { None };
                overrides_changed = true;
            }

            if overrides_changed {
                let encoded = encode_session_overrides(&overrides);
                tx.execute(
                    "UPDATE conversations SET session_overrides = ?1
                     WHERE workspace_id = ?2 AND id = ?3",
                    params![encoded, ws, id_bytes.as_slice()],
                )?;
                changed = true;
            }

            if let Some(archived) = params.archived {
                if archived && !was_archived {
                    upsert_label_in_tx(
                        tx,
                        ws,
                        &id_bytes,
                        ARCHIVED_AT_LABEL_KEY,
                        &now.to_string(),
                        now,
                    )?;
                } else if !archived {
                    tx.execute(
                        "DELETE FROM conversation_labels
                         WHERE workspace_id = ?1 AND conversation_id = ?2 AND key = ?3",
                        params![ws, id_bytes.as_slice(), ARCHIVED_AT_LABEL_KEY],
                    )?;
                }
                tx.execute(
                    "UPDATE conversations SET archived = ?1 WHERE workspace_id = ?2 AND id = ?3",
                    params![i64::from(archived), ws, id_bytes.as_slice()],
                )?;
                changed = true;
            }

            if !params.label_updates.is_empty() {
                for (k, v) in &params.label_updates {
                    upsert_label_in_tx(tx, ws, &id_bytes, k, v, now)?;
                }
                changed = true;
            }

            if changed {
                tx.execute(
                    "UPDATE conversations SET updated_at = ?1
                     WHERE workspace_id = ?2 AND id = ?3",
                    params![now, ws, id_bytes.as_slice()],
                )?;
            }

            if let Some(ref launch_bytes) = encoded_launch_args {
                let kind_code = encode_conversation_kind(if parent_bytes.is_some() {
                    "sub_agent"
                } else {
                    "default"
                })?;
                tx.execute(
                    "INSERT INTO omnigent_conversation_metadata (
                        workspace_id, id, kind, terminal_launch_args
                     ) VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT (workspace_id, id) DO UPDATE SET
                        terminal_launch_args = excluded.terminal_launch_args",
                    params![ws, id_bytes.as_slice(), kind_code, launch_bytes.as_slice()],
                )?;
            }

            let Some(conversation) = load_conversation_in_conn(tx, ws, &id_bytes)? else {
                return Ok(None);
            };
            Ok(Some(ConversationUpdateResult {
                conversation,
                reasoning_effort_changed,
                model_override_changed,
            }))
        })
    }

    /// Transactionally append items to a conversation:
    /// - Acquires `BEGIN IMMEDIATE` write lock
    /// - Allocates gapless positions atomically from `conversations.next_position`
    /// - Extracts and stores `search_text` (and indexes FTS5)
    /// - Deduplicates by `stable_id` without advancing `next_position` or `updated_at` on pure retries
    pub fn append_items(
        &self,
        conversation_id: &str,
        items: &[NewConversationItem],
    ) -> Result<Vec<ConversationItem>> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        let now = now_epoch();
        let ws = self.workspace_id;
        let conv_hex = normalize_uuid(conversation_id);
        let conv_bytes = uuid_to_bytes(&conv_hex)?;

        // Precompute encoded JSON, search_text, and IDs before taking the write lock.
        struct Prepared {
            item_id_hex: String,
            item_id_bytes: [u8; 16],
            type_code: i64,
            status_code: i64,
            data_json: String,
            search_text: String,
        }

        let mut prepared = Vec::with_capacity(items.len());
        for item in items {
            let type_code = encode_item_type(&item.item_type)?;
            let status_name = item.status.as_deref().unwrap_or("completed");
            let status_code = encode_item_status(status_name)?;
            let raw_json = strip_nul_bytes(&serde_json::to_string(&item.data)?);
            let search = if item.response_id == PENDING_INPUT_RESPONSE_ID {
                String::new()
            } else {
                extract_search_text_value(&item.item_type, &item.data)?
            };
            let item_id_hex = match item.stable_id {
                Some(ref sid) => normalize_uuid(sid),
                None => generate_uuid_hex(),
            };
            let item_id_bytes = uuid_to_bytes(&item_id_hex)?;
            prepared.push(Prepared {
                item_id_hex,
                item_id_bytes,
                type_code,
                status_code,
                data_json: raw_json,
                search_text: search,
            });
        }

        self.db.with_immediate_tx("append_items", |tx| {
            let legacy_fts = is_legacy_standalone_fts(tx)?;

            // Resolve actual stored conversation key (16-byte BLOB or legacy TEXT ID) and next_position.
            let stored_conv = resolve_stored_conversation_key(tx, ws, &conv_hex, &conv_bytes)?;
            let conv_db_id: SqlValue = stored_conv
                .as_ref()
                .map(|(k, _)| k.clone())
                .unwrap_or_else(|| SqlValue::Blob(conv_bytes.to_vec()));
            let conv_next_pos: Option<Option<i64>> = stored_conv.map(|(_, np)| np);

            // Collect unique stable_ids for idempotency probe.
            let mut existing_by_hex: HashMap<String, ConversationItem> = HashMap::new();
            let mut replaced_pending: HashSet<String> = HashSet::new();
            for item in items {
                if let Some(ref rep) = item.replaces_pending_id {
                    replaced_pending.insert(normalize_uuid(rep));
                }
            }

            let unique_stable_hexes: Vec<String> = items
                .iter()
                .filter_map(|i| i.stable_id.as_deref().map(normalize_uuid))
                .collect::<HashSet<_>>()
                .into_iter()
                .collect();

            for sid_hex in &unique_stable_hexes {
                let sid_bytes = uuid_to_bytes(sid_hex)?;
                let found = tx
                    .query_row(
                        "SELECT id, conversation_id, response_id, created_at,
                                status, position, type, data, created_by
                         FROM conversation_items
                         WHERE workspace_id = ?1
                           AND (conversation_id = ?2 OR conversation_id = ?3)
                           AND (id = ?4 OR id = ?5)
                         LIMIT 1",
                        params![
                            ws,
                            conv_bytes.as_slice(),
                            &conv_db_id,
                            sid_bytes.as_slice(),
                            format!("msg_{sid_hex}")
                        ],
                        row_to_conversation_item,
                    )
                    .optional()?;
                if let Some(mut existing) = found
                    && !(replaced_pending.contains(&existing.id)
                        && existing.response_id == PENDING_INPUT_RESPONSE_ID)
                {
                    existing.deduplicated = true;
                    existing_by_hex.insert(sid_hex.clone(), existing);
                }
            }

            // Pure duplicate retry: leave updated_at and next_position untouched.
            if items.iter().all(|i| {
                i.stable_id
                    .as_deref()
                    .map(normalize_uuid)
                    .is_some_and(|h| existing_by_hex.contains_key(&h))
            }) {
                return Ok(items
                    .iter()
                    .map(|i| {
                        let h = normalize_uuid(i.stable_id.as_deref().unwrap_or(""));
                        existing_by_hex[&h].clone()
                    })
                    .collect());
            }

            // Handle pending_input replacements.
            let mut replacement_slots: HashMap<String, (i64, i64)> = HashMap::new();
            for (item, prep) in items.iter().zip(prepared.iter()) {
                let Some(ref rep_id) = item.replaces_pending_id else {
                    continue;
                };
                if item
                    .stable_id
                    .as_deref()
                    .map(normalize_uuid)
                    .is_some_and(|h| existing_by_hex.contains_key(&h))
                {
                    continue;
                }
                let rep_bytes = uuid_to_bytes(rep_id)?;
                let rep_hex = normalize_uuid(rep_id);
                let found: Option<(i64, i64)> = tx
                    .query_row(
                        "SELECT position, created_at FROM conversation_items
                         WHERE workspace_id = ?1
                           AND (conversation_id = ?2 OR conversation_id = ?3)
                           AND (id = ?4 OR id = ?5)
                           AND response_id = ?6
                         LIMIT 1",
                        params![
                            ws,
                            conv_bytes.as_slice(),
                            &conv_db_id,
                            rep_bytes.as_slice(),
                            format!("msg_{rep_hex}"),
                            PENDING_INPUT_RESPONSE_ID
                        ],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?;
                if let Some((pos, created_at)) = found {
                    replacement_slots.insert(prep.item_id_hex.clone(), (pos, created_at));
                    if legacy_fts {
                        tx.execute(
                            "DELETE FROM conversation_items_fts
                             WHERE conversation_id = ?1 AND item_id = ?2",
                            params![&conv_hex, rep_hex],
                        )?;
                    }
                    tx.execute(
                        "DELETE FROM conversation_items
                         WHERE workspace_id = ?1
                           AND (conversation_id = ?2 OR conversation_id = ?3)
                           AND (id = ?4 OR id = ?5)
                           AND created_at = ?6",
                        params![
                            ws,
                            conv_bytes.as_slice(),
                            &conv_db_id,
                            rep_bytes.as_slice(),
                            format!("msg_{rep_hex}"),
                            created_at
                        ],
                    )?;
                }
            }

            // Enforce pending input cap.
            let new_pending_count = items
                .iter()
                .filter(|i| {
                    i.response_id == PENDING_INPUT_RESPONSE_ID
                        && !i
                            .stable_id
                            .as_deref()
                            .map(normalize_uuid)
                            .is_some_and(|h| existing_by_hex.contains_key(&h))
                })
                .count();
            if new_pending_count > 0 {
                let queued: i64 = tx.query_row(
                    "SELECT COUNT(*) FROM conversation_items
                     WHERE workspace_id = ?1
                       AND (conversation_id = ?2 OR conversation_id = ?3)
                       AND response_id = ?4",
                    params![
                        ws,
                        conv_bytes.as_slice(),
                        &conv_db_id,
                        PENDING_INPUT_RESPONSE_ID
                    ],
                    |r| r.get(0),
                )?;
                if (queued as usize) + new_pending_count > MAX_PENDING_INPUTS {
                    return Err(DbError::Conflict(
                        "Too many messages waiting for startup".to_owned(),
                    ));
                }
            }

            let mut next_pos = match conv_next_pos {
                Some(Some(pos)) => pos,
                _ => {
                    let max_pos: i64 = tx.query_row(
                        "SELECT COALESCE(MAX(position), -1) FROM conversation_items
                         WHERE workspace_id = ?1
                           AND (conversation_id = ?2 OR conversation_id = ?3
                                OR conversation_id = ?4 OR conversation_id = ?5)",
                        params![
                            ws,
                            conv_bytes.as_slice(),
                            &conv_db_id,
                            format!("conv_{conv_hex}"),
                            &conv_hex
                        ],
                        |r| r.get(0),
                    )?;
                    max_pos + 1
                }
            };

            let has_new_activity = items.iter().any(|i| {
                i.item_type != "resource_event"
                    && !i
                        .stable_id
                        .as_deref()
                        .map(normalize_uuid)
                        .is_some_and(|h| existing_by_hex.contains_key(&h))
            });

            let mut persisted = Vec::with_capacity(items.len());
            let mut batch_stable: HashMap<String, ConversationItem> = HashMap::new();

            for (item, prep) in items.iter().zip(prepared.iter()) {
                if let Some(ref raw_sid) = item.stable_id {
                    let sid_hex = normalize_uuid(raw_sid);
                    if let Some(existing) = existing_by_hex.get(&sid_hex) {
                        persisted.push(existing.clone());
                        continue;
                    }
                    if let Some(first) = batch_stable.get(&sid_hex) {
                        let mut dup = first.clone();
                        dup.deduplicated = true;
                        persisted.push(dup);
                        continue;
                    }
                }

                let (position, created_at) = if let Some(&(rep_pos, rep_created)) =
                    replacement_slots.get(&prep.item_id_hex)
                {
                    (rep_pos, rep_created)
                } else {
                    let p = next_pos;
                    next_pos += 1;
                    (p, now)
                };

                tx.execute(
                    "INSERT INTO conversation_items (
                        workspace_id, conversation_id, id, response_id, created_at,
                        status, position, type, data, search_text, created_by
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                    params![
                        ws,
                        conv_bytes.as_slice(),
                        prep.item_id_bytes.as_slice(),
                        item.response_id,
                        created_at,
                        prep.status_code,
                        position,
                        prep.type_code,
                        prep.data_json,
                        prep.search_text,
                        item.created_by,
                    ],
                )?;

                if legacy_fts && !prep.search_text.is_empty() {
                    tx.execute(
                        "INSERT INTO conversation_items_fts (item_id, conversation_id, search_text)
                         VALUES (?1, ?2, ?3)",
                        params![&prep.item_id_hex, &conv_hex, &prep.search_text],
                    )?;
                }

                let inserted = ConversationItem {
                    id: prep.item_id_hex.clone(),
                    conversation_id: conv_hex.clone(),
                    item_type: item.item_type.clone(),
                    status: item
                        .status
                        .clone()
                        .unwrap_or_else(|| "completed".to_owned()),
                    response_id: item.response_id.clone(),
                    created_at,
                    position,
                    data: item.data.clone(),
                    created_by: item.created_by.clone(),
                    deduplicated: false,
                };
                if let Some(ref raw_sid) = item.stable_id {
                    batch_stable.insert(normalize_uuid(raw_sid), inserted.clone());
                }
                persisted.push(inserted);
            }

            if conv_next_pos.is_some() {
                if has_new_activity {
                    tx.execute(
                        "UPDATE conversations SET next_position = ?1, updated_at = ?2
                         WHERE workspace_id = ?3 AND id = ?4",
                        params![next_pos, now, ws, &conv_db_id],
                    )?;
                } else {
                    tx.execute(
                        "UPDATE conversations SET next_position = ?1
                         WHERE workspace_id = ?2 AND id = ?3",
                        params![next_pos, ws, &conv_db_id],
                    )?;
                }
            }

            Ok(persisted)
        })
    }

    /// List conversation items ordered by `position`, excluding `pending_input` items,
    /// with `after`/`before` cursor pagination and `limit + 1` `has_more` detection.
    pub fn list_items(
        &self,
        conversation_id: &str,
        limit: usize,
        after: Option<&str>,
        before: Option<&str>,
        order: SortOrder,
        item_type: Option<&str>,
    ) -> Result<PagedList<ConversationItem>> {
        if limit == 0 {
            return Ok(PagedList {
                data: Vec::new(),
                first_id: None,
                last_id: None,
                has_more: false,
            });
        }
        let conv_hex = normalize_uuid(conversation_id);
        let conv_bytes = uuid_to_bytes(&conv_hex)?;
        let ws = self.workspace_id;
        let type_code = match item_type {
            Some(t) => Some(encode_item_type(t)?),
            None => None,
        };

        self.db.with_read_tx("list_items", |conn| {
            let is_asc = !order.is_desc();
            let dir = order.sql_dir();
            let conv_prefixed = format!("conv_{conv_hex}");
            let mut clauses = vec![
                "workspace_id = ?".to_owned(),
                "(conversation_id = ? OR conversation_id = ? OR conversation_id = ?)".to_owned(),
                "response_id != ?".to_owned(),
            ];
            let mut bind: Vec<Box<dyn ToSql>> = vec![
                Box::new(ws),
                Box::new(conv_bytes.to_vec()),
                Box::new(conv_prefixed),
                Box::new(conv_hex.clone()),
                Box::new(PENDING_INPUT_RESPONSE_ID.to_owned()),
            ];

            if let Some(tc) = type_code {
                clauses.push("type = ?".to_owned());
                bind.push(Box::new(tc));
            }

            if let Some(after_id) = after {
                let pos = resolve_item_cursor_position(conn, ws, &conv_bytes, after_id)?;
                let op = if is_asc { ">" } else { "<" };
                clauses.push(format!("position {op} ?"));
                bind.push(Box::new(pos));
            }
            if let Some(before_id) = before {
                let pos = resolve_item_cursor_position(conn, ws, &conv_bytes, before_id)?;
                let op = if is_asc { "<" } else { ">" };
                clauses.push(format!("position {op} ?"));
                bind.push(Box::new(pos));
            }

            let sql = format!(
                "SELECT id, conversation_id, response_id, created_at,
                        status, position, type, data, created_by
                 FROM conversation_items
                 WHERE {}
                 ORDER BY position {dir}
                 LIMIT ?",
                clauses.join(" AND ")
            );
            bind.push(Box::new((limit + 1) as i64));

            let param_refs: Vec<&dyn ToSql> = bind.iter().map(|b| b.as_ref()).collect();
            let mut stmt = conn.prepare(&sql)?;
            let mut rows = stmt
                .query_map(param_refs.as_slice(), row_to_conversation_item)?
                .collect::<std::result::Result<Vec<_>, _>>()?;

            let has_more = rows.len() > limit;
            if has_more {
                rows.truncate(limit);
            }
            Ok(PagedList {
                first_id: rows.first().map(|r| r.id.clone()),
                last_id: rows.last().map(|r| r.id.clone()),
                has_more,
                data: rows,
            })
        })
    }

    /// Read the newest message items for each conversation with one prepared query.
    pub fn latest_messages_for_conversations(
        &self,
        conversation_ids: &[&str],
        limit: usize,
    ) -> Result<HashMap<String, Vec<ConversationItem>>> {
        let message_type = encode_item_type("message")?;
        self.db
            .with_read_tx("latest_messages_for_conversations", |conn| {
                let mut stmt = conn.prepare(
                    "SELECT id, conversation_id, response_id, created_at,
                        status, position, type, data, created_by
                 FROM conversation_items
                 WHERE workspace_id = ?1 AND conversation_id IN (?2, ?3, ?4)
                   AND type = ?5 AND response_id != ?6
                 ORDER BY position DESC LIMIT ?7",
                )?;
                let mut messages = HashMap::with_capacity(conversation_ids.len());
                for id in conversation_ids {
                    let hex = normalize_uuid(id);
                    let bytes = uuid_to_bytes(&hex)?;
                    let prefixed = format!("conv_{hex}");
                    let items = stmt
                        .query_map(
                            params![
                                self.workspace_id,
                                bytes.as_slice(),
                                prefixed,
                                hex,
                                message_type,
                                PENDING_INPUT_RESPONSE_ID,
                                limit
                            ],
                            row_to_conversation_item,
                        )?
                        .collect::<std::result::Result<Vec<_>, _>>()?;
                    messages.insert((*id).to_owned(), items);
                }
                Ok(messages)
            })
    }

    /// Resolve the conversation ID owning a given `response_id`.
    pub fn get_conversation_id_by_response_id(&self, response_id: &str) -> Result<Option<String>> {
        let ws = self.workspace_id;
        self.db
            .with_read_tx("get_conversation_id_by_response_id", |conn| {
                conn.query_row(
                    "SELECT conversation_id FROM conversation_items
                     WHERE workspace_id = ?1 AND response_id = ?2
                     LIMIT 1",
                    params![ws, response_id],
                    |row| decode_uuid_ref(row.get_ref(0)?),
                )
                .optional()
                .map_err(Into::into)
            })
    }

    /// Return the latest non-pending `response_id` for a conversation.
    pub fn get_latest_response_id(&self, conversation_id: &str) -> Result<Option<String>> {
        let conv_hex = normalize_uuid(conversation_id);
        let Ok(conv_bytes) = uuid_to_bytes(&conv_hex) else {
            return Ok(None);
        };
        let ws = self.workspace_id;
        self.db.with_read_tx("get_latest_response_id", |conn| {
            conn.query_row(
                "SELECT response_id FROM conversation_items
                 WHERE workspace_id = ?1
                   AND (conversation_id = ?2 OR conversation_id = ?3 OR conversation_id = ?4)
                   AND response_id != ?5
                 ORDER BY position DESC
                 LIMIT 1",
                params![
                    ws,
                    conv_bytes.as_slice(),
                    format!("conv_{conv_hex}"),
                    &conv_hex,
                    PENDING_INPUT_RESPONSE_ID
                ],
                |row| row.get(0),
            )
            .optional()
            .map_err(Into::into)
        })
    }

    /// Exact two-phase application-managed subtree deletion per `DBSPEC.md`:
    /// - **Txn 1 (`delete_conversation_rows`)**: collects full descendant subtree via
    ///   recursive CTE; deletes FTS rows (or relies on trigger), `conversation_items`,
    ///   `conversation_labels`, child `conversations`, and finally root `conversations`.
    /// - **Txn 2 (`delete_conversation_metadata`)**: best-effort cleanup of `comments`,
    ///   `policies`, `session_permissions`, `omnigent_conversation_metadata`,
    ///   `session_journal_heads`, `session_journal_entries`, and unreferenced session-scoped
    ///   `agents` (`kind = 2`).
    pub fn delete_conversation(&self, conversation_id: &str) -> Result<bool> {
        let Ok(root_bytes) = uuid_to_bytes(conversation_id) else {
            return Ok(false);
        };
        let ws = self.workspace_id;
        let user_agent_kind = encode_agent_kind("user")?;

        // Phase 1: AP conversation subtree deletion (children before parent).
        type SubtreePhase1 = (Vec<Vec<u8>>, Vec<Vec<u8>>);
        let phase1: Option<SubtreePhase1> =
            self.db
                .with_immediate_tx("delete_conversation_rows", |tx| {
                    let exists: Option<i64> = tx
                        .query_row(
                            "SELECT 1 FROM conversations WHERE workspace_id = ?1 AND id = ?2",
                            params![ws, root_bytes.as_slice()],
                            |r| r.get(0),
                        )
                        .optional()?;
                    if exists.is_none() {
                        return Ok(None);
                    }

                    let legacy_fts = is_legacy_standalone_fts(tx)?;

                    let mut cte_stmt = tx.prepare(
                        "WITH RECURSIVE subtree(id) AS (
                        SELECT id FROM conversations WHERE workspace_id = ?1 AND id = ?2
                        UNION ALL
                        SELECT c.id FROM conversations c
                        JOIN subtree s ON c.parent_conversation_id = s.id
                        WHERE c.workspace_id = ?1
                    )
                    SELECT id FROM subtree",
                    )?;
                    let subtree_bytes: Vec<Vec<u8>> = cte_stmt
                        .query_map(params![ws, root_bytes.as_slice()], |row| {
                            let hex = decode_uuid_ref(row.get_ref(0)?)?;
                            Ok(uuid_to_bytes(&hex).unwrap_or_default().to_vec())
                        })?
                        .collect::<std::result::Result<Vec<_>, _>>()?;
                    drop(cte_stmt);

                    // Collect candidate agent_ids bound to the subtree before deleting conversations.
                    let mut candidate_agents: Vec<Vec<u8>> = Vec::new();
                    for cid in &subtree_bytes {
                        let agent_opt: Option<String> = tx
                            .query_row(
                                "SELECT agent_id FROM conversations
                             WHERE workspace_id = ?1 AND id = ?2 AND agent_id IS NOT NULL",
                                params![ws, cid.as_slice()],
                                |r| decode_opt_uuid_ref(r.get_ref(0)?),
                            )
                            .optional()?
                            .flatten();
                        if let Some(a_hex) = agent_opt {
                            let a_bytes = uuid_to_bytes(&a_hex)?.to_vec();
                            if !candidate_agents.contains(&a_bytes) {
                                candidate_agents.push(a_bytes);
                            }
                        }
                    }

                    // Children before parent: FTS -> items -> labels -> child conversations -> root.
                    for cid in &subtree_bytes {
                        if legacy_fts {
                            let hex = crate::codecs::bytes_to_hex(cid);
                            let dashed = format!(
                                "{}-{}-{}-{}-{}",
                                &hex[0..8],
                                &hex[8..12],
                                &hex[12..16],
                                &hex[16..20],
                                &hex[20..32]
                            );
                            let prefixed = format!("conv_{hex}");
                            tx.execute(
                                "DELETE FROM conversation_items_fts
                             WHERE conversation_id IN (?1, ?2, ?3)",
                                params![hex, dashed, prefixed],
                            )?;
                        }
                        tx.execute(
                            "DELETE FROM conversation_items
                         WHERE workspace_id = ?1 AND conversation_id = ?2",
                            params![ws, cid.as_slice()],
                        )?;
                        tx.execute(
                            "DELETE FROM conversation_labels
                         WHERE workspace_id = ?1 AND conversation_id = ?2",
                            params![ws, cid.as_slice()],
                        )?;
                    }

                    for cid in &subtree_bytes {
                        if cid.as_slice() != root_bytes.as_slice() {
                            tx.execute(
                                "DELETE FROM conversations
                             WHERE workspace_id = ?1 AND id = ?2",
                                params![ws, cid.as_slice()],
                            )?;
                        }
                    }
                    tx.execute(
                        "DELETE FROM conversations WHERE workspace_id = ?1 AND id = ?2",
                        params![ws, root_bytes.as_slice()],
                    )?;

                    Ok(Some((subtree_bytes, candidate_agents)))
                })?;

        let Some((subtree_bytes, candidate_agents)) = phase1 else {
            return Ok(false);
        };

        // Phase 2: Best-effort cleanup of Omnigent-side tables (runs after conversation is gone).
        let _ = self
            .db
            .with_immediate_tx("delete_conversation_metadata", |tx| {
                for cid in &subtree_bytes {
                    tx.execute(
                        "DELETE FROM comments WHERE workspace_id = ?1 AND conversation_id = ?2",
                        params![ws, cid.as_slice()],
                    )?;
                    tx.execute(
                        "DELETE FROM policies WHERE workspace_id = ?1 AND session_id = ?2",
                        params![ws, cid.as_slice()],
                    )?;
                    tx.execute(
                        "DELETE FROM session_permissions
                         WHERE workspace_id = ?1 AND conversation_id = ?2",
                        params![ws, cid.as_slice()],
                    )?;
                    tx.execute(
                        "DELETE FROM omnigent_conversation_metadata
                         WHERE workspace_id = ?1 AND id = ?2",
                        params![ws, cid.as_slice()],
                    )?;
                    tx.execute(
                        "DELETE FROM session_journal_heads
                         WHERE workspace_id = ?1 AND conversation_id = ?2",
                        params![ws, cid.as_slice()],
                    )?;
                    tx.execute(
                        "DELETE FROM session_journal_entries
                         WHERE workspace_id = ?1 AND conversation_id = ?2",
                        params![ws, cid.as_slice()],
                    )?;
                }

                // Clean up session-scoped agents (kind = 'user') no longer referenced by any conversation.
                for aid in &candidate_agents {
                    let still_used: Option<i64> = tx
                        .query_row(
                            "SELECT 1 FROM conversations
                             WHERE workspace_id = ?1 AND agent_id = ?2 LIMIT 1",
                            params![ws, aid.as_slice()],
                            |r| r.get(0),
                        )
                        .optional()?;
                    if still_used.is_none() {
                        tx.execute(
                            "DELETE FROM agents
                             WHERE workspace_id = ?1 AND id = ?2 AND kind = ?3",
                            params![ws, aid.as_slice(), user_agent_kind],
                        )?;
                    }
                }
                Ok(())
            });

        Ok(true)
    }
}

fn apply_field_update(
    target: &mut Option<String>,
    update: FieldUpdate<String>,
    changed: &mut bool,
) {
    match update {
        FieldUpdate::Unchanged => {}
        FieldUpdate::Clear => {
            *target = None;
            *changed = true;
        }
        FieldUpdate::Set(v) => {
            *target = Some(v);
            *changed = true;
        }
    }
}

fn upsert_label_in_tx(
    tx: &Connection,
    workspace_id: i64,
    conv_bytes: &[u8],
    key: &str,
    value: &str,
    updated_at: i64,
) -> Result<()> {
    let clamped = clamp_label_value(value);
    tx.execute(
        "INSERT INTO conversation_labels (workspace_id, conversation_id, key, value, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT (workspace_id, conversation_id, key) DO UPDATE SET
            value = excluded.value,
            updated_at = excluded.updated_at",
        params![workspace_id, conv_bytes, key, clamped, updated_at],
    )?;
    Ok(())
}

fn resolve_stored_conversation_key(
    conn: &Connection,
    workspace_id: i64,
    conv_hex: &str,
    conv_bytes: &[u8; 16],
) -> Result<Option<(SqlValue, Option<i64>)>> {
    if let Some(next_pos) = conn
        .query_row(
            "SELECT next_position FROM conversations
             WHERE workspace_id = ?1 AND id = ?2",
            params![workspace_id, conv_bytes.as_slice()],
            |r| r.get::<_, Option<i64>>(0),
        )
        .optional()?
    {
        return Ok(Some((SqlValue::Blob(conv_bytes.to_vec()), next_pos)));
    }
    let dashed = if conv_hex.len() == 32 {
        format!(
            "{}-{}-{}-{}-{}",
            &conv_hex[0..8],
            &conv_hex[8..12],
            &conv_hex[12..16],
            &conv_hex[16..20],
            &conv_hex[20..32]
        )
    } else {
        conv_hex.to_owned()
    };
    for candidate in [format!("conv_{conv_hex}"), conv_hex.to_owned(), dashed] {
        if let Some(next_pos) = conn
            .query_row(
                "SELECT next_position FROM conversations
                 WHERE workspace_id = ?1 AND id = ?2",
                params![workspace_id, &candidate],
                |r| r.get::<_, Option<i64>>(0),
            )
            .optional()?
        {
            return Ok(Some((SqlValue::Text(candidate), next_pos)));
        }
    }
    Ok(None)
}

fn resolve_item_cursor_position(
    conn: &Connection,
    workspace_id: i64,
    conv_bytes: &[u8],
    cursor_id: &str,
) -> Result<i64> {
    let conv_hex = crate::codecs::bytes_to_hex(conv_bytes);
    let c_hex = normalize_uuid(cursor_id);
    let c_bytes = uuid_to_bytes(&c_hex).map_err(|_| DbError::StaleCursor(cursor_id.to_owned()))?;
    let pos: Option<i64> = conn
        .query_row(
            "SELECT position FROM conversation_items
             WHERE workspace_id = ?1
               AND (conversation_id = ?2 OR conversation_id = ?3 OR conversation_id = ?4)
               AND (id = ?5 OR id = ?6)",
            params![
                workspace_id,
                conv_bytes,
                format!("conv_{conv_hex}"),
                &conv_hex,
                c_bytes.as_slice(),
                format!("msg_{c_hex}")
            ],
            |r| r.get(0),
        )
        .optional()?;
    pos.ok_or_else(|| DbError::StaleCursor(cursor_id.to_owned()))
}

fn row_to_conversation_item(row: &rusqlite::Row<'_>) -> rusqlite::Result<ConversationItem> {
    let id = decode_uuid_ref(row.get_ref(0)?)?;
    let conversation_id = decode_uuid_ref(row.get_ref(1)?)?;
    let response_id: String = row.get(2)?;
    let created_at: i64 = row.get(3)?;
    let status_code: i64 = row.get(4)?;
    let position: i64 = row.get(5)?;
    let type_code: i64 = row.get(6)?;
    let data_str: String = row.get(7)?;
    let created_by: Option<String> = row.get(8)?;

    let item_type = decode_item_type(type_code)
        .map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(
                6,
                rusqlite::types::Type::Integer,
                Box::new(e),
            )
        })?
        .to_owned();
    let status = decode_item_status(status_code)
        .map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(
                4,
                rusqlite::types::Type::Integer,
                Box::new(e),
            )
        })?
        .to_owned();
    let data: Value = serde_json::from_str(&data_str).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(7, rusqlite::types::Type::Text, Box::new(e))
    })?;

    Ok(ConversationItem {
        id,
        conversation_id,
        item_type,
        status,
        response_id,
        created_at,
        position,
        data,
        created_by,
        deduplicated: false,
    })
}

fn load_conversation_in_conn(
    conn: &Connection,
    workspace_id: i64,
    id_bytes: &[u8],
) -> Result<Option<Conversation>> {
    struct ConvRow {
        id: String,
        created_at: i64,
        updated_at: i64,
        title: String,
        parent_conversation_id: Option<String>,
        root_conversation_id: String,
        next_position: Option<i64>,
        agent_id: Option<String>,
        session_overrides: Option<String>,
        archived: bool,
    }

    let id_hex = crate::codecs::bytes_to_hex(id_bytes);
    let conv = conn
        .query_row(
            "SELECT id, created_at, updated_at, title, parent_conversation_id,
                    root_conversation_id, next_position, agent_id, session_overrides, archived
             FROM conversations
             WHERE workspace_id = ?1 AND (id = ?2 OR id = ?3 OR id = ?4)",
            params![workspace_id, id_bytes, format!("conv_{id_hex}"), &id_hex],
            |r| {
                Ok(ConvRow {
                    id: decode_uuid_ref(r.get_ref(0)?)?,
                    created_at: r.get(1)?,
                    updated_at: r.get(2)?,
                    title: r.get(3)?,
                    parent_conversation_id: decode_opt_uuid_ref(r.get_ref(4)?)?,
                    root_conversation_id: decode_uuid_ref(r.get_ref(5)?)?,
                    next_position: r.get(6)?,
                    agent_id: decode_opt_uuid_ref(r.get_ref(7)?)?,
                    session_overrides: r.get(8)?,
                    archived: r.get::<_, i64>(9)? != 0,
                })
            },
        )
        .optional()?;

    let Some(c) = conv else {
        return Ok(None);
    };

    let mut labels = BTreeMap::new();
    let mut lbl_stmt = conn.prepare(
        "SELECT key, value FROM conversation_labels
         WHERE workspace_id = ?1 AND conversation_id = ?2",
    )?;
    let lbl_rows = lbl_stmt.query_map(params![workspace_id, id_bytes], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })?;
    for pair in lbl_rows {
        let (k, v) = pair?;
        if !k.starts_with("omnigent.recovery.") {
            labels.insert(k, v);
        }
    }

    let meta = load_metadata_in_conn(conn, workspace_id, id_bytes)?;
    let overrides = decode_session_overrides(c.session_overrides.as_deref());
    let kind = if c.parent_conversation_id.is_some() {
        "sub_agent".to_owned()
    } else {
        "default".to_owned()
    };

    Ok(Some(Conversation {
        id: c.id,
        created_at: c.created_at,
        updated_at: c.updated_at,
        title: if c.title.is_empty() {
            None
        } else {
            Some(c.title)
        },
        kind,
        parent_conversation_id: c.parent_conversation_id,
        root_conversation_id: c.root_conversation_id,
        agent_id: c.agent_id,
        runner_id: meta.as_ref().and_then(|m| m.runner_id.clone()),
        host_id: meta.as_ref().and_then(|m| m.host_id.clone()),
        labels,
        session_state: meta.as_ref().and_then(|m| m.session_state.clone()),
        session_usage: meta.as_ref().and_then(|m| m.session_usage.clone()),
        reasoning_effort: overrides.reasoning_effort,
        model_override: overrides.model_override,
        inference_snapshot: meta.as_ref().and_then(|m| m.inference_snapshot.clone()),
        reported_model: overrides.reported_model,
        cost_control_mode_override: overrides.cost_control_mode_override,
        subagent_routing_override: overrides.subagent_routing_override,
        harness_override: overrides.harness_override,
        share_workspace_files: overrides.share_workspace_files.as_deref() == Some("on"),
        sub_agent_name: meta.as_ref().and_then(|m| m.sub_agent_name.clone()),
        task_summary: meta.as_ref().and_then(|m| m.task_summary.clone()),
        external_session_id: meta.as_ref().and_then(|m| m.external_session_id.clone()),
        terminal_launch_args: meta.as_ref().and_then(|m| m.terminal_launch_args.clone()),
        workspace: meta.as_ref().and_then(|m| m.workspace.clone()),
        git_branch: meta.as_ref().and_then(|m| m.git_branch.clone()),
        archived: c.archived,
        live_status: meta.as_ref().and_then(|m| m.live_status.clone()),
        pending_elicitation_count: meta.as_ref().and_then(|m| m.pending_elicitation_count),
        runner_last_seen: meta.as_ref().and_then(|m| m.runner_last_seen),
        next_position: c.next_position,
        background_work_running: meta.as_ref().and_then(|m| m.background_work_running),
        blocked_on: meta.as_ref().and_then(|m| m.blocked_on.clone()),
        project_id: meta.as_ref().and_then(|m| m.project_id.clone()),
        side_chat_parent_id: meta.as_ref().and_then(|m| m.side_chat_parent_id.clone()),
        family_id: meta.as_ref().and_then(|m| m.family_id.clone()),
    }))
}

fn load_metadata_in_conn(
    conn: &Connection,
    workspace_id: i64,
    id_bytes: &[u8],
) -> Result<Option<ConversationMetadata>> {
    struct RawMeta {
        id: String,
        kind_code: i64,
        runner_id: Option<String>,
        host_id: Option<String>,
        sub_agent_name: Option<String>,
        task_summary: Option<String>,
        external_session_id: Option<String>,
        session_state: Option<String>,
        session_usage: Option<String>,
        inference_snapshot: Option<String>,
        terminal_launch_args: Option<String>,
        workspace: Option<String>,
        git_branch: Option<String>,
        runner_last_seen: Option<i64>,
        live_status_code: Option<i64>,
        pending_elicitation_count: Option<i64>,
        background_work_running: Option<i64>,
        background_work_reported_at: Option<i64>,
        blocked_on: Option<String>,
        project_id: Option<String>,
        family_id: Option<String>,
        side_chat_parent_id: Option<String>,
    }

    let raw = conn
        .query_row(
            "SELECT id, kind, runner_id, host_id, sub_agent_name, task_summary,
                    external_session_id, session_state, session_usage, inference_snapshot,
                    terminal_launch_args, workspace, git_branch, runner_last_seen,
                    live_status, pending_elicitation_count, background_work_running,
                    background_work_reported_at, blocked_on, project_id, family_id,
                    side_chat_parent_id
             FROM omnigent_conversation_metadata
             WHERE workspace_id = ?1 AND id = ?2",
            params![workspace_id, id_bytes],
            |r| {
                Ok(RawMeta {
                    id: decode_uuid_ref(r.get_ref(0)?)?,
                    kind_code: r.get(1)?,
                    runner_id: r.get(2)?,
                    host_id: decode_opt_uuid_ref(r.get_ref(3)?)?,
                    sub_agent_name: r.get(4)?,
                    task_summary: r.get(5)?,
                    external_session_id: r.get(6)?,
                    session_state: decode_sqlite_value(r.get_ref(7)?, None, None)?,
                    session_usage: decode_sqlite_value(r.get_ref(8)?, None, None)?,
                    inference_snapshot: decode_sqlite_value(r.get_ref(9)?, None, None)?,
                    terminal_launch_args: decode_sqlite_value(r.get_ref(10)?, None, None)?,
                    workspace: r.get(11)?,
                    git_branch: r.get(12)?,
                    runner_last_seen: r.get(13)?,
                    live_status_code: r.get(14)?,
                    pending_elicitation_count: r.get(15)?,
                    background_work_running: r.get(16)?,
                    background_work_reported_at: r.get(17)?,
                    blocked_on: r.get(18)?,
                    project_id: decode_opt_uuid_ref(r.get_ref(19)?)?,
                    family_id: decode_opt_uuid_ref(r.get_ref(20)?)?,
                    side_chat_parent_id: decode_opt_uuid_ref(r.get_ref(21)?)?,
                })
            },
        )
        .optional()?;

    let Some(m) = raw else {
        return Ok(None);
    };
    let kind = crate::codecs::decode_conversation_kind(m.kind_code)?.to_owned();
    let live_status = match m.live_status_code {
        Some(code) => Some(decode_session_live_status(code)?.to_owned()),
        None => None,
    };
    let terminal_launch_args = match m.terminal_launch_args {
        Some(ref s) => Some(serde_json::from_str::<Vec<String>>(s)?),
        None => None,
    };

    Ok(Some(ConversationMetadata {
        id: m.id,
        kind,
        runner_id: m.runner_id,
        host_id: m.host_id,
        sub_agent_name: m.sub_agent_name,
        task_summary: m.task_summary,
        external_session_id: m.external_session_id,
        session_state: parse_optional_json(m.session_state)?,
        session_usage: parse_optional_json(m.session_usage)?,
        inference_snapshot: parse_optional_json(m.inference_snapshot)?,
        terminal_launch_args,
        workspace: m.workspace,
        git_branch: m.git_branch,
        runner_last_seen: m.runner_last_seen,
        live_status,
        pending_elicitation_count: m.pending_elicitation_count,
        background_work_running: m.background_work_running.map(|v| v != 0),
        background_work_reported_at: m.background_work_reported_at,
        blocked_on: m.blocked_on,
        project_id: m.project_id,
        family_id: m.family_id,
        side_chat_parent_id: m.side_chat_parent_id,
    }))
}

// ── AgentStore ─────────────────────────────────────────────────────────────────

/// Store for registered template agents and session-scoped user agents.
#[derive(Clone)]
pub struct AgentStore {
    db: Db,
    workspace_id: i64,
}

impl AgentStore {
    /// Create an `AgentStore` in `DEFAULT_WORKSPACE_ID` (0).
    pub fn new(db: Db) -> Self {
        Self {
            db,
            workspace_id: DEFAULT_WORKSPACE_ID,
        }
    }

    /// Create an `AgentStore` scoped to `workspace_id`.
    pub fn with_workspace(db: Db, workspace_id: i64) -> Self {
        Self { db, workspace_id }
    }

    /// Register a new agent (`kind = "server"` by default, or `"user"` for session-scoped).
    pub fn create(&self, params: CreateAgentParams) -> Result<Agent> {
        let now = now_epoch();
        let ws = self.workspace_id;
        let id_hex = normalize_uuid(&params.agent_id);
        let id_bytes = uuid_to_bytes(&id_hex)?;
        let kind_str = params.kind.as_deref().unwrap_or("server");
        let kind_code = encode_agent_kind(kind_str)?;
        let server_kind = encode_agent_kind("server")?;
        let encoded_desc = compress_encode(params.description.as_deref())?;

        self.db.with_immediate_tx("create_agent", |tx| {
            if kind_code == server_kind {
                let conflict: Option<i64> = tx
                    .query_row(
                        "SELECT 1 FROM agents
                         WHERE workspace_id = ?1 AND name = ?2 AND kind = ?3 LIMIT 1",
                        params![ws, &params.name, server_kind],
                        |r| r.get(0),
                    )
                    .optional()?;
                if conflict.is_some() {
                    return Err(DbError::NameAlreadyExists(format!(
                        "Duplicate template agent name: {:?}",
                        params.name
                    )));
                }
            }

            tx.execute(
                "INSERT INTO agents (
                    workspace_id, id, created_at, name, bundle_location,
                    version, kind, description, updated_at, created_by
                 ) VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6, ?7, NULL, ?8)",
                params![
                    ws,
                    id_bytes.as_slice(),
                    now,
                    params.name,
                    params.bundle_location,
                    kind_code,
                    encoded_desc.as_deref(),
                    params.created_by,
                ],
            )?;

            Ok(Agent {
                id: id_hex,
                created_at: now,
                name: params.name,
                bundle_location: params.bundle_location,
                version: 1,
                kind: kind_str.to_owned(),
                description: params.description,
                updated_at: None,
                created_by: params.created_by,
                session_id: None,
            })
        })
    }

    /// Fetch an agent by ID, resolving `session_id` when `kind == "user"`.
    pub fn get(&self, agent_id: &str) -> Result<Option<Agent>> {
        let Ok(id_bytes) = uuid_to_bytes(agent_id) else {
            return Ok(None);
        };
        let ws = self.workspace_id;
        self.db.with_read_tx("select_agent_by_id", |conn| {
            let mut agent = conn
                .query_row(
                    "SELECT id, created_at, name, bundle_location, version, kind,
                            description, updated_at, created_by
                     FROM agents WHERE workspace_id = ?1 AND id = ?2",
                    params![ws, id_bytes.as_slice()],
                    row_to_agent,
                )
                .optional()?;

            if let Some(ref mut a) = agent
                && a.kind == "user"
            {
                a.session_id = conn
                    .query_row(
                        "SELECT root_conversation_id FROM conversations
                         WHERE workspace_id = ?1 AND agent_id = ?2 LIMIT 1",
                        params![ws, id_bytes.as_slice()],
                        |r| decode_uuid_ref(r.get_ref(0)?),
                    )
                    .optional()?;
            }
            Ok(agent)
        })
    }

    /// Look up a registered template (`kind = "server"`) agent by name.
    pub fn get_by_name(&self, name: &str) -> Result<Option<Agent>> {
        let ws = self.workspace_id;
        let server_kind = encode_agent_kind("server")?;
        self.db.with_read_tx("select_agent_by_name", |conn| {
            conn.query_row(
                "SELECT id, created_at, name, bundle_location, version, kind,
                        description, updated_at, created_by
                 FROM agents
                 WHERE workspace_id = ?1 AND name = ?2 AND kind = ?3
                 LIMIT 1",
                params![ws, name, server_kind],
                row_to_agent,
            )
            .optional()
            .map_err(Into::into)
        })
    }

    /// List server agents (`kind = "server"` and `created_by IS NULL`) with cursor pagination.
    pub fn list(
        &self,
        limit: usize,
        after: Option<&str>,
        before: Option<&str>,
        order: SortOrder,
    ) -> Result<PagedList<Agent>> {
        if limit == 0 {
            return Ok(PagedList {
                data: Vec::new(),
                first_id: None,
                last_id: None,
                has_more: false,
            });
        }
        let ws = self.workspace_id;
        let server_kind = encode_agent_kind("server")?;
        let is_desc = order.is_desc();
        let dir = order.sql_dir();

        self.db.with_read_tx("list_agents", |conn| {
            let mut clauses = vec![
                "workspace_id = ?".to_owned(),
                "kind = ?".to_owned(),
                "created_by IS NULL".to_owned(),
            ];
            let mut bind: Vec<Box<dyn ToSql>> = vec![Box::new(ws), Box::new(server_kind)];

            for (cursor_opt, newer) in [(after, !is_desc), (before, is_desc)] {
                let Some(cursor_id) = cursor_opt else {
                    continue;
                };
                let Ok(c_bytes) = uuid_to_bytes(cursor_id) else {
                    return Ok(PagedList {
                        data: Vec::new(),
                        first_id: None,
                        last_id: None,
                        has_more: false,
                    });
                };
                let cursor_at: Option<i64> = conn
                    .query_row(
                        "SELECT created_at FROM agents
                         WHERE workspace_id = ?1 AND id = ?2 AND kind = ?3 AND created_by IS NULL",
                        params![ws, c_bytes.as_slice(), server_kind],
                        |r| r.get(0),
                    )
                    .optional()?;
                let Some(cat) = cursor_at else {
                    return Ok(PagedList {
                        data: Vec::new(),
                        first_id: None,
                        last_id: None,
                        has_more: false,
                    });
                };
                let op = if newer { ">" } else { "<" };
                clauses.push(format!("(created_at, id) {op} (?, ?)"));
                bind.push(Box::new(cat));
                bind.push(Box::new(c_bytes.to_vec()));
            }

            let sql = format!(
                "SELECT id, created_at, name, bundle_location, version, kind,
                        description, updated_at, created_by
                 FROM agents
                 WHERE {}
                 ORDER BY created_at {dir}, id {dir}
                 LIMIT ?",
                clauses.join(" AND ")
            );
            bind.push(Box::new((limit + 1) as i64));

            let param_refs: Vec<&dyn ToSql> = bind.iter().map(|b| b.as_ref()).collect();
            let mut stmt = conn.prepare(&sql)?;
            let mut rows = stmt
                .query_map(param_refs.as_slice(), row_to_agent)?
                .collect::<std::result::Result<Vec<_>, _>>()?;

            let has_more = rows.len() > limit;
            if has_more {
                rows.truncate(limit);
            }
            Ok(PagedList {
                first_id: rows.first().map(|a| a.id.clone()),
                last_id: rows.last().map(|a| a.id.clone()),
                has_more,
                data: rows,
            })
        })
    }

    /// List user-owned agents (`kind = "user"`, optional `created_by` filter) newest first.
    pub fn list_user_agents(
        &self,
        created_by: Option<&str>,
        limit: usize,
        after: Option<&str>,
    ) -> Result<PagedList<Agent>> {
        if limit == 0 {
            return Ok(PagedList {
                data: Vec::new(),
                first_id: None,
                last_id: None,
                has_more: false,
            });
        }
        let ws = self.workspace_id;
        let user_kind = encode_agent_kind("user")?;

        self.db.with_read_tx("list_user_agents", |conn| {
            let mut clauses = vec!["workspace_id = ?".to_owned(), "kind = ?".to_owned()];
            let mut bind: Vec<Box<dyn ToSql>> = vec![Box::new(ws), Box::new(user_kind)];

            if let Some(owner) = created_by {
                clauses.push("created_by = ?".to_owned());
                bind.push(Box::new(owner.to_owned()));
            }

            if let Some(cursor_id) = after {
                let Ok(c_bytes) = uuid_to_bytes(cursor_id) else {
                    return Ok(PagedList {
                        data: Vec::new(),
                        first_id: None,
                        last_id: None,
                        has_more: false,
                    });
                };
                let cursor_at: Option<i64> = if let Some(owner) = created_by {
                    conn.query_row(
                        "SELECT created_at FROM agents
                         WHERE workspace_id = ?1 AND id = ?2 AND kind = ?3 AND created_by = ?4",
                        params![ws, c_bytes.as_slice(), user_kind, owner],
                        |r| r.get(0),
                    )
                    .optional()?
                } else {
                    conn.query_row(
                        "SELECT created_at FROM agents
                         WHERE workspace_id = ?1 AND id = ?2 AND kind = ?3",
                        params![ws, c_bytes.as_slice(), user_kind],
                        |r| r.get(0),
                    )
                    .optional()?
                };
                let Some(cat) = cursor_at else {
                    return Ok(PagedList {
                        data: Vec::new(),
                        first_id: None,
                        last_id: None,
                        has_more: false,
                    });
                };
                clauses.push("(created_at, id) < (?, ?)".to_owned());
                bind.push(Box::new(cat));
                bind.push(Box::new(c_bytes.to_vec()));
            }

            let sql = format!(
                "SELECT id, created_at, name, bundle_location, version, kind,
                        description, updated_at, created_by
                 FROM agents
                 WHERE {}
                 ORDER BY created_at DESC, id DESC
                 LIMIT ?",
                clauses.join(" AND ")
            );
            bind.push(Box::new((limit + 1) as i64));

            let param_refs: Vec<&dyn ToSql> = bind.iter().map(|b| b.as_ref()).collect();
            let mut stmt = conn.prepare(&sql)?;
            let mut rows = stmt
                .query_map(param_refs.as_slice(), row_to_agent)?
                .collect::<std::result::Result<Vec<_>, _>>()?;

            let has_more = rows.len() > limit;
            if has_more {
                rows.truncate(limit);
            }
            Ok(PagedList {
                first_id: rows.first().map(|a| a.id.clone()),
                last_id: rows.last().map(|a| a.id.clone()),
                has_more,
                data: rows,
            })
        })
    }

    /// Delete an agent by ID.
    pub fn delete(&self, agent_id: &str) -> Result<bool> {
        let Ok(id_bytes) = uuid_to_bytes(agent_id) else {
            return Ok(false);
        };
        let ws = self.workspace_id;
        self.db.with_immediate_tx("delete_agent", |tx| {
            let deleted = tx.execute(
                "DELETE FROM agents WHERE workspace_id = ?1 AND id = ?2",
                params![ws, id_bytes.as_slice()],
            )?;
            Ok(deleted > 0)
        })
    }
}

fn row_to_agent(row: &rusqlite::Row<'_>) -> rusqlite::Result<Agent> {
    let id = decode_uuid_ref(row.get_ref(0)?)?;
    let created_at: i64 = row.get(1)?;
    let name: String = row.get(2)?;
    let bundle_location: String = row.get(3)?;
    let version: i64 = row.get(4)?;
    let kind_code: i64 = row.get(5)?;
    let description = decode_sqlite_value(row.get_ref(6)?, None, None)?;
    let updated_at: Option<i64> = row.get(7)?;
    let created_by: Option<String> = row.get(8)?;
    let kind = decode_agent_kind(kind_code)
        .map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(
                5,
                rusqlite::types::Type::Integer,
                Box::new(e),
            )
        })?
        .to_owned();
    Ok(Agent {
        id,
        created_at,
        name,
        bundle_location,
        version,
        kind,
        description,
        updated_at,
        created_by,
        session_id: None,
    })
}

// ── FileStore ──────────────────────────────────────────────────────────────────

/// Store for file metadata rows (`files` table).
#[derive(Clone)]
pub struct FileStore {
    db: Db,
    workspace_id: i64,
}

impl FileStore {
    /// Create a `FileStore` in `DEFAULT_WORKSPACE_ID` (0).
    pub fn new(db: Db) -> Self {
        Self {
            db,
            workspace_id: DEFAULT_WORKSPACE_ID,
        }
    }

    /// Create a `FileStore` scoped to `workspace_id`.
    pub fn with_workspace(db: Db, workspace_id: i64) -> Self {
        Self { db, workspace_id }
    }

    /// Record a new file in the database.
    pub fn create(&self, params: CreateFileParams) -> Result<StoredFile> {
        let now = now_epoch();
        let ws = self.workspace_id;
        let file_id = match params.file_id {
            Some(ref id) => normalize_uuid(id),
            None => generate_uuid_hex(),
        };
        let id_bytes = uuid_to_bytes(&file_id)?;
        let blob_key = match params.blob_key {
            Some(ref bk) => normalize_uuid(bk),
            None => file_id.clone(),
        };
        let blob_bytes = uuid_to_bytes(&blob_key)?;
        let session_bytes = opt_uuid_bytes(params.session_id.as_deref())?;
        let session_hex = params.session_id.as_deref().map(normalize_uuid);
        let metadata_json = match params.source_metadata {
            Some(ref val) => Some(serde_json::to_string(val)?),
            None => None,
        };

        self.db.with_immediate_tx("insert_file", |tx| {
            tx.execute(
                "INSERT INTO files (
                    workspace_id, id, created_at, filename, bytes,
                    content_type, session_id, blob_key, source_metadata
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    ws,
                    id_bytes.as_slice(),
                    now,
                    params.filename,
                    params.bytes,
                    params.content_type,
                    session_bytes.as_deref(),
                    blob_bytes.as_slice(),
                    metadata_json,
                ],
            )?;
            Ok(StoredFile {
                id: file_id,
                created_at: now,
                filename: params.filename,
                bytes: params.bytes,
                content_type: params.content_type,
                session_id: session_hex,
                blob_key: Some(blob_key),
                source_metadata: params.source_metadata,
            })
        })
    }

    /// Fetch file metadata by ID (and optional `session_id` ownership check).
    pub fn get(&self, file_id: &str, session_id: Option<&str>) -> Result<Option<StoredFile>> {
        let Ok(id_bytes) = uuid_to_bytes(file_id) else {
            return Ok(None);
        };
        let ws = self.workspace_id;
        let expected_session = session_id.map(normalize_uuid);
        self.db.with_read_tx("select_file_by_id", |conn| {
            let file = conn
                .query_row(
                    "SELECT id, created_at, filename, bytes, content_type,
                            session_id, blob_key, source_metadata
                     FROM files WHERE workspace_id = ?1 AND id = ?2",
                    params![ws, id_bytes.as_slice()],
                    row_to_file,
                )
                .optional()?;
            if let Some(ref f) = file
                && let Some(ref exp) = expected_session
                && f.session_id.as_deref() != Some(exp.as_str())
            {
                return Ok(None);
            }
            Ok(file)
        })
    }

    /// List files for `session_id` with cursor pagination.
    pub fn list(
        &self,
        session_id: &str,
        limit: usize,
        after: Option<&str>,
        before: Option<&str>,
        order: SortOrder,
        include_unscoped: bool,
    ) -> Result<PagedList<StoredFile>> {
        if limit == 0 {
            return Ok(PagedList {
                data: Vec::new(),
                first_id: None,
                last_id: None,
                has_more: false,
            });
        }
        let ws = self.workspace_id;
        let s_bytes = uuid_to_bytes(session_id)?;
        let is_desc = order.is_desc();
        let dir = order.sql_dir();

        self.db.with_read_tx("list_files", |conn| {
            let mut clauses = vec!["workspace_id = ?".to_owned()];
            let mut bind: Vec<Box<dyn ToSql>> = vec![Box::new(ws)];

            if include_unscoped {
                clauses.push("(session_id = ? OR session_id IS NULL)".to_owned());
                bind.push(Box::new(s_bytes.to_vec()));
            } else {
                clauses.push("session_id = ?".to_owned());
                bind.push(Box::new(s_bytes.to_vec()));
            }

            for (cursor_opt, forward) in [(after, true), (before, false)] {
                let Some(cursor_id) = cursor_opt else {
                    continue;
                };
                let c_bytes = uuid_to_bytes(cursor_id)?;
                let cursor_ts: Option<i64> = conn
                    .query_row(
                        "SELECT created_at FROM files WHERE workspace_id = ?1 AND id = ?2",
                        params![ws, c_bytes.as_slice()],
                        |r| r.get(0),
                    )
                    .optional()?;
                if let Some(ts) = cursor_ts {
                    let descending_scan = if forward { is_desc } else { !is_desc };
                    let op = if descending_scan { "<" } else { ">" };
                    clauses.push(format!("(created_at, id) {op} (?, ?)"));
                    bind.push(Box::new(ts));
                    bind.push(Box::new(c_bytes.to_vec()));
                }
            }

            let sql = format!(
                "SELECT id, created_at, filename, bytes, content_type,
                        session_id, blob_key, source_metadata
                 FROM files
                 WHERE {}
                 ORDER BY created_at {dir}, id {dir}
                 LIMIT ?",
                clauses.join(" AND ")
            );
            bind.push(Box::new((limit + 1) as i64));
            let param_refs: Vec<&dyn ToSql> = bind.iter().map(|b| b.as_ref()).collect();
            let mut stmt = conn.prepare(&sql)?;
            let mut rows = stmt
                .query_map(param_refs.as_slice(), row_to_file)?
                .collect::<std::result::Result<Vec<_>, _>>()?;

            let has_more = rows.len() > limit;
            if has_more {
                rows.truncate(limit);
            }
            Ok(PagedList {
                first_id: rows.first().map(|f| f.id.clone()),
                last_id: rows.last().map(|f| f.id.clone()),
                has_more,
                data: rows,
            })
        })
    }

    /// Delete file metadata by ID (and optional `session_id` check).
    pub fn delete(&self, file_id: &str, session_id: Option<&str>) -> Result<bool> {
        let Ok(id_bytes) = uuid_to_bytes(file_id) else {
            return Ok(false);
        };
        let ws = self.workspace_id;
        let expected_session = session_id.map(normalize_uuid);
        self.db.with_immediate_tx("delete_file", |tx| {
            if let Some(ref exp) = expected_session {
                let row_session: Option<Option<String>> = tx
                    .query_row(
                        "SELECT session_id FROM files WHERE workspace_id = ?1 AND id = ?2",
                        params![ws, id_bytes.as_slice()],
                        |r| decode_opt_uuid_ref(r.get_ref(0)?),
                    )
                    .optional()?;
                match row_session {
                    None => return Ok(false),
                    Some(actual) if actual.as_deref() != Some(exp.as_str()) => return Ok(false),
                    _ => {}
                }
            }
            let deleted = tx.execute(
                "DELETE FROM files WHERE workspace_id = ?1 AND id = ?2",
                params![ws, id_bytes.as_slice()],
            )?;
            Ok(deleted > 0)
        })
    }

    /// Return `true` if no row in `files` still references `blob_key`.
    pub fn is_blob_key_orphaned(&self, blob_key: &str) -> Result<bool> {
        let bk_bytes = uuid_to_bytes(blob_key)?;
        let ws = self.workspace_id;
        self.db.with_read_tx("count_blob_key_refs", |conn| {
            let found: Option<i64> = conn
                .query_row(
                    "SELECT 1 FROM files
                     WHERE workspace_id = ?1 AND COALESCE(blob_key, id) = ?2
                     LIMIT 1",
                    params![ws, bk_bytes.as_slice()],
                    |r| r.get(0),
                )
                .optional()?;
            Ok(found.is_none())
        })
    }
}

fn row_to_file(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredFile> {
    let id = decode_uuid_ref(row.get_ref(0)?)?;
    let created_at: i64 = row.get(1)?;
    let filename: String = row.get(2)?;
    let bytes: i64 = row.get(3)?;
    let content_type: Option<String> = row.get(4)?;
    let session_id = decode_opt_uuid_ref(row.get_ref(5)?)?;
    let blob_key = decode_opt_uuid_ref(row.get_ref(6)?)?;
    let raw_meta: Option<String> = row.get(7)?;
    let source_metadata = match raw_meta {
        Some(s) => Some(serde_json::from_str(&s).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(7, rusqlite::types::Type::Text, Box::new(e))
        })?),
        None => None,
    };
    Ok(StoredFile {
        id,
        created_at,
        filename,
        bytes,
        content_type,
        session_id,
        blob_key,
        source_metadata,
    })
}

// ── PreferenceStore ────────────────────────────────────────────────────────────

/// Store for per-user compressed preferences (`preferences` table).
#[derive(Clone)]
pub struct PreferenceStore {
    db: Db,
    workspace_id: i64,
}

impl PreferenceStore {
    /// Create a `PreferenceStore` in `DEFAULT_WORKSPACE_ID` (0).
    pub fn new(db: Db) -> Self {
        Self {
            db,
            workspace_id: DEFAULT_WORKSPACE_ID,
        }
    }

    /// Create a `PreferenceStore` scoped to `workspace_id`.
    pub fn with_workspace(db: Db, workspace_id: i64) -> Self {
        Self { db, workspace_id }
    }

    /// Upsert a preference value (stored using `CompressedText`).
    pub fn set(&self, user_id: &str, key: &str, value: &str) -> Result<()> {
        let ws = self.workspace_id;
        let encoded = compress_encode(Some(value))?.unwrap_or_default();
        self.db.with_immediate_tx("set_preference", |tx| {
            tx.execute(
                "INSERT INTO preferences (workspace_id, user_id, key, value)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (workspace_id, user_id, key) DO UPDATE SET
                    value = excluded.value",
                params![ws, user_id, key, encoded.as_slice()],
            )?;
            Ok(())
        })
    }

    /// Read and decompress a single preference value.
    pub fn get(&self, user_id: &str, key: &str) -> Result<Option<String>> {
        let ws = self.workspace_id;
        self.db.with_read_tx("get_preference", |conn| {
            conn.query_row(
                "SELECT value FROM preferences
                 WHERE workspace_id = ?1 AND user_id = ?2 AND key = ?3",
                params![ws, user_id, key],
                |r| decode_sqlite_value(r.get_ref(0)?, None, None),
            )
            .optional()
            .map(|opt| opt.flatten())
            .map_err(Into::into)
        })
    }

    /// List all preferences for `user_id` ordered by `key`.
    pub fn list(&self, user_id: &str) -> Result<Vec<PreferenceEntry>> {
        let ws = self.workspace_id;
        self.db.with_read_tx("list_preferences", |conn| {
            let mut stmt = conn.prepare(
                "SELECT key, value FROM preferences
                 WHERE workspace_id = ?1 AND user_id = ?2
                 ORDER BY key ASC",
            )?;
            let rows = stmt
                .query_map(params![ws, user_id], |r| {
                    let key: String = r.get(0)?;
                    let value = decode_sqlite_value(r.get_ref(1)?, None, None)?.unwrap_or_default();
                    Ok(PreferenceEntry {
                        user_id: user_id.to_owned(),
                        key,
                        value,
                    })
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }

    /// Delete a preference key.
    pub fn delete(&self, user_id: &str, key: &str) -> Result<bool> {
        let ws = self.workspace_id;
        self.db.with_immediate_tx("delete_preference", |tx| {
            let deleted = tx.execute(
                "DELETE FROM preferences
                 WHERE workspace_id = ?1 AND user_id = ?2 AND key = ?3",
                params![ws, user_id, key],
            )?;
            Ok(deleted > 0)
        })
    }
}

// ── MetadataStore ──────────────────────────────────────────────────────────────

/// Store for `omnigent_conversation_metadata` live-state mirrors (`live_status`,
/// `pending_elicitation_count`, runner heartbeat, session state/usage).
#[derive(Clone)]
pub struct MetadataStore {
    db: Db,
    workspace_id: i64,
}

impl MetadataStore {
    /// Create a `MetadataStore` in `DEFAULT_WORKSPACE_ID` (0).
    pub fn new(db: Db) -> Self {
        Self {
            db,
            workspace_id: DEFAULT_WORKSPACE_ID,
        }
    }

    /// Create a `MetadataStore` scoped to `workspace_id`.
    pub fn with_workspace(db: Db, workspace_id: i64) -> Self {
        Self { db, workspace_id }
    }

    /// Fetch the metadata row for `conversation_id`.
    pub fn get(&self, conversation_id: &str) -> Result<Option<ConversationMetadata>> {
        let Ok(id_bytes) = uuid_to_bytes(conversation_id) else {
            return Ok(None);
        };
        let ws = self.workspace_id;
        self.db.with_read_tx("get_conversation_metadata", |conn| {
            load_metadata_in_conn(conn, ws, &id_bytes)
        })
    }

    /// Persist `live_status` (`idle` | `running` | `waiting` | `failed`) without
    /// bumping `conversations.updated_at`.
    pub fn set_live_status(&self, conversation_id: &str, status: &str) -> Result<bool> {
        let code = encode_session_live_status(status)?;
        let Ok(id_bytes) = uuid_to_bytes(conversation_id) else {
            return Ok(false);
        };
        let ws = self.workspace_id;
        self.db.with_immediate_tx("persist_live_status", |tx| {
            let updated = tx.execute(
                "UPDATE omnigent_conversation_metadata SET live_status = ?1
                 WHERE workspace_id = ?2 AND id = ?3",
                params![code, ws, id_bytes.as_slice()],
            )?;
            Ok(updated > 0)
        })
    }

    /// Persist `pending_elicitation_count` without bumping `conversations.updated_at`.
    pub fn set_pending_elicitation_count(
        &self,
        conversation_id: &str,
        count: Option<i64>,
    ) -> Result<bool> {
        let Ok(id_bytes) = uuid_to_bytes(conversation_id) else {
            return Ok(false);
        };
        let ws = self.workspace_id;
        self.db
            .with_immediate_tx("set_pending_elicitation_count", |tx| {
                let updated = tx.execute(
                    "UPDATE omnigent_conversation_metadata SET pending_elicitation_count = ?1
                     WHERE workspace_id = ?2 AND id = ?3",
                    params![count, ws, id_bytes.as_slice()],
                )?;
                Ok(updated > 0)
            })
    }

    /// Atomically update multiple live-state columns on `omnigent_conversation_metadata`.
    pub fn update_live_state(
        &self,
        conversation_id: &str,
        update: LiveStateUpdate,
    ) -> Result<bool> {
        let Ok(id_bytes) = uuid_to_bytes(conversation_id) else {
            return Ok(false);
        };
        let ws = self.workspace_id;
        let status_code = match update.live_status {
            FieldUpdate::Unchanged => FieldUpdate::Unchanged,
            FieldUpdate::Clear => FieldUpdate::Clear,
            FieldUpdate::Set(ref s) => FieldUpdate::Set(encode_session_live_status(s)?),
        };

        self.db.with_immediate_tx("update_live_state", |tx| {
            let mut sets: Vec<&str> = Vec::new();
            let mut bind: Vec<Box<dyn ToSql>> = Vec::new();

            match status_code {
                FieldUpdate::Unchanged => {}
                FieldUpdate::Clear => {
                    sets.push("live_status = ?");
                    bind.push(Box::new(Option::<i64>::None));
                }
                FieldUpdate::Set(c) => {
                    sets.push("live_status = ?");
                    bind.push(Box::new(c));
                }
            }
            match update.pending_elicitation_count {
                FieldUpdate::Unchanged => {}
                FieldUpdate::Clear => {
                    sets.push("pending_elicitation_count = ?");
                    bind.push(Box::new(Option::<i64>::None));
                }
                FieldUpdate::Set(n) => {
                    sets.push("pending_elicitation_count = ?");
                    bind.push(Box::new(n));
                }
            }
            if let Some(ts) = update.runner_last_seen {
                sets.push("runner_last_seen = ?");
                bind.push(Box::new(ts));
            }
            match update.background_work_running {
                FieldUpdate::Unchanged => {}
                FieldUpdate::Clear => {
                    sets.push("background_work_running = ?");
                    bind.push(Box::new(Option::<i64>::None));
                }
                FieldUpdate::Set(b) => {
                    sets.push("background_work_running = ?");
                    bind.push(Box::new(i64::from(b)));
                }
            }
            if let Some(ts) = update.background_work_reported_at {
                sets.push("background_work_reported_at = ?");
                bind.push(Box::new(ts));
            }
            match update.blocked_on {
                FieldUpdate::Unchanged => {}
                FieldUpdate::Clear => {
                    sets.push("blocked_on = ?");
                    bind.push(Box::new(Option::<String>::None));
                }
                FieldUpdate::Set(reason) => {
                    sets.push("blocked_on = ?");
                    bind.push(Box::new(reason));
                }
            }

            if sets.is_empty() {
                return Ok(false);
            }

            let sql = format!(
                "UPDATE omnigent_conversation_metadata SET {} WHERE workspace_id = ? AND id = ?",
                sets.join(", ")
            );
            bind.push(Box::new(ws));
            bind.push(Box::new(id_bytes.to_vec()));
            let refs: Vec<&dyn ToSql> = bind.iter().map(|b| b.as_ref()).collect();
            let updated = tx.execute(&sql, refs.as_slice())?;
            Ok(updated > 0)
        })
    }

    /// Persist compressed `session_state` JSON.
    pub fn set_session_state(&self, conversation_id: &str, state: &Value) -> Result<bool> {
        let Ok(id_bytes) = uuid_to_bytes(conversation_id) else {
            return Ok(false);
        };
        let encoded = compress_encode(Some(&serde_json::to_string(state)?))?.unwrap_or_default();
        let ws = self.workspace_id;
        self.db.with_immediate_tx("set_session_state", |tx| {
            let updated = tx.execute(
                "UPDATE omnigent_conversation_metadata SET session_state = ?1
                 WHERE workspace_id = ?2 AND id = ?3",
                params![encoded.as_slice(), ws, id_bytes.as_slice()],
            )?;
            Ok(updated > 0)
        })
    }

    /// Persist compressed `session_usage` JSON.
    pub fn set_session_usage(&self, conversation_id: &str, usage: &Value) -> Result<bool> {
        let Ok(id_bytes) = uuid_to_bytes(conversation_id) else {
            return Ok(false);
        };
        let encoded = compress_encode(Some(&serde_json::to_string(usage)?))?.unwrap_or_default();
        let ws = self.workspace_id;
        self.db.with_immediate_tx("set_session_usage", |tx| {
            let updated = tx.execute(
                "UPDATE omnigent_conversation_metadata SET session_usage = ?1
                 WHERE workspace_id = ?2 AND id = ?3",
                params![encoded.as_slice(), ws, id_bytes.as_slice()],
            )?;
            Ok(updated > 0)
        })
    }

    /// Persist external vendor thread/session ID (e.g. Codex thread ID or Agy conversation ID)
    /// without bumping `conversations.updated_at`.
    pub fn set_external_session_id(
        &self,
        conversation_id: &str,
        external_session_id: &str,
    ) -> Result<bool> {
        let Ok(id_bytes) = uuid_to_bytes(conversation_id) else {
            return Ok(false);
        };
        let trimmed = external_session_id.trim();
        if trimmed.is_empty() {
            return Ok(false);
        }
        let ws = self.workspace_id;
        self.db.with_immediate_tx("set_external_session_id", |tx| {
            let updated = tx.execute(
                "UPDATE omnigent_conversation_metadata SET external_session_id = ?1
                     WHERE workspace_id = ?2 AND id = ?3",
                params![trimmed, ws, id_bytes.as_slice()],
            )?;
            Ok(updated > 0)
        })
    }

    /// Reset any session left in `live_status = "running"` back to `"idle"` during startup
    /// restart recovery, returning the number of reconciled sessions.
    pub fn reconcile_interrupted_live_sessions(&self) -> Result<usize> {
        let running_code = encode_session_live_status("running")?;
        let idle_code = encode_session_live_status("idle")?;
        let ws = self.workspace_id;
        self.db
            .with_immediate_tx("reconcile_interrupted_live_sessions", |tx| {
                let updated = tx.execute(
                    "UPDATE omnigent_conversation_metadata SET live_status = ?1
                     WHERE workspace_id = ?2 AND live_status = ?3",
                    params![idle_code, ws, running_code],
                )?;
                Ok(updated)
            })
    }
}

// ── PolicyStore ────────────────────────────────────────────────────────────────

/// Store for session-scoped and server-wide default policies (`policies` table).
#[derive(Clone)]
pub struct PolicyStore {
    db: Db,
    workspace_id: i64,
}

impl PolicyStore {
    /// Create a `PolicyStore` in `DEFAULT_WORKSPACE_ID` (0).
    pub fn new(db: Db) -> Self {
        Self {
            db,
            workspace_id: DEFAULT_WORKSPACE_ID,
        }
    }

    /// Create a `PolicyStore` scoped to `workspace_id`.
    pub fn with_workspace(db: Db, workspace_id: i64) -> Self {
        Self { db, workspace_id }
    }

    /// Create a session-scoped policy (unique name within `session_id`).
    pub fn create(&self, session_id: &str, params: CreatePolicyParams) -> Result<Policy> {
        let session_hex = normalize_uuid(session_id);
        let session_bytes = uuid_to_bytes(&session_hex)?;
        self.insert_policy(Some(&session_bytes), "session", params)
    }

    /// Create a server-wide default policy (globally unique name within workspace).
    pub fn create_default(&self, params: CreatePolicyParams) -> Result<Policy> {
        self.insert_policy(None, "default", params)
    }

    fn insert_policy(
        &self,
        session_bytes: Option<&[u8; 16]>,
        scope_str: &str,
        params: CreatePolicyParams,
    ) -> Result<Policy> {
        let now = now_epoch();
        let ws = self.workspace_id;
        let id_hex = match params.policy_id {
            Some(ref id) => normalize_uuid(id),
            None => generate_uuid_hex(),
        };
        let id_bytes = uuid_to_bytes(&id_hex)?;
        let scope_code = encode_policy_scope(scope_str)?;
        let type_code = encode_policy_type(&params.policy_type)?;
        let cksum = policy_name_cksum(&params.name);
        let encoded_handler = compress_encode(Some(&params.handler))?.unwrap_or_default();
        let encoded_params = match params.factory_params {
            Some(ref fp) => compress_encode(Some(&serde_json::to_string(fp)?))?,
            None => None,
        };

        self.db.with_immediate_tx("insert_policy", |tx| {
            let conflict: Option<i64> = if let Some(sb) = session_bytes {
                tx.query_row(
                    "SELECT 1 FROM policies
                     WHERE workspace_id = ?1 AND scope = ?2 AND session_id = ?3 AND name_cksum = ?4
                     LIMIT 1",
                    params![ws, scope_code, sb.as_slice(), cksum.as_slice()],
                    |r| r.get(0),
                )
                .optional()?
            } else {
                tx.query_row(
                    "SELECT 1 FROM policies
                     WHERE workspace_id = ?1 AND scope = ?2 AND name_cksum = ?3
                     LIMIT 1",
                    params![ws, scope_code, cksum.as_slice()],
                    |r| r.get(0),
                )
                .optional()?
            };
            if conflict.is_some() {
                return Err(DbError::NameAlreadyExists(format!(
                    "Duplicate policy name: {:?}",
                    params.name
                )));
            }

            tx.execute(
                "INSERT INTO policies (
                    workspace_id, id, name, name_cksum, session_id, created_at, updated_at,
                    type, handler, factory_params, enabled, scope, created_by
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, ?7, ?8, ?9, ?10, ?11, ?12)",
                params![
                    ws,
                    id_bytes.as_slice(),
                    params.name,
                    cksum.as_slice(),
                    session_bytes.map(|b| b.as_slice()),
                    now,
                    type_code,
                    encoded_handler.as_slice(),
                    encoded_params.as_deref(),
                    i64::from(params.enabled),
                    scope_code,
                    params.created_by,
                ],
            )?;

            Ok(Policy {
                id: id_hex,
                name: params.name,
                session_id: session_bytes.map(|b| crate::codecs::bytes_to_hex(b)),
                scope: scope_str.to_owned(),
                created_at: now,
                updated_at: None,
                policy_type: params.policy_type,
                handler: params.handler,
                factory_params: params.factory_params,
                enabled: params.enabled,
                created_by: params.created_by,
                workspace_id: ws,
            })
        })
    }

    /// Fetch a policy by ID, optionally enforcing ownership by `session_id`.
    pub fn get(&self, policy_id: &str, session_id: Option<&str>) -> Result<Option<Policy>> {
        let Ok(id_bytes) = uuid_to_bytes(policy_id) else {
            return Ok(None);
        };
        let ws = self.workspace_id;
        let expected_session = session_id.map(normalize_uuid);
        self.db.with_read_tx("select_policy_by_id", |conn| {
            let policy = conn
                .query_row(
                    "SELECT id, name, session_id, scope, created_at, updated_at,
                            type, handler, factory_params, enabled, created_by, workspace_id
                     FROM policies WHERE workspace_id = ?1 AND id = ?2",
                    params![ws, id_bytes.as_slice()],
                    row_to_policy,
                )
                .optional()?;
            if let Some(ref p) = policy
                && let Some(ref exp) = expected_session
                && p.session_id.as_deref() != Some(exp.as_str())
            {
                return Ok(None);
            }
            Ok(policy)
        })
    }

    /// List policies for a session ordered by `created_at ASC, id ASC`.
    pub fn list_for_session(&self, session_id: &str) -> Result<Vec<Policy>> {
        let s_bytes = uuid_to_bytes(session_id)?;
        let ws = self.workspace_id;
        let scope_code = encode_policy_scope("session")?;
        self.db.with_read_tx("list_session_policies", |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, name, session_id, scope, created_at, updated_at,
                        type, handler, factory_params, enabled, created_by, workspace_id
                 FROM policies
                 WHERE workspace_id = ?1 AND scope = ?2 AND session_id = ?3
                 ORDER BY created_at ASC, id ASC",
            )?;
            let rows = stmt
                .query_map(params![ws, scope_code, s_bytes.as_slice()], row_to_policy)?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }

    /// List server-wide default policies ordered by `created_at ASC, id ASC`.
    pub fn list_defaults(&self) -> Result<Vec<Policy>> {
        let ws = self.workspace_id;
        let scope_code = encode_policy_scope("default")?;
        self.db.with_read_tx("list_default_policies", |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, name, session_id, scope, created_at, updated_at,
                        type, handler, factory_params, enabled, created_by, workspace_id
                 FROM policies
                 WHERE workspace_id = ?1 AND scope = ?2
                 ORDER BY created_at ASC, id ASC",
            )?;
            let rows = stmt
                .query_map(params![ws, scope_code], row_to_policy)?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }

    /// Delete a policy by ID (and optional `session_id` ownership check).
    pub fn delete(&self, policy_id: &str, session_id: Option<&str>) -> Result<bool> {
        let Ok(id_bytes) = uuid_to_bytes(policy_id) else {
            return Ok(false);
        };
        let ws = self.workspace_id;
        let session_bytes = opt_uuid_bytes(session_id)?;
        self.db.with_immediate_tx("delete_policy", |tx| {
            let deleted = if let Some(ref sb) = session_bytes {
                tx.execute(
                    "DELETE FROM policies
                     WHERE workspace_id = ?1 AND id = ?2 AND session_id = ?3",
                    params![ws, id_bytes.as_slice(), sb.as_slice()],
                )?
            } else {
                tx.execute(
                    "DELETE FROM policies WHERE workspace_id = ?1 AND id = ?2",
                    params![ws, id_bytes.as_slice()],
                )?
            };
            Ok(deleted > 0)
        })
    }
}

fn row_to_policy(row: &rusqlite::Row<'_>) -> rusqlite::Result<Policy> {
    let id = decode_uuid_ref(row.get_ref(0)?)?;
    let name: String = row.get(1)?;
    let session_id = decode_opt_uuid_ref(row.get_ref(2)?)?;
    let scope_code: i64 = row.get(3)?;
    let created_at: i64 = row.get(4)?;
    let updated_at: Option<i64> = row.get(5)?;
    let type_code: i64 = row.get(6)?;
    let handler = decode_sqlite_value(row.get_ref(7)?, None, None)?.unwrap_or_default();
    let factory_params_raw = decode_sqlite_value(row.get_ref(8)?, None, None)?;
    let enabled = row.get::<_, i64>(9)? != 0;
    let created_by: Option<String> = row.get(10)?;
    let workspace_id: i64 = row.get(11)?;

    let scope = decode_policy_scope(scope_code)
        .map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(
                3,
                rusqlite::types::Type::Integer,
                Box::new(e),
            )
        })?
        .to_owned();
    let policy_type = decode_policy_type(type_code)
        .map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(
                6,
                rusqlite::types::Type::Integer,
                Box::new(e),
            )
        })?
        .to_owned();
    let factory_params = match factory_params_raw {
        Some(s) => Some(serde_json::from_str(&s).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(8, rusqlite::types::Type::Text, Box::new(e))
        })?),
        None => None,
    };

    Ok(Policy {
        id,
        name,
        session_id,
        scope,
        created_at,
        updated_at,
        policy_type,
        handler,
        factory_params,
        enabled,
        created_by,
        workspace_id,
    })
}

// ── SchedulerStore ─────────────────────────────────────────────────────────────

/// Store for `scheduled_tasks` and `scheduled_task_runs`.
#[derive(Clone)]
pub struct SchedulerStore {
    db: Db,
    workspace_id: i64,
}

impl SchedulerStore {
    /// Create a `SchedulerStore` in `DEFAULT_WORKSPACE_ID` (0).
    pub fn new(db: Db) -> Self {
        Self {
            db,
            workspace_id: DEFAULT_WORKSPACE_ID,
        }
    }

    /// Create a `SchedulerStore` scoped to `workspace_id`.
    pub fn with_workspace(db: Db, workspace_id: i64) -> Self {
        Self { db, workspace_id }
    }

    /// Create a scheduled task.
    pub fn create_task(&self, params: CreateScheduledTaskParams) -> Result<ScheduledTask> {
        let now = now_epoch();
        let ws = self.workspace_id;
        let id_hex = match params.task_id {
            Some(ref id) => normalize_uuid(id),
            None => generate_uuid_hex(),
        };
        let id_bytes = uuid_to_bytes(&id_hex)?;
        let agent_hex = normalize_uuid(&params.agent_id);
        let agent_bytes = uuid_to_bytes(&agent_hex)?;
        let host_bytes = opt_uuid_bytes(params.host_id.as_deref())?;
        let session_bytes = opt_uuid_bytes(params.session_id.as_deref())?;
        let source_session_bytes = opt_uuid_bytes(params.source_session_id.as_deref())?;
        let workflow_bytes = opt_uuid_bytes(params.workflow_id.as_deref())?;
        let project_bytes = opt_uuid_bytes(params.project_id.as_deref())?;

        let execution_target = params
            .execution_target
            .as_deref()
            .unwrap_or("connected_host");
        let exec_code = encode_scheduled_task_execution_target(execution_target)?;
        let session_mode = params.session_mode.as_deref().unwrap_or("new");
        let mode_code = encode_scheduled_task_session_mode(session_mode)?;
        let kind = params.kind.as_deref().unwrap_or("automation");
        let kind_code = encode_scheduled_task_kind(kind)?;
        let state_code = encode_scheduled_task_state("active")?;
        let timezone = params.timezone.unwrap_or_else(|| "UTC".to_owned());
        let encoded_prompt = compress_encode(Some(&params.prompt))?.unwrap_or_default();

        self.db.with_immediate_tx("create_scheduled_task", |tx| {
            tx.execute(
                "INSERT INTO scheduled_tasks (
                    workspace_id, id, name, prompt, rrule, user_id, agent_id,
                    model_override, reasoning_effort, permission_mode, workspace, base_branch,
                    execution_target, host_id, timezone, state, session_mode, session_id,
                    source_session_id, workflow_id, kind, smart_routing, created_at,
                    next_run_at, project_id
                 ) VALUES (
                    ?1, ?2, ?3, ?4, ?5, ?6, ?7,
                    ?8, ?9, ?10, ?11, ?12,
                    ?13, ?14, ?15, ?16, ?17, ?18,
                    ?19, ?20, ?21, ?22, ?23,
                    ?24, ?25
                 )",
                params![
                    ws,
                    id_bytes.as_slice(),
                    params.name,
                    encoded_prompt.as_slice(),
                    params.rrule,
                    params.user_id,
                    agent_bytes.as_slice(),
                    params.model_override,
                    params.reasoning_effort,
                    params.permission_mode,
                    params.workspace,
                    params.base_branch,
                    exec_code,
                    host_bytes.as_deref(),
                    timezone,
                    state_code,
                    mode_code,
                    session_bytes.as_deref(),
                    source_session_bytes.as_deref(),
                    workflow_bytes.as_deref(),
                    kind_code,
                    params.smart_routing,
                    now,
                    params.next_run_at,
                    project_bytes.as_deref(),
                ],
            )?;
            load_scheduled_task_in_conn(tx, ws, &id_bytes)?
                .ok_or_else(|| DbError::NotFound(format!("scheduled task {id_hex} missing")))
        })
    }

    /// Fetch a scheduled task by ID.
    pub fn get_task(&self, task_id: &str) -> Result<Option<ScheduledTask>> {
        let Ok(id_bytes) = uuid_to_bytes(task_id) else {
            return Ok(None);
        };
        let ws = self.workspace_id;
        self.db.with_read_tx("get_scheduled_task", |conn| {
            load_scheduled_task_in_conn(conn, ws, &id_bytes)
        })
    }

    /// Create a run record for a scheduled task.
    pub fn create_run(&self, params: CreateScheduledTaskRunParams) -> Result<ScheduledTaskRun> {
        let ws = self.workspace_id;
        let run_hex = match params.run_id {
            Some(ref id) => normalize_uuid(id),
            None => generate_uuid_hex(),
        };
        let run_bytes = uuid_to_bytes(&run_hex)?;
        let task_bytes = uuid_to_bytes(&params.scheduled_task_id)?;
        let conv_bytes = opt_uuid_bytes(params.conversation_id.as_deref())?;
        let host_bytes = opt_uuid_bytes(params.host_id.as_deref())?;
        let status_str = params.status.as_deref().unwrap_or("scheduled");
        let status_code = encode_scheduled_task_run_status(status_str)?;

        self.db
            .with_immediate_tx("create_scheduled_task_run", |tx| {
                tx.execute(
                    "INSERT INTO scheduled_task_runs (
                    workspace_id, id, scheduled_task_id, conversation_id, status,
                    scheduled_at, trigger_key, host_id, lease_expires_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                    params![
                        ws,
                        run_bytes.as_slice(),
                        task_bytes.as_slice(),
                        conv_bytes.as_deref(),
                        status_code,
                        params.scheduled_at,
                        params.trigger_key,
                        host_bytes.as_deref(),
                        params.lease_expires_at,
                    ],
                )?;
                load_scheduled_task_run_in_conn(tx, ws, &run_bytes)?.ok_or_else(|| {
                    DbError::NotFound(format!("scheduled task run {run_hex} missing"))
                })
            })
    }

    /// Update a scheduled task run's status and optional error detail.
    pub fn update_run_status(
        &self,
        run_id: &str,
        status: &str,
        error: Option<&str>,
        error_code: Option<&str>,
    ) -> Result<Option<ScheduledTaskRun>> {
        let Ok(run_bytes) = uuid_to_bytes(run_id) else {
            return Ok(None);
        };
        let status_code = encode_scheduled_task_run_status(status)?;
        let encoded_err = compress_encode(error)?;
        let now = now_epoch();
        let finished_at = matches!(status, "succeeded" | "failed" | "skipped").then_some(now);
        let ws = self.workspace_id;

        self.db
            .with_immediate_tx("update_scheduled_task_run", |tx| {
                let updated = tx.execute(
                    "UPDATE scheduled_task_runs
                 SET status = ?1,
                     error = COALESCE(?2, error),
                     error_code = COALESCE(?3, error_code),
                     finished_at = COALESCE(?4, finished_at)
                 WHERE workspace_id = ?5 AND id = ?6",
                    params![
                        status_code,
                        encoded_err.as_deref(),
                        error_code,
                        finished_at,
                        ws,
                        run_bytes.as_slice(),
                    ],
                )?;
                if updated == 0 {
                    return Ok(None);
                }
                load_scheduled_task_run_in_conn(tx, ws, &run_bytes)
            })
    }
}

fn load_scheduled_task_in_conn(
    conn: &Connection,
    workspace_id: i64,
    id_bytes: &[u8],
) -> Result<Option<ScheduledTask>> {
    conn.query_row(
        "SELECT id, name, prompt, rrule, user_id, agent_id, model_override,
                reasoning_effort, permission_mode, workspace, base_branch,
                execution_target, host_id, timezone, state, last_run_at,
                last_run_conversation_id, session_mode, session_id,
                source_session_id, workflow_id, kind, smart_routing,
                next_run_at, project_id, created_at, updated_at
         FROM scheduled_tasks
         WHERE workspace_id = ?1 AND id = ?2",
        params![workspace_id, id_bytes],
        |r| {
            let exec_code: i64 = r.get(11)?;
            let state_code: i64 = r.get(14)?;
            let mode_code: i64 = r.get(17)?;
            let kind_code: i64 = r.get(21)?;
            Ok(ScheduledTask {
                id: decode_uuid_ref(r.get_ref(0)?)?,
                name: r.get(1)?,
                prompt: decode_sqlite_value(r.get_ref(2)?, None, None)?.unwrap_or_default(),
                rrule: r.get(3)?,
                user_id: r.get(4)?,
                agent_id: decode_uuid_ref(r.get_ref(5)?)?,
                model_override: r.get(6)?,
                reasoning_effort: r.get(7)?,
                permission_mode: r.get(8)?,
                workspace: r.get(9)?,
                base_branch: r.get(10)?,
                execution_target: decode_scheduled_task_execution_target(exec_code)
                    .map_err(|e| {
                        rusqlite::Error::FromSqlConversionFailure(
                            11,
                            rusqlite::types::Type::Integer,
                            Box::new(e),
                        )
                    })?
                    .to_owned(),
                host_id: decode_opt_uuid_ref(r.get_ref(12)?)?,
                timezone: r.get(13)?,
                state: decode_scheduled_task_state(state_code)
                    .map_err(|e| {
                        rusqlite::Error::FromSqlConversionFailure(
                            14,
                            rusqlite::types::Type::Integer,
                            Box::new(e),
                        )
                    })?
                    .to_owned(),
                last_run_at: r.get(15)?,
                last_run_conversation_id: decode_opt_uuid_ref(r.get_ref(16)?)?,
                session_mode: decode_scheduled_task_session_mode(mode_code)
                    .map_err(|e| {
                        rusqlite::Error::FromSqlConversionFailure(
                            17,
                            rusqlite::types::Type::Integer,
                            Box::new(e),
                        )
                    })?
                    .to_owned(),
                session_id: decode_opt_uuid_ref(r.get_ref(18)?)?,
                source_session_id: decode_opt_uuid_ref(r.get_ref(19)?)?,
                workflow_id: decode_opt_uuid_ref(r.get_ref(20)?)?,
                kind: decode_scheduled_task_kind(kind_code)
                    .map_err(|e| {
                        rusqlite::Error::FromSqlConversionFailure(
                            21,
                            rusqlite::types::Type::Integer,
                            Box::new(e),
                        )
                    })?
                    .to_owned(),
                smart_routing: r.get(22)?,
                next_run_at: r.get(23)?,
                project_id: decode_opt_uuid_ref(r.get_ref(24)?)?,
                created_at: r.get(25)?,
                updated_at: r.get(26)?,
            })
        },
    )
    .optional()
    .map_err(Into::into)
}

fn load_scheduled_task_run_in_conn(
    conn: &Connection,
    workspace_id: i64,
    id_bytes: &[u8],
) -> Result<Option<ScheduledTaskRun>> {
    conn.query_row(
        "SELECT id, scheduled_task_id, conversation_id, status, scheduled_at,
                fired_at, finished_at, error, error_code, trigger_key, host_id, lease_expires_at
         FROM scheduled_task_runs
         WHERE workspace_id = ?1 AND id = ?2",
        params![workspace_id, id_bytes],
        |r| {
            let status_code: i64 = r.get(3)?;
            Ok(ScheduledTaskRun {
                id: decode_uuid_ref(r.get_ref(0)?)?,
                scheduled_task_id: decode_uuid_ref(r.get_ref(1)?)?,
                conversation_id: decode_opt_uuid_ref(r.get_ref(2)?)?,
                status: decode_scheduled_task_run_status(status_code)
                    .map_err(|e| {
                        rusqlite::Error::FromSqlConversionFailure(
                            3,
                            rusqlite::types::Type::Integer,
                            Box::new(e),
                        )
                    })?
                    .to_owned(),
                scheduled_at: r.get(4)?,
                fired_at: r.get(5)?,
                finished_at: r.get(6)?,
                error: decode_sqlite_value(r.get_ref(7)?, None, None)?,
                error_code: r.get(8)?,
                trigger_key: r.get(9)?,
                host_id: decode_opt_uuid_ref(r.get_ref(10)?)?,
                lease_expires_at: r.get(11)?,
            })
        },
    )
    .optional()
    .map_err(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_persists_external_session_id_and_reconciles_running_on_restart() {
        let db = Db::open_in_memory().unwrap();
        let convs = ConversationStore::new(db.clone());
        let meta = MetadataStore::new(db);

        let c1 = convs
            .create_conversation(CreateConversationParams {
                title: Some("Crash recovery test".to_string()),
                ..Default::default()
            })
            .unwrap();
        let c2 = convs
            .create_conversation(CreateConversationParams {
                title: Some("Idle control".to_string()),
                ..Default::default()
            })
            .unwrap();

        assert!(
            meta.set_external_session_id(&c1.id, "019d-ext-thread-1")
                .unwrap()
        );
        assert!(meta.set_live_status(&c1.id, "running").unwrap());
        assert!(meta.set_live_status(&c2.id, "idle").unwrap());

        let loaded = meta.get(&c1.id).unwrap().unwrap();
        assert_eq!(
            loaded.external_session_id.as_deref(),
            Some("019d-ext-thread-1")
        );
        assert_eq!(loaded.live_status.as_deref(), Some("running"));

        let reconciled = meta.reconcile_interrupted_live_sessions().unwrap();
        assert_eq!(reconciled, 1);

        let after_c1 = meta.get(&c1.id).unwrap().unwrap();
        let after_c2 = meta.get(&c2.id).unwrap().unwrap();
        assert_eq!(after_c1.live_status.as_deref(), Some("idle"));
        assert_eq!(after_c2.live_status.as_deref(), Some("idle"));
    }
}
