//! Full 26-table database schema, SQLite FTS5 + triggers, Alembic compatibility,
//! and PostgreSQL `tsvector` + GIN DDL helpers per `omnigent/server/DBSPEC.md` and
//! `omnigent/db/db_models.py`.
//!
//! No database-enforced foreign keys exist anywhere in the schema (Rule R032).

use rusqlite::{Connection, OptionalExtension, params};

use crate::error::{DbError, Result};

/// Current Alembic head revision for Omnigent `v0.24.0`.
pub const ALEMBIC_HEAD_REVISION: &str = "47d3e8fc3e25";

/// Representative historical revisions from `v0.23.0` and `v0.24.0` recognized
/// when inspecting or upgrading an existing SQLite database.
pub const KNOWN_ALEMBIC_REVISIONS: &[&str] = &[
    "43fb65b29464",
    "z4a2b3c4d5e6",
    "z5a2b3c4d5e6",
    "z6a2b3c4d5e6",
    "z7a2b3c4d5e6",
    "z8a2b3c4d5e6",
    "z9a2b3c4d5e6",
    "za1b2c3d4e5f",
    "za2b3c4d5e6f",
    "b2e4f6a8c013",
    "d0a1f879a01d",
    "e5b2c8d4f1a7",
    "c7cd88f24c1c",
    "f1c7a9e2b406",
    "1ad1db53f99d",
    "f2c6a9d1b3e8",
    "a7d4c2e9f610",
    "5d872cd6632a",
    "ce12af3da168",
    "3b9e4c71d2a8",
    "9a2c7e6b4f10",
    "e9b6a17c20d4",
    "f7c2d8a4b901",
    "ffeec66eadb5",
    "d3bda6dbade3",
    "5ab01aaca219",
    "bf30d7cbda61",
    ALEMBIC_HEAD_REVISION,
];

/// Complete canonical list of all 26 application tables from `omnigent/db/db_models.py`.
pub const ALL_TABLES: &[&str] = &[
    "agents",
    "files",
    "conversations",
    "conversation_items",
    "conversation_labels",
    "omnigent_conversation_metadata",
    "session_permissions",
    "comments",
    "session_journal_entries",
    "session_journal_heads",
    "users",
    "preferences",
    "account_tokens",
    "connections",
    "device_grants",
    "policies",
    "hosts",
    "projects",
    "memories",
    "user_daily_cost",
    "inbox_items",
    "workflows",
    "workflow_shares",
    "scheduled_tasks",
    "scheduled_task_runs",
    "scheduled_task_shares",
];

/// Schema revision inspection status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchemaRevisionStatus {
    /// No `alembic_version` table or row present yet.
    Fresh,
    /// Matches `ALEMBIC_HEAD_REVISION`.
    AtHead(String),
    /// Matches an earlier known v0.23.0 / v0.24.0 revision.
    BehindHead(String),
    /// Unknown revision (e.g., newer schema than this build supports).
    Unknown(String),
}

/// Core SQLite DDL for all 26 tables, indexes, and `alembic_version` (zero FKs).
pub const SQLITE_TABLES_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS alembic_version (
    version_num VARCHAR(32) NOT NULL,
    CONSTRAINT alembic_version_pkc PRIMARY KEY (version_num)
);

-- 1. agents
CREATE TABLE IF NOT EXISTS agents (
    workspace_id INTEGER NOT NULL DEFAULT 0,
    id BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    name VARCHAR(256) NOT NULL,
    bundle_location VARCHAR(512) NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    kind INTEGER NOT NULL,
    description BLOB,
    updated_at INTEGER,
    created_by VARCHAR(128),
    PRIMARY KEY (workspace_id, id),
    CONSTRAINT ck_agents_kind CHECK (kind IN (1, 2))
);
CREATE INDEX IF NOT EXISTS ix_agents_created_at
    ON agents (workspace_id, created_at, id);
CREATE INDEX IF NOT EXISTS ix_agents_name
    ON agents (workspace_id, name, kind, id);
CREATE INDEX IF NOT EXISTS ix_agents_kind_owner_created
    ON agents (workspace_id, kind, created_by, created_at, id);

-- 2. files
CREATE TABLE IF NOT EXISTS files (
    workspace_id INTEGER NOT NULL DEFAULT 0,
    id BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    filename VARCHAR(512) NOT NULL,
    bytes INTEGER NOT NULL,
    content_type VARCHAR(256),
    session_id BLOB,
    blob_key BLOB,
    source_metadata TEXT,
    PRIMARY KEY (workspace_id, id)
);
CREATE INDEX IF NOT EXISTS ix_files_session_id_created_at
    ON files (workspace_id, session_id, created_at, id);

-- 3. conversations
CREATE TABLE IF NOT EXISTS conversations (
    workspace_id INTEGER NOT NULL DEFAULT 0,
    id BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    title VARCHAR(768) NOT NULL DEFAULT '',
    parent_conversation_id BLOB,
    root_conversation_id BLOB NOT NULL,
    next_position INTEGER DEFAULT 0,
    agent_id BLOB,
    session_overrides VARCHAR(512),
    archived INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (workspace_id, id)
);
CREATE INDEX IF NOT EXISTS ix_conversations_archived_updated
    ON conversations (workspace_id, archived, updated_at, id);
CREATE INDEX IF NOT EXISTS ix_conversations_root_conversation_id
    ON conversations (workspace_id, root_conversation_id, id);
CREATE INDEX IF NOT EXISTS ix_conversations_agent_id
    ON conversations (workspace_id, agent_id, id);
CREATE INDEX IF NOT EXISTS idx_conversations_parent
    ON conversations (workspace_id, parent_conversation_id, created_at DESC, id DESC);

-- 4. conversation_items
CREATE TABLE IF NOT EXISTS conversation_items (
    workspace_id INTEGER NOT NULL DEFAULT 0,
    conversation_id BLOB NOT NULL,
    id BLOB NOT NULL,
    response_id VARCHAR(64) NOT NULL,
    created_at INTEGER NOT NULL,
    status INTEGER NOT NULL DEFAULT 1,
    position INTEGER NOT NULL,
    type INTEGER NOT NULL,
    data TEXT NOT NULL,
    search_text TEXT NOT NULL,
    created_by VARCHAR(128),
    PRIMARY KEY (workspace_id, conversation_id, id, created_at),
    CONSTRAINT ck_conversation_items_type CHECK (type IN (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11)),
    CONSTRAINT ck_conversation_items_status CHECK (status IN (1, 2, 3, 4))
);
CREATE INDEX IF NOT EXISTS ix_conversation_items_conversation_id_position
    ON conversation_items (workspace_id, conversation_id, position);
CREATE INDEX IF NOT EXISTS ix_conversation_items_response_id
    ON conversation_items (workspace_id, conversation_id, response_id, id);
CREATE INDEX IF NOT EXISTS ix_conversation_items_conv_type_position
    ON conversation_items (workspace_id, conversation_id, type, position DESC);

-- 5. conversation_labels
CREATE TABLE IF NOT EXISTS conversation_labels (
    workspace_id INTEGER NOT NULL DEFAULT 0,
    conversation_id BLOB NOT NULL,
    key VARCHAR(128) NOT NULL,
    value VARCHAR(256) NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (workspace_id, conversation_id, key)
);

-- 6. omnigent_conversation_metadata
CREATE TABLE IF NOT EXISTS omnigent_conversation_metadata (
    workspace_id INTEGER NOT NULL DEFAULT 0,
    id BLOB NOT NULL,
    kind INTEGER NOT NULL DEFAULT 1,
    runner_id VARCHAR(64),
    host_id BLOB,
    sub_agent_name VARCHAR(128),
    task_summary VARCHAR(128),
    external_session_id VARCHAR(128),
    session_state BLOB,
    session_usage BLOB,
    inference_snapshot BLOB,
    terminal_launch_args BLOB,
    workspace VARCHAR(2048),
    git_branch VARCHAR(255),
    runner_last_seen INTEGER,
    live_status INTEGER,
    pending_elicitation_count INTEGER,
    background_work_running INTEGER,
    background_work_reported_at INTEGER,
    blocked_on VARCHAR(128),
    project_id BLOB,
    family_id BLOB,
    pull_requests BLOB,
    side_chat_parent_id BLOB,
    PRIMARY KEY (workspace_id, id),
    CONSTRAINT ck_conversation_metadata_kind CHECK (kind IN (1, 2)),
    CONSTRAINT ck_conversation_metadata_workspace_required_for_host
        CHECK (host_id IS NULL OR workspace IS NOT NULL),
    CONSTRAINT ck_conversation_metadata_blocked_on_bytes
        CHECK (blocked_on IS NULL OR length(CAST(blocked_on AS BLOB)) <= 512),
    CONSTRAINT ck_conversation_metadata_running_boolean
        CHECK (background_work_running IS NULL OR background_work_running IN (0, 1)),
    CONSTRAINT ck_conversation_metadata_reported_at_integer
        CHECK (background_work_reported_at IS NULL OR typeof(background_work_reported_at) = 'integer')
);
CREATE INDEX IF NOT EXISTS ix_conversation_metadata_runner_id
    ON omnigent_conversation_metadata (workspace_id, runner_id, id);
CREATE INDEX IF NOT EXISTS ix_conversation_metadata_host_id
    ON omnigent_conversation_metadata (workspace_id, host_id, id);
CREATE INDEX IF NOT EXISTS ix_conversation_metadata_project_id
    ON omnigent_conversation_metadata (workspace_id, project_id, id);
CREATE INDEX IF NOT EXISTS ix_conversation_metadata_side_chat_parent_id
    ON omnigent_conversation_metadata (workspace_id, side_chat_parent_id, id);
CREATE INDEX IF NOT EXISTS ix_conversation_metadata_family_id
    ON omnigent_conversation_metadata (workspace_id, family_id, id);

-- 7. session_permissions
CREATE TABLE IF NOT EXISTS session_permissions (
    workspace_id INTEGER NOT NULL DEFAULT 0,
    user_id VARCHAR(128) NOT NULL,
    conversation_id BLOB NOT NULL,
    level INTEGER NOT NULL,
    PRIMARY KEY (workspace_id, user_id, conversation_id),
    CONSTRAINT ck_session_permissions_level CHECK (level IN (1, 2, 3, 4))
);
CREATE INDEX IF NOT EXISTS ix_session_permissions_conversation_id
    ON session_permissions (workspace_id, conversation_id, user_id);

-- 8. comments
CREATE TABLE IF NOT EXISTS comments (
    workspace_id INTEGER NOT NULL DEFAULT 0,
    conversation_id BLOB NOT NULL,
    id BLOB NOT NULL,
    path VARCHAR(4096) NOT NULL,
    start_index INTEGER NOT NULL,
    end_index INTEGER NOT NULL,
    body BLOB NOT NULL,
    status INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    anchor_content BLOB,
    created_by VARCHAR(128),
    anchor_metadata BLOB,
    PRIMARY KEY (workspace_id, conversation_id, id),
    CONSTRAINT ck_comments_status CHECK (status IN (1, 2))
);

-- 9. session_journal_entries
CREATE TABLE IF NOT EXISTS session_journal_entries (
    workspace_id INTEGER NOT NULL,
    conversation_id BLOB NOT NULL,
    position INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    id BLOB NOT NULL,
    kind INTEGER NOT NULL,
    scheduled_task_run_id BLOB,
    workflow_id BLOB,
    step VARCHAR(64),
    idempotency_key VARCHAR(128) NOT NULL,
    content BLOB NOT NULL,
    PRIMARY KEY (workspace_id, conversation_id, position, created_at)
);
CREATE INDEX IF NOT EXISTS ix_session_journal_entries_id
    ON session_journal_entries (workspace_id, conversation_id, id, position, created_at);
CREATE INDEX IF NOT EXISTS ix_session_journal_entries_idempotency_key
    ON session_journal_entries (workspace_id, conversation_id, idempotency_key, position, created_at);
CREATE INDEX IF NOT EXISTS ix_session_journal_entries_kind
    ON session_journal_entries (workspace_id, conversation_id, kind, position, created_at);
CREATE INDEX IF NOT EXISTS ix_session_journal_entries_kind_step
    ON session_journal_entries (workspace_id, conversation_id, kind, step, position, created_at);
CREATE INDEX IF NOT EXISTS ix_session_journal_entries_scheduled_task_run_id
    ON session_journal_entries (workspace_id, scheduled_task_run_id, conversation_id, kind, position, created_at);
CREATE INDEX IF NOT EXISTS ix_session_journal_entries_step
    ON session_journal_entries (workspace_id, conversation_id, step, position, created_at);
CREATE INDEX IF NOT EXISTS ix_session_journal_entries_workflow
    ON session_journal_entries (workspace_id, workflow_id, kind, created_at, conversation_id, position);

-- 10. session_journal_heads
CREATE TABLE IF NOT EXISTS session_journal_heads (
    workspace_id INTEGER NOT NULL,
    conversation_id BLOB NOT NULL,
    next_position INTEGER NOT NULL,
    PRIMARY KEY (workspace_id, conversation_id)
);

-- 11. users
CREATE TABLE IF NOT EXISTS users (
    workspace_id INTEGER NOT NULL DEFAULT 0,
    id VARCHAR(128) NOT NULL,
    is_admin INTEGER NOT NULL DEFAULT 0,
    deleted_at INTEGER,
    password_hash VARCHAR(256),
    created_at INTEGER,
    last_login_at INTEGER,
    account_generation VARCHAR(32),
    PRIMARY KEY (workspace_id, id)
);

-- 12. preferences
CREATE TABLE IF NOT EXISTS preferences (
    workspace_id INTEGER NOT NULL DEFAULT 0,
    user_id VARCHAR(128) NOT NULL,
    key VARCHAR(128) NOT NULL,
    value BLOB NOT NULL,
    PRIMARY KEY (workspace_id, user_id, key)
);

-- 13. account_tokens
CREATE TABLE IF NOT EXISTS account_tokens (
    workspace_id INTEGER NOT NULL DEFAULT 0,
    id VARCHAR(128) NOT NULL,
    kind INTEGER NOT NULL,
    user_id VARCHAR(128),
    created_by VARCHAR(128),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    redeemed_at INTEGER,
    invited_is_admin INTEGER NOT NULL DEFAULT 0,
    account_generation VARCHAR(32),
    PRIMARY KEY (workspace_id, id),
    CONSTRAINT ck_account_tokens_kind CHECK (kind IN (1, 2))
);
CREATE INDEX IF NOT EXISTS ix_account_tokens_expires_at
    ON account_tokens (workspace_id, expires_at, id);

-- 14. connections
CREATE TABLE IF NOT EXISTS connections (
    workspace_id INTEGER NOT NULL DEFAULT 0,
    user_id VARCHAR(128) NOT NULL,
    provider VARCHAR(64) NOT NULL,
    account_id VARCHAR(128) NOT NULL DEFAULT '',
    secret_enc TEXT NOT NULL,
    metadata_json TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (workspace_id, user_id, provider, account_id)
);

-- 15. device_grants
CREATE TABLE IF NOT EXISTS device_grants (
    workspace_id INTEGER NOT NULL DEFAULT 0,
    id VARCHAR(128) NOT NULL,
    device_code_hash VARCHAR(64) NOT NULL,
    user_code VARCHAR(32) NOT NULL,
    status INTEGER NOT NULL,
    client_id VARCHAR(128),
    user_id VARCHAR(128),
    refresh_token_hash VARCHAR(64),
    prev_refresh_token_hash VARCHAR(64),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    approved_at INTEGER,
    last_polled_at INTEGER,
    account_generation VARCHAR(32),
    PRIMARY KEY (workspace_id, id),
    CONSTRAINT ck_device_grants_status CHECK (status IN (1, 2, 3, 4, 5))
);
CREATE INDEX IF NOT EXISTS ix_device_grants_device_code_hash
    ON device_grants (workspace_id, device_code_hash);
CREATE INDEX IF NOT EXISTS ix_device_grants_user_code
    ON device_grants (workspace_id, user_code);
CREATE INDEX IF NOT EXISTS ix_device_grants_expires_at
    ON device_grants (workspace_id, expires_at, id);
CREATE INDEX IF NOT EXISTS ix_device_grants_refresh_hash
    ON device_grants (workspace_id, refresh_token_hash);
CREATE INDEX IF NOT EXISTS ix_device_grants_prev_refresh_hash
    ON device_grants (workspace_id, prev_refresh_token_hash);

-- 16. policies
CREATE TABLE IF NOT EXISTS policies (
    workspace_id INTEGER NOT NULL DEFAULT 0,
    id BLOB NOT NULL,
    name VARCHAR(256) NOT NULL,
    name_cksum BLOB NOT NULL,
    session_id BLOB,
    created_at INTEGER NOT NULL,
    updated_at INTEGER,
    type INTEGER NOT NULL,
    handler BLOB NOT NULL,
    factory_params BLOB,
    enabled INTEGER NOT NULL DEFAULT 1,
    scope INTEGER NOT NULL,
    created_by VARCHAR(128),
    PRIMARY KEY (workspace_id, id),
    CONSTRAINT ck_policies_type CHECK (type IN (1, 2)),
    CONSTRAINT ck_policies_scope CHECK (scope IN (1, 2))
);
CREATE INDEX IF NOT EXISTS ix_policies_scope_session
    ON policies (workspace_id, scope, session_id, id);
CREATE INDEX IF NOT EXISTS ix_policies_name_cksum
    ON policies (workspace_id, name_cksum, id);

-- 17. hosts
CREATE TABLE IF NOT EXISTS hosts (
    workspace_id INTEGER NOT NULL DEFAULT 0,
    host_id BLOB NOT NULL,
    user_id VARCHAR(128) NOT NULL,
    name VARCHAR(64) NOT NULL,
    status INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    token_hash VARCHAR(64),
    token_expires_at INTEGER,
    sandbox_provider VARCHAR(32),
    sandbox_id VARCHAR(256),
    terminating_sandbox_id VARCHAR(256),
    deleted_at INTEGER,
    configured_harnesses BLOB,
    account_generation VARCHAR(32),
    PRIMARY KEY (workspace_id, host_id),
    CONSTRAINT ck_hosts_status CHECK (status IN (1, 2)),
    CONSTRAINT uq_hosts_workspace_user_id_name UNIQUE (workspace_id, user_id, name)
);
CREATE INDEX IF NOT EXISTS ix_hosts_sandbox_scan
    ON hosts (sandbox_id, workspace_id, host_id);
CREATE INDEX IF NOT EXISTS ix_hosts_terminating_sandbox_scan
    ON hosts (terminating_sandbox_id, workspace_id, host_id);

-- 18. projects
CREATE TABLE IF NOT EXISTS projects (
    workspace_id INTEGER NOT NULL DEFAULT 0,
    id BLOB NOT NULL,
    name VARCHAR(256) NOT NULL,
    user_id VARCHAR(128),
    created_at INTEGER NOT NULL,
    updated_at INTEGER,
    config BLOB,
    PRIMARY KEY (workspace_id, id)
);
CREATE INDEX IF NOT EXISTS ix_projects_user_id
    ON projects (workspace_id, user_id, created_at, id);

-- 19. memories
CREATE TABLE IF NOT EXISTS memories (
    workspace_id INTEGER NOT NULL,
    actor_type INTEGER NOT NULL,
    actor_id VARCHAR(128) NOT NULL,
    path VARCHAR(512) NOT NULL,
    content BLOB NOT NULL,
    description BLOB,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (workspace_id, actor_type, actor_id, path),
    CONSTRAINT ck_memories_actor_type CHECK (actor_type IN (1)),
    CONSTRAINT ck_memories_workspace_id_integer CHECK (typeof(workspace_id) = 'integer'),
    CONSTRAINT ck_memories_actor_id_bytes CHECK (length(CAST(actor_id AS BLOB)) <= 512),
    CONSTRAINT ck_memories_path_bytes CHECK (length(CAST(path AS BLOB)) <= 2048),
    CONSTRAINT ck_memories_content_bytes CHECK (length(CAST(content AS BLOB)) <= 16383),
    CONSTRAINT ck_memories_description_bytes
        CHECK (description IS NULL OR length(CAST(description AS BLOB)) <= 2100),
    CONSTRAINT ck_memories_created_at_integer CHECK (typeof(created_at) = 'integer'),
    CONSTRAINT ck_memories_updated_at_integer CHECK (typeof(updated_at) = 'integer')
);

-- 20. user_daily_cost
CREATE TABLE IF NOT EXISTS user_daily_cost (
    workspace_id INTEGER NOT NULL DEFAULT 0,
    user_id VARCHAR(128) NOT NULL,
    day_utc VARCHAR(10) NOT NULL,
    cost_usd REAL NOT NULL,
    ask_approved_usd REAL NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (workspace_id, user_id, day_utc)
);

-- 21. inbox_items
CREATE TABLE IF NOT EXISTS inbox_items (
    workspace_id INTEGER NOT NULL,
    id BLOB NOT NULL,
    user_id VARCHAR(128) NOT NULL,
    source_session_id BLOB NOT NULL,
    agent_id BLOB NOT NULL,
    dedupe_key VARCHAR(128) NOT NULL,
    status INTEGER NOT NULL,
    content BLOB NOT NULL,
    resolution BLOB,
    created_at INTEGER NOT NULL,
    resolved_at INTEGER,
    expires_at INTEGER,
    PRIMARY KEY (workspace_id, id),
    CONSTRAINT ck_inbox_items_status CHECK (status IN (1, 2, 3, 4)),
    CONSTRAINT ck_inbox_items_user_id_bytes CHECK (user_id IS NULL OR length(CAST(user_id AS BLOB)) <= 512),
    CONSTRAINT ck_inbox_items_dedupe_key_bytes CHECK (dedupe_key IS NULL OR length(CAST(dedupe_key AS BLOB)) <= 512),
    CONSTRAINT ck_inbox_items_content_bytes CHECK (content IS NULL OR length(CAST(content AS BLOB)) <= 16383),
    CONSTRAINT ck_inbox_items_resolution_bytes CHECK (resolution IS NULL OR length(CAST(resolution AS BLOB)) <= 16383),
    CONSTRAINT ck_inbox_items_workspace_id_integer CHECK (workspace_id IS NULL OR typeof(workspace_id) = 'integer'),
    CONSTRAINT ck_inbox_items_created_at_integer CHECK (created_at IS NULL OR typeof(created_at) = 'integer'),
    CONSTRAINT ck_inbox_items_resolved_at_integer CHECK (resolved_at IS NULL OR typeof(resolved_at) = 'integer'),
    CONSTRAINT ck_inbox_items_expires_at_integer CHECK (expires_at IS NULL OR typeof(expires_at) = 'integer'),
    CONSTRAINT ck_inbox_items_id_uuid CHECK (length(CAST(id AS BLOB)) = 16),
    CONSTRAINT ck_inbox_items_source_session_id_uuid CHECK (length(CAST(source_session_id AS BLOB)) = 16),
    CONSTRAINT ck_inbox_items_agent_id_uuid CHECK (length(CAST(agent_id AS BLOB)) = 16)
);
CREATE INDEX IF NOT EXISTS ix_inbox_items_user_created
    ON inbox_items (workspace_id, user_id, created_at, id);
CREATE INDEX IF NOT EXISTS ix_inbox_items_user_status_created
    ON inbox_items (workspace_id, user_id, status, created_at, id);
CREATE INDEX IF NOT EXISTS ix_inbox_items_session
    ON inbox_items (workspace_id, user_id, source_session_id, id);
CREATE UNIQUE INDEX IF NOT EXISTS uq_inbox_items_user_dedupe_key
    ON inbox_items (workspace_id, user_id, dedupe_key);

-- 22. workflows
CREATE TABLE IF NOT EXISTS workflows (
    workspace_id INTEGER NOT NULL,
    id BLOB NOT NULL,
    user_id VARCHAR(128) NOT NULL,
    name VARCHAR(80) NOT NULL,
    description BLOB NOT NULL,
    plan BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    planning_session_id BLOB,
    PRIMARY KEY (workspace_id, id)
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_workflows_user_id_name
    ON workflows (workspace_id, user_id, name);

-- 23. workflow_shares
CREATE TABLE IF NOT EXISTS workflow_shares (
    workspace_id INTEGER NOT NULL,
    workflow_id BLOB NOT NULL,
    user_id VARCHAR(128) NOT NULL,
    level INTEGER NOT NULL,
    PRIMARY KEY (workspace_id, workflow_id, user_id),
    CONSTRAINT ck_workflow_shares_user_id_bytes CHECK (length(CAST(user_id AS BLOB)) <= 512),
    CONSTRAINT ck_workflow_shares_workspace_id_integer CHECK (typeof(workspace_id) = 'integer'),
    CONSTRAINT ck_workflow_shares_level_integer CHECK (typeof(level) = 'integer')
);
CREATE INDEX IF NOT EXISTS ix_workflow_shares_user_id
    ON workflow_shares (workspace_id, user_id, workflow_id);

-- 24. scheduled_tasks
CREATE TABLE IF NOT EXISTS scheduled_tasks (
    workspace_id INTEGER NOT NULL DEFAULT 0,
    id BLOB NOT NULL,
    name VARCHAR(256) NOT NULL,
    prompt BLOB NOT NULL,
    rrule VARCHAR(512) NOT NULL,
    user_id VARCHAR(128),
    agent_id BLOB NOT NULL,
    model_override VARCHAR(128),
    reasoning_effort VARCHAR(32),
    permission_mode VARCHAR(32),
    mcp_services VARCHAR(4096),
    max_cost_usd REAL,
    workspace VARCHAR(2048),
    base_branch VARCHAR(255),
    execution_target INTEGER NOT NULL DEFAULT 1,
    host_id BLOB,
    timezone VARCHAR(64) NOT NULL DEFAULT 'UTC',
    state INTEGER NOT NULL DEFAULT 1,
    last_run_at INTEGER,
    last_run_conversation_id BLOB,
    session_mode INTEGER NOT NULL DEFAULT 1,
    session_id BLOB,
    source_session_id BLOB,
    workflow_id BLOB,
    kind INTEGER NOT NULL DEFAULT 1,
    smart_routing INTEGER,
    created_at INTEGER NOT NULL,
    updated_at INTEGER,
    account_generation VARCHAR(32),
    next_run_at INTEGER,
    project_id BLOB,
    delegation_ref VARCHAR(1024),
    PRIMARY KEY (workspace_id, id),
    CONSTRAINT ck_scheduled_tasks_lifecycle_state CHECK (state IN (1, 2, 3, 4)),
    CONSTRAINT ck_scheduled_tasks_execution_target CHECK (execution_target IN (1, 2)),
    CONSTRAINT ck_scheduled_tasks_session_mode CHECK (session_mode IN (1, 2)),
    CONSTRAINT ck_scheduled_tasks_task_kind CHECK (kind IN (1, 2, 3)),
    CONSTRAINT ck_scheduled_tasks_smart_routing CHECK (smart_routing IN (1, 2))
);
CREATE INDEX IF NOT EXISTS ix_scheduled_tasks_due
    ON scheduled_tasks (state, next_run_at, workspace_id, id);
CREATE INDEX IF NOT EXISTS ix_scheduled_tasks_user_scope
    ON scheduled_tasks (workspace_id, user_id, created_at, id);
CREATE INDEX IF NOT EXISTS ix_scheduled_tasks_kind_scope
    ON scheduled_tasks (kind, workspace_id, user_id, created_at, id);
CREATE INDEX IF NOT EXISTS ix_scheduled_tasks_agent
    ON scheduled_tasks (workspace_id, agent_id, id);

-- 25. scheduled_task_runs
CREATE TABLE IF NOT EXISTS scheduled_task_runs (
    workspace_id INTEGER NOT NULL DEFAULT 0,
    id BLOB NOT NULL,
    scheduled_task_id BLOB NOT NULL,
    conversation_id BLOB,
    status INTEGER NOT NULL,
    scheduled_at INTEGER NOT NULL,
    fired_at INTEGER,
    finished_at INTEGER,
    error BLOB,
    error_code VARCHAR(64),
    trigger_key VARCHAR(256),
    host_id BLOB,
    lease_expires_at INTEGER,
    PRIMARY KEY (workspace_id, id),
    CONSTRAINT ck_scheduled_task_runs_dispatch_status CHECK (status IN (1, 2, 3, 4, 5, 6)),
    CONSTRAINT uq_scheduled_task_runs_occurrence UNIQUE (workspace_id, scheduled_task_id, trigger_key)
);
CREATE INDEX IF NOT EXISTS ix_scheduled_task_runs_expired_claims
    ON scheduled_task_runs (status, lease_expires_at, workspace_id, id);
CREATE INDEX IF NOT EXISTS ix_scheduled_task_runs_scheduled_task_id
    ON scheduled_task_runs (workspace_id, scheduled_task_id, scheduled_at, id);
CREATE INDEX IF NOT EXISTS ix_scheduled_task_runs_conversation_id
    ON scheduled_task_runs (workspace_id, conversation_id);
CREATE INDEX IF NOT EXISTS ix_scheduled_task_runs_conversation_status
    ON scheduled_task_runs (workspace_id, conversation_id, status, id);

-- 26. scheduled_task_shares
CREATE TABLE IF NOT EXISTS scheduled_task_shares (
    workspace_id INTEGER NOT NULL,
    scheduled_task_id BLOB NOT NULL,
    user_id VARCHAR(128) NOT NULL,
    level INTEGER NOT NULL,
    PRIMARY KEY (workspace_id, scheduled_task_id, user_id),
    CONSTRAINT ck_scheduled_task_shares_user_id_bytes CHECK (length(CAST(user_id AS BLOB)) <= 512),
    CONSTRAINT ck_scheduled_task_shares_workspace_id_integer CHECK (typeof(workspace_id) = 'integer'),
    CONSTRAINT ck_scheduled_task_shares_level_integer CHECK (typeof(level) = 'integer')
);
CREATE INDEX IF NOT EXISTS ix_scheduled_task_shares_user_id
    ON scheduled_task_shares (workspace_id, user_id, scheduled_task_id);
"#;

/// SQLite FTS5 virtual table and synchronization triggers per `omnigent/server/DBSPEC.md`.
pub const SQLITE_FTS5_DDL: &str = r#"
CREATE VIRTUAL TABLE IF NOT EXISTS conversation_items_fts USING fts5(
    search_text,
    content='conversation_items',
    content_rowid='rowid'
);

CREATE TRIGGER IF NOT EXISTS conversation_items_ai AFTER INSERT ON conversation_items BEGIN
    INSERT INTO conversation_items_fts(rowid, search_text)
    VALUES (new.rowid, new.search_text);
END;

CREATE TRIGGER IF NOT EXISTS conversation_items_ad AFTER DELETE ON conversation_items BEGIN
    INSERT INTO conversation_items_fts(conversation_items_fts, rowid, search_text)
    VALUES ('delete', old.rowid, old.search_text);
END;
"#;

/// PostgreSQL `tsvector` generated column + GIN index DDL matching `omnigent/server/DBSPEC.md`.
pub fn postgres_fts_ddl() -> &'static str {
    concat!(
        "ALTER TABLE conversation_items\n",
        "  ADD COLUMN IF NOT EXISTS search_vector tsvector\n",
        "  GENERATED ALWAYS AS (to_tsvector('english', search_text)) STORED;\n\n",
        "CREATE INDEX IF NOT EXISTS ix_conversation_items_search\n",
        "  ON conversation_items USING GIN (search_vector);"
    )
}

/// PostgreSQL full-text search SQL query matching `omnigent/server/DBSPEC.md`.
pub fn postgres_search_sql(scoped_to_conversation: bool) -> &'static str {
    if scoped_to_conversation {
        concat!(
            "SELECT ci.*\n",
            "FROM conversation_items AS ci\n",
            "WHERE ci.workspace_id = $1\n",
            "  AND ci.conversation_id = $2\n",
            "  AND ci.search_vector @@ plainto_tsquery('english', $3)\n",
            "ORDER BY ts_rank(ci.search_vector, plainto_tsquery('english', $3)) DESC\n",
            "LIMIT $4"
        )
    } else {
        concat!(
            "SELECT ci.*\n",
            "FROM conversation_items AS ci\n",
            "WHERE ci.workspace_id = $1\n",
            "  AND ci.search_vector @@ plainto_tsquery('english', $2)\n",
            "ORDER BY ts_rank(ci.search_vector, plainto_tsquery('english', $2)) DESC\n",
            "LIMIT $3"
        )
    }
}

/// Initialize a fresh or existing SQLite database schema idempotently:
/// creates all 26 tables, indexes, `conversation_items_fts` (preserving any
/// legacy standalone FTS5 table if present), and stamps `alembic_version`.
pub fn init_schema(conn: &Connection) -> Result<()> {
    ensure_additive_columns(conn)?;
    conn.execute_batch(SQLITE_TABLES_DDL)?;
    ensure_additive_columns(conn)?;
    ensure_sqlite_fts5(conn)?;
    ensure_alembic_stamp(conn)?;
    Ok(())
}

/// Check the current `alembic_version` status of `conn`.
pub fn check_alembic_version(conn: &Connection) -> Result<SchemaRevisionStatus> {
    let has_table: Option<String> = conn
        .query_row(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'alembic_version'",
            [],
            |row| row.get(0),
        )
        .optional()?;
    if has_table.is_none() {
        return Ok(SchemaRevisionStatus::Fresh);
    }

    let rev: Option<String> = conn
        .query_row(
            "SELECT version_num FROM alembic_version LIMIT 1",
            [],
            |row| row.get(0),
        )
        .optional()?;
    match rev {
        None => Ok(SchemaRevisionStatus::Fresh),
        Some(v) if v == ALEMBIC_HEAD_REVISION => Ok(SchemaRevisionStatus::AtHead(v)),
        Some(v) if KNOWN_ALEMBIC_REVISIONS.contains(&v.as_str()) => {
            Ok(SchemaRevisionStatus::BehindHead(v))
        }
        Some(v) => Ok(SchemaRevisionStatus::Unknown(v)),
    }
}

/// Verify revision compatibility and apply idempotent schema initialization/upgrades.
/// Rejects unknown future revisions with `DbError::UnsupportedSchema`.
pub fn verify_or_upgrade_schema(conn: &Connection) -> Result<SchemaRevisionStatus> {
    let status = check_alembic_version(conn)?;
    if let SchemaRevisionStatus::Unknown(ref rev) = status {
        return Err(DbError::UnsupportedSchema(format!(
            "database revision {rev:?} is newer than supported head {ALEMBIC_HEAD_REVISION:?}"
        )));
    }
    init_schema(conn)?;
    Ok(status)
}

/// Stamp `alembic_version` with `version` (replacing any prior row).
pub fn stamp_alembic_version(conn: &Connection, version: &str) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS alembic_version (
            version_num VARCHAR(32) NOT NULL,
            CONSTRAINT alembic_version_pkc PRIMARY KEY (version_num)
        );",
    )?;
    conn.execute("DELETE FROM alembic_version", [])?;
    conn.execute(
        "INSERT INTO alembic_version (version_num) VALUES (?1)",
        params![version],
    )?;
    Ok(())
}

fn ensure_alembic_stamp(conn: &Connection) -> Result<()> {
    let existing: Option<String> = conn
        .query_row(
            "SELECT version_num FROM alembic_version LIMIT 1",
            [],
            |row| row.get(0),
        )
        .optional()?;
    match existing {
        None => {
            conn.execute(
                "INSERT INTO alembic_version (version_num) VALUES (?1)",
                params![ALEMBIC_HEAD_REVISION],
            )?;
        }
        Some(v) if v != ALEMBIC_HEAD_REVISION && KNOWN_ALEMBIC_REVISIONS.contains(&v.as_str()) => {
            conn.execute(
                "UPDATE alembic_version SET version_num = ?1",
                params![ALEMBIC_HEAD_REVISION],
            )?;
        }
        Some(_) => {}
    }
    Ok(())
}

/// Ensure FTS5 virtual table and sync triggers exist.
/// If a legacy standalone FTS5 table (`item_id`, `conversation_id`, `search_text`)
/// from an earlier Python-created database already exists, preserve it so existing
/// indexed rows continue to work seamlessly.
pub fn ensure_sqlite_fts5(conn: &Connection) -> Result<()> {
    let existing_fts: Option<String> = conn
        .query_row(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'conversation_items_fts'",
            [],
            |row| row.get(0),
        )
        .optional()?;

    if existing_fts.is_some() && is_legacy_standalone_fts(conn)? {
        return Ok(());
    }

    let created_fresh = existing_fts.is_none();
    conn.execute_batch(SQLITE_FTS5_DDL)?;
    if created_fresh {
        // Populate FTS index if pre-existing conversation_items rows are present.
        let has_items: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM conversation_items LIMIT 1)",
            [],
            |row| row.get(0),
        )?;
        if has_items {
            conn.execute(
                "INSERT INTO conversation_items_fts(rowid, search_text)
                 SELECT rowid, search_text FROM conversation_items",
                [],
            )?;
        }
    }
    Ok(())
}

/// Return `true` if `conversation_items_fts` is a standalone table with an `item_id`
/// column (created by upstream Python `utils.ensure_fts_table`), rather than
/// DBSPEC's external-content `content='conversation_items'` table.
pub fn is_legacy_standalone_fts(conn: &Connection) -> Result<bool> {
    let mut stmt = conn.prepare("PRAGMA table_info(conversation_items_fts)")?;
    let cols: Vec<String> = stmt
        .query_map([], |row| row.get::<_, String>(1))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(cols.iter().any(|c| c == "item_id"))
}

/// Apply idempotent additive `ALTER TABLE ADD COLUMN` upgrades for SQLite databases
/// initialized at earlier `v0.23.0` / `v0.24.0` revisions.
fn ensure_additive_columns(conn: &Connection) -> Result<()> {
    const ADDITIVE_COLUMNS: &[(&str, &str, &str)] = &[
        ("conversations", "next_position", "INTEGER DEFAULT 0"),
        ("conversations", "agent_id", "BLOB"),
        ("conversations", "session_overrides", "VARCHAR(512)"),
        ("conversations", "archived", "INTEGER NOT NULL DEFAULT 0"),
        ("conversation_items", "created_by", "VARCHAR(128)"),
        ("files", "session_id", "BLOB"),
        ("files", "blob_key", "BLOB"),
        ("files", "source_metadata", "TEXT"),
        ("comments", "anchor_content", "BLOB"),
        ("comments", "created_by", "VARCHAR(128)"),
        ("comments", "anchor_metadata", "BLOB"),
        (
            "omnigent_conversation_metadata",
            "task_summary",
            "VARCHAR(128)",
        ),
        (
            "omnigent_conversation_metadata",
            "inference_snapshot",
            "BLOB",
        ),
        (
            "omnigent_conversation_metadata",
            "terminal_launch_args",
            "BLOB",
        ),
        (
            "omnigent_conversation_metadata",
            "runner_last_seen",
            "INTEGER",
        ),
        ("omnigent_conversation_metadata", "live_status", "INTEGER"),
        (
            "omnigent_conversation_metadata",
            "pending_elicitation_count",
            "INTEGER",
        ),
        (
            "omnigent_conversation_metadata",
            "background_work_running",
            "INTEGER",
        ),
        (
            "omnigent_conversation_metadata",
            "background_work_reported_at",
            "INTEGER",
        ),
        (
            "omnigent_conversation_metadata",
            "blocked_on",
            "VARCHAR(128)",
        ),
        ("omnigent_conversation_metadata", "project_id", "BLOB"),
        ("omnigent_conversation_metadata", "family_id", "BLOB"),
        ("omnigent_conversation_metadata", "pull_requests", "BLOB"),
        (
            "omnigent_conversation_metadata",
            "side_chat_parent_id",
            "BLOB",
        ),
        ("scheduled_tasks", "permission_mode", "VARCHAR(32)"),
        ("scheduled_tasks", "mcp_services", "VARCHAR(4096)"),
        ("scheduled_tasks", "max_cost_usd", "REAL"),
        (
            "scheduled_tasks",
            "session_mode",
            "INTEGER NOT NULL DEFAULT 1",
        ),
        ("scheduled_tasks", "session_id", "BLOB"),
        ("scheduled_tasks", "source_session_id", "BLOB"),
        ("scheduled_tasks", "workflow_id", "BLOB"),
        ("scheduled_tasks", "kind", "INTEGER NOT NULL DEFAULT 1"),
        ("scheduled_tasks", "smart_routing", "INTEGER"),
        ("scheduled_tasks", "next_run_at", "INTEGER"),
        ("scheduled_tasks", "project_id", "BLOB"),
        ("scheduled_tasks", "delegation_ref", "VARCHAR(1024)"),
        ("workflows", "planning_session_id", "BLOB"),
    ];

    for &(table, column, col_def) in ADDITIVE_COLUMNS {
        if table_exists(conn, table)? && !table_has_column(conn, table, column)? {
            let sql = format!("ALTER TABLE {table} ADD COLUMN {column} {col_def}");
            conn.execute(&sql, [])?;
        }
    }
    Ok(())
}

fn table_exists(conn: &Connection, table: &str) -> Result<bool> {
    let found: Option<String> = conn
        .query_row(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?1",
            params![table],
            |row| row.get(0),
        )
        .optional()?;
    Ok(found.is_some())
}

fn table_has_column(conn: &Connection, table: &str, column: &str) -> Result<bool> {
    let sql = format!("PRAGMA table_info({table})");
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let name: String = row.get(1)?;
        if name == column {
            return Ok(true);
        }
    }
    Ok(false)
}
