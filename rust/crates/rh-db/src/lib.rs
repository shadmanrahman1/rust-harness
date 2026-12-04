//! SQLite (WAL + FTS5 + zstd) and PostgreSQL dialect persistence layer for Rust Harness.

pub mod backup;
pub mod codecs;
pub mod compression;
pub mod error;
pub mod schema;
pub mod search;
pub mod store;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use rusqlite::Connection;

pub use backup::{
    BackupProgress, BackupStats, backup_to_path, backup_with_progress, restore_from_path,
    restore_to_path,
};
pub use codecs::{
    bytes_to_hex, decode_opt_uuid_ref, decode_uuid_ref, generate_uuid_hex, normalize_uuid,
    now_epoch, now_epoch_us, policy_name_cksum, sha256, uuid_to_bytes,
};
pub use compression::{
    CODEC_ENCRYPTED, CODEC_RAW, CODEC_ZSTD, CompressedText, ENVELOPE_FORMAT, EncryptedTextPayload,
    EnvelopeCipher, MIN_COMPRESS_BYTES, SENTINEL, ZSTD_LEVEL, decode_bytes, decode_legacy_str,
    decode_sqlite_value, encode, encode_encrypted, encode_str, open_json, open_text,
    parse_encrypted_envelope, seal_json, seal_text, validate_bounded_binary,
};
pub use error::{DbError, Result};
pub use rusqlite;
pub use schema::{
    ALEMBIC_HEAD_REVISION, ALL_TABLES, KNOWN_ALEMBIC_REVISIONS, SQLITE_FTS5_DDL, SQLITE_TABLES_DDL,
    SchemaRevisionStatus, check_alembic_version, ensure_sqlite_fts5, init_schema, postgres_fts_ddl,
    postgres_search_sql, stamp_alembic_version, verify_or_upgrade_schema,
};
pub use search::{
    build_search_snippet, extract_search_text, extract_search_text_value, search,
    search_in_workspace, strip_nul_bytes,
};
pub use store::{
    Agent, AgentStore, Conversation, ConversationItem, ConversationMetadata, ConversationSortBy,
    ConversationStore, ConversationUpdateResult, CreateAgentParams, CreateConversationParams,
    CreateFileParams, CreatePolicyParams, CreateScheduledTaskParams, CreateScheduledTaskRunParams,
    DEFAULT_WORKSPACE_ID, FieldUpdate, FileStore, ListConversationsParams, LiveStateUpdate,
    MetadataStore, NewConversationItem, PagedList, Policy, PolicyStore, PreferenceEntry,
    PreferenceStore, ScheduledTask, ScheduledTaskRun, SchedulerStore, SortOrder, StoredFile,
    UpdateConversationParams, UpdatePolicyParams,
};

/// Active persistence backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DbBackend {
    /// Embedded SQLite with WAL, FTS5, and `busy_timeout = 20000`.
    Sqlite,
    /// PostgreSQL dialect target (SQL/DDL parity generator).
    Postgres,
}

/// Backend SQL/DDL dialect abstraction ensuring SQLite and PostgreSQL parity
/// across column types, FTS indexing, search queries, keyset pagination, and upserts.
pub trait SqlDialect {
    /// Dialect identifier (`"sqlite"` or `"postgresql"`).
    fn name(&self) -> &'static str;

    /// Backend enum variant.
    fn backend(&self) -> DbBackend;

    /// Column type for 16-byte binary UUIDs (`Uuid16`).
    fn binary_uuid_type(&self) -> &'static str;

    /// Column type for client-compressed or enveloped binary payloads.
    fn blob_type(&self) -> &'static str;

    /// Column type for 64-bit integers.
    fn big_int_type(&self) -> &'static str;

    /// Column type for booleans.
    fn bool_type(&self) -> &'static str;

    /// SQL literal for a boolean constant.
    fn bool_literal(&self, value: bool) -> &'static str;

    /// Parameter placeholder for 1-based parameter index `idx`.
    fn placeholder(&self, idx: usize) -> String;

    /// DDL statements creating full-text search indexing on `conversation_items`.
    fn fts_ddl(&self) -> &'static str;

    /// Full-text search `SELECT` query over `conversation_items`.
    fn search_items_sql(&self, scoped_to_conversation: bool) -> &'static str;

    /// Row-value keyset comparison predicate for cursor pagination.
    fn keyset_predicate_sql(
        &self,
        columns: &[&str],
        first_param_idx: usize,
        descending: bool,
        inclusive: bool,
    ) -> String {
        let cols = columns.join(", ");
        let placeholders: Vec<String> = (0..columns.len())
            .map(|offset| self.placeholder(first_param_idx + offset))
            .collect();
        let op = match (descending, inclusive) {
            (true, true) => "<=",
            (true, false) => "<",
            (false, true) => ">=",
            (false, false) => ">",
        };
        format!("({cols}) {op} ({})", placeholders.join(", "))
    }

    /// Atomic `INSERT ... ON CONFLICT DO UPDATE` statement for `conversation_labels`.
    fn upsert_label_sql(&self) -> String {
        let p1 = self.placeholder(1);
        let p2 = self.placeholder(2);
        let p3 = self.placeholder(3);
        let p4 = self.placeholder(4);
        let p5 = self.placeholder(5);
        format!(
            "INSERT INTO conversation_labels (workspace_id, conversation_id, key, value, updated_at) \
             VALUES ({p1}, {p2}, {p3}, {p4}, {p5}) \
             ON CONFLICT (workspace_id, conversation_id, key) DO UPDATE SET \
             value = EXCLUDED.value, updated_at = EXCLUDED.updated_at"
        )
    }
}

/// SQLite dialect generator.
#[derive(Debug, Clone, Copy, Default)]
pub struct SqliteDialect;

impl SqlDialect for SqliteDialect {
    fn name(&self) -> &'static str {
        "sqlite"
    }

    fn backend(&self) -> DbBackend {
        DbBackend::Sqlite
    }

    fn binary_uuid_type(&self) -> &'static str {
        "BLOB"
    }

    fn blob_type(&self) -> &'static str {
        "BLOB"
    }

    fn big_int_type(&self) -> &'static str {
        "INTEGER"
    }

    fn bool_type(&self) -> &'static str {
        "INTEGER"
    }

    fn bool_literal(&self, value: bool) -> &'static str {
        if value { "1" } else { "0" }
    }

    fn placeholder(&self, idx: usize) -> String {
        format!("?{idx}")
    }

    fn fts_ddl(&self) -> &'static str {
        SQLITE_FTS5_DDL
    }

    fn search_items_sql(&self, scoped_to_conversation: bool) -> &'static str {
        if scoped_to_conversation {
            "SELECT ci.* FROM conversation_items AS ci \
             JOIN conversation_items_fts AS fts ON ci.rowid = fts.rowid \
             WHERE ci.workspace_id = ?1 \
               AND ci.conversation_id = ?2 \
               AND conversation_items_fts MATCH ?3 \
             ORDER BY fts.rank, ci.position \
             LIMIT ?4"
        } else {
            "SELECT ci.* FROM conversation_items AS ci \
             JOIN conversation_items_fts AS fts ON ci.rowid = fts.rowid \
             WHERE ci.workspace_id = ?1 \
               AND conversation_items_fts MATCH ?2 \
             ORDER BY fts.rank, ci.position \
             LIMIT ?3"
        }
    }
}

/// PostgreSQL dialect generator (`BYTEA`, `BIGINT`, `BOOLEAN`, `tsvector` + GIN).
#[derive(Debug, Clone, Copy, Default)]
pub struct PostgresDialect;

impl SqlDialect for PostgresDialect {
    fn name(&self) -> &'static str {
        "postgresql"
    }

    fn backend(&self) -> DbBackend {
        DbBackend::Postgres
    }

    fn binary_uuid_type(&self) -> &'static str {
        "BYTEA"
    }

    fn blob_type(&self) -> &'static str {
        "BYTEA"
    }

    fn big_int_type(&self) -> &'static str {
        "BIGINT"
    }

    fn bool_type(&self) -> &'static str {
        "BOOLEAN"
    }

    fn bool_literal(&self, value: bool) -> &'static str {
        if value { "TRUE" } else { "FALSE" }
    }

    fn placeholder(&self, idx: usize) -> String {
        format!("${idx}")
    }

    fn fts_ddl(&self) -> &'static str {
        concat!(
            "ALTER TABLE conversation_items\n",
            "  ADD COLUMN IF NOT EXISTS search_vector tsvector\n",
            "  GENERATED ALWAYS AS (to_tsvector('english', search_text)) STORED;\n\n",
            "CREATE INDEX IF NOT EXISTS ix_conversation_items_search\n",
            "  ON conversation_items USING GIN (search_vector);"
        )
    }

    fn search_items_sql(&self, scoped_to_conversation: bool) -> &'static str {
        postgres_search_sql(scoped_to_conversation)
    }
}

/// Thread-safe database handle wrapping a configured SQLite connection.
#[derive(Clone)]
pub struct Db {
    backend: DbBackend,
    path: Option<PathBuf>,
    conn: Arc<Mutex<Connection>>,
}

impl Db {
    /// Open (or create) a file-backed SQLite database with WAL mode, `NORMAL` sync,
    /// `busy_timeout = 20000`, `foreign_keys = OFF`, and initialize/verify the 26-table schema.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path_buf = path.as_ref().to_path_buf();
        if let Some(parent) = path_buf.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(&path_buf)?;
        configure_sqlite_pragmas(&conn)?;
        verify_or_upgrade_schema(&conn)?;
        Ok(Self {
            backend: DbBackend::Sqlite,
            path: Some(path_buf),
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Open an in-memory SQLite database with the full 26-table schema and FTS5.
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        configure_sqlite_pragmas(&conn)?;
        init_schema(&conn)?;
        Ok(Self {
            backend: DbBackend::Sqlite,
            path: None,
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Wrap an existing `rusqlite::Connection`, configuring PRAGMAs and verifying schema compatibility.
    pub fn from_connection(conn: Connection) -> Result<Self> {
        configure_sqlite_pragmas(&conn)?;
        verify_or_upgrade_schema(&conn)?;
        Ok(Self {
            backend: DbBackend::Sqlite,
            path: None,
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Open an independent read connection to the same file-backed WAL database.
    pub fn open_reader(&self) -> Result<Connection> {
        let Some(ref path) = self.path else {
            return Err(DbError::InvalidInput(
                "cannot open secondary reader connection for an in-memory database".to_owned(),
            ));
        };
        let conn = Connection::open(path)?;
        configure_sqlite_pragmas(&conn)?;
        Ok(conn)
    }

    /// Return the active database backend.
    pub fn backend(&self) -> DbBackend {
        self.backend
    }

    /// Return the backing file path, or `None` for in-memory handles.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Execute a closure against the underlying connection.
    pub fn with_conn<F, T>(&self, f: F) -> Result<T>
    where
        F: FnOnce(&mut Connection) -> Result<T>,
    {
        let mut guard = self
            .conn
            .lock()
            .map_err(|_| DbError::Conflict("database mutex poisoned".to_owned()))?;
        f(&mut guard)
    }

    /// Execute a read-only named database operation.
    pub fn with_read_tx<F, T>(&self, _operation_name: &str, f: F) -> Result<T>
    where
        F: FnOnce(&Connection) -> Result<T>,
    {
        let guard = self
            .conn
            .lock()
            .map_err(|_| DbError::Conflict("database mutex poisoned".to_owned()))?;
        f(&guard)
    }

    /// Execute a write operation inside `BEGIN IMMEDIATE` (acquiring SQLite's write lock
    /// up front to prevent check-then-insert races), committing on `Ok` and rolling back on `Err`.
    pub fn with_immediate_tx<F, T>(&self, _operation_name: &str, f: F) -> Result<T>
    where
        F: FnOnce(&Connection) -> Result<T>,
    {
        let guard = self
            .conn
            .lock()
            .map_err(|_| DbError::Conflict("database mutex poisoned".to_owned()))?;
        guard.execute_batch("BEGIN IMMEDIATE")?;
        match f(&guard) {
            Ok(val) => {
                guard.execute_batch("COMMIT")?;
                Ok(val)
            }
            Err(err) => {
                let _ = guard.execute_batch("ROLLBACK");
                Err(err)
            }
        }
    }
}

/// Apply required SQLite connection PRAGMAs per `DBSPEC.md`:
/// - `journal_mode = WAL`
/// - `synchronous = NORMAL`
/// - `busy_timeout = 20000`
/// - `foreign_keys = OFF` (no DB-enforced foreign keys anywhere)
pub fn configure_sqlite_pragmas(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA busy_timeout = 20000;
         PRAGMA foreign_keys = OFF;",
    )?;
    Ok(())
}

#[cfg(test)]
mod tests;
