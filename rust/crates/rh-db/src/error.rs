//! Database error types for `rh-db`.

use thiserror::Error;

/// Unified error type returned by database, compression, search, and store operations.
#[derive(Debug, Error)]
pub enum DbError {
    /// Underlying SQLite driver error.
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    /// JSON serialization or deserialization failure.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    /// Compression, decompression, or framing envelope failure.
    #[error("compression error: {0}")]
    Compression(String),

    /// I/O error during compression streaming or backup operations.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    /// Invalid caller input or malformed identifier.
    #[error("invalid input: {0}")]
    InvalidInput(String),

    /// Requested record was not found.
    #[error("not found: {0}")]
    NotFound(String),

    /// Record with the same primary key already exists.
    #[error("already exists: {0}")]
    AlreadyExists(String),

    /// Unique name constraint enforced at the store boundary was violated.
    #[error("name already exists: {0}")]
    NameAlreadyExists(String),

    /// Pagination cursor points to a missing or inaccessible record.
    #[error("stale cursor: {0}")]
    StaleCursor(String),

    /// Concurrency or state conflict.
    #[error("conflict: {0}")]
    Conflict(String),

    /// Schema revision is newer than supported by this build.
    #[error("unsupported schema revision: {0}")]
    UnsupportedSchema(String),
}

/// Convenience result alias for `rh-db`.
pub type Result<T> = std::result::Result<T, DbError>;
