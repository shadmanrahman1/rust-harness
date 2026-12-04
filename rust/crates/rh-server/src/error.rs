//! Canonical HTTP error responses matching Omnigent `ErrorResponse` and FastAPI `detail`.

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use rh_core::ErrorCode;
use rh_db::DbError;
use rh_policy::{AuthError, PolicyError};
use rh_pty::TerminalError;
use rh_runner::{
    HostDaemonError, OrchestrationError, RunnerSupervisorError, WorkspaceFsError,
    WorkspaceSearchError,
};
use rh_wire::WireError;
use serde_json::json;
use thiserror::Error;

/// Unified HTTP/API error type for `rh-server`.
#[derive(Debug, Error)]
pub enum ServerError {
    #[error("{message}")]
    Api {
        status: StatusCode,
        code: ErrorCode,
        message: String,
    },

    #[error("database error: {0}")]
    Db(#[from] DbError),

    #[error("wire error: {0}")]
    Wire(#[from] WireError),

    #[error("policy error: {0}")]
    Policy(#[from] PolicyError),

    #[error("auth error: {0}")]
    Auth(#[from] AuthError),

    #[error("terminal error: {0}")]
    Terminal(#[from] TerminalError),

    #[error("supervisor error: {0}")]
    Supervisor(#[from] RunnerSupervisorError),

    #[error("host daemon error: {0}")]
    HostDaemon(#[from] HostDaemonError),

    #[error("orchestration error: {0}")]
    Orchestration(#[from] OrchestrationError),

    #[error("workspace fs error: {0}")]
    WorkspaceFs(#[from] WorkspaceFsError),

    #[error("workspace search error: {0}")]
    WorkspaceSearch(#[from] WorkspaceSearchError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

impl ServerError {
    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::Api {
            status: StatusCode::BAD_REQUEST,
            code: ErrorCode::InvalidInput,
            message: message.into(),
        }
    }

    pub fn unprocessable(message: impl Into<String>) -> Self {
        Self::Api {
            status: StatusCode::UNPROCESSABLE_ENTITY,
            code: ErrorCode::InvalidInput,
            message: message.into(),
        }
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::Api {
            status: StatusCode::NOT_FOUND,
            code: ErrorCode::NotFound,
            message: message.into(),
        }
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::Api {
            status: StatusCode::CONFLICT,
            code: ErrorCode::Conflict,
            message: message.into(),
        }
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::Api {
            status: StatusCode::FORBIDDEN,
            code: ErrorCode::Forbidden,
            message: message.into(),
        }
    }

    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::Api {
            status: StatusCode::UNAUTHORIZED,
            code: ErrorCode::Unauthorized,
            message: message.into(),
        }
    }

    pub fn payload_too_large(message: impl Into<String>) -> Self {
        Self::Api {
            status: StatusCode::PAYLOAD_TOO_LARGE,
            code: ErrorCode::InvalidInput,
            message: message.into(),
        }
    }

    pub fn with_code(code: ErrorCode, message: impl Into<String>) -> Self {
        let status =
            StatusCode::from_u16(code.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        Self::Api {
            status,
            code,
            message: message.into(),
        }
    }

    fn classify(&self) -> (StatusCode, ErrorCode, String) {
        match self {
            Self::Api {
                status,
                code,
                message,
            } => (*status, code.clone(), message.clone()),
            Self::Db(err) => match err {
                DbError::NotFound(m) => (StatusCode::NOT_FOUND, ErrorCode::NotFound, m.clone()),
                DbError::InvalidInput(m) => {
                    (StatusCode::BAD_REQUEST, ErrorCode::InvalidInput, m.clone())
                }
                DbError::NameAlreadyExists(m) => {
                    (StatusCode::CONFLICT, ErrorCode::AlreadyExists, m.clone())
                }
                DbError::Conflict(m) => (StatusCode::CONFLICT, ErrorCode::Conflict, m.clone()),
                other => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    ErrorCode::InternalError,
                    other.to_string(),
                ),
            },
            Self::Wire(err) => match err {
                WireError::PayloadTooLarge { .. } => (
                    StatusCode::PAYLOAD_TOO_LARGE,
                    ErrorCode::InvalidInput,
                    err.to_string(),
                ),
                _ => (
                    StatusCode::BAD_REQUEST,
                    ErrorCode::InvalidInput,
                    err.to_string(),
                ),
            },
            Self::Policy(err) => (
                StatusCode::BAD_REQUEST,
                ErrorCode::InvalidInput,
                err.to_string(),
            ),
            Self::Auth(err) => (
                StatusCode::UNAUTHORIZED,
                ErrorCode::Unauthorized,
                err.to_string(),
            ),
            Self::Terminal(err) => match err {
                TerminalError::NotFound { .. } => {
                    (StatusCode::NOT_FOUND, ErrorCode::NotFound, err.to_string())
                }
                _ => (
                    StatusCode::BAD_REQUEST,
                    ErrorCode::InvalidInput,
                    err.to_string(),
                ),
            },
            Self::Supervisor(err) => match err {
                RunnerSupervisorError::SessionNotFound(_) => {
                    (StatusCode::NOT_FOUND, ErrorCode::NotFound, err.to_string())
                }
                RunnerSupervisorError::TurnAlreadyRunning { .. }
                | RunnerSupervisorError::SessionAlreadyExists(_) => {
                    (StatusCode::CONFLICT, ErrorCode::Conflict, err.to_string())
                }
                _ => (
                    StatusCode::BAD_REQUEST,
                    ErrorCode::InvalidInput,
                    err.to_string(),
                ),
            },
            Self::HostDaemon(err) => (
                StatusCode::BAD_REQUEST,
                ErrorCode::InvalidInput,
                err.to_string(),
            ),
            Self::Orchestration(err) => (
                StatusCode::BAD_REQUEST,
                ErrorCode::InvalidInput,
                err.to_string(),
            ),
            Self::WorkspaceFs(err) => match err {
                WorkspaceFsError::NotFound(_) => {
                    (StatusCode::NOT_FOUND, ErrorCode::NotFound, err.to_string())
                }
                WorkspaceFsError::InvalidPath(_) => {
                    (StatusCode::FORBIDDEN, ErrorCode::Forbidden, err.to_string())
                }
                _ => (
                    StatusCode::BAD_REQUEST,
                    ErrorCode::InvalidInput,
                    err.to_string(),
                ),
            },
            Self::WorkspaceSearch(err) => (
                StatusCode::BAD_REQUEST,
                ErrorCode::InvalidInput,
                err.to_string(),
            ),
            Self::Io(err) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                ErrorCode::InternalError,
                err.to_string(),
            ),
            Self::Json(err) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                ErrorCode::InvalidInput,
                err.to_string(),
            ),
        }
    }
}

impl IntoResponse for ServerError {
    fn into_response(self) -> Response {
        let (status, code, message) = self.classify();
        let category = code.category();
        let code_str = code.as_str();
        let body = json!({
            "detail": message,
            "error": {
                "code": code_str,
                "message": message,
                "category": category.as_str(),
                "status": status.as_u16(),
            }
        });
        (status, Json(body)).into_response()
    }
}

pub type ServerResult<T> = Result<T, ServerError>;
