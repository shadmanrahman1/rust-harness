//! Core error taxonomy matching `omnigent/errors.py`.

use serde::{Deserialize, Serialize};
use std::fmt;
use thiserror::Error;
use uuid::Uuid;

/// Client-facing message when a session's bound agent was removed.
pub const SESSION_AGENT_MISSING_MESSAGE: &str =
    "This agent no longer exists. Fork this session into another agent to continue.";

/// Client-facing message when an agent's bundle no longer exists.
pub const SESSION_AGENT_BUNDLE_MISSING_MESSAGE: &str = "This agent's bundle no longer exists, so it cannot be copied. Choose another agent to continue.";

/// Fault attribution for an error: who must change something to prevent it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCategory {
    User,
    Host,
    Runner,
    Config,
    Server,
    Upstream,
    Unknown,
}

impl ErrorCategory {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Host => "host",
            Self::Runner => "runner",
            Self::Config => "config",
            Self::Server => "server",
            Self::Upstream => "upstream",
            Self::Unknown => "unknown",
        }
    }
}

impl fmt::Display for ErrorCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Whether an error actually halted progress on the session/task.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorImpact {
    Blocking,
    Transient,
    Benign,
    Unknown,
}

impl ErrorImpact {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Blocking => "blocking",
            Self::Transient => "transient",
            Self::Benign => "benign",
            Self::Unknown => "unknown",
        }
    }
}

impl fmt::Display for ErrorImpact {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Where in the session/turn lifecycle an error happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorPhase {
    Request,
    Routing,
    RunnerLaunch,
    HarnessSetup,
    HarnessStartup,
    Turn,
    Teardown,
    Unknown,
}

impl ErrorPhase {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::Routing => "routing",
            Self::RunnerLaunch => "runner_launch",
            Self::HarnessSetup => "harness_setup",
            Self::HarnessStartup => "harness_startup",
            Self::Turn => "turn",
            Self::Teardown => "teardown",
            Self::Unknown => "unknown",
        }
    }
}

impl fmt::Display for ErrorPhase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Whether `phase` precedes the harness process starting.
///
/// `HarnessStartup` itself is not "before", and `Unknown` returns `false`.
pub const fn is_before_harness_start(phase: ErrorPhase) -> bool {
    matches!(
        phase,
        ErrorPhase::Request
            | ErrorPhase::ROUTING_ALIAS
            | ErrorPhase::RunnerLaunch
            | ErrorPhase::HarnessSetup
    )
}

impl ErrorPhase {
    const ROUTING_ALIAS: Self = Self::Routing;
}

/// Machine-readable error codes and their HTTP / attribution mappings.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    Unauthorized,
    Forbidden,
    NotFound,
    InvalidInput,
    AlreadyExists,
    Conflict,
    InternalError,
    HarnessProtocolViolation,
    RunnerUnavailable,
    HostOffline,
    WrongReplica,
    RunnerCapabilityMismatch,
    HarnessNotConfigured,
    RefreshUnsupported,
    LoginUnsupported,
    WorkspaceMissing,
    SessionAgentMissing,
    UpstreamCancelled,
    UpstreamPermissionDenied,
    StaleCursor,
}

impl ErrorCode {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Unauthorized => "unauthorized",
            Self::Forbidden => "forbidden",
            Self::NotFound => "not_found",
            Self::InvalidInput => "invalid_input",
            Self::AlreadyExists => "already_exists",
            Self::Conflict => "conflict",
            Self::InternalError => "internal_error",
            Self::HarnessProtocolViolation => "harness_protocol_violation",
            Self::RunnerUnavailable => "runner_unavailable",
            Self::HostOffline => "host_offline",
            Self::WrongReplica => "wrong_replica",
            Self::RunnerCapabilityMismatch => "runner_capability_mismatch",
            Self::HarnessNotConfigured => "harness_not_configured",
            Self::RefreshUnsupported => "refresh_unsupported",
            Self::LoginUnsupported => "login_unsupported",
            Self::WorkspaceMissing => "workspace_missing",
            Self::SessionAgentMissing => "session_agent_missing",
            Self::UpstreamCancelled => "upstream_cancelled",
            Self::UpstreamPermissionDenied => "upstream_permission_denied",
            Self::StaleCursor => "stale_cursor",
        }
    }

    pub fn from_code(code: &str) -> Option<Self> {
        match code {
            "unauthorized" => Some(Self::Unauthorized),
            "forbidden" => Some(Self::Forbidden),
            "not_found" => Some(Self::NotFound),
            "invalid_input" => Some(Self::InvalidInput),
            "already_exists" => Some(Self::AlreadyExists),
            "conflict" => Some(Self::Conflict),
            "internal_error" => Some(Self::InternalError),
            "harness_protocol_violation" => Some(Self::HarnessProtocolViolation),
            "runner_unavailable" => Some(Self::RunnerUnavailable),
            "host_offline" => Some(Self::HostOffline),
            "wrong_replica" => Some(Self::WrongReplica),
            "runner_capability_mismatch" => Some(Self::RunnerCapabilityMismatch),
            "harness_not_configured" => Some(Self::HarnessNotConfigured),
            "refresh_unsupported" => Some(Self::RefreshUnsupported),
            "login_unsupported" => Some(Self::LoginUnsupported),
            "workspace_missing" => Some(Self::WorkspaceMissing),
            "session_agent_missing" => Some(Self::SessionAgentMissing),
            "upstream_cancelled" => Some(Self::UpstreamCancelled),
            "upstream_permission_denied" => Some(Self::UpstreamPermissionDenied),
            "stale_cursor" => Some(Self::StaleCursor),
            _ => None,
        }
    }

    pub const fn http_status(&self) -> u16 {
        match self {
            Self::Unauthorized => 401,
            Self::Forbidden => 403,
            Self::NotFound => 404,
            Self::InvalidInput => 400,
            Self::AlreadyExists | Self::Conflict => 409,
            Self::InternalError | Self::HarnessProtocolViolation => 500,
            Self::RunnerUnavailable | Self::HostOffline | Self::RunnerCapabilityMismatch => 503,
            Self::WrongReplica => 400,
            Self::HarnessNotConfigured => 412,
            Self::RefreshUnsupported | Self::LoginUnsupported => 409,
            Self::WorkspaceMissing | Self::SessionAgentMissing => 410,
            Self::UpstreamCancelled => 499,
            Self::UpstreamPermissionDenied => 403,
            Self::StaleCursor => 400,
        }
    }

    pub const fn category(&self) -> ErrorCategory {
        match self {
            Self::Unauthorized
            | Self::Forbidden
            | Self::NotFound
            | Self::InvalidInput
            | Self::AlreadyExists
            | Self::Conflict
            | Self::HostOffline
            | Self::WorkspaceMissing
            | Self::SessionAgentMissing
            | Self::StaleCursor => ErrorCategory::User,
            Self::InternalError | Self::HarnessProtocolViolation | Self::WrongReplica => {
                ErrorCategory::Server
            }
            Self::RunnerUnavailable
            | Self::RunnerCapabilityMismatch
            | Self::HarnessNotConfigured
            | Self::RefreshUnsupported
            | Self::LoginUnsupported => ErrorCategory::Config,
            Self::UpstreamCancelled | Self::UpstreamPermissionDenied => ErrorCategory::Upstream,
        }
    }

    pub const fn impact(&self) -> ErrorImpact {
        match self {
            Self::Unauthorized
            | Self::InternalError
            | Self::HarnessProtocolViolation
            | Self::RunnerCapabilityMismatch
            | Self::HarnessNotConfigured
            | Self::WorkspaceMissing
            | Self::SessionAgentMissing => ErrorImpact::Blocking,
            Self::RunnerUnavailable
            | Self::HostOffline
            | Self::WrongReplica
            | Self::UpstreamCancelled => ErrorImpact::Transient,
            Self::Forbidden
            | Self::UpstreamPermissionDenied
            | Self::NotFound
            | Self::InvalidInput
            | Self::AlreadyExists
            | Self::Conflict
            | Self::RefreshUnsupported
            | Self::LoginUnsupported
            | Self::StaleCursor => ErrorImpact::Benign,
        }
    }

    pub const fn phase(&self) -> ErrorPhase {
        match self {
            Self::Unauthorized
            | Self::Forbidden
            | Self::NotFound
            | Self::InvalidInput
            | Self::AlreadyExists
            | Self::Conflict
            | Self::StaleCursor => ErrorPhase::Request,
            Self::WrongReplica => ErrorPhase::Routing,
            Self::RunnerUnavailable | Self::HostOffline | Self::RunnerCapabilityMismatch => {
                ErrorPhase::RunnerLaunch
            }
            Self::HarnessNotConfigured
            | Self::RefreshUnsupported
            | Self::LoginUnsupported
            | Self::WorkspaceMissing
            | Self::SessionAgentMissing => ErrorPhase::HarnessSetup,
            Self::HarnessProtocolViolation => ErrorPhase::Turn,
            Self::InternalError | Self::UpstreamCancelled | Self::UpstreamPermissionDenied => {
                ErrorPhase::Unknown
            }
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Fault attribution for a raw error code string.
pub fn category_for_code(code: &str) -> ErrorCategory {
    ErrorCode::from_code(code)
        .map(|c| c.category())
        .unwrap_or(ErrorCategory::Unknown)
}

/// Default progress impact for a raw error code string.
pub fn impact_for_code(code: &str) -> ErrorImpact {
    ErrorCode::from_code(code)
        .map(|c| c.impact())
        .unwrap_or(ErrorImpact::Benign)
}

/// Likely lifecycle phase for a raw error code string.
pub fn phase_for_code(code: &str) -> ErrorPhase {
    ErrorCode::from_code(code)
        .map(|c| c.phase())
        .unwrap_or(ErrorPhase::Unknown)
}

/// HTTP status code for a raw error code string (defaults to 500).
pub fn http_status_for_code(code: &str) -> u16 {
    ErrorCode::from_code(code)
        .map(|c| c.http_status())
        .unwrap_or(500)
}

/// Reason for a signer-backed Codex setup failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodexSignerFailureReason {
    AuthCommand,
    WorkerEgress,
    Profile,
    State,
    Binding,
}

impl CodexSignerFailureReason {
    pub const fn client_message(self) -> &'static str {
        match self {
            Self::AuthCommand => {
                "signer-backed Codex conflicts with HARNESS_CODEX_GATEWAY_AUTH_COMMAND; remove that environment override and retry."
            }
            Self::WorkerEgress => {
                "signer-backed Codex does not support os_env.sandbox.egress_rules or tcp_egress; brokered sessions are model-only. Remove those worker egress declarations and use model_egress for model routes."
            }
            Self::Profile => {
                "signer-backed Codex requires an explicit Databricks profile. Set the Databricks provider's 'profile' and retry."
            }
            Self::State => {
                "signer-backed Codex requires configured provider state. Run the provider's Codex setup and retry."
            }
            Self::Binding => {
                "signer-backed Codex requires a supported trusted model endpoint; run the provider's Codex setup and retry."
            }
        }
    }
}

/// Fixed guidance when Kimi per-invocation auth is requested.
pub const KIMI_AUTH_UNSUPPORTED_MESSAGE: &str = "The 'kimi' harness does not support per-invocation provider / auth injection: upstream kimi has no per-spawn config override (no `--config-file` / `--mcp-config-file`). Remove `executor.auth` from the spec and configure the provider once via `kimi provider add` in $KIMI_CODE_HOME/config.toml (default ~/.kimi-code/config.toml), then pin the resulting model id in the agent spec.";

/// Application-level error matching `OmnigentError` in `omnigent/errors.py`.
#[derive(Debug, Clone, Error, PartialEq, Eq)]
#[error("{message}")]
pub struct CoreError {
    pub code: String,
    pub message: String,
    pub category_override: Option<ErrorCategory>,
    pub impact_override: Option<ErrorImpact>,
    pub phase_override: Option<ErrorPhase>,
    pub client_message: Option<Box<str>>,
    pub host_id: Option<Box<str>>,
    pub cursor_id: Option<Box<str>>,
}

impl CoreError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code: code.as_str().to_string(),
            message: message.into(),
            category_override: None,
            impact_override: None,
            phase_override: None,
            client_message: None,
            host_id: None,
            cursor_id: None,
        }
    }

    pub fn from_raw_code(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            category_override: None,
            impact_override: None,
            phase_override: None,
            client_message: None,
            host_id: None,
            cursor_id: None,
        }
    }

    pub fn invalid_input(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidInput, message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::NotFound, message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::InternalError, message)
    }

    pub fn harness_not_configured(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::HarnessNotConfigured, message)
    }

    pub fn harness_configuration(
        client_message: impl Into<String>,
        diagnostic: Option<String>,
    ) -> Self {
        let client_msg = client_message.into();
        let message = diagnostic.unwrap_or_else(|| client_msg.clone());
        let mut err = Self::new(ErrorCode::InvalidInput, message);
        err.client_message = Some(client_msg.into_boxed_str());
        err
    }

    pub fn codex_signer(reason: CodexSignerFailureReason) -> Self {
        let msg = reason.client_message();
        Self::harness_configuration(msg, None)
    }

    pub fn kimi_auth_configuration() -> Self {
        Self::harness_configuration(KIMI_AUTH_UNSUPPORTED_MESSAGE, None)
    }

    pub fn stale_cursor(cursor_id: impl Into<String>) -> Self {
        let id = cursor_id.into();
        let mut err = Self::new(
            ErrorCode::StaleCursor,
            format!(
                "pagination cursor {id:?} no longer exists; restart the enumeration without it"
            ),
        );
        err.cursor_id = Some(id.into_boxed_str());
        err
    }

    pub fn wrong_replica(message: impl Into<String>, host_id: &str) -> Self {
        let normalized = Uuid::parse_str(host_id)
            .map(|u| u.simple().to_string())
            .unwrap_or_else(|_| host_id.trim().replace('-', "").to_ascii_lowercase());
        let mut err = Self::new(ErrorCode::WrongReplica, message);
        err.host_id = Some(normalized.into_boxed_str());
        err
    }

    pub fn with_category(mut self, category: ErrorCategory) -> Self {
        self.category_override = Some(category);
        self
    }

    pub fn with_impact(mut self, impact: ErrorImpact) -> Self {
        self.impact_override = Some(impact);
        self
    }

    pub fn with_phase(mut self, phase: ErrorPhase) -> Self {
        self.phase_override = Some(phase);
        self
    }

    pub fn http_status(&self) -> u16 {
        http_status_for_code(&self.code)
    }

    pub fn category(&self) -> ErrorCategory {
        self.category_override
            .unwrap_or_else(|| category_for_code(&self.code))
    }

    pub fn impact(&self) -> ErrorImpact {
        self.impact_override
            .unwrap_or_else(|| impact_for_code(&self.code))
    }

    pub fn blocking(&self) -> bool {
        self.impact() == ErrorImpact::Blocking
    }

    pub fn phase(&self) -> ErrorPhase {
        self.phase_override
            .unwrap_or_else(|| phase_for_code(&self.code))
    }
}

/// A native harness channel ended; replay requires explicit safety evidence.
#[derive(Debug, Clone, Error, PartialEq, Eq)]
#[error("{message}")]
pub struct HarnessTransportClosedError {
    pub message: String,
    pub replay_safe: bool,
}

impl HarnessTransportClosedError {
    pub fn new(message: impl Into<String>, replay_safe: bool) -> Self {
        Self {
            message: message.into(),
            replay_safe,
        }
    }
}

/// Raised when a user explicitly declines an elicitation (`action == "decline"`).
#[derive(Debug, Clone, Error, PartialEq, Eq)]
#[error("{message}")]
pub struct ElicitationDeclinedError {
    pub message: String,
    pub policy_name: Option<String>,
}

impl ElicitationDeclinedError {
    pub fn new(message: impl Into<String>, policy_name: Option<String>) -> Self {
        Self {
            message: message.into(),
            policy_name,
        }
    }
}

pub type RhResult<T> = Result<T, CoreError>;

#[cfg(test)]
mod tests {
    use super::*;

    const ALL_CODES: [ErrorCode; 20] = [
        ErrorCode::Unauthorized,
        ErrorCode::Forbidden,
        ErrorCode::NotFound,
        ErrorCode::InvalidInput,
        ErrorCode::AlreadyExists,
        ErrorCode::Conflict,
        ErrorCode::InternalError,
        ErrorCode::HarnessProtocolViolation,
        ErrorCode::RunnerUnavailable,
        ErrorCode::HostOffline,
        ErrorCode::WrongReplica,
        ErrorCode::RunnerCapabilityMismatch,
        ErrorCode::HarnessNotConfigured,
        ErrorCode::RefreshUnsupported,
        ErrorCode::LoginUnsupported,
        ErrorCode::WorkspaceMissing,
        ErrorCode::SessionAgentMissing,
        ErrorCode::UpstreamCancelled,
        ErrorCode::UpstreamPermissionDenied,
        ErrorCode::StaleCursor,
    ];

    #[test]
    fn every_error_code_has_concrete_category_and_roundtrips() {
        for code in ALL_CODES {
            let s = code.as_str();
            assert_eq!(ErrorCode::from_code(s).as_ref(), Some(&code));
            assert_ne!(category_for_code(s), ErrorCategory::Unknown);
            assert_ne!(impact_for_code(s), ErrorImpact::Unknown);
            assert_eq!(http_status_for_code(s), code.http_status());
        }
    }

    #[test]
    fn unknown_code_falls_back_cleanly() {
        assert_eq!(category_for_code("not_a_real_code"), ErrorCategory::Unknown);
        assert_eq!(impact_for_code("not_a_real_code"), ErrorImpact::Benign);
        assert_eq!(phase_for_code("not_a_real_code"), ErrorPhase::Unknown);
        assert_eq!(http_status_for_code("not_a_real_code"), 500);
    }

    #[test]
    fn phase_boundary_before_harness_start() {
        assert!(is_before_harness_start(ErrorPhase::Request));
        assert!(is_before_harness_start(ErrorPhase::Routing));
        assert!(is_before_harness_start(ErrorPhase::RunnerLaunch));
        assert!(is_before_harness_start(ErrorPhase::HarnessSetup));
        assert!(!is_before_harness_start(ErrorPhase::HarnessStartup));
        assert!(!is_before_harness_start(ErrorPhase::Turn));
        assert!(!is_before_harness_start(ErrorPhase::Teardown));
        assert!(!is_before_harness_start(ErrorPhase::Unknown));
    }

    #[test]
    fn error_overrides_and_specialized_constructors() {
        let err = CoreError::invalid_input("schema bug")
            .with_category(ErrorCategory::Server)
            .with_impact(ErrorImpact::Blocking)
            .with_phase(ErrorPhase::Turn);
        assert_eq!(err.http_status(), 400);
        assert_eq!(err.category(), ErrorCategory::Server);
        assert!(err.blocking());
        assert_eq!(err.phase(), ErrorPhase::Turn);

        let wrong = CoreError::wrong_replica(
            "host on another replica",
            "A1B2C3D4-E5F6-7890-ABCD-EF1234567890",
        );
        assert_eq!(wrong.http_status(), 400);
        assert_eq!(wrong.code, "wrong_replica");
        assert_eq!(
            wrong.host_id.as_deref(),
            Some("a1b2c3d4e5f67890abcdef1234567890")
        );

        let stale = CoreError::stale_cursor("conv_123");
        assert_eq!(stale.http_status(), 400);
        assert_eq!(stale.cursor_id.as_deref(), Some("conv_123"));

        let hnc = CoreError::harness_not_configured("missing cli");
        assert_eq!(hnc.http_status(), 412);
        assert_eq!(hnc.category(), ErrorCategory::Config);
        assert!(hnc.blocking());
        assert_eq!(hnc.phase(), ErrorPhase::HarnessSetup);
    }
}
