//! Native, SDK, and ACP harness adapters for Rust Harness.

pub mod acp;
pub mod native;
pub mod registry;
pub mod sdk_bridge;

use std::collections::BTreeMap;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;

use rh_core::{
    CoreError, EffortPin, ErrorCategory, ErrorCode, HarnessCapabilities, ModelPin,
    ReportedIdentityStatus, canonicalize_harness,
};
use rh_policy::PolicyError;
use rh_pty::ProcessError;
use rh_wire::{WireError, encode_session_event_batch_checked};
use serde::{Deserialize, Serialize};
use serde_json::{Map as JsonMap, Value as JsonValue};
use thiserror::Error;

pub use acp::AcpAdapter;
pub use native::NativeCliAdapter;
pub use registry::{HarnessDiagnostics, HarnessRegistry};
pub use sdk_bridge::SdkAdapter;

/// Boxed future type used by the dyn-compatible [`HarnessAdapter`] trait.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Errors returned by harness adapters, registries, and protocol transports.
#[derive(Debug, Error)]
pub enum HarnessError {
    #[error("unknown harness: {0}")]
    UnknownHarness(String),

    #[error("harness not configured: {0}")]
    NotConfigured(String),

    #[error("missing executable for harness {harness}: {binary}")]
    MissingBinary { harness: String, binary: String },

    #[error("authentication required for {harness}: {reason}")]
    AuthRequired { harness: String, reason: String },

    #[error("invalid model or effort pin: {0}")]
    InvalidPin(String),

    #[error("model rejected by {harness} ({requested}): {reason}")]
    ModelRejected {
        harness: String,
        requested: String,
        reason: String,
    },

    #[error("harness protocol violation (ADR-005): {0}")]
    ProtocolViolation(String),

    #[error("transport closed (replay_safe={replay_safe}): {message}")]
    TransportClosed { message: String, replay_safe: bool },

    #[error("request timed out after {timeout_s}s: {context}")]
    Timeout { timeout_s: f64, context: String },

    #[error("permission denied: {0}")]
    PermissionDenied(String),

    #[error("HTTP status {status} from {endpoint}: {body}")]
    HttpStatus {
        status: u16,
        endpoint: String,
        body: String,
    },

    #[error("HTTP transport error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("core error: {0}")]
    Core(Box<CoreError>),

    #[error("policy error: {0}")]
    Policy(#[from] PolicyError),

    #[error("process error: {0}")]
    Process(#[from] ProcessError),

    #[error("wire encoding error: {0}")]
    Wire(#[from] WireError),
}

impl From<CoreError> for HarnessError {
    fn from(err: CoreError) -> Self {
        Self::Core(Box::new(err))
    }
}

impl HarnessError {
    /// Map the harness error into the canonical [`ErrorCode`] taxonomy.
    pub fn error_code(&self) -> ErrorCode {
        match self {
            Self::UnknownHarness(_) | Self::InvalidPin(_) | Self::ModelRejected { .. } => {
                ErrorCode::InvalidInput
            }
            Self::NotConfigured(_) | Self::MissingBinary { .. } => ErrorCode::HarnessNotConfigured,
            Self::AuthRequired { .. } => ErrorCode::Unauthorized,
            Self::ProtocolViolation(_) => ErrorCode::HarnessProtocolViolation,
            Self::PermissionDenied(_) => ErrorCode::UpstreamPermissionDenied,
            Self::TransportClosed { .. } | Self::Timeout { .. } | Self::Http(_) => {
                ErrorCode::RunnerUnavailable
            }
            Self::HttpStatus { status, .. } => match *status {
                401 => ErrorCode::Unauthorized,
                403 => ErrorCode::Forbidden,
                404 | 400 | 422 => ErrorCode::InvalidInput,
                _ => ErrorCode::RunnerUnavailable,
            },
            Self::Core(err) => ErrorCode::from_code(&err.code).unwrap_or(ErrorCode::InternalError),
            Self::Json(_) | Self::Io(_) | Self::Policy(_) | Self::Process(_) | Self::Wire(_) => {
                ErrorCode::InternalError
            }
        }
    }

    /// Convert into a [`CoreError`] preserving ADR-005 protocol violation semantics.
    pub fn to_core_error(&self) -> CoreError {
        match self {
            Self::Core(err) => (**err).clone(),
            Self::ProtocolViolation(msg) => {
                CoreError::new(ErrorCode::HarnessProtocolViolation, msg.clone())
                    .with_category(ErrorCategory::Runner)
            }
            other => CoreError::new(other.error_code(), other.to_string()),
        }
    }
}

/// Tool definition passed to a harness adapter.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HarnessToolSpec {
    pub name: String,
    pub description: Option<String>,
    pub input_schema: Option<JsonMap<String, JsonValue>>,
}

/// Conversation message passed in a [`HarnessLaunchRequest`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HarnessMessage {
    pub role: String,
    pub content: JsonValue,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_item_id: Option<String>,
}

impl HarnessMessage {
    /// Construct a plain-text message for a role (`"user"`, `"assistant"`, `"system"`).
    pub fn text(role: impl Into<String>, content: impl Into<String>) -> Self {
        Self {
            role: role.into(),
            content: JsonValue::String(content.into()),
            input_item_id: None,
        }
    }

    /// Extract flattened text from string or Responses-style content blocks.
    pub fn text_content(&self) -> String {
        match &self.content {
            JsonValue::String(s) => s.clone(),
            JsonValue::Array(blocks) => blocks
                .iter()
                .filter_map(|b| b.as_object())
                .filter_map(|obj| {
                    let btype = obj.get("type").and_then(|v| v.as_str())?;
                    if matches!(btype, "input_text" | "output_text" | "text") {
                        obj.get("text").and_then(|v| v.as_str()).map(str::to_string)
                    } else {
                        None
                    }
                })
                .collect::<Vec<_>>()
                .join("\n"),
            other => other.to_string(),
        }
    }
}

/// Normalized turn launch request accepted by all harness adapters.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HarnessLaunchRequest {
    pub session_id: String,
    pub harness: String,
    pub prompt: String,
    pub system_prompt: Option<String>,
    pub messages: Vec<HarnessMessage>,
    pub tools: Vec<HarnessToolSpec>,
    pub cwd: Option<PathBuf>,
    pub model_pin: Option<ModelPin>,
    pub effort_pin: Option<EffortPin>,
    pub provider: Option<String>,
    pub permission_mode: Option<String>,
    pub resume_id: Option<String>,
    pub headless: bool,
    pub extra_args: Vec<String>,
    pub env_overrides: BTreeMap<String, String>,
    pub env_passthrough: Vec<String>,
    pub env_unset: Vec<String>,
    pub timeout_s: Option<f64>,
    pub stream: bool,
}

impl HarnessLaunchRequest {
    /// Create a launch request for `harness` and `prompt`.
    pub fn new(harness: impl Into<String>, prompt: impl Into<String>) -> Self {
        Self {
            session_id: format!("ses_{}", uuid::Uuid::new_v4().simple()),
            harness: harness.into(),
            prompt: prompt.into(),
            system_prompt: None,
            messages: Vec::new(),
            tools: Vec::new(),
            cwd: None,
            model_pin: None,
            effort_pin: None,
            provider: None,
            permission_mode: None,
            resume_id: None,
            headless: true,
            extra_args: Vec::new(),
            env_overrides: BTreeMap::new(),
            env_passthrough: Vec::new(),
            env_unset: Vec::new(),
            timeout_s: None,
            stream: true,
        }
    }

    /// Return the canonicalized harness identifier.
    pub fn canonical_harness(&self) -> String {
        canonicalize_harness(Some(&self.harness)).unwrap_or_else(|| self.harness.clone())
    }

    /// Pin an explicit model identifier under ADR-005 (no silent fallback).
    pub fn with_model_pin(
        mut self,
        requested_model: impl Into<String>,
        provider: Option<&str>,
    ) -> Result<Self, HarnessError> {
        let pin = ModelPin::new(requested_model, Some(&self.harness), provider)
            .map_err(|err| HarnessError::InvalidPin(err.message))?;
        if let Some(p) = provider {
            let trimmed = p.trim();
            if !trimmed.is_empty() {
                self.provider = Some(trimmed.to_string());
            }
        }
        self.model_pin = Some(pin);
        Ok(self)
    }

    /// Pin an explicit reasoning effort validated against the harness's effort family.
    pub fn with_effort_pin(
        mut self,
        requested_effort: impl Into<String>,
    ) -> Result<Self, HarnessError> {
        let pin = EffortPin::new(requested_effort, Some(&self.harness))
            .map_err(|err| HarnessError::InvalidPin(err.message))?;
        self.effort_pin = Some(pin);
        Ok(self)
    }

    /// Set the session id.
    pub fn with_session_id(mut self, session_id: impl Into<String>) -> Self {
        self.session_id = session_id.into();
        self
    }

    /// Set the working directory.
    pub fn with_cwd(mut self, cwd: impl Into<PathBuf>) -> Self {
        self.cwd = Some(cwd.into());
        self
    }

    /// Set the system prompt.
    pub fn with_system_prompt(mut self, prompt: impl Into<String>) -> Self {
        self.system_prompt = Some(prompt.into());
        self
    }

    /// Set the permission mode (e.g. `"auto"`, `"bypassPermissions"`).
    pub fn with_permission_mode(mut self, mode: impl Into<String>) -> Self {
        self.permission_mode = Some(mode.into());
        self
    }

    /// Set whether this launch runs headlessly without an attached interactive TTY.
    pub fn with_headless(mut self, headless: bool) -> Self {
        self.headless = headless;
        self
    }

    /// Append pass-through CLI arguments.
    pub fn with_extra_args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.extra_args.extend(args.into_iter().map(Into::into));
        self
    }

    /// Append an environment override for the child process.
    pub fn with_env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env_overrides.insert(key.into(), value.into());
        self
    }
}

/// Token usage summary reported by a harness turn.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarnessUsage {
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    pub total_tokens: Option<u64>,
    pub cache_read_input_tokens: Option<u64>,
    pub cache_creation_input_tokens: Option<u64>,
    pub model: Option<String>,
}

/// Normalized streaming or lifecycle event produced during a harness turn.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HarnessEvent {
    TextDelta {
        text: String,
    },
    ReasoningDelta {
        delta: String,
    },
    ToolCallStart {
        call_id: Option<String>,
        name: String,
        args: JsonValue,
        internally_executed: bool,
    },
    ToolCallResult {
        call_id: Option<String>,
        name: String,
        success: bool,
        output: JsonValue,
    },
    UsageUpdate {
        context_window: Option<u64>,
        usage: Option<HarnessUsage>,
    },
    ModelReported {
        model: String,
    },
    EffortReported {
        effort: String,
    },
    TurnComplete {
        response: String,
        usage: Option<HarnessUsage>,
    },
    Error {
        message: String,
        retryable: bool,
    },
}

impl HarnessEvent {
    /// Convert this event to a JSON object compatible with `rh-wire` session event batches.
    pub fn to_wire_json(&self) -> JsonValue {
        serde_json::to_value(self).unwrap_or_else(|_| JsonValue::Object(JsonMap::new()))
    }
}

/// Encode a slice of [`HarnessEvent`]s using [`rh_wire::encode_session_event_batch_checked`].
pub fn encode_harness_events_wire(events: &[HarnessEvent]) -> Result<Vec<u8>, HarnessError> {
    let values: Vec<JsonValue> = events.iter().map(HarnessEvent::to_wire_json).collect();
    Ok(encode_session_event_batch_checked(&values)?)
}

/// Structured execution receipt returned by [`HarnessAdapter::run_turn`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HarnessTurnReceipt {
    pub session_id: String,
    pub harness: String,
    pub canonical_harness: String,
    pub response_text: String,
    pub events: Vec<HarnessEvent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_session_id: Option<String>,
    pub model_pin: Option<ModelPin>,
    pub effort_pin: Option<EffortPin>,
    pub reported_model: Option<String>,
    pub reported_effort: Option<String>,
    pub model_status: ReportedIdentityStatus,
    pub effort_status: ReportedIdentityStatus,
    pub usage: Option<HarnessUsage>,
    pub exit_code: Option<i32>,
    pub diagnostics_tail: Option<String>,
    pub cancelled: bool,
}

impl HarnessTurnReceipt {
    /// Build an initial receipt from a launch request before verification.
    pub fn from_request(req: &HarnessLaunchRequest) -> Self {
        Self {
            session_id: req.session_id.clone(),
            harness: req.harness.clone(),
            canonical_harness: req.canonical_harness(),
            response_text: String::new(),
            events: Vec::new(),
            external_session_id: None,
            model_pin: req.model_pin.clone(),
            effort_pin: req.effort_pin.clone(),
            reported_model: None,
            reported_effort: None,
            model_status: ReportedIdentityStatus::Unverified,
            effort_status: ReportedIdentityStatus::Unverified,
            usage: None,
            exit_code: None,
            diagnostics_tail: None,
            cancelled: false,
        }
    }

    /// Verify reported model and effort against ADR-005 pins without silent fallback.
    pub fn finalize_identity(
        &mut self,
        reported_model: Option<&str>,
        reported_effort: Option<&str>,
    ) -> Result<(), HarnessError> {
        let normalized_model = reported_model.map(str::trim).filter(|s| !s.is_empty());
        let mut model_err = None;
        if let Some(ref mut pin) = self.model_pin {
            match pin.verify_reported(normalized_model) {
                Ok(status) => {
                    self.model_status = status;
                }
                Err(err) => {
                    self.model_status = pin.status;
                    model_err = Some(HarnessError::ProtocolViolation(err.message));
                }
            }
            self.reported_model = pin.reported_model.clone();
        } else if let Some(model) = normalized_model {
            self.reported_model = Some(model.to_string());
            self.model_status = ReportedIdentityStatus::Confirmed;
        } else {
            self.reported_model = None;
            self.model_status = ReportedIdentityStatus::Unverified;
        }

        let normalized_effort = reported_effort.map(str::trim).filter(|s| !s.is_empty());
        let mut effort_err = None;
        if let Some(ref mut pin) = self.effort_pin {
            match pin.verify_reported(normalized_effort) {
                Ok(status) => {
                    self.effort_status = status;
                }
                Err(err) => {
                    self.effort_status = pin.status;
                    effort_err = Some(HarnessError::ProtocolViolation(err.message));
                }
            }
            self.reported_effort = pin.reported_effort.clone();
        } else if let Some(effort) = normalized_effort {
            self.reported_effort = Some(effort.to_string());
            self.effort_status = ReportedIdentityStatus::Confirmed;
        } else {
            self.reported_effort = None;
            self.effort_status = ReportedIdentityStatus::Unverified;
        }

        if let Some(err) = model_err {
            return Err(err);
        }
        if let Some(err) = effort_err {
            return Err(err);
        }

        Ok(())
    }
}

/// Common interface implemented by native CLI, ACP, and SDK harness adapters.
pub trait HarnessAdapter: Send + Sync {
    /// Canonical harness identifier (or `acp:<slug>`).
    fn harness_id(&self) -> &str;

    /// Declared capability record for this harness, when available.
    fn capabilities(&self) -> Option<HarnessCapabilities>;

    /// Validate launch preconditions (pin compatibility, required config, etc.).
    fn validate_launch(&self, req: &HarnessLaunchRequest) -> Result<(), HarnessError>;

    /// Execute one turn and return a verified [`HarnessTurnReceipt`].
    fn run_turn<'a>(
        &'a self,
        req: &'a HarnessLaunchRequest,
    ) -> BoxFuture<'a, Result<HarnessTurnReceipt, HarnessError>>;

    /// Request interruption of a running turn for `session_id`.
    fn cancel<'a>(&'a self, session_id: &'a str) -> BoxFuture<'a, Result<bool, HarnessError>>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launch_request_and_receipt_enforce_adr005_identity() {
        let req = HarnessLaunchRequest::new("claude-native", "hello")
            .with_model_pin("claude-sonnet-4-5", Some("anthropic"))
            .unwrap()
            .with_effort_pin("high")
            .unwrap();

        let mut receipt = HarnessTurnReceipt::from_request(&req);
        // Missing reported model stays Unverified instead of failing or faking confirmation.
        receipt.finalize_identity(None, Some("high")).unwrap();
        assert_eq!(receipt.model_status, ReportedIdentityStatus::Unverified);
        assert_eq!(receipt.effort_status, ReportedIdentityStatus::Confirmed);

        // Exact match confirms both.
        receipt
            .finalize_identity(Some("claude-sonnet-4-5"), Some("high"))
            .unwrap();
        assert_eq!(receipt.model_status, ReportedIdentityStatus::Confirmed);
        assert_eq!(receipt.effort_status, ReportedIdentityStatus::Confirmed);

        // Silent substitution fails loudly with ProtocolViolation + Mismatch.
        let err = receipt
            .finalize_identity(Some("claude-haiku-3-5"), Some("high"))
            .unwrap_err();
        assert!(matches!(err, HarnessError::ProtocolViolation(_)));
        assert_eq!(receipt.model_status, ReportedIdentityStatus::Mismatch);
    }

    #[test]
    fn wire_event_batch_encoding_succeeds() {
        let events = vec![
            HarnessEvent::TextDelta {
                text: "hi".to_string(),
            },
            HarnessEvent::TurnComplete {
                response: "hi".to_string(),
                usage: None,
            },
        ];
        let bytes = encode_harness_events_wire(&events).unwrap();
        let text = std::str::from_utf8(&bytes).unwrap();
        assert!(text.contains("\"type\":\"text_delta\""));
        assert!(text.contains("\"type\":\"turn_complete\""));
    }
}
