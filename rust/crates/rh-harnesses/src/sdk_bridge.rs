//! HTTP/SSE/subprocess adapters for SDK and mock-LLM harnesses.
//!
//! Covers `openai-agents`, `claude-sdk`, `codex`, `pi`, `copilot`, `antigravity`,
//! `cursor`, `goose`, `qwen`, `kimi`, `hermes`, and `open-responses` with strict
//! ADR-005 model/effort pinning and explicit error propagation (zero silent fallback).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use reqwest::Client;
use rh_core::{
    CoreError, HarnessCapabilities, canonicalize_harness, harness_capabilities,
    validate_effort_for_harness,
};
use rh_pty::{ProcessSpawnOptions, run_isolated};
use serde::{Deserialize, Serialize};
use serde_json::{Value as JsonValue, json};

use crate::{
    BoxFuture, HarnessAdapter, HarnessError, HarnessEvent, HarnessLaunchRequest,
    HarnessTurnReceipt, HarnessUsage,
};

/// Canonical SDK / inner-executor harness identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SdkHarnessKind {
    ClaudeSdk,
    Codex,
    Pi,
    OpenAiAgents,
    Antigravity,
    Cursor,
    Goose,
    Qwen,
    Kimi,
    Hermes,
    Copilot,
    OpenResponses,
}

impl SdkHarnessKind {
    pub const fn as_harness_id(self) -> &'static str {
        match self {
            Self::ClaudeSdk => "claude-sdk",
            Self::Codex => "codex",
            Self::Pi => "pi",
            Self::OpenAiAgents => "openai-agents",
            Self::Antigravity => "antigravity",
            Self::Cursor => "cursor",
            Self::Goose => "goose",
            Self::Qwen => "qwen",
            Self::Kimi => "kimi",
            Self::Hermes => "hermes",
            Self::Copilot => "copilot",
            Self::OpenResponses => "open-responses",
        }
    }

    pub fn from_harness_id(harness: &str) -> Option<Self> {
        let canonical = canonicalize_harness(Some(harness))?;
        match canonical.as_str() {
            "claude-sdk" => Some(Self::ClaudeSdk),
            "codex" => Some(Self::Codex),
            "pi" => Some(Self::Pi),
            "openai-agents" => Some(Self::OpenAiAgents),
            "antigravity" => Some(Self::Antigravity),
            "cursor" => Some(Self::Cursor),
            "goose" => Some(Self::Goose),
            "qwen" => Some(Self::Qwen),
            "kimi" => Some(Self::Kimi),
            "hermes" => Some(Self::Hermes),
            "copilot" => Some(Self::Copilot),
            "open-responses" => Some(Self::OpenResponses),
            _ => None,
        }
    }

    pub const fn default_protocol(self) -> SdkWireProtocol {
        match self {
            Self::ClaudeSdk => SdkWireProtocol::AnthropicMessages,
            Self::OpenAiAgents | Self::OpenResponses => SdkWireProtocol::OpenAiResponses,
            Self::Codex | Self::Pi | Self::Goose | Self::Qwen | Self::Kimi | Self::Hermes => {
                SdkWireProtocol::SubprocessRpc
            }
            Self::Copilot => SdkWireProtocol::CopilotSdk,
            Self::Antigravity | Self::Cursor => SdkWireProtocol::OpenAiChatCompletions,
        }
    }
}

/// Wire transport protocol spoken by an [`SdkAdapter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SdkWireProtocol {
    OpenAiChatCompletions,
    OpenAiResponses,
    AnthropicMessages,
    Gateway,
    SubprocessRpc,
    CopilotSdk,
    MockLlm,
}

/// Configuration for an [`SdkAdapter`] instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SdkBridgeConfig {
    pub kind: SdkHarnessKind,
    pub protocol: SdkWireProtocol,
    pub base_url: Option<String>,
    pub api_key: Option<String>,
    pub headers: BTreeMap<String, String>,
    pub timeout_s: u64,
    pub default_model: Option<String>,
    pub subprocess_command: Option<String>,
}

impl SdkBridgeConfig {
    pub fn new(kind: SdkHarnessKind) -> Self {
        Self {
            kind,
            protocol: kind.default_protocol(),
            base_url: None,
            api_key: None,
            headers: BTreeMap::new(),
            timeout_s: 300,
            default_model: None,
            subprocess_command: None,
        }
    }

    pub fn with_protocol(mut self, protocol: SdkWireProtocol) -> Self {
        self.protocol = protocol;
        self
    }

    pub fn with_base_url(mut self, url: impl Into<String>) -> Self {
        self.base_url = Some(url.into());
        self
    }

    pub fn with_api_key(mut self, key: impl Into<String>) -> Self {
        self.api_key = Some(key.into());
        self
    }

    pub fn with_default_model(mut self, model: impl Into<String>) -> Self {
        self.default_model = Some(model.into());
        self
    }

    pub fn with_subprocess_command(mut self, cmd: impl Into<String>) -> Self {
        self.subprocess_command = Some(cmd.into());
        self
    }
}

/// Parsed SDK turn response payload before ADR-005 verification.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SdkTurnOutcome {
    pub response_text: String,
    pub events: Vec<HarnessEvent>,
    pub reported_model: Option<String>,
    pub reported_effort: Option<String>,
    pub usage: Option<HarnessUsage>,
    pub exit_code: Option<i32>,
}

/// Build an OpenAI/Anthropic/Gateway JSON request payload honoring ADR-005 pins.
pub fn build_http_turn_payload(
    config: &SdkBridgeConfig,
    req: &HarnessLaunchRequest,
) -> Result<JsonValue, HarnessError> {
    let model = req
        .model_pin
        .as_ref()
        .map(|p| p.requested_model.clone())
        .or_else(|| config.default_model.clone())
        .ok_or_else(|| {
            HarnessError::InvalidPin(format!(
                "SDK harness {:?} requires an explicit pinned model or default_model",
                config.kind.as_harness_id()
            ))
        })?;

    let validated_effort = match req.effort_pin.as_ref() {
        Some(pin) => Some(
            validate_effort_for_harness(&pin.requested_effort, Some(config.kind.as_harness_id()))
                .map_err(|err| HarnessError::InvalidPin(err.message))?,
        ),
        None => None,
    };

    let mut messages_json: Vec<JsonValue> = Vec::new();
    for msg in &req.messages {
        messages_json.push(json!({
            "role": msg.role,
            "content": msg.text_content(),
        }));
    }
    if !req.prompt.is_empty() {
        messages_json.push(json!({
            "role": "user",
            "content": req.prompt,
        }));
    }

    match config.protocol {
        SdkWireProtocol::AnthropicMessages => {
            let mut body = json!({
                "model": model,
                "max_tokens": 4096,
                "stream": req.stream,
                "messages": messages_json,
            });
            if let Some(ref sys) = req.system_prompt
                && !sys.trim().is_empty()
            {
                body["system"] = JsonValue::String(sys.clone());
            }
            if let Some(effort) = validated_effort {
                body["output_config"] = json!({ "effort": effort });
            }
            Ok(body)
        }
        SdkWireProtocol::OpenAiResponses => {
            let mut body = json!({
                "model": model,
                "stream": req.stream,
                "input": messages_json,
            });
            if let Some(ref sys) = req.system_prompt
                && !sys.trim().is_empty()
            {
                body["instructions"] = JsonValue::String(sys.clone());
            }
            if let Some(effort) = validated_effort {
                body["reasoning"] = json!({ "effort": effort });
            }
            Ok(body)
        }
        _ => {
            let mut all_msgs = Vec::new();
            if let Some(ref sys) = req.system_prompt
                && !sys.trim().is_empty()
            {
                all_msgs.push(json!({ "role": "system", "content": sys }));
            }
            all_msgs.extend(messages_json);
            let mut body = json!({
                "model": model,
                "stream": req.stream,
                "messages": all_msgs,
            });
            if let Some(effort) = validated_effort {
                body["reasoning_effort"] = JsonValue::String(effort);
            }
            Ok(body)
        }
    }
}

/// Parse an SSE stream body (OpenAI Chat Completions, Responses API, or Anthropic Messages).
pub fn parse_sdk_sse_stream(
    protocol: SdkWireProtocol,
    harness: &str,
    requested_model: Option<&str>,
    body: &str,
) -> Result<SdkTurnOutcome, HarnessError> {
    let mut outcome = SdkTurnOutcome::default();
    for raw_line in body.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with(':') || trimmed.starts_with("event:") {
            continue;
        }
        let Some(data) = trimmed.strip_prefix("data:").map(str::trim) else {
            continue;
        };
        if data == "[DONE]" {
            continue;
        }
        let val: JsonValue = serde_json::from_str(data)?;
        if let Some(err_obj) = val.get("error").filter(|v| !v.is_null()) {
            let msg = err_obj
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("upstream SSE error");
            let code = err_obj
                .get("code")
                .or_else(|| err_obj.get("type"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if is_model_rejection(code, msg) {
                return Err(HarnessError::ModelRejected {
                    harness: harness.to_string(),
                    requested: requested_model.unwrap_or("<unspecified>").to_string(),
                    reason: msg.to_string(),
                });
            }
            return Err(HarnessError::TransportClosed {
                message: msg.to_string(),
                replay_safe: false,
            });
        }

        ingest_sse_json(protocol, &val, &mut outcome);
    }
    Ok(outcome)
}

fn ingest_sse_json(protocol: SdkWireProtocol, val: &JsonValue, outcome: &mut SdkTurnOutcome) {
    if let Some(model) = val
        .get("model")
        .and_then(|v| v.as_str())
        .or_else(|| {
            val.get("message")
                .and_then(|m| m.get("model"))
                .and_then(|v| v.as_str())
        })
        .or_else(|| {
            val.get("response")
                .and_then(|r| r.get("model"))
                .and_then(|v| v.as_str())
        })
    {
        outcome.reported_model = Some(model.to_string());
        outcome.events.push(HarnessEvent::ModelReported {
            model: model.to_string(),
        });
    }

    if let Some(effort) = val
        .get("reasoning_effort")
        .and_then(|v| v.as_str())
        .or_else(|| {
            val.get("response")
                .and_then(|r| r.get("reasoning"))
                .and_then(|r| r.get("effort"))
                .and_then(|v| v.as_str())
        })
    {
        outcome.reported_effort = Some(effort.to_string());
        outcome.events.push(HarnessEvent::EffortReported {
            effort: effort.to_string(),
        });
    }

    match protocol {
        SdkWireProtocol::AnthropicMessages => {
            let ev_type = val.get("type").and_then(|v| v.as_str()).unwrap_or("");
            if ev_type == "content_block_delta" {
                if let Some(delta) = val.get("delta").and_then(|d| d.as_object()) {
                    if let Some(text) = delta.get("text").and_then(|v| v.as_str()) {
                        outcome.response_text.push_str(text);
                        outcome.events.push(HarnessEvent::TextDelta {
                            text: text.to_string(),
                        });
                    } else if let Some(thinking) = delta.get("thinking").and_then(|v| v.as_str()) {
                        outcome.events.push(HarnessEvent::ReasoningDelta {
                            delta: thinking.to_string(),
                        });
                    }
                }
            } else if ev_type == "message_delta"
                && let Some(u) = parse_sdk_usage(val.get("usage"))
            {
                outcome.usage = Some(u.clone());
                outcome.events.push(HarnessEvent::UsageUpdate {
                    context_window: None,
                    usage: Some(u),
                });
            }
        }
        SdkWireProtocol::OpenAiResponses => {
            let ev_type = val.get("type").and_then(|v| v.as_str()).unwrap_or("");
            if ev_type == "response.output_text.delta" {
                if let Some(delta) = val.get("delta").and_then(|v| v.as_str()) {
                    outcome.response_text.push_str(delta);
                    outcome.events.push(HarnessEvent::TextDelta {
                        text: delta.to_string(),
                    });
                }
            } else if ev_type == "response.reasoning_summary_text.delta" {
                if let Some(delta) = val.get("delta").and_then(|v| v.as_str()) {
                    outcome.events.push(HarnessEvent::ReasoningDelta {
                        delta: delta.to_string(),
                    });
                }
            } else if ev_type == "response.completed"
                && let Some(u) = val
                    .get("response")
                    .and_then(|r| parse_sdk_usage(r.get("usage")))
            {
                outcome.usage = Some(u.clone());
                outcome.events.push(HarnessEvent::UsageUpdate {
                    context_window: None,
                    usage: Some(u),
                });
            }
        }
        _ => {
            if let Some(delta) = val
                .get("choices")
                .and_then(|c| c.get(0))
                .and_then(|c| c.get("delta"))
            {
                if let Some(text) = delta.get("content").and_then(|v| v.as_str()) {
                    outcome.response_text.push_str(text);
                    outcome.events.push(HarnessEvent::TextDelta {
                        text: text.to_string(),
                    });
                }
                if let Some(reasoning) = delta.get("reasoning_content").and_then(|v| v.as_str()) {
                    outcome.events.push(HarnessEvent::ReasoningDelta {
                        delta: reasoning.to_string(),
                    });
                }
            }
            if let Some(u) = parse_sdk_usage(val.get("usage")) {
                outcome.usage = Some(u.clone());
                outcome.events.push(HarnessEvent::UsageUpdate {
                    context_window: None,
                    usage: Some(u),
                });
            }
        }
    }
}

/// Parse a non-streaming JSON completion payload from an OpenAI/Anthropic/Gateway API.
pub fn parse_sdk_json_response(
    harness: &str,
    requested_model: Option<&str>,
    val: &JsonValue,
) -> Result<SdkTurnOutcome, HarnessError> {
    if let Some(err_obj) = val.get("error").filter(|v| !v.is_null()) {
        let msg = err_obj
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("upstream SDK error");
        let code = err_obj
            .get("code")
            .or_else(|| err_obj.get("type"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if is_model_rejection(code, msg) {
            return Err(HarnessError::ModelRejected {
                harness: harness.to_string(),
                requested: requested_model.unwrap_or("<unspecified>").to_string(),
                reason: msg.to_string(),
            });
        }
        return Err(HarnessError::TransportClosed {
            message: msg.to_string(),
            replay_safe: false,
        });
    }

    let mut outcome = SdkTurnOutcome {
        reported_model: val
            .get("model")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        reported_effort: val
            .get("reasoning_effort")
            .and_then(|v| v.as_str())
            .or_else(|| {
                val.get("reasoning")
                    .and_then(|r| r.get("effort"))
                    .and_then(|v| v.as_str())
            })
            .map(str::to_string),
        ..Default::default()
    };

    if let Some(text) = val
        .get("choices")
        .and_then(|c| c.get(0))
        .and_then(|c| c.get("message"))
        .and_then(|m| m.get("content"))
        .and_then(|v| v.as_str())
    {
        outcome.response_text = text.to_string();
    } else if let Some(text) = val.get("output_text").and_then(|v| v.as_str()) {
        outcome.response_text = text.to_string();
    } else if let Some(content) = val.get("content").and_then(|v| v.as_array()) {
        let parts: Vec<&str> = content
            .iter()
            .filter_map(|b| b.as_object())
            .filter(|b| b.get("type").and_then(|v| v.as_str()) == Some("text"))
            .filter_map(|b| b.get("text").and_then(|v| v.as_str()))
            .collect();
        outcome.response_text = parts.join("");
    }

    if !outcome.response_text.is_empty() {
        outcome.events.push(HarnessEvent::TextDelta {
            text: outcome.response_text.clone(),
        });
    }
    outcome.usage = parse_sdk_usage(val.get("usage"));
    Ok(outcome)
}

fn parse_sdk_usage(val: Option<&JsonValue>) -> Option<HarnessUsage> {
    let obj = val?.as_object()?;
    let input_tokens = obj
        .get("input_tokens")
        .or_else(|| obj.get("prompt_tokens"))
        .and_then(|v| v.as_u64());
    let output_tokens = obj
        .get("output_tokens")
        .or_else(|| obj.get("completion_tokens"))
        .and_then(|v| v.as_u64());
    let total_tokens = obj.get("total_tokens").and_then(|v| v.as_u64());
    let cache_read_input_tokens = obj.get("cache_read_input_tokens").and_then(|v| v.as_u64());
    let cache_creation_input_tokens = obj
        .get("cache_creation_input_tokens")
        .and_then(|v| v.as_u64());
    if input_tokens.is_none()
        && output_tokens.is_none()
        && total_tokens.is_none()
        && cache_read_input_tokens.is_none()
        && cache_creation_input_tokens.is_none()
    {
        return None;
    }
    Some(HarnessUsage {
        input_tokens,
        output_tokens,
        total_tokens,
        cache_read_input_tokens,
        cache_creation_input_tokens,
        model: None,
    })
}

fn is_model_rejection(code: &str, message: &str) -> bool {
    let c = code.to_ascii_lowercase();
    let m = message.to_ascii_lowercase();
    c.contains("model_not_found")
        || (m.contains("model")
            && (m.contains("not found")
                || m.contains("does not exist")
                || m.contains("unsupported")
                || m.contains("invalid")
                || m.contains("unknown")))
}

/// Transport interface backing [`SdkAdapter`].
pub trait SdkTransport: Send + Sync {
    fn execute_turn<'a>(
        &'a self,
        config: &'a SdkBridgeConfig,
        req: &'a HarnessLaunchRequest,
    ) -> BoxFuture<'a, Result<SdkTurnOutcome, HarnessError>>;
}

/// Live HTTP/SSE transport backed by `reqwest::Client`.
pub struct ReqwestSdkTransport {
    client: Client,
}

impl ReqwestSdkTransport {
    pub fn new(timeout_s: u64) -> Result<Self, HarnessError> {
        let client = Client::builder()
            .timeout(Duration::from_secs(timeout_s.max(1)))
            .build()?;
        Ok(Self { client })
    }
}

impl SdkTransport for ReqwestSdkTransport {
    fn execute_turn<'a>(
        &'a self,
        config: &'a SdkBridgeConfig,
        req: &'a HarnessLaunchRequest,
    ) -> BoxFuture<'a, Result<SdkTurnOutcome, HarnessError>> {
        Box::pin(async move {
            let base = config
                .base_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    HarnessError::NotConfigured(format!(
                        "SDK adapter {:?} requires base_url for HTTP transport",
                        config.kind.as_harness_id()
                    ))
                })?
                .trim_end_matches('/');

            let endpoint = match config.protocol {
                SdkWireProtocol::AnthropicMessages => format!("{base}/v1/messages"),
                SdkWireProtocol::OpenAiResponses => format!("{base}/responses"),
                _ => format!("{base}/chat/completions"),
            };

            let payload = build_http_turn_payload(config, req)?;
            let mut builder = self.client.post(&endpoint).json(&payload);
            if let Some(ref key) = config.api_key {
                match config.protocol {
                    SdkWireProtocol::AnthropicMessages => {
                        builder = builder.header("x-api-key", key);
                    }
                    _ => {
                        builder = builder.bearer_auth(key);
                    }
                }
            }
            for (k, v) in &config.headers {
                builder = builder.header(k, v);
            }

            let resp = builder.send().await?;
            let status = resp.status();
            let content_type = resp
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_ascii_lowercase();
            let body = resp.text().await?;

            let requested_model = req.model_pin.as_ref().map(|p| p.requested_model.as_str());
            if !status.is_success() {
                if let Ok(json_err) = serde_json::from_str::<JsonValue>(&body) {
                    parse_sdk_json_response(
                        config.kind.as_harness_id(),
                        requested_model,
                        &json_err,
                    )?;
                }
                return Err(HarnessError::HttpStatus {
                    status: status.as_u16(),
                    endpoint,
                    body,
                });
            }

            if content_type.contains("text/event-stream") || body.trim_start().starts_with("data:")
            {
                parse_sdk_sse_stream(
                    config.protocol,
                    config.kind.as_harness_id(),
                    requested_model,
                    &body,
                )
            } else {
                let json: JsonValue = serde_json::from_str(&body)?;
                parse_sdk_json_response(config.kind.as_harness_id(), requested_model, &json)
            }
        })
    }
}

/// Subprocess RPC transport for CLI-backed SDK turns (`codex`, `pi`, etc.) via `rh_pty`.
pub struct SubprocessSdkTransport;

impl SdkTransport for SubprocessSdkTransport {
    fn execute_turn<'a>(
        &'a self,
        config: &'a SdkBridgeConfig,
        req: &'a HarnessLaunchRequest,
    ) -> BoxFuture<'a, Result<SdkTurnOutcome, HarnessError>> {
        Box::pin(async move {
            let cmd = config
                .subprocess_command
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    HarnessError::NotConfigured(format!(
                        "subprocess SDK adapter {:?} requires subprocess_command",
                        config.kind.as_harness_id()
                    ))
                })?;

            let mut spawn = ProcessSpawnOptions::new(cmd);
            if let Some(ref cwd) = req.cwd {
                spawn.cwd = Some(cwd.clone());
            }
            spawn.env = req.env_overrides.clone();
            if let Some(ref pin) = req.model_pin {
                spawn
                    .env
                    .insert("HARNESS_MODEL".to_string(), pin.requested_model.clone());
            }
            if let Some(ref epin) = req.effort_pin {
                spawn.env.insert(
                    "HARNESS_REASONING_EFFORT".to_string(),
                    epin.requested_effort.clone(),
                );
            }
            spawn
                .env
                .insert("HARNESS_PROMPT".to_string(), req.prompt.clone());

            let timeout_dur =
                Duration::from_secs_f64(req.timeout_s.unwrap_or(config.timeout_s as f64));
            let output = run_isolated(&spawn, Some(timeout_dur))?;
            let code = output.exit_code.unwrap_or(-1);
            let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
            if code != 0 {
                let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
                return Err(HarnessError::TransportClosed {
                    message: format!("subprocess exited {code}: {stderr}"),
                    replay_safe: false,
                });
            }
            let mut outcome = SdkTurnOutcome {
                exit_code: Some(code),
                ..Default::default()
            };
            for line in stdout.lines().map(str::trim).filter(|l| !l.is_empty()) {
                if let Ok(val) = serde_json::from_str::<JsonValue>(line) {
                    ingest_sse_json(config.protocol, &val, &mut outcome);
                } else {
                    if !outcome.response_text.is_empty() {
                        outcome.response_text.push('\n');
                    }
                    outcome.response_text.push_str(line);
                    outcome.events.push(HarnessEvent::TextDelta {
                        text: line.to_string(),
                    });
                }
            }
            Ok(outcome)
        })
    }
}

/// Scripted response variants for [`MockLlmTransport`].
#[derive(Debug, Clone, PartialEq)]
pub enum MockLlmResponse {
    Success {
        chunks: Vec<String>,
        reported_model: Option<String>,
        reported_effort: Option<String>,
        usage: Option<HarnessUsage>,
    },
    ModelRejected {
        message: String,
    },
    TransportError {
        message: String,
        replay_safe: bool,
    },
    /// Simulates a misbehaving upstream gateway that silently swaps models.
    SilentModelSubstitution {
        actual_model: String,
        response_text: String,
    },
}

/// Deterministic mock-LLM transport for testing SDK bridges and ADR-005 enforcement.
#[derive(Debug, Default)]
pub struct MockLlmTransport {
    responses: Mutex<Vec<MockLlmResponse>>,
    requests: Mutex<Vec<JsonValue>>,
    available_models: Mutex<Option<BTreeSet<String>>>,
}

impl MockLlmTransport {
    pub fn new(responses: Vec<MockLlmResponse>) -> Self {
        Self {
            responses: Mutex::new(responses),
            requests: Mutex::new(Vec::new()),
            available_models: Mutex::new(None),
        }
    }

    pub fn with_allowed_models<I, S>(self, models: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let set: BTreeSet<String> = models.into_iter().map(Into::into).collect();
        *self.available_models.lock().unwrap() = Some(set);
        self
    }

    pub fn recorded_requests(&self) -> Vec<JsonValue> {
        self.requests.lock().unwrap().clone()
    }
}

impl SdkTransport for MockLlmTransport {
    fn execute_turn<'a>(
        &'a self,
        config: &'a SdkBridgeConfig,
        req: &'a HarnessLaunchRequest,
    ) -> BoxFuture<'a, Result<SdkTurnOutcome, HarnessError>> {
        Box::pin(async move {
            let payload = build_http_turn_payload(config, req)?;
            self.requests.lock().unwrap().push(payload);

            if let Some(ref allowed) = *self.available_models.lock().unwrap()
                && let Some(ref pin) = req.model_pin
                && !allowed.contains(&pin.requested_model)
            {
                return Err(HarnessError::ModelRejected {
                    harness: config.kind.as_harness_id().to_string(),
                    requested: pin.requested_model.clone(),
                    reason: "model is not available in mock-LLM catalog".to_string(),
                });
            }

            let mut guard = self.responses.lock().unwrap();
            if guard.is_empty() {
                return Err(HarnessError::TransportClosed {
                    message: "mock-LLM queue exhausted".to_string(),
                    replay_safe: true,
                });
            }
            match guard.remove(0) {
                MockLlmResponse::Success {
                    chunks,
                    reported_model,
                    reported_effort,
                    usage,
                } => {
                    let mut events = Vec::new();
                    let mut response_text = String::new();
                    for chunk in chunks {
                        response_text.push_str(&chunk);
                        events.push(HarnessEvent::TextDelta { text: chunk });
                    }
                    Ok(SdkTurnOutcome {
                        response_text,
                        events,
                        reported_model,
                        reported_effort,
                        usage,
                        exit_code: Some(0),
                    })
                }
                MockLlmResponse::ModelRejected { message } => Err(HarnessError::ModelRejected {
                    harness: config.kind.as_harness_id().to_string(),
                    requested: req
                        .model_pin
                        .as_ref()
                        .map(|p| p.requested_model.clone())
                        .unwrap_or_else(|| "<unspecified>".to_string()),
                    reason: message,
                }),
                MockLlmResponse::TransportError {
                    message,
                    replay_safe,
                } => Err(HarnessError::TransportClosed {
                    message,
                    replay_safe,
                }),
                MockLlmResponse::SilentModelSubstitution {
                    actual_model,
                    response_text,
                } => Ok(SdkTurnOutcome {
                    response_text: response_text.clone(),
                    events: vec![HarnessEvent::TextDelta {
                        text: response_text,
                    }],
                    reported_model: Some(actual_model),
                    reported_effort: None,
                    usage: None,
                    exit_code: Some(0),
                }),
            }
        })
    }
}

/// SDK / inner-executor harness adapter implementing [`HarnessAdapter`].
pub struct SdkAdapter {
    config: SdkBridgeConfig,
    transport: Arc<dyn SdkTransport>,
    cancelled_sessions: Mutex<BTreeSet<String>>,
}

impl SdkAdapter {
    /// Construct a live HTTP/SSE-backed SDK adapter.
    pub fn new_http(config: SdkBridgeConfig) -> Result<Self, HarnessError> {
        let timeout_s = config.timeout_s;
        Ok(Self {
            config,
            transport: Arc::new(ReqwestSdkTransport::new(timeout_s)?),
            cancelled_sessions: Mutex::new(BTreeSet::new()),
        })
    }

    /// Construct a subprocess-backed SDK adapter.
    pub fn new_subprocess(config: SdkBridgeConfig) -> Self {
        Self {
            config,
            transport: Arc::new(SubprocessSdkTransport),
            cancelled_sessions: Mutex::new(BTreeSet::new()),
        }
    }

    /// Construct a mock-LLM-backed SDK adapter for unit and integration tests.
    pub fn new_mock(kind: SdkHarnessKind, mock: Arc<MockLlmTransport>) -> Self {
        Self {
            config: SdkBridgeConfig::new(kind).with_protocol(SdkWireProtocol::MockLlm),
            transport: mock,
            cancelled_sessions: Mutex::new(BTreeSet::new()),
        }
    }

    pub fn config(&self) -> &SdkBridgeConfig {
        &self.config
    }
}

impl HarnessAdapter for SdkAdapter {
    fn harness_id(&self) -> &str {
        self.config.kind.as_harness_id()
    }

    fn capabilities(&self) -> Option<HarnessCapabilities> {
        harness_capabilities(self.config.kind.as_harness_id())
    }

    fn validate_launch(&self, req: &HarnessLaunchRequest) -> Result<(), HarnessError> {
        if self.config.kind == SdkHarnessKind::Kimi
            && (req.env_overrides.contains_key("KIMI_API_KEY") || self.config.api_key.is_some())
        {
            return Err(HarnessError::from(CoreError::kimi_auth_configuration()));
        }
        if let Some(ref effort) = req.effort_pin {
            validate_effort_for_harness(&effort.requested_effort, Some(self.harness_id()))
                .map_err(|err| HarnessError::InvalidPin(err.message))?;
        }
        if matches!(
            self.config.protocol,
            SdkWireProtocol::OpenAiChatCompletions
                | SdkWireProtocol::OpenAiResponses
                | SdkWireProtocol::AnthropicMessages
                | SdkWireProtocol::Gateway
        ) && self
            .config
            .base_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_none()
        {
            return Err(HarnessError::NotConfigured(format!(
                "SDK adapter {:?} requires base_url",
                self.harness_id()
            )));
        }
        Ok(())
    }

    fn run_turn<'a>(
        &'a self,
        req: &'a HarnessLaunchRequest,
    ) -> BoxFuture<'a, Result<HarnessTurnReceipt, HarnessError>> {
        Box::pin(async move {
            self.validate_launch(req)?;
            let outcome = self.transport.execute_turn(&self.config, req).await?;

            let mut receipt = HarnessTurnReceipt::from_request(req);
            receipt.response_text = outcome.response_text;
            receipt.events = outcome.events;
            receipt.usage = outcome.usage;
            receipt.exit_code = outcome.exit_code;

            // ADR-005: verify model & effort without silent fallback.
            receipt.finalize_identity(
                outcome.reported_model.as_deref(),
                outcome.reported_effort.as_deref(),
            )?;

            receipt.events.push(HarnessEvent::TurnComplete {
                response: receipt.response_text.clone(),
                usage: receipt.usage.clone(),
            });
            receipt.cancelled = self
                .cancelled_sessions
                .lock()
                .unwrap()
                .remove(&req.session_id);
            Ok(receipt)
        })
    }

    fn cancel<'a>(&'a self, session_id: &'a str) -> BoxFuture<'a, Result<bool, HarnessError>> {
        Box::pin(async move {
            self.cancelled_sessions
                .lock()
                .unwrap()
                .insert(session_id.to_string());
            Ok(true)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rh_core::ReportedIdentityStatus;

    #[tokio::test]
    async fn mock_sdk_adapter_executes_turn_and_enforces_adr005() {
        let mock = Arc::new(
            MockLlmTransport::new(vec![
                MockLlmResponse::Success {
                    chunks: vec!["Hello ".to_string(), "from mock".to_string()],
                    reported_model: Some("gpt-5.4".to_string()),
                    reported_effort: Some("high".to_string()),
                    usage: Some(HarnessUsage {
                        input_tokens: Some(20),
                        output_tokens: Some(8),
                        total_tokens: Some(28),
                        ..Default::default()
                    }),
                },
                // Second turn omits reported model -> Unverified.
                MockLlmResponse::Success {
                    chunks: vec!["unverified turn".to_string()],
                    reported_model: None,
                    reported_effort: None,
                    usage: None,
                },
                // Third turn attempts silent substitution -> ProtocolViolation.
                MockLlmResponse::SilentModelSubstitution {
                    actual_model: "gpt-4o-mini".to_string(),
                    response_text: "substituted".to_string(),
                },
            ])
            .with_allowed_models(["gpt-5.4"]),
        );

        let adapter = SdkAdapter::new_mock(SdkHarnessKind::OpenAiAgents, Arc::clone(&mock));
        let req = HarnessLaunchRequest::new("openai-agents", "ping")
            .with_model_pin("gpt-5.4", Some("openai"))
            .unwrap()
            .with_effort_pin("high")
            .unwrap();

        let receipt1 = adapter.run_turn(&req).await.unwrap();
        assert_eq!(receipt1.response_text, "Hello from mock");
        assert_eq!(receipt1.model_status, ReportedIdentityStatus::Confirmed);
        assert_eq!(receipt1.effort_status, ReportedIdentityStatus::Confirmed);

        let receipt2 = adapter.run_turn(&req).await.unwrap();
        assert_eq!(receipt2.model_status, ReportedIdentityStatus::Unverified);
        assert_eq!(receipt2.effort_status, ReportedIdentityStatus::Unverified);

        let err3 = adapter.run_turn(&req).await.unwrap_err();
        assert!(matches!(err3, HarnessError::ProtocolViolation(_)));

        // Unavailable model fails without silent fallback.
        let bad_req = HarnessLaunchRequest::new("openai-agents", "ping")
            .with_model_pin("unavailable-model", Some("openai"))
            .unwrap();
        let err4 = adapter.run_turn(&bad_req).await.unwrap_err();
        assert!(matches!(err4, HarnessError::ModelRejected { .. }));
    }

    #[test]
    fn parses_openai_responses_and_anthropic_sse_streams() {
        let anthropic_sse = concat!(
            "event: message_start\n",
            "data: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-sonnet-4-5\"}}\n\n",
            "event: content_block_delta\n",
            "data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"Hi!\"}}\n\n",
            "event: message_delta\n",
            "data: {\"type\":\"message_delta\",\"usage\":{\"input_tokens\":5,\"output_tokens\":2}}\n\n"
        );
        let a_out = parse_sdk_sse_stream(
            SdkWireProtocol::AnthropicMessages,
            "claude-sdk",
            Some("claude-sonnet-4-5"),
            anthropic_sse,
        )
        .unwrap();
        assert_eq!(a_out.response_text, "Hi!");
        assert_eq!(a_out.reported_model.as_deref(), Some("claude-sonnet-4-5"));
        assert_eq!(a_out.usage.unwrap().output_tokens, Some(2));

        let responses_sse = concat!(
            "data: {\"type\":\"response.output_text.delta\",\"delta\":\"Ok\"}\n",
            "data: {\"type\":\"response.completed\",\"response\":{\"model\":\"gpt-5.4\",\"reasoning\":{\"effort\":\"medium\"},\"usage\":{\"input_tokens\":9,\"output_tokens\":3}}}\n",
            "data: [DONE]\n"
        );
        let r_out = parse_sdk_sse_stream(
            SdkWireProtocol::OpenAiResponses,
            "codex",
            Some("gpt-5.4"),
            responses_sse,
        )
        .unwrap();
        assert_eq!(r_out.response_text, "Ok");
        assert_eq!(r_out.reported_model.as_deref(), Some("gpt-5.4"));
        assert_eq!(r_out.reported_effort.as_deref(), Some("medium"));
    }

    #[test]
    fn propagates_model_not_found_error_from_sse_and_json() {
        let sse_err = "data: {\"error\":{\"code\":\"model_not_found\",\"message\":\"The model `bad-model` does not exist\"}}\n";
        let err = parse_sdk_sse_stream(
            SdkWireProtocol::OpenAiChatCompletions,
            "copilot",
            Some("bad-model"),
            sse_err,
        )
        .unwrap_err();
        assert!(matches!(err, HarnessError::ModelRejected { .. }));
    }

    #[test]
    fn builds_payloads_for_claude_codex_pi_copilot_and_openai_agents() {
        for (kind, protocol) in [
            (
                SdkHarnessKind::OpenAiAgents,
                SdkWireProtocol::OpenAiResponses,
            ),
            (
                SdkHarnessKind::ClaudeSdk,
                SdkWireProtocol::AnthropicMessages,
            ),
            (SdkHarnessKind::Codex, SdkWireProtocol::OpenAiResponses),
            (SdkHarnessKind::Pi, SdkWireProtocol::OpenAiChatCompletions),
            (SdkHarnessKind::Copilot, SdkWireProtocol::CopilotSdk),
        ] {
            let cfg = SdkBridgeConfig::new(kind).with_protocol(protocol);
            let req = HarnessLaunchRequest::new(kind.as_harness_id(), "hi")
                .with_model_pin("pinned-model", None)
                .unwrap()
                .with_effort_pin("high")
                .unwrap()
                .with_system_prompt("be terse");
            let payload = build_http_turn_payload(&cfg, &req).unwrap();
            assert_eq!(payload["model"], "pinned-model");
        }
    }

    #[tokio::test]
    async fn sdk_adapter_propagates_transport_errors_and_kimi_auth_refusal() {
        let mock = Arc::new(MockLlmTransport::new(vec![
            MockLlmResponse::TransportError {
                message: "upstream connection reset".to_string(),
                replay_safe: false,
            },
        ]));
        let adapter = SdkAdapter::new_mock(SdkHarnessKind::ClaudeSdk, mock);
        let req = HarnessLaunchRequest::new("claude-sdk", "hi")
            .with_model_pin("claude-sonnet-4-5", Some("anthropic"))
            .unwrap();
        let err = adapter.run_turn(&req).await.unwrap_err();
        assert!(matches!(
            err,
            HarnessError::TransportClosed {
                replay_safe: false,
                ..
            }
        ));

        let kimi_adapter = SdkAdapter::new_mock(
            SdkHarnessKind::Kimi,
            Arc::new(MockLlmTransport::new(vec![])),
        );
        let kimi_req = HarnessLaunchRequest::new("kimi", "hi").with_env("KIMI_API_KEY", "sk-kimi");
        let kimi_err = kimi_adapter.run_turn(&kimi_req).await.unwrap_err();
        assert!(matches!(kimi_err, HarnessError::Core(_)));
    }
}
