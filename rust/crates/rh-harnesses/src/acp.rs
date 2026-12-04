//! Generic Agent Client Protocol (ACP) JSON-RPC 2.0 stdio transport and adapter.
//!
//! Mirrors `omnigent/inner/acp_harness.py` and `omnigent/inner/acp_executor.py`,
//! supporting `acp`, `acp:<slug>`, `acp:github-copilot-cli`, and built-in ACP CLIs.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use rh_core::{HarnessCapabilities, acp_slug, canonicalize_harness, harness_capabilities};
use rh_policy::{PolicyDecision, PolicyEngine};
use serde::{Deserialize, Serialize};
use serde_json::{Map as JsonMap, Value as JsonValue, json};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::Mutex;
use tokio::time::timeout;

use crate::registry::{HarnessDiagnostics, HarnessRegistry};
use crate::{
    BoxFuture, HarnessAdapter, HarnessError, HarnessEvent, HarnessLaunchRequest,
    HarnessTurnReceipt, HarnessUsage,
};

pub const ACP_PROTOCOL_VERSION: u32 = 1;
pub const ACP_AUTH_REQUIRED_CODE: i64 = -32000;
pub const ACP_RESOURCE_NOT_FOUND_CODE: i64 = -32002;
pub const ACP_METHOD_NOT_FOUND_CODE: i64 = -32601;
pub const ACP_INVALID_PARAMS_CODE: i64 = -32602;
pub const ACP_INTERNAL_ERROR_CODE: i64 = -32603;

const DEFAULT_PROMPT_TIMEOUT_S: f64 = 300.0;
const INIT_TIMEOUT_S: f64 = 30.0;

/// Session id allocation mode for ACP `session/new`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcpSessionIdMode {
    #[default]
    Server,
    Client,
}

/// Configuration for driving an ACP-compliant agent subprocess.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AcpAgentConfig {
    pub slug: Option<String>,
    pub command: String,
    pub name: String,
    pub model: Option<String>,
    pub default_model: Option<String>,
    pub session_id_mode: AcpSessionIdMode,
    pub send_model_in_session_new: bool,
    pub omnigent_mcp: bool,
    pub env_passthrough: Vec<String>,
    pub env_unset: Vec<String>,
    pub available_models: Vec<String>,
    pub permission_mode: String,
    pub inject_system_prompt: bool,
    pub prompt_timeout_s: f64,
}

impl Default for AcpAgentConfig {
    fn default() -> Self {
        Self {
            slug: None,
            command: String::new(),
            name: "ACP agent".to_string(),
            model: None,
            default_model: None,
            session_id_mode: AcpSessionIdMode::Server,
            send_model_in_session_new: false,
            omnigent_mcp: true,
            env_passthrough: Vec::new(),
            env_unset: Vec::new(),
            available_models: Vec::new(),
            permission_mode: "auto".to_string(),
            inject_system_prompt: true,
            prompt_timeout_s: DEFAULT_PROMPT_TIMEOUT_S,
        }
    }
}

impl AcpAgentConfig {
    /// Resolve preset configuration for `acp`, `acp:<slug>`, `acp:github-copilot-cli`, etc.
    pub fn from_harness(harness: &str, command_override: Option<&str>) -> Self {
        let reg = HarnessRegistry::new();
        let entry = reg.resolve(harness);
        let preset = entry.as_ref().and_then(|e| e.acp_preset.as_ref());

        let slug = acp_slug(harness)
            .map(str::to_string)
            .or_else(|| preset.map(|p| p.slug.clone()));
        let command = command_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| preset.map(|p| p.command.clone()))
            .unwrap_or_default();
        let name = preset
            .map(|p| p.display_name.clone())
            .or_else(|| entry.as_ref().map(|e| e.display_name.clone()))
            .unwrap_or_else(|| "ACP agent".to_string());
        let env_passthrough = preset
            .map(|p| p.env_passthrough.clone())
            .unwrap_or_default();
        let omnigent_mcp = preset.map(|p| p.omnigent_mcp).unwrap_or(true);
        let send_model_in_session_new =
            matches!(canonicalize_harness(Some(harness)).as_deref(), Some("qwen"));
        let session_id_mode = if send_model_in_session_new {
            AcpSessionIdMode::Client
        } else {
            AcpSessionIdMode::Server
        };

        Self {
            slug,
            command,
            name,
            env_passthrough,
            omnigent_mcp,
            send_model_in_session_new,
            session_id_mode,
            ..Self::default()
        }
    }

    /// Tokenize `command` into `(program, args)` without invoking a shell.
    pub fn split_command_argv(&self) -> Result<Vec<String>, HarnessError> {
        split_command_tokens(&self.command)
    }
}

/// Split a shell-quoted command string into argv tokens without invoking a shell.
pub fn split_command_tokens(command: &str) -> Result<Vec<String>, HarnessError> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escape = false;
    let mut started = false;

    for ch in command.chars() {
        if escape {
            current.push(ch);
            escape = false;
            started = true;
            continue;
        }
        if ch == '\\' && !in_single {
            escape = true;
            started = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            started = true;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            started = true;
            continue;
        }
        if ch.is_whitespace() && !in_single && !in_double {
            if started {
                tokens.push(std::mem::take(&mut current));
                started = false;
            }
            continue;
        }
        current.push(ch);
        started = true;
    }

    if escape || in_single || in_double {
        return Err(HarnessError::NotConfigured(format!(
            "unterminated quote or escape in ACP command: {command:?}"
        )));
    }
    if started {
        tokens.push(current);
    }
    if tokens.is_empty() {
        return Err(HarnessError::NotConfigured(
            "ACP agent command is empty".to_string(),
        ));
    }
    Ok(tokens)
}

/// Parsed ACP model entry from `session/new.models.availableModels`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcpModelDescriptor {
    pub model_id: String,
    pub name: Option<String>,
}

/// Model catalog & config option metadata discovered during `session/new`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcpSessionModelState {
    pub available_models: Vec<AcpModelDescriptor>,
    pub current_model_id: Option<String>,
    pub model_config_option_id: Option<String>,
    pub config_option_ids: BTreeSet<String>,
}

impl AcpSessionModelState {
    /// Parse `result.models` (`{ availableModels, currentModelId }`).
    pub fn ingest_models(&mut self, models: &JsonValue) {
        let Some(obj) = models.as_object() else {
            return;
        };
        if let Some(arr) = obj.get("availableModels").and_then(|v| v.as_array()) {
            for item in arr {
                let Some(entry) = item.as_object() else {
                    continue;
                };
                if let Some(id) = entry
                    .get("modelId")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    && !self.available_models.iter().any(|m| m.model_id == id)
                {
                    self.available_models.push(AcpModelDescriptor {
                        model_id: id.to_string(),
                        name: entry
                            .get("name")
                            .and_then(|v| v.as_str())
                            .map(str::to_string),
                    });
                }
            }
        }
        if let Some(current) = obj
            .get("currentModelId")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            self.current_model_id = Some(current.to_string());
        }
    }

    /// Parse `configOptions` array and return echoed model value if present.
    pub fn ingest_config_options(&mut self, options: &JsonValue) -> Option<String> {
        let arr = options.as_array()?;
        let mut model_opt: Option<&JsonMap<String, JsonValue>> = None;
        for opt in arr {
            let Some(obj) = opt.as_object() else {
                continue;
            };
            let Some(opt_id) = obj.get("id").and_then(|v| v.as_str()) else {
                continue;
            };
            self.config_option_ids.insert(opt_id.to_string());
            if opt_id == "model"
                || (model_opt.is_none()
                    && obj.get("category").and_then(|v| v.as_str()) == Some("model"))
            {
                model_opt = Some(obj);
            }
        }
        let model_opt = model_opt?;
        if let Some(id) = model_opt.get("id").and_then(|v| v.as_str()) {
            self.model_config_option_id = Some(id.to_string());
        }
        let current = model_opt
            .get("currentValue")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())?;
        self.current_model_id = Some(current.to_string());
        Some(current.to_string())
    }

    /// Return `true` when `availableModels` was advertised by `session/new`.
    pub fn has_model_catalog(&self) -> bool {
        !self.available_models.is_empty()
    }
}

/// Human-consent callback invoked when ACP sends `session/request_permission`.
pub trait AcpElicitationHandler: Send + Sync {
    fn decide(
        &self,
        tool_name: &str,
        tool_input: &JsonValue,
        options: &[PermissionOption],
    ) -> BoxFuture<'_, Result<(bool, Option<String>), HarnessError>>;
}

/// One offered option in `session/request_permission.params.options`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionOption {
    #[serde(rename = "optionId")]
    pub option_id: String,
    pub name: String,
    pub kind: String,
}

/// Static elicitation handler useful for tests and headless policies.
pub struct FixedPermissionHandler {
    pub allow: bool,
    pub option_id: Option<String>,
}

impl AcpElicitationHandler for FixedPermissionHandler {
    fn decide(
        &self,
        _tool_name: &str,
        _tool_input: &JsonValue,
        _options: &[PermissionOption],
    ) -> BoxFuture<'_, Result<(bool, Option<String>), HarnessError>> {
        let allow = self.allow;
        let option_id = self.option_id.clone();
        Box::pin(async move { Ok((allow, option_id)) })
    }
}

/// Select the ACP `session/request_permission` response `outcome` matching upstream rules.
pub fn build_permission_outcome(
    options: &[PermissionOption],
    allow: bool,
    chosen_option_id: Option<&str>,
) -> JsonValue {
    if let Some(opt_id) = chosen_option_id
        && options.iter().any(|o| o.option_id == opt_id)
    {
        return json!({
            "outcome": {
                "outcome": "selected",
                "optionId": opt_id,
            }
        });
    }

    let picked = if allow {
        options
            .iter()
            .find(|o| o.kind == "allow_once")
            .or_else(|| options.iter().find(|o| o.kind == "allow_always"))
            .or_else(|| options.iter().find(|o| o.kind.contains("allow")))
    } else {
        options
            .iter()
            .find(|o| o.kind == "reject_once")
            .or_else(|| options.iter().find(|o| o.kind == "reject_always"))
            .or_else(|| options.iter().find(|o| o.kind.contains("reject")))
    };

    match picked {
        Some(opt) => json!({
            "outcome": {
                "outcome": "selected",
                "optionId": opt.option_id,
            }
        }),
        None => json!({
            "outcome": {
                "outcome": "cancelled",
            }
        }),
    }
}

/// Async line-oriented JSON-RPC 2.0 stdio transport abstraction.
pub trait AcpJsonRpcTransport: Send + Sync {
    fn write_line<'a>(&'a mut self, line: &'a str) -> BoxFuture<'a, Result<(), HarnessError>>;
    fn read_line<'a>(&'a mut self) -> BoxFuture<'a, Result<Option<String>, HarnessError>>;
    fn stderr_tail(&self) -> Option<String> {
        None
    }
    fn close<'a>(&'a mut self) -> BoxFuture<'a, Result<(), HarnessError>>;
}

/// Generic `tokio::io` reader/writer transport (works over `DuplexStream` or pipes).
pub struct AsyncStreamTransport<R, W> {
    reader: BufReader<R>,
    writer: W,
}

impl<R, W> AsyncStreamTransport<R, W>
where
    R: AsyncRead + Unpin + Send + Sync,
    W: AsyncWrite + Unpin + Send + Sync,
{
    pub fn new(reader: R, writer: W) -> Self {
        Self {
            reader: BufReader::new(reader),
            writer,
        }
    }
}

impl<R, W> AcpJsonRpcTransport for AsyncStreamTransport<R, W>
where
    R: AsyncRead + Unpin + Send + Sync,
    W: AsyncWrite + Unpin + Send + Sync,
{
    fn write_line<'a>(&'a mut self, line: &'a str) -> BoxFuture<'a, Result<(), HarnessError>> {
        Box::pin(async move {
            self.writer.write_all(line.as_bytes()).await?;
            if !line.ends_with('\n') {
                self.writer.write_all(b"\n").await?;
            }
            self.writer.flush().await?;
            Ok(())
        })
    }

    fn read_line<'a>(&'a mut self) -> BoxFuture<'a, Result<Option<String>, HarnessError>> {
        Box::pin(async move {
            let mut buf = String::new();
            let n = self.reader.read_line(&mut buf).await?;
            if n == 0 {
                return Ok(None);
            }
            Ok(Some(buf))
        })
    }

    fn close<'a>(&'a mut self) -> BoxFuture<'a, Result<(), HarnessError>> {
        Box::pin(async move {
            let _ = self.writer.shutdown().await;
            Ok(())
        })
    }
}

/// Child-process stdio transport spawning the configured ACP CLI directly.
pub struct StdioProcessTransport {
    child: Child,
    inner: AsyncStreamTransport<tokio::process::ChildStdout, tokio::process::ChildStdin>,
    stderr_lines: Arc<StdMutex<Vec<String>>>,
}

impl StdioProcessTransport {
    pub fn spawn(config: &AcpAgentConfig, cwd: Option<&PathBuf>) -> Result<Self, HarnessError> {
        let argv = config.split_command_argv()?;
        let program = &argv[0];
        let mut cmd = Command::new(program);
        cmd.args(&argv[1..])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(dir) = cwd {
            cmd.current_dir(dir);
        }
        for key in &config.env_unset {
            cmd.env_remove(key);
        }
        let mut child = cmd.spawn().map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                HarnessError::MissingBinary {
                    harness: config
                        .slug
                        .as_deref()
                        .map(|s| format!("acp:{s}"))
                        .unwrap_or_else(|| "acp".to_string()),
                    binary: program.clone(),
                }
            } else {
                HarnessError::Io(err)
            }
        })?;

        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| HarnessError::TransportClosed {
                message: "ACP child stdin unavailable".to_string(),
                replay_safe: true,
            })?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| HarnessError::TransportClosed {
                message: "ACP child stdout unavailable".to_string(),
                replay_safe: true,
            })?;
        let stderr_lines = Arc::new(StdMutex::new(Vec::new()));
        if let Some(stderr) = child.stderr.take() {
            let sink = Arc::clone(&stderr_lines);
            tokio::spawn(async move {
                let mut reader = BufReader::new(stderr);
                let mut line = String::new();
                while let Ok(n) = reader.read_line(&mut line).await {
                    if n == 0 {
                        break;
                    }
                    let trimmed = line.trim_end().to_string();
                    if !trimmed.is_empty() {
                        let mut guard = sink.lock().unwrap();
                        if guard.len() >= 64 {
                            guard.remove(0);
                        }
                        guard.push(trimmed);
                    }
                    line.clear();
                }
            });
        }

        Ok(Self {
            child,
            inner: AsyncStreamTransport::new(stdout, stdin),
            stderr_lines,
        })
    }
}

impl AcpJsonRpcTransport for StdioProcessTransport {
    fn write_line<'a>(&'a mut self, line: &'a str) -> BoxFuture<'a, Result<(), HarnessError>> {
        self.inner.write_line(line)
    }

    fn read_line<'a>(&'a mut self) -> BoxFuture<'a, Result<Option<String>, HarnessError>> {
        self.inner.read_line()
    }

    fn stderr_tail(&self) -> Option<String> {
        let lines = self.stderr_lines.lock().unwrap().clone();
        if lines.is_empty() {
            None
        } else {
            Some(HarnessDiagnostics::bounded_diagnostic_tail(&lines).tail)
        }
    }

    fn close<'a>(&'a mut self) -> BoxFuture<'a, Result<(), HarnessError>> {
        Box::pin(async move {
            let _ = self.inner.close().await;
            let _ = self.child.kill().await;
            let _ = self.child.wait().await;
            Ok(())
        })
    }
}

/// Stateful JSON-RPC 2.0 ACP client driving a single session over stdio.
pub struct AcpClient {
    config: AcpAgentConfig,
    transport: Box<dyn AcpJsonRpcTransport>,
    next_id: AtomicU64,
    pub initialized: bool,
    pub authenticated: bool,
    pub image_supported: bool,
    pub session_id: Option<String>,
    pub model_state: AcpSessionModelState,
    pub context_window: Option<u64>,
    auth_advertisement: JsonValue,
    tool_names: HashMap<String, String>,
    tool_inputs: HashMap<String, JsonValue>,
    policy_engine: Option<Arc<StdMutex<PolicyEngine>>>,
    elicitation_handler: Option<Arc<dyn AcpElicitationHandler>>,
}

impl AcpClient {
    pub fn new(config: AcpAgentConfig, transport: Box<dyn AcpJsonRpcTransport>) -> Self {
        Self {
            config,
            transport,
            next_id: AtomicU64::new(1),
            initialized: false,
            authenticated: false,
            image_supported: false,
            session_id: None,
            model_state: AcpSessionModelState::default(),
            context_window: None,
            auth_advertisement: JsonValue::Null,
            tool_names: HashMap::new(),
            tool_inputs: HashMap::new(),
            policy_engine: None,
            elicitation_handler: None,
        }
    }

    pub fn with_policy_engine(mut self, engine: Arc<StdMutex<PolicyEngine>>) -> Self {
        self.policy_engine = Some(engine);
        self
    }

    pub fn with_elicitation_handler(mut self, handler: Arc<dyn AcpElicitationHandler>) -> Self {
        self.elicitation_handler = Some(handler);
        self
    }

    fn alloc_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    async fn send_json(&mut self, value: &JsonValue) -> Result<(), HarnessError> {
        let encoded = serde_json::to_string(value)?;
        self.transport.write_line(&encoded).await
    }

    async fn read_next_json(&mut self, timeout_s: f64) -> Result<JsonValue, HarnessError> {
        let dur = Duration::from_secs_f64(timeout_s.max(0.1));
        loop {
            let line_opt = timeout(dur, self.transport.read_line())
                .await
                .map_err(|_| HarnessError::Timeout {
                    timeout_s,
                    context: format!("ACP agent {:?} did not respond", self.config.name),
                })??;
            let Some(raw) = line_opt else {
                return Err(HarnessError::TransportClosed {
                    message: format!(
                        "ACP subprocess closed stdout{}",
                        self.transport
                            .stderr_tail()
                            .map(|t| format!("; stderr: {t}"))
                            .unwrap_or_default()
                    ),
                    replay_safe: false,
                });
            };
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(val) = serde_json::from_str::<JsonValue>(trimmed) {
                return Ok(val);
            }
        }
    }

    async fn rpc_call(
        &mut self,
        method: &str,
        params: JsonValue,
        timeout_s: f64,
        queued_notifications: &mut Vec<JsonValue>,
    ) -> Result<JsonValue, HarnessError> {
        let req_id = self.alloc_id();
        let req = json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
            "params": params,
        });
        self.send_json(&req).await?;

        loop {
            let msg = self.read_next_json(timeout_s).await?;
            let msg_id = msg.get("id").and_then(|v| v.as_u64());
            let has_method = msg.get("method").is_some();

            if msg_id == Some(req_id) && !has_method {
                return Ok(msg);
            }
            if msg_id.is_some() && has_method {
                self.handle_agent_request(&msg).await?;
            } else {
                queued_notifications.push(msg);
            }
        }
    }

    /// Perform the ACP `initialize` handshake.
    pub async fn initialize(&mut self) -> Result<(), HarnessError> {
        if self.initialized {
            return Ok(());
        }
        let mut queued = Vec::new();
        let resp = self
            .rpc_call(
                "initialize",
                json!({
                    "protocolVersion": ACP_PROTOCOL_VERSION,
                    "clientInfo": { "name": "rust-harness", "version": env!("CARGO_PKG_VERSION") },
                    "clientCapabilities": {
                        "fs": { "readTextFile": false, "writeTextFile": false },
                        "terminal": false,
                    }
                }),
                INIT_TIMEOUT_S,
                &mut queued,
            )
            .await?;

        if let Some(err) = resp.get("error") {
            let msg = err
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("initialize failed");
            return Err(HarnessError::ProtocolViolation(format!(
                "ACP initialize failed: {msg}"
            )));
        }

        let result = resp.get("result").cloned().unwrap_or(JsonValue::Null);
        self.image_supported = result
            .get("agentCapabilities")
            .and_then(|c| c.get("promptCapabilities"))
            .and_then(|p| p.get("image"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        self.auth_advertisement = result;
        self.initialized = true;
        Ok(())
    }

    /// Perform `session/new`, automatically attempting headless `authenticate` on `-32000`.
    pub async fn session_new(&mut self, cwd: &str) -> Result<String, HarnessError> {
        if let Some(ref existing) = self.session_id {
            return Ok(existing.clone());
        }
        let mut params = json!({
            "cwd": cwd,
            "mcpServers": [],
        });
        let client_id = if self.config.session_id_mode == AcpSessionIdMode::Client {
            let id = format!("acp_{}", uuid::Uuid::new_v4().simple());
            params
                .as_object_mut()
                .unwrap()
                .insert("sessionId".to_string(), JsonValue::String(id.clone()));
            Some(id)
        } else {
            None
        };
        if self.config.send_model_in_session_new
            && let Some(ref m) = self.config.model
        {
            params
                .as_object_mut()
                .unwrap()
                .insert("model".to_string(), JsonValue::String(m.clone()));
        }

        let mut queued = Vec::new();
        let mut resp = self
            .rpc_call("session/new", params.clone(), INIT_TIMEOUT_S, &mut queued)
            .await?;

        if let Some(err) = resp.get("error") {
            let is_auth_err = err.get("code").and_then(|v| v.as_i64())
                == Some(ACP_AUTH_REQUIRED_CODE)
                || err
                    .get("message")
                    .and_then(|v| v.as_str())
                    .map(|m| m.to_ascii_lowercase().contains("authentication required"))
                    .unwrap_or(false);
            if is_auth_err
                && !self.authenticated
                && let Some(method_id) = pick_unattended_auth_method(&self.auth_advertisement)
            {
                let auth_resp = self
                    .rpc_call(
                        "authenticate",
                        json!({ "methodId": method_id }),
                        INIT_TIMEOUT_S,
                        &mut queued,
                    )
                    .await?;
                if let Some(auth_err) = auth_resp.get("error") {
                    return Err(HarnessError::AuthRequired {
                        harness: self.config.name.clone(),
                        reason: auth_err.to_string(),
                    });
                }
                self.authenticated = true;
                resp = self
                    .rpc_call("session/new", params, INIT_TIMEOUT_S, &mut queued)
                    .await?;
            }
        }

        if let Some(err) = resp.get("error") {
            let msg = err
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("session/new failed");
            return Err(HarnessError::ProtocolViolation(format!(
                "ACP session/new failed: {msg}"
            )));
        }

        let result = resp.get("result").cloned().unwrap_or(JsonValue::Null);
        let session_id = result
            .get("sessionId")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .or(client_id)
            .ok_or_else(|| {
                HarnessError::ProtocolViolation(
                    "ACP session/new response missing sessionId".to_string(),
                )
            })?;

        if let Some(opts) = result.get("configOptions") {
            self.model_state.ingest_config_options(opts);
        }
        if let Some(models) = result.get("models") {
            self.model_state.ingest_models(models);
        }
        self.session_id = Some(session_id.clone());

        for note in queued {
            self.ingest_notification(&note);
        }
        Ok(session_id)
    }

    /// Enforce strict ADR-005 model pinning via `session/set_model` or `session/set_config_option`.
    pub async fn apply_model_pin(
        &mut self,
        session_id: &str,
        requested_model: &str,
    ) -> Result<(), HarnessError> {
        if !self.config.available_models.is_empty()
            && !self
                .config
                .available_models
                .iter()
                .any(|m| m == requested_model)
        {
            return Err(HarnessError::ModelRejected {
                harness: self.config.name.clone(),
                requested: requested_model.to_string(),
                reason: "model is not in configured HARNESS_ACP_MODEL_LIST".to_string(),
            });
        }

        if self.model_state.current_model_id.as_deref() == Some(requested_model) {
            return Ok(());
        }

        let mut queued = Vec::new();
        if self.model_state.has_model_catalog() {
            // Check catalog membership if catalog was provided without external pass list.
            if !self
                .model_state
                .available_models
                .iter()
                .any(|m| m.model_id == requested_model)
            {
                return Err(HarnessError::ModelRejected {
                    harness: self.config.name.clone(),
                    requested: requested_model.to_string(),
                    reason: format!(
                        "model not in agent availableModels ({})",
                        self.model_state
                            .available_models
                            .iter()
                            .map(|m| m.model_id.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                });
            }
            let resp = self
                .rpc_call(
                    "session/set_model",
                    json!({ "sessionId": session_id, "modelId": requested_model }),
                    INIT_TIMEOUT_S,
                    &mut queued,
                )
                .await?;
            if let Some(err) = resp.get("error") {
                let msg = err
                    .get("message")
                    .and_then(|v| v.as_str())
                    .unwrap_or("session/set_model rejected");
                return Err(HarnessError::ModelRejected {
                    harness: self.config.name.clone(),
                    requested: requested_model.to_string(),
                    reason: msg.to_string(),
                });
            }
            self.model_state.current_model_id = Some(requested_model.to_string());
        } else {
            let config_id = self
                .model_state
                .model_config_option_id
                .clone()
                .unwrap_or_else(|| "model".to_string());
            let resp = self
                .rpc_call(
                    "session/set_config_option",
                    json!({
                        "sessionId": session_id,
                        "configId": config_id,
                        "value": requested_model,
                    }),
                    INIT_TIMEOUT_S,
                    &mut queued,
                )
                .await?;
            if let Some(err) = resp.get("error") {
                let msg = err
                    .get("message")
                    .and_then(|v| v.as_str())
                    .unwrap_or("session/set_config_option rejected");
                return Err(HarnessError::ModelRejected {
                    harness: self.config.name.clone(),
                    requested: requested_model.to_string(),
                    reason: msg.to_string(),
                });
            }
            if let Some(opts) = resp.get("result").and_then(|r| r.get("configOptions"))
                && let Some(echoed) = self.model_state.ingest_config_options(opts)
                && echoed != requested_model
            {
                return Err(HarnessError::ProtocolViolation(format!(
                    "ACP agent selected {echoed:?} instead of requested model {requested_model:?}"
                )));
            }
        }

        for note in queued {
            self.ingest_notification(&note);
        }
        Ok(())
    }

    /// Execute a `session/prompt` turn, streaming updates and answering permission requests.
    pub async fn run_prompt(
        &mut self,
        session_id: &str,
        prompt_text: &str,
        input_item_id: Option<&str>,
    ) -> Result<(String, Vec<HarnessEvent>, Option<HarnessUsage>), HarnessError> {
        let req_id = self.alloc_id();
        let req = json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "session/prompt",
            "params": {
                "sessionId": session_id,
                "prompt": [{ "type": "text", "text": prompt_text }],
                "_meta": { "ai.omnigent/inputItemId": input_item_id },
            }
        });
        self.send_json(&req).await?;

        let mut events = Vec::new();
        let mut response_text = String::new();

        loop {
            let msg = self.read_next_json(self.config.prompt_timeout_s).await?;
            let msg_id = msg.get("id").and_then(|v| v.as_u64());
            let has_method = msg.get("method").is_some();

            if msg_id == Some(req_id) && !has_method {
                if let Some(err) = msg.get("error") {
                    let err_msg = err
                        .get("message")
                        .and_then(|v| v.as_str())
                        .unwrap_or("ACP session/prompt error");
                    return Err(HarnessError::TransportClosed {
                        message: err_msg.to_string(),
                        replay_safe: false,
                    });
                }
                let result = msg.get("result").cloned().unwrap_or(JsonValue::Null);
                let usage = self.parse_usage(&result);
                return Ok((response_text, events, usage));
            }

            if msg_id.is_some() && has_method {
                self.handle_agent_request(&msg).await?;
                continue;
            }

            for ev in self.ingest_notification(&msg) {
                if let HarnessEvent::TextDelta { ref text } = ev {
                    response_text.push_str(text);
                }
                events.push(ev);
            }
        }
    }

    /// Send an ACP `session/cancel` notification for the live session.
    pub async fn send_cancel(&mut self, session_id: &str) -> Result<(), HarnessError> {
        let note = json!({
            "jsonrpc": "2.0",
            "method": "session/cancel",
            "params": { "sessionId": session_id },
        });
        self.send_json(&note).await
    }

    fn ingest_notification(&mut self, msg: &JsonValue) -> Vec<HarnessEvent> {
        if msg.get("method").and_then(|v| v.as_str()) != Some("session/update") {
            return Vec::new();
        }
        let Some(update) = msg.get("params").and_then(|p| p.get("update")) else {
            return Vec::new();
        };
        let update_type = update
            .get("sessionUpdate")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let mut out = Vec::new();

        match update_type {
            "agent_message_chunk" => {
                if let Some(text) = update
                    .get("content")
                    .and_then(|c| c.get("text"))
                    .and_then(|v| v.as_str())
                    && !text.is_empty()
                {
                    out.push(HarnessEvent::TextDelta {
                        text: text.to_string(),
                    });
                }
            }
            "agent_thought_chunk" => {
                if let Some(text) = update
                    .get("content")
                    .and_then(|c| c.get("text"))
                    .and_then(|v| v.as_str())
                    && !text.is_empty()
                {
                    out.push(HarnessEvent::ReasoningDelta {
                        delta: text.to_string(),
                    });
                }
            }
            "tool_call" => {
                let call_id = update
                    .get("toolCallId")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                let name = update
                    .get("title")
                    .or_else(|| update.get("kind"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("tool")
                    .to_string();
                let args = update
                    .get("rawInput")
                    .cloned()
                    .unwrap_or_else(|| JsonValue::Object(JsonMap::new()));
                if let Some(ref cid) = call_id {
                    self.tool_names.insert(cid.clone(), name.clone());
                    self.tool_inputs.insert(cid.clone(), args.clone());
                }
                out.push(HarnessEvent::ToolCallStart {
                    call_id,
                    name,
                    args,
                    internally_executed: true,
                });
            }
            "tool_call_update" => {
                let call_id = update
                    .get("toolCallId")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                let status = update.get("status").and_then(|v| v.as_str()).unwrap_or("");
                if matches!(status, "completed" | "failed") {
                    let name = call_id
                        .as_deref()
                        .and_then(|cid| self.tool_names.remove(cid))
                        .unwrap_or_else(|| "tool".to_string());
                    if let Some(ref cid) = call_id {
                        self.tool_inputs.remove(cid);
                    }
                    let output = update
                        .get("content")
                        .or_else(|| update.get("rawOutput"))
                        .cloned()
                        .unwrap_or(JsonValue::Null);
                    out.push(HarnessEvent::ToolCallResult {
                        call_id,
                        name,
                        success: status == "completed",
                        output,
                    });
                }
            }
            "usage_update" => {
                if let Some(size) = update.get("size").and_then(|v| v.as_u64())
                    && size > 0
                {
                    self.context_window = Some(size);
                    out.push(HarnessEvent::UsageUpdate {
                        context_window: Some(size),
                        usage: None,
                    });
                }
            }
            "config_option_update" => {
                if let Some(opts) = update.get("configOptions")
                    && let Some(model) = self.model_state.ingest_config_options(opts)
                {
                    out.push(HarnessEvent::ModelReported { model });
                }
            }
            _ => {}
        }

        out
    }

    async fn handle_agent_request(&mut self, request: &JsonValue) -> Result<(), HarnessError> {
        let req_id = request.get("id").cloned().unwrap_or(JsonValue::Null);
        let method = request.get("method").and_then(|v| v.as_str()).unwrap_or("");
        let params = request
            .get("params")
            .cloned()
            .unwrap_or_else(|| JsonValue::Object(JsonMap::new()));

        let reply = if method == "session/request_permission" {
            let (allow, chosen_opt) = self.decide_permission(&params).await?;
            let options = parse_permission_options(&params);
            let outcome = build_permission_outcome(&options, allow, chosen_opt.as_deref());
            json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": outcome,
            })
        } else {
            json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": ACP_METHOD_NOT_FOUND_CODE,
                    "message": format!("unsupported ACP request method {method:?}"),
                }
            })
        };

        self.send_json(&reply).await
    }

    async fn decide_permission(
        &self,
        params: &JsonValue,
    ) -> Result<(bool, Option<String>), HarnessError> {
        let tool_call = params.get("toolCall").unwrap_or(&JsonValue::Null);
        let call_id = tool_call.get("toolCallId").and_then(|v| v.as_str());
        let tool_name = tool_call
            .get("title")
            .or_else(|| tool_call.get("kind"))
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .or_else(|| call_id.and_then(|cid| self.tool_names.get(cid).cloned()))
            .unwrap_or_else(|| "tool".to_string());
        let tool_input = tool_call
            .get("rawInput")
            .filter(|v| v.is_object())
            .cloned()
            .or_else(|| call_id.and_then(|cid| self.tool_inputs.get(cid).cloned()))
            .unwrap_or_else(|| JsonValue::Object(JsonMap::new()));

        let options = parse_permission_options(params);

        if let Some(ref engine_arc) = self.policy_engine {
            let decision = {
                let mut engine = engine_arc.lock().unwrap();
                engine
                    .evaluate_pre_tool(&tool_name, tool_input.clone())
                    .decision
            };
            match decision {
                PolicyDecision::Deny => return Ok((false, None)),
                PolicyDecision::Ask => {
                    let Some(ref handler) = self.elicitation_handler else {
                        // Fail-closed when policy asks and no elicitation handler is wired.
                        return Ok((false, None));
                    };
                    return handler.decide(&tool_name, &tool_input, &options).await;
                }
                PolicyDecision::Allow => {}
            }
        }

        if self.config.permission_mode != "bypassPermissions"
            && let Some(ref handler) = self.elicitation_handler
        {
            return handler.decide(&tool_name, &tool_input, &options).await;
        }

        Ok((true, None))
    }

    fn parse_usage(&self, result: &JsonValue) -> Option<HarnessUsage> {
        let usage = result.get("usage")?.as_object()?;
        let input_tokens = usage.get("inputTokens").and_then(|v| v.as_u64());
        let output_tokens = usage.get("outputTokens").and_then(|v| v.as_u64());
        let total_tokens = usage.get("totalTokens").and_then(|v| v.as_u64());
        let cache_read_input_tokens = usage.get("cachedReadTokens").and_then(|v| v.as_u64());
        let cache_creation_input_tokens = usage.get("cachedWriteTokens").and_then(|v| v.as_u64());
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
            model: self.model_state.current_model_id.clone(),
        })
    }

    /// Close the underlying transport.
    pub async fn close(&mut self) -> Result<(), HarnessError> {
        self.transport.close().await
    }
}

fn parse_permission_options(params: &JsonValue) -> Vec<PermissionOption> {
    params
        .get("options")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| serde_json::from_value::<PermissionOption>(item.clone()).ok())
                .collect()
        })
        .unwrap_or_default()
}

fn pick_unattended_auth_method(init_result: &JsonValue) -> Option<String> {
    let methods = init_result.get("authMethods")?.as_array()?;
    let ids: Vec<String> = methods
        .iter()
        .filter_map(|m| m.get("id").and_then(|v| v.as_str()).map(str::to_string))
        .collect();
    if let Some(default) = init_result
        .get("_meta")
        .and_then(|m| m.get("defaultAuthMethodId"))
        .and_then(|v| v.as_str())
        && ids.iter().any(|id| id == default)
        && default != "grok.com"
    {
        return Some(default.to_string());
    }
    ids.into_iter().find(|id| id != "grok.com")
}

/// Factory creating an [`AcpJsonRpcTransport`] for an [`AcpAdapter`] turn.
pub type AcpTransportFactory = Arc<
    dyn Fn(&AcpAgentConfig, Option<&PathBuf>) -> Result<Box<dyn AcpJsonRpcTransport>, HarnessError>
        + Send
        + Sync,
>;

/// Generic ACP adapter implementing [`HarnessAdapter`] for `acp` and `acp:<slug>`.
pub struct AcpAdapter {
    harness_id: String,
    config: AcpAgentConfig,
    transport_factory: AcpTransportFactory,
    policy_engine: Option<Arc<StdMutex<PolicyEngine>>>,
    elicitation_handler: Option<Arc<dyn AcpElicitationHandler>>,
    active_clients: Arc<Mutex<BTreeMap<String, Arc<Mutex<AcpClient>>>>>,
}

impl AcpAdapter {
    /// Construct an adapter that spawns the configured ACP CLI process over stdio.
    pub fn new(harness_id: impl Into<String>, config: AcpAgentConfig) -> Self {
        Self {
            harness_id: harness_id.into(),
            config,
            transport_factory: Arc::new(|cfg, cwd| {
                Ok(Box::new(StdioProcessTransport::spawn(cfg, cwd)?))
            }),
            policy_engine: None,
            elicitation_handler: None,
            active_clients: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    /// Construct an adapter using a custom transport factory (e.g. `tokio::io::duplex` in tests).
    pub fn with_transport_factory(
        harness_id: impl Into<String>,
        config: AcpAgentConfig,
        factory: AcpTransportFactory,
    ) -> Self {
        Self {
            harness_id: harness_id.into(),
            config,
            transport_factory: factory,
            policy_engine: None,
            elicitation_handler: None,
            active_clients: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    pub fn with_policy_engine(mut self, engine: Arc<StdMutex<PolicyEngine>>) -> Self {
        self.policy_engine = Some(engine);
        self
    }

    pub fn with_elicitation_handler(mut self, handler: Arc<dyn AcpElicitationHandler>) -> Self {
        self.elicitation_handler = Some(handler);
        self
    }

    pub fn config(&self) -> &AcpAgentConfig {
        &self.config
    }
}

impl HarnessAdapter for AcpAdapter {
    fn harness_id(&self) -> &str {
        &self.harness_id
    }

    fn capabilities(&self) -> Option<HarnessCapabilities> {
        harness_capabilities(&self.harness_id)
    }

    fn validate_launch(&self, req: &HarnessLaunchRequest) -> Result<(), HarnessError> {
        if self.config.command.trim().is_empty() {
            return Err(HarnessError::NotConfigured(format!(
                "no ACP command configured for {}",
                self.harness_id
            )));
        }
        let _ = self.config.split_command_argv()?;
        if !self.config.prompt_timeout_s.is_finite() || self.config.prompt_timeout_s <= 0.0 {
            return Err(HarnessError::NotConfigured(
                "HARNESS_ACP_PROMPT_TIMEOUT_S must be a positive finite number".to_string(),
            ));
        }
        if let Some(ref effort) = req.effort_pin {
            return Err(HarnessError::InvalidPin(format!(
                "ACP harness {:?} does not support reasoning_effort override {:?}",
                self.harness_id, effort.requested_effort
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
            let transport = (self.transport_factory)(&self.config, req.cwd.as_ref())?;
            let mut client = AcpClient::new(self.config.clone(), transport);
            if let Some(ref eng) = self.policy_engine {
                client = client.with_policy_engine(Arc::clone(eng));
            }
            if let Some(ref el) = self.elicitation_handler {
                client = client.with_elicitation_handler(Arc::clone(el));
            }

            client.initialize().await?;
            let cwd_str = req
                .cwd
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|| ".".to_string());
            let session_id = client.session_new(&cwd_str).await?;

            if let Some(ref pin) = req.model_pin {
                client
                    .apply_model_pin(&session_id, &pin.requested_model)
                    .await?;
            } else if let Some(ref default_model) = self.config.model {
                client.apply_model_pin(&session_id, default_model).await?;
            }

            let mut prompt_text = req.prompt.clone();
            if self.config.inject_system_prompt
                && let Some(ref sys) = req.system_prompt
                && !sys.trim().is_empty()
            {
                prompt_text = if prompt_text.is_empty() {
                    sys.clone()
                } else {
                    format!("{sys}\n\n{prompt_text}")
                };
            }

            let (response_text, mut events, usage) =
                client.run_prompt(&session_id, &prompt_text, None).await?;

            let mut receipt = HarnessTurnReceipt::from_request(req);
            receipt.response_text = response_text;
            receipt.usage = usage;
            let reported_model = client.model_state.current_model_id.clone();
            receipt.finalize_identity(reported_model.as_deref(), None)?;
            events.push(HarnessEvent::TurnComplete {
                response: receipt.response_text.clone(),
                usage: receipt.usage.clone(),
            });
            receipt.events = events;
            let _ = client.close().await;
            Ok(receipt)
        })
    }

    fn cancel<'a>(&'a self, session_id: &'a str) -> BoxFuture<'a, Result<bool, HarnessError>> {
        Box::pin(async move {
            let guard = self.active_clients.lock().await;
            if let Some(client_arc) = guard.get(session_id) {
                let mut client = client_arc.lock().await;
                if let Some(ref sid) = client.session_id.clone() {
                    client.send_cancel(sid).await?;
                    return Ok(true);
                }
            }
            Ok(false)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rh_core::ReportedIdentityStatus;

    #[test]
    fn preset_resolves_github_copilot_cli_and_custom_slug() {
        let copilot = AcpAgentConfig::from_harness("acp:github-copilot-cli", None);
        assert_eq!(copilot.slug.as_deref(), Some("github-copilot-cli"));
        assert_eq!(copilot.command, "copilot --acp");
        assert!(
            copilot
                .env_passthrough
                .contains(&"GITHUB_TOKEN".to_string())
        );

        let custom = AcpAgentConfig::from_harness("acp:my-agent", Some("my-agent --stdio"));
        assert_eq!(custom.slug.as_deref(), Some("my-agent"));
        assert_eq!(
            custom.split_command_argv().unwrap(),
            vec!["my-agent", "--stdio"]
        );
    }

    #[tokio::test]
    async fn acp_jsonrpc_framing_permission_and_model_list_work_end_to_end() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (c_read, c_write) = tokio::io::split(client_io);
        let (s_read, s_write) = tokio::io::split(server_io);

        // Spawn simulated ACP server over duplex stream.
        let server_task = tokio::spawn(async move {
            let mut reader = BufReader::new(s_read);
            let mut writer = s_write;
            let mut line = String::new();
            let mut received_methods = Vec::new();

            while reader.read_line(&mut line).await.unwrap() > 0 {
                let req: JsonValue = serde_json::from_str(line.trim()).unwrap();
                line.clear();
                let id = req.get("id").cloned();
                let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
                received_methods.push(method.to_string());

                match method {
                    "initialize" => {
                        let resp = json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "protocolVersion": 1,
                                "agentCapabilities": { "promptCapabilities": { "image": true } }
                            }
                        });
                        writer
                            .write_all(format!("{resp}\n").as_bytes())
                            .await
                            .unwrap();
                    }
                    "session/new" => {
                        let resp = json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "sessionId": "acp_ses_1",
                                "models": {
                                    "currentModelId": "gpt-5-mini",
                                    "availableModels": [
                                        { "modelId": "gpt-5-mini", "name": "GPT-5 Mini" },
                                        { "modelId": "claude-sonnet-4.5", "name": "Claude Sonnet 4.5" }
                                    ]
                                }
                            }
                        });
                        writer
                            .write_all(format!("{resp}\n").as_bytes())
                            .await
                            .unwrap();
                    }
                    "session/set_model" => {
                        let model_id = req["params"]["modelId"].as_str().unwrap();
                        let resp = json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": { "modelId": model_id }
                        });
                        writer
                            .write_all(format!("{resp}\n").as_bytes())
                            .await
                            .unwrap();
                    }
                    "session/prompt" => {
                        // Send streaming update, tool_call, and request_permission.
                        let note1 = json!({
                            "jsonrpc": "2.0",
                            "method": "session/update",
                            "params": {
                                "sessionId": "acp_ses_1",
                                "update": {
                                    "sessionUpdate": "agent_message_chunk",
                                    "content": { "type": "text", "text": "Checking files. " }
                                }
                            }
                        });
                        let perm_req = json!({
                            "jsonrpc": "2.0",
                            "id": 999,
                            "method": "session/request_permission",
                            "params": {
                                "sessionId": "acp_ses_1",
                                "toolCall": {
                                    "toolCallId": "tc_1",
                                    "title": "sys_os_read",
                                    "rawInput": { "path": "README.md" }
                                },
                                "options": [
                                    { "optionId": "allow_once_id", "name": "Allow once", "kind": "allow_once" },
                                    { "optionId": "reject_once_id", "name": "Reject", "kind": "reject_once" }
                                ]
                            }
                        });
                        writer
                            .write_all(format!("{note1}\n{perm_req}\n").as_bytes())
                            .await
                            .unwrap();
                        writer.flush().await.unwrap();

                        // Read permission response from client.
                        let mut perm_line = String::new();
                        reader.read_line(&mut perm_line).await.unwrap();
                        let perm_resp: JsonValue = serde_json::from_str(perm_line.trim()).unwrap();
                        assert_eq!(perm_resp["id"], 999);
                        assert_eq!(perm_resp["result"]["outcome"]["optionId"], "allow_once_id");

                        let note2 = json!({
                            "jsonrpc": "2.0",
                            "method": "session/update",
                            "params": {
                                "sessionId": "acp_ses_1",
                                "update": {
                                    "sessionUpdate": "agent_message_chunk",
                                    "content": { "type": "text", "text": "Done!" }
                                }
                            }
                        });
                        let prompt_resp = json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "stopReason": "end_turn",
                                "usage": { "inputTokens": 12, "outputTokens": 4 }
                            }
                        });
                        writer
                            .write_all(format!("{note2}\n{prompt_resp}\n").as_bytes())
                            .await
                            .unwrap();
                    }
                    _ => {}
                }
                writer.flush().await.unwrap();
            }
            received_methods
        });

        let config = AcpAgentConfig::from_harness("acp:github-copilot-cli", None);
        let transport_slot = Arc::new(StdMutex::new(Some(Box::new(AsyncStreamTransport::new(
            c_read, c_write,
        ))
            as Box<dyn AcpJsonRpcTransport>)));

        let factory: AcpTransportFactory = Arc::new(move |_, _| {
            transport_slot
                .lock()
                .unwrap()
                .take()
                .ok_or_else(|| HarnessError::TransportClosed {
                    message: "test transport already consumed".to_string(),
                    replay_safe: false,
                })
        });

        let policy_engine = Arc::new(StdMutex::new(PolicyEngine::new("ses_1")));
        let adapter = AcpAdapter::with_transport_factory("acp:github-copilot-cli", config, factory)
            .with_policy_engine(policy_engine)
            .with_elicitation_handler(Arc::new(FixedPermissionHandler {
                allow: true,
                option_id: None,
            }));

        let req = HarnessLaunchRequest::new("acp:github-copilot-cli", "read README")
            .with_model_pin("claude-sonnet-4.5", None)
            .unwrap();
        let receipt = adapter.run_turn(&req).await.unwrap();
        assert_eq!(receipt.response_text, "Checking files. Done!");
        assert_eq!(receipt.reported_model.as_deref(), Some("claude-sonnet-4.5"));
        assert_eq!(receipt.model_status, ReportedIdentityStatus::Confirmed);
        assert_eq!(receipt.usage.as_ref().unwrap().input_tokens, Some(12));

        let methods = server_task.await.unwrap();
        assert_eq!(
            methods,
            vec![
                "initialize",
                "session/new",
                "session/set_model",
                "session/prompt"
            ]
        );
    }

    #[tokio::test]
    async fn acp_rejects_unavailable_model_without_silent_fallback() {
        let (client_io, server_io) = tokio::io::duplex(32 * 1024);
        let (c_read, c_write) = tokio::io::split(client_io);
        let (s_read, mut s_write) = tokio::io::split(server_io);

        tokio::spawn(async move {
            let mut reader = BufReader::new(s_read);
            let mut line = String::new();
            while reader.read_line(&mut line).await.unwrap() > 0 {
                let req: JsonValue = serde_json::from_str(line.trim()).unwrap();
                line.clear();
                let id = req.get("id").cloned();
                let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
                let resp = match method {
                    "initialize" => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": { "protocolVersion": 1 }
                    }),
                    "session/new" => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "sessionId": "acp_ses_2",
                            "models": {
                                "currentModelId": "gpt-5-mini",
                                "availableModels": [
                                    { "modelId": "gpt-5-mini" }
                                ]
                            }
                        }
                    }),
                    _ => break,
                };
                s_write
                    .write_all(format!("{resp}\n").as_bytes())
                    .await
                    .unwrap();
                s_write.flush().await.unwrap();
            }
        });

        let config = AcpAgentConfig::from_harness("acp:github-copilot-cli", None);
        let transport_slot = Arc::new(StdMutex::new(Some(Box::new(AsyncStreamTransport::new(
            c_read, c_write,
        ))
            as Box<dyn AcpJsonRpcTransport>)));
        let factory: AcpTransportFactory =
            Arc::new(move |_, _| Ok(transport_slot.lock().unwrap().take().unwrap()));
        let adapter = AcpAdapter::with_transport_factory("acp:github-copilot-cli", config, factory);
        let req = HarnessLaunchRequest::new("acp:github-copilot-cli", "hello")
            .with_model_pin("nonexistent-model", None)
            .unwrap();
        let err = adapter.run_turn(&req).await.unwrap_err();
        assert!(matches!(err, HarnessError::ModelRejected { .. }));
    }

    #[test]
    fn permission_outcome_prefers_narrowest_option_and_handles_cancel() {
        let opts = vec![
            PermissionOption {
                option_id: "always".to_string(),
                name: "Always".to_string(),
                kind: "allow_always".to_string(),
            },
            PermissionOption {
                option_id: "once".to_string(),
                name: "Once".to_string(),
                kind: "allow_once".to_string(),
            },
            PermissionOption {
                option_id: "deny".to_string(),
                name: "Deny".to_string(),
                kind: "reject_once".to_string(),
            },
        ];
        assert_eq!(
            build_permission_outcome(&opts, true, None)["outcome"]["optionId"],
            "once"
        );
        assert_eq!(
            build_permission_outcome(&opts, false, None)["outcome"]["optionId"],
            "deny"
        );
        assert_eq!(
            build_permission_outcome(&[], false, None)["outcome"]["outcome"],
            "cancelled"
        );
    }

    #[tokio::test]
    async fn acp_handles_auth_retry_policy_deny_and_config_option_mismatch() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (c_read, c_write) = tokio::io::split(client_io);
        let (s_read, mut s_write) = tokio::io::split(server_io);

        tokio::spawn(async move {
            let mut reader = BufReader::new(s_read);
            let mut line = String::new();
            let mut authed = false;
            while reader.read_line(&mut line).await.unwrap() > 0 {
                let req: JsonValue = serde_json::from_str(line.trim()).unwrap();
                line.clear();
                let id = req.get("id").cloned();
                let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
                match method {
                    "initialize" => {
                        let resp = json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "protocolVersion": 1,
                                "authMethods": [{ "id": "cached_token" }],
                                "_meta": { "defaultAuthMethodId": "cached_token" }
                            }
                        });
                        s_write
                            .write_all(format!("{resp}\n").as_bytes())
                            .await
                            .unwrap();
                    }
                    "session/new" if !authed => {
                        let resp = json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": { "code": -32000, "message": "Authentication required" }
                        });
                        s_write
                            .write_all(format!("{resp}\n").as_bytes())
                            .await
                            .unwrap();
                    }
                    "authenticate" => {
                        authed = true;
                        let resp = json!({ "jsonrpc": "2.0", "id": id, "result": {} });
                        s_write
                            .write_all(format!("{resp}\n").as_bytes())
                            .await
                            .unwrap();
                    }
                    "session/new" => {
                        let resp = json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "sessionId": "acp_ses_auth",
                                "configOptions": [
                                    { "id": "model", "category": "model", "currentValue": "default-m" }
                                ]
                            }
                        });
                        s_write
                            .write_all(format!("{resp}\n").as_bytes())
                            .await
                            .unwrap();
                    }
                    "session/set_config_option" => {
                        // Agent echoes wrong model -> client must reject as ProtocolViolation.
                        let resp = json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "configOptions": [
                                    { "id": "model", "category": "model", "currentValue": "fallback-m" }
                                ]
                            }
                        });
                        s_write
                            .write_all(format!("{resp}\n").as_bytes())
                            .await
                            .unwrap();
                    }
                    "session/prompt" => {
                        // Send a dangerous command permission request; PolicyEngine should deny it.
                        let perm = json!({
                            "jsonrpc": "2.0",
                            "id": 77,
                            "method": "session/request_permission",
                            "params": {
                                "sessionId": "acp_ses_auth",
                                "toolCall": {
                                    "toolCallId": "tc_rm",
                                    "title": "sys_os_shell",
                                    "rawInput": { "command": "rm -rf /" }
                                },
                                "options": [
                                    { "optionId": "allow_1", "name": "Allow", "kind": "allow_once" },
                                    { "optionId": "reject_1", "name": "Reject", "kind": "reject_once" }
                                ]
                            }
                        });
                        s_write
                            .write_all(format!("{perm}\n").as_bytes())
                            .await
                            .unwrap();
                        s_write.flush().await.unwrap();

                        let mut reply_line = String::new();
                        reader.read_line(&mut reply_line).await.unwrap();
                        let reply: JsonValue = serde_json::from_str(reply_line.trim()).unwrap();
                        assert_eq!(reply["id"], 77);
                        assert_eq!(reply["result"]["outcome"]["optionId"], "reject_1");

                        let done = json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": { "stopReason": "end_turn" }
                        });
                        s_write
                            .write_all(format!("{done}\n").as_bytes())
                            .await
                            .unwrap();
                    }
                    _ => {}
                }
                s_write.flush().await.unwrap();
            }
        });

        // Use report_only policy on PolicyEngine so sys_os_shell / Write is denied.
        let guardrails = rh_core::GuardrailsSpec {
            policies: Some(vec![rh_core::FunctionPolicySpec {
                name: "blast_radius".to_string(),
                on: None,
                condition: None,
                ask_timeout: None,
                function: rh_core::FunctionRef {
                    path: "omnigent.policies.builtins.orchestration.blast_radius".to_string(),
                    arguments: None,
                },
                set_labels: None,
                config: None,
            }]),
            ..Default::default()
        };
        let cel = rh_policy::CelEvaluator::default();
        let policy_engine = Arc::new(StdMutex::new(
            PolicyEngine::from_guardrails("ses_auth", &guardrails, &cel, false).unwrap(),
        ));

        let mut client = AcpClient::new(
            AcpAgentConfig::from_harness("grok", None),
            Box::new(AsyncStreamTransport::new(c_read, c_write)),
        )
        .with_policy_engine(policy_engine);

        client.initialize().await.unwrap();
        let sid = client.session_new("/tmp").await.unwrap();
        assert_eq!(sid, "acp_ses_auth");
        assert!(client.authenticated);

        // Prompt verifies PolicyEngine denies `rm -rf /` -> selects reject_1.
        let _ = client.run_prompt(&sid, "run command", None).await.unwrap();

        // Warm config-option switch that echoes fallback-m instead of requested -> ProtocolViolation.
        let err = client.apply_model_pin(&sid, "pinned-m").await.unwrap_err();
        assert!(matches!(err, HarnessError::ProtocolViolation(_)));
    }
}
