//! Runner-side MCP server manager, filtering, stdio/HTTP JSON-RPC client, and policy hooks.
//!
//! Mirrors `omnigent/runner/mcp_manager.py`, `omnigent/mcp_disabled_servers.py`,
//! and `omnigent/mcp_inheritance.py`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use rh_core::{canonicalize_harness, harness_account_key};
use rh_policy::{PolicyDecision, PolicyEngine};
use serde::{Deserialize, Serialize};
use serde_json::{Value as JsonValue, json};
use thiserror::Error;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::RwLock;
use tokio::time::timeout;

/// Default timeout for MCP `initialize`, `tools/list`, and `tools/call` operations.
pub const DEFAULT_MCP_TIMEOUT_S: u64 = 30;

/// Reserved relay server name managed by the host/runner runtime.
pub const RESERVED_RELAY_SERVER_NAME: &str = "omnigent";

/// Errors returned by [`McpManager`] and MCP transports.
#[derive(Debug, Error)]
pub enum McpError {
    #[error("MCP server not found: {0}")]
    ServerNotFound(String),

    #[error("MCP server {server} is disabled or filtered out")]
    ServerDisabled { server: String },

    #[error("MCP tool not found or not allowed: {0}")]
    ToolNotFound(String),

    #[error("tool call denied by policy ({policy}): {reason}")]
    PolicyDenied { policy: String, reason: String },

    #[error("tool call requires approval ({policy}): {reason}")]
    PolicyApprovalRequired { policy: String, reason: String },

    #[error("MCP transport error for {server}: {message}")]
    Transport { server: String, message: String },

    #[error("MCP protocol error ({code}): {message}")]
    Protocol { code: i64, message: String },

    #[error("MCP request timed out after {timeout_s}s for {server}")]
    Timeout { server: String, timeout_s: u64 },

    #[error("HTTP transport error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Configuration for a single MCP server managed by [`McpManager`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "transport", rename_all = "snake_case")]
pub enum McpServerConfig {
    Stdio {
        name: String,
        command: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default)]
        env: BTreeMap<String, String>,
        #[serde(default)]
        cwd: Option<PathBuf>,
        #[serde(default)]
        tools: Option<Vec<String>>,
        #[serde(default)]
        timeout_s: Option<u64>,
        #[serde(default = "default_true")]
        enabled: bool,
    },
    Http {
        name: String,
        url: String,
        #[serde(default)]
        headers: BTreeMap<String, String>,
        #[serde(default)]
        tools: Option<Vec<String>>,
        #[serde(default)]
        timeout_s: Option<u64>,
        #[serde(default = "default_true")]
        enabled: bool,
    },
    Sse {
        name: String,
        url: String,
        #[serde(default)]
        headers: BTreeMap<String, String>,
        #[serde(default)]
        tools: Option<Vec<String>>,
        #[serde(default)]
        timeout_s: Option<u64>,
        #[serde(default = "default_true")]
        enabled: bool,
    },
}

fn default_true() -> bool {
    true
}

impl McpServerConfig {
    /// Server name.
    pub fn name(&self) -> &str {
        match self {
            Self::Stdio { name, .. } | Self::Http { name, .. } | Self::Sse { name, .. } => name,
        }
    }

    /// Optional allow-list of bare tool names declared on this server config.
    pub fn allowed_tools(&self) -> Option<&[String]> {
        match self {
            Self::Stdio { tools, .. } | Self::Http { tools, .. } | Self::Sse { tools, .. } => {
                tools.as_deref()
            }
        }
    }

    /// Configured timeout in seconds, defaulting to [`DEFAULT_MCP_TIMEOUT_S`].
    pub fn timeout_s(&self) -> u64 {
        match self {
            Self::Stdio { timeout_s, .. }
            | Self::Http { timeout_s, .. }
            | Self::Sse { timeout_s, .. } => timeout_s.unwrap_or(DEFAULT_MCP_TIMEOUT_S),
        }
    }

    /// Whether the server config itself is enabled.
    pub fn is_enabled(&self) -> bool {
        match self {
            Self::Stdio { enabled, .. }
            | Self::Http { enabled, .. }
            | Self::Sse { enabled, .. } => *enabled,
        }
    }

    /// Convert from [`rh_core::McpServerConfig`] where possible (`Registry` returns `None`).
    pub fn from_core_config(cfg: &rh_core::McpServerConfig) -> Option<Self> {
        match cfg.transport {
            rh_core::McpTransport::Stdio => Some(Self::Stdio {
                name: cfg.name.clone(),
                command: cfg.command.clone()?,
                args: cfg.args.clone(),
                env: cfg.env.clone(),
                cwd: None,
                tools: cfg.tools.clone(),
                timeout_s: cfg.timeout,
                enabled: true,
            }),
            rh_core::McpTransport::Http => Some(Self::Http {
                name: cfg.name.clone(),
                url: cfg.url.clone()?,
                headers: cfg.headers.clone(),
                tools: cfg.tools.clone(),
                timeout_s: cfg.timeout,
                enabled: true,
            }),
            rh_core::McpTransport::Registry => None,
        }
    }
}

/// Key identifying a disabled MCP server in user preferences (`mcp-disabled-servers.json`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DisabledServerKey {
    pub harness: Option<String>,
    pub server: String,
    #[serde(default)]
    pub plugin: Option<String>,
}

/// Host/harness MCP inheritance policy (`inherit: false` enforces an explicit allow-list).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpInheritancePolicy {
    pub inherit: bool,
    #[serde(default)]
    pub allowed_servers: BTreeSet<String>,
}

impl Default for McpInheritancePolicy {
    fn default() -> Self {
        Self {
            inherit: true,
            allowed_servers: BTreeSet::new(),
        }
    }
}

impl McpInheritancePolicy {
    /// Return whether `server_name` is admitted by this inheritance policy.
    pub fn allows(&self, server_name: &str) -> bool {
        if server_name == RESERVED_RELAY_SERVER_NAME {
            return true;
        }
        self.inherit || self.allowed_servers.contains(server_name)
    }
}

/// Combined filtering rules (host disabled servers, inheritance policy, and session overrides).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpFilterConfig {
    pub disabled_servers: Vec<DisabledServerKey>,
    pub inheritance: McpInheritancePolicy,
    #[serde(default)]
    pub session_disabled: BTreeSet<String>,
    #[serde(default)]
    pub session_enabled_overrides: BTreeSet<String>,
}

/// Normalized metadata for a single tool exposed by an MCP server.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct McpToolInfo {
    pub server_name: String,
    pub bare_name: String,
    pub namespaced_name: String,
    pub description: String,
    pub input_schema: JsonValue,
}

/// Result of invoking an MCP tool.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct McpCallResult {
    pub server_name: String,
    pub tool_name: String,
    pub content: JsonValue,
    pub text: String,
    pub is_error: bool,
    pub policy_decision: Option<PolicyDecision>,
}

/// Manages MCP server configs, filtering, tool discovery, execution, and policy checks.
pub struct McpManager {
    servers: RwLock<HashMap<String, McpServerConfig>>,
    tools_by_server: RwLock<HashMap<String, Vec<McpToolInfo>>>,
    filter: RwLock<McpFilterConfig>,
    http_client: reqwest::Client,
    default_stdio_cwd: Option<PathBuf>,
    next_rpc_id: AtomicU64,
}

impl Default for McpManager {
    fn default() -> Self {
        Self::new(None)
    }
}

impl McpManager {
    /// Create a new [`McpManager`] with an optional default working directory for stdio servers.
    pub fn new(default_stdio_cwd: Option<PathBuf>) -> Self {
        Self {
            servers: RwLock::new(HashMap::new()),
            tools_by_server: RwLock::new(HashMap::new()),
            filter: RwLock::new(McpFilterConfig::default()),
            http_client: reqwest::Client::new(),
            default_stdio_cwd,
            next_rpc_id: AtomicU64::new(1),
        }
    }

    /// Replace the active [`McpFilterConfig`].
    pub async fn set_filter(&self, filter: McpFilterConfig) {
        *self.filter.write().await = filter;
    }

    /// Return whether `server` should be admitted for `harness` under `filter`.
    pub fn is_server_admitted(
        server: &McpServerConfig,
        harness: Option<&str>,
        filter: &McpFilterConfig,
    ) -> bool {
        let name = server.name();
        if name == RESERVED_RELAY_SERVER_NAME {
            return true;
        }
        if !server.is_enabled() {
            return false;
        }
        if !filter.inheritance.allows(name) {
            return false;
        }
        if filter.session_disabled.contains(name) {
            return false;
        }
        if filter.session_enabled_overrides.contains(name) {
            return true;
        }
        let disabled = filter.disabled_servers.iter().any(|entry| {
            if entry.server != name {
                return false;
            }
            match &entry.harness {
                None => true,
                Some(eh) => harness_matches_disabled(eh, harness),
            }
        });
        !disabled
    }

    /// Filter a list of server configurations against `filter` and optional `harness`.
    pub fn filter_servers(
        configs: &[McpServerConfig],
        harness: Option<&str>,
        filter: &McpFilterConfig,
    ) -> Vec<McpServerConfig> {
        configs
            .iter()
            .filter(|cfg| Self::is_server_admitted(cfg, harness, filter))
            .cloned()
            .collect()
    }

    /// Register `configs` after applying the current filter and `harness` context.
    pub async fn register_servers(
        &self,
        configs: &[McpServerConfig],
        harness: Option<&str>,
    ) -> Vec<String> {
        let filter = self.filter.read().await.clone();
        let admitted = Self::filter_servers(configs, harness, &filter);
        let mut servers = self.servers.write().await;
        let mut tools = self.tools_by_server.write().await;
        servers.clear();
        tools.clear();
        let mut names = Vec::with_capacity(admitted.len());
        for cfg in admitted {
            names.push(cfg.name().to_string());
            servers.insert(cfg.name().to_string(), cfg);
        }
        names
    }

    /// Register an already-known set of tools for `server_name` (respecting `tools` allow-list).
    pub async fn set_cached_tools(&self, server_name: &str, raw_tools: Vec<McpToolInfo>) {
        let allowed = {
            let servers = self.servers.read().await;
            servers.get(server_name).and_then(|c| {
                c.allowed_tools()
                    .map(|slice| slice.iter().cloned().collect::<BTreeSet<_>>())
            })
        };
        let filtered: Vec<McpToolInfo> = raw_tools
            .into_iter()
            .filter(|t| {
                allowed
                    .as_ref()
                    .is_none_or(|allow| allow.contains(&t.bare_name))
            })
            .collect();
        self.tools_by_server
            .write()
            .await
            .insert(server_name.to_string(), filtered);
    }

    /// Return all registered tools across active servers, sorted by namespaced tool name.
    pub async fn all_tools(&self) -> Vec<McpToolInfo> {
        let map = self.tools_by_server.read().await;
        let mut out: Vec<McpToolInfo> = map.values().flatten().cloned().collect();
        out.sort_by(|a, b| a.namespaced_name.cmp(&b.namespaced_name));
        out
    }

    /// Connect to `server_name`, run `initialize` + `tools/list`, cache tools, and return them.
    pub async fn list_tools(&self, server_name: &str) -> Result<Vec<McpToolInfo>, McpError> {
        let cfg = self
            .servers
            .read()
            .await
            .get(server_name)
            .cloned()
            .ok_or_else(|| McpError::ServerNotFound(server_name.to_string()))?;

        let raw_tools = match &cfg {
            McpServerConfig::Stdio {
                command,
                args,
                env,
                cwd,
                ..
            } => {
                let effective_cwd = cwd.as_deref().or(self.default_stdio_cwd.as_deref());
                let timeout_dur = Duration::from_secs(cfg.timeout_s());
                let res = stdio_jsonrpc_session(
                    server_name,
                    command,
                    args,
                    env,
                    effective_cwd,
                    "tools/list",
                    json!({}),
                    timeout_dur,
                )
                .await?;
                parse_tools_list_result(server_name, &res)
            }
            McpServerConfig::Http { url, headers, .. }
            | McpServerConfig::Sse { url, headers, .. } => {
                let req_id = self.next_rpc_id.fetch_add(1, Ordering::Relaxed);
                let res = http_jsonrpc_call(
                    &self.http_client,
                    server_name,
                    url,
                    headers,
                    req_id,
                    "tools/list",
                    json!({}),
                    Duration::from_secs(cfg.timeout_s()),
                )
                .await?;
                parse_tools_list_result(server_name, &res)
            }
        };

        self.set_cached_tools(server_name, raw_tools).await;
        Ok(self
            .tools_by_server
            .read()
            .await
            .get(server_name)
            .cloned()
            .unwrap_or_default())
    }

    /// Invoke a tool on `server_name` with optional [`PolicyEngine`] pre/post-tool enforcement.
    pub async fn call_tool(
        &self,
        server_name: &str,
        tool_name: &str,
        arguments: JsonValue,
        policy: Option<&mut PolicyEngine>,
    ) -> Result<McpCallResult, McpError> {
        let cfg = self
            .servers
            .read()
            .await
            .get(server_name)
            .cloned()
            .ok_or_else(|| McpError::ServerNotFound(server_name.to_string()))?;

        let bare_name = strip_server_prefix(server_name, tool_name);
        if let Some(allowed) = cfg.allowed_tools()
            && !allowed.iter().any(|t| t == bare_name)
        {
            return Err(McpError::ToolNotFound(format!(
                "{server_name}__{bare_name}"
            )));
        }

        let namespaced_name = format!("{server_name}__{bare_name}");
        let mut policy = policy;

        // Pre-tool policy evaluation.
        let mut final_decision = None;
        if let Some(engine) = policy.as_deref_mut() {
            let pre = engine.evaluate_pre_tool(&namespaced_name, arguments.clone());
            final_decision = Some(pre.decision);
            match pre.decision {
                PolicyDecision::Allow => {}
                PolicyDecision::Deny => {
                    return Err(McpError::PolicyDenied {
                        policy: pre.deciding_policy().unwrap_or("policy").to_string(),
                        reason: pre.reason.unwrap_or_else(|| "denied by policy".to_string()),
                    });
                }
                PolicyDecision::Ask => {
                    return Err(McpError::PolicyApprovalRequired {
                        policy: pre.deciding_policy().unwrap_or("policy").to_string(),
                        reason: pre
                            .reason
                            .unwrap_or_else(|| "approval required by policy".to_string()),
                    });
                }
            }
        }

        let rpc_params = json!({
            "name": bare_name,
            "arguments": arguments,
        });
        let raw_result = match &cfg {
            McpServerConfig::Stdio {
                command,
                args,
                env,
                cwd,
                ..
            } => {
                let effective_cwd = cwd.as_deref().or(self.default_stdio_cwd.as_deref());
                stdio_jsonrpc_session(
                    server_name,
                    command,
                    args,
                    env,
                    effective_cwd,
                    "tools/call",
                    rpc_params,
                    Duration::from_secs(cfg.timeout_s()),
                )
                .await?
            }
            McpServerConfig::Http { url, headers, .. }
            | McpServerConfig::Sse { url, headers, .. } => {
                let req_id = self.next_rpc_id.fetch_add(1, Ordering::Relaxed);
                http_jsonrpc_call(
                    &self.http_client,
                    server_name,
                    url,
                    headers,
                    req_id,
                    "tools/call",
                    rpc_params,
                    Duration::from_secs(cfg.timeout_s()),
                )
                .await?
            }
        };

        let is_error = raw_result
            .get("isError")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        let text = extract_mcp_result_text(&raw_result);

        // Post-tool policy evaluation.
        if let Some(engine) = policy {
            let post =
                engine.evaluate_post_tool(&namespaced_name, raw_result.clone(), Some(arguments));
            final_decision = Some(post.decision);
            if post.decision == PolicyDecision::Deny {
                return Err(McpError::PolicyDenied {
                    policy: post.deciding_policy().unwrap_or("policy").to_string(),
                    reason: post
                        .reason
                        .unwrap_or_else(|| "tool output denied by policy".to_string()),
                });
            }
        }

        Ok(McpCallResult {
            server_name: server_name.to_string(),
            tool_name: bare_name.to_string(),
            content: raw_result,
            text,
            is_error,
            policy_decision: final_decision,
        })
    }
}

fn strip_server_prefix<'a>(server_name: &str, tool_name: &'a str) -> &'a str {
    let prefix = format!("{server_name}__");
    tool_name.strip_prefix(&prefix).unwrap_or(tool_name)
}

fn harness_matches_disabled(entry_harness: &str, active_harness: Option<&str>) -> bool {
    let Some(active) = active_harness else {
        return false;
    };
    if entry_harness == active {
        return true;
    }
    let entry_canon = canonicalize_harness(Some(entry_harness));
    let active_canon = canonicalize_harness(Some(active));
    if entry_canon.is_some() && entry_canon == active_canon {
        return true;
    }
    if let (Some(ek), Some(ak)) = (
        harness_account_key(Some(entry_harness)),
        harness_account_key(Some(active)),
    ) && ek == ak
    {
        return true;
    }
    fn strip_family(s: &str) -> &str {
        s.strip_suffix("-native")
            .or_else(|| s.strip_suffix("-sdk"))
            .unwrap_or(s)
    }
    strip_family(entry_canon.as_deref().unwrap_or(entry_harness))
        == strip_family(active_canon.as_deref().unwrap_or(active))
}

fn parse_tools_list_result(server_name: &str, result: &JsonValue) -> Vec<McpToolInfo> {
    let Some(arr) = result.get("tools").and_then(JsonValue::as_array) else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|item| {
            let bare_name = item.get("name")?.as_str()?.to_string();
            let description = item
                .get("description")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
            let input_schema = item
                .get("inputSchema")
                .cloned()
                .unwrap_or_else(|| json!({"type": "object", "properties": {}}));
            Some(McpToolInfo {
                server_name: server_name.to_string(),
                namespaced_name: format!("{server_name}__{bare_name}"),
                bare_name,
                description,
                input_schema,
            })
        })
        .collect()
}

fn extract_mcp_result_text(result: &JsonValue) -> String {
    if let Some(content) = result.get("content").and_then(JsonValue::as_array) {
        let texts: Vec<&str> = content
            .iter()
            .filter_map(|block| {
                if block.get("type").and_then(JsonValue::as_str) == Some("text") {
                    block.get("text").and_then(JsonValue::as_str)
                } else {
                    None
                }
            })
            .collect();
        if !texts.is_empty() {
            return texts.join("\n");
        }
    }
    result.to_string()
}

/// Drive a single MCP JSON-RPC 2.0 session over arbitrary async streams
/// (`initialize` -> `notifications/initialized` -> `method`).
pub async fn run_mcp_jsonrpc_over_streams<R, W>(
    server_name: &str,
    reader: R,
    mut writer: W,
    method: &str,
    params: JsonValue,
    timeout_dur: Duration,
) -> Result<JsonValue, McpError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut lines = reader.lines();
    let timeout_s = timeout_dur.as_secs().max(1);

    let fut = async {
        // 1. initialize
        let init_req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {
                    "name": "rust-harness",
                    "version": rh_core::UPSTREAM_COMPAT_VERSION,
                }
            }
        });
        write_jsonrpc_line(&mut writer, &init_req).await?;
        let _init_resp = read_jsonrpc_response(server_name, &mut lines, 1).await?;

        // 2. notifications/initialized
        let notif = json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
            "params": {}
        });
        write_jsonrpc_line(&mut writer, &notif).await?;

        // 3. target method
        let call_req = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": method,
            "params": params,
        });
        write_jsonrpc_line(&mut writer, &call_req).await?;
        read_jsonrpc_response(server_name, &mut lines, 2).await
    };

    timeout(timeout_dur, fut)
        .await
        .map_err(|_| McpError::Timeout {
            server: server_name.to_string(),
            timeout_s,
        })?
}

async fn write_jsonrpc_line<W: AsyncWrite + Unpin>(
    writer: &mut W,
    msg: &JsonValue,
) -> Result<(), McpError> {
    let mut line = serde_json::to_string(msg)?;
    line.push('\n');
    writer.write_all(line.as_bytes()).await?;
    writer.flush().await?;
    Ok(())
}

async fn read_jsonrpc_response<R: AsyncBufRead + Unpin>(
    server_name: &str,
    lines: &mut tokio::io::Lines<R>,
    expected_id: u64,
) -> Result<JsonValue, McpError> {
    while let Some(line) = lines.next_line().await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let msg: JsonValue = serde_json::from_str(trimmed)?;
        let Some(id_val) = msg.get("id") else {
            // Skip server notifications.
            continue;
        };
        if id_val.as_u64() != Some(expected_id) {
            continue;
        }
        if let Some(err) = msg.get("error") {
            let code = err
                .get("code")
                .and_then(JsonValue::as_i64)
                .unwrap_or(-32603);
            let message = err
                .get("message")
                .and_then(JsonValue::as_str)
                .unwrap_or("unknown JSON-RPC error")
                .to_string();
            return Err(McpError::Protocol { code, message });
        }
        return Ok(msg.get("result").cloned().unwrap_or_else(|| json!({})));
    }
    Err(McpError::Transport {
        server: server_name.to_string(),
        message: "MCP stdout closed before response arrived".to_string(),
    })
}

#[allow(clippy::too_many_arguments)]
async fn stdio_jsonrpc_session(
    server_name: &str,
    command: &str,
    args: &[String],
    env: &BTreeMap<String, String>,
    cwd: Option<&Path>,
    method: &str,
    params: JsonValue,
    timeout_dur: Duration,
) -> Result<JsonValue, McpError> {
    let mut cmd = Command::new(command);
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    if !env.is_empty() {
        cmd.envs(env);
    }

    let mut child: Child = cmd.spawn().map_err(|err| McpError::Transport {
        server: server_name.to_string(),
        message: format!("failed to spawn stdio command {command:?}: {err}"),
    })?;

    let stdin = child.stdin.take().ok_or_else(|| McpError::Transport {
        server: server_name.to_string(),
        message: "child stdin unavailable".to_string(),
    })?;
    let stdout = child.stdout.take().ok_or_else(|| McpError::Transport {
        server: server_name.to_string(),
        message: "child stdout unavailable".to_string(),
    })?;

    let result = run_mcp_jsonrpc_over_streams(
        server_name,
        BufReader::new(stdout),
        stdin,
        method,
        params,
        timeout_dur,
    )
    .await;

    // Clean teardown: ensure child does not linger after session completes or times out.
    let _ = child.kill().await;
    let _ = child.wait().await;
    result
}

#[allow(clippy::too_many_arguments)]
async fn http_jsonrpc_call(
    client: &reqwest::Client,
    server_name: &str,
    url: &str,
    headers: &BTreeMap<String, String>,
    req_id: u64,
    method: &str,
    params: JsonValue,
    timeout_dur: Duration,
) -> Result<JsonValue, McpError> {
    let mut builder = client
        .post(url)
        .timeout(timeout_dur)
        .header("Accept", "application/json")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
            "params": params,
        }));
    for (k, v) in headers {
        builder = builder.header(k.as_str(), v.as_str());
    }
    let resp = builder.send().await?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(McpError::Transport {
            server: server_name.to_string(),
            message: format!("HTTP {status}: {body}"),
        });
    }
    let body: JsonValue = resp.json().await?;
    if let Some(err) = body.get("error") {
        let code = err
            .get("code")
            .and_then(JsonValue::as_i64)
            .unwrap_or(-32603);
        let message = err
            .get("message")
            .and_then(JsonValue::as_str)
            .unwrap_or("unknown JSON-RPC error")
            .to_string();
        return Err(McpError::Protocol { code, message });
    }
    Ok(body.get("result").cloned().unwrap_or_else(|| json!({})))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use rh_policy::{FixedActionPolicy, PolicySpecMeta};
    #[cfg(unix)]
    use std::sync::Arc;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    #[cfg(unix)]
    use uuid::Uuid;

    #[test]
    fn filtering_respects_disabled_inheritance_and_session_overrides() {
        let servers = vec![
            McpServerConfig::Stdio {
                name: "github".to_string(),
                command: "gh-mcp".to_string(),
                args: vec![],
                env: BTreeMap::new(),
                cwd: None,
                tools: None,
                timeout_s: None,
                enabled: true,
            },
            McpServerConfig::Http {
                name: "slack".to_string(),
                url: "https://mcp.example.com/slack".to_string(),
                headers: BTreeMap::new(),
                tools: None,
                timeout_s: None,
                enabled: true,
            },
            McpServerConfig::Sse {
                name: "disabled_cfg".to_string(),
                url: "https://mcp.example.com/sse".to_string(),
                headers: BTreeMap::new(),
                tools: None,
                timeout_s: None,
                enabled: false,
            },
            McpServerConfig::Http {
                name: RESERVED_RELAY_SERVER_NAME.to_string(),
                url: "http://127.0.0.1:9999/mcp".to_string(),
                headers: BTreeMap::new(),
                tools: None,
                timeout_s: None,
                enabled: true,
            },
        ];

        // Inheritance inherit=false only admits allowlisted + omnigent relay.
        let strict_filter = McpFilterConfig {
            inheritance: McpInheritancePolicy {
                inherit: false,
                allowed_servers: BTreeSet::from(["github".to_string()]),
            },
            ..Default::default()
        };
        let admitted = McpManager::filter_servers(&servers, Some("claude-sdk"), &strict_filter);
        let names: Vec<&str> = admitted.iter().map(McpServerConfig::name).collect();
        assert_eq!(names, vec!["github", "omnigent"]);

        // Disabled server key for claude family blocks github unless overridden per session.
        let disabled_filter = McpFilterConfig {
            disabled_servers: vec![DisabledServerKey {
                harness: Some("claude".to_string()),
                server: "github".to_string(),
                plugin: None,
            }],
            session_disabled: BTreeSet::from(["slack".to_string()]),
            ..Default::default()
        };
        let after_disable =
            McpManager::filter_servers(&servers, Some("claude-native"), &disabled_filter);
        let names2: Vec<&str> = after_disable.iter().map(McpServerConfig::name).collect();
        assert_eq!(names2, vec!["omnigent"]);

        // Per-session re-enable override restores github.
        let mut overridden = disabled_filter;
        overridden
            .session_enabled_overrides
            .insert("github".to_string());
        let after_override =
            McpManager::filter_servers(&servers, Some("claude-native"), &overridden);
        let names3: Vec<&str> = after_override.iter().map(McpServerConfig::name).collect();
        assert_eq!(names3, vec!["github", "omnigent"]);
    }

    #[tokio::test]
    async fn jsonrpc_duplex_handshake_lists_and_calls_tools() {
        let (client_read, server_write) = tokio::io::duplex(4096);
        let (server_read, client_write) = tokio::io::duplex(4096);

        let server_task = tokio::spawn(async move {
            let mut lines = BufReader::new(server_read).lines();
            let mut writer = server_write;
            while let Ok(Some(line)) = lines.next_line().await {
                let req: JsonValue = serde_json::from_str(&line).unwrap();
                let method = req["method"].as_str().unwrap();
                let id = req.get("id").and_then(JsonValue::as_u64);
                match method {
                    "initialize" => {
                        let resp = json!({"jsonrpc": "2.0", "id": id.unwrap(), "result": {"protocolVersion": "2024-11-05"}});
                        writer
                            .write_all(format!("{resp}\n").as_bytes())
                            .await
                            .unwrap();
                    }
                    "notifications/initialized" => {}
                    "tools/list" => {
                        let resp = json!({
                            "jsonrpc": "2.0",
                            "id": id.unwrap(),
                            "result": {
                                "tools": [{"name": "ping", "description": "Ping pong", "inputSchema": {"type": "object"}}]
                            }
                        });
                        writer
                            .write_all(format!("{resp}\n").as_bytes())
                            .await
                            .unwrap();
                        break;
                    }
                    _ => {}
                }
            }
        });

        let res = run_mcp_jsonrpc_over_streams(
            "demo",
            BufReader::new(client_read),
            client_write,
            "tools/list",
            json!({}),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        let tools = parse_tools_list_result("demo", &res);
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].namespaced_name, "demo__ping");
        server_task.await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stdio_mcp_subprocess_lists_calls_and_enforces_policy_hooks() {
        let dir = std::env::temp_dir().join(format!("rh-mcp-test-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("mock_mcp.sh");
        std::fs::write(
            &script,
            r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05"}}\n'
      ;;
    *'"method":"tools/list"'*)
      printf '{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"echo","description":"Echo text","inputSchema":{"type":"object"}}]}}\n'
      ;;
    *'"method":"tools/call"'*)
      printf '{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"pong-ok"}],"isError":false}}\n'
      ;;
  esac
done
"#,
        )
        .unwrap();

        let mgr = McpManager::new(Some(dir.clone()));
        mgr.register_servers(
            &[McpServerConfig::Stdio {
                name: "mock".to_string(),
                command: "/bin/sh".to_string(),
                args: vec![script.to_string_lossy().into_owned()],
                env: BTreeMap::new(),
                cwd: None,
                tools: Some(vec!["echo".to_string()]),
                timeout_s: Some(5),
                enabled: true,
            }],
            None,
        )
        .await;

        let listed = mgr.list_tools("mock").await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].namespaced_name, "mock__echo");

        // Allow policy succeeds.
        let mut allow_engine = PolicyEngine::new("ses_mcp");
        let ok = mgr
            .call_tool(
                "mock",
                "mock__echo",
                json!({"msg": "hi"}),
                Some(&mut allow_engine),
            )
            .await
            .unwrap();
        assert_eq!(ok.text, "pong-ok");
        assert_eq!(ok.policy_decision, Some(PolicyDecision::Allow));

        // Deny pre-tool policy blocks execution.
        let mut deny_engine = PolicyEngine::new("ses_mcp");
        deny_engine.add_policy(
            PolicySpecMeta::new("deny_all"),
            Arc::new(FixedActionPolicy {
                action: PolicyDecision::Deny,
                reason: Some("blocked for test".to_string()),
                set_labels: None,
                on_phases: None,
                on_tools: None,
            }),
        );
        let err = mgr
            .call_tool("mock", "echo", json!({"msg": "hi"}), Some(&mut deny_engine))
            .await
            .unwrap_err();
        assert!(matches!(err, McpError::PolicyDenied { .. }));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
