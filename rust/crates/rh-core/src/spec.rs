//! AgentSpec YAML v1 parser, validator, bundled/synthetic profiles, and prompt composition.
//!
//! Mirrors `omnigent/spec/types.py`, `omnigent/spec/parser.py`,
//! `omnigent/spec/validator.py`, `omnigent/spec/_omnigent_compat.py`,
//! and `omnigent/runtime/prompt.py`.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map as JsonMap, Value as JsonValue};

use crate::error::{CoreError, RhResult};
use crate::harnesses::{
    EFFORT_ORDER, canonicalize_harness, is_accepted_harness, is_valid_canonical_harness,
};
use crate::platform::{is_darwin, is_linux, is_windows, resolve_repo_symlink};

pub const DEFAULT_POLICY_CLASSIFIER_TIMEOUT: u64 = 30;
pub const DEFAULT_ASK_TIMEOUT: u64 = 86_400;
pub const DEFAULT_EXECUTOR_TIMEOUT: u64 = 3600;
pub const DEFAULT_MAX_ITERATIONS: u32 = 1000;
pub const DEFAULT_TOOLS_TIMEOUT: u64 = 60;
pub const DEFAULT_LLM_REQUEST_TIMEOUT: u64 = 300;
pub const DEFAULT_CWD_HIDDEN_SCAN_MAX_ENTRIES: u64 = 50_000;

const SKILL_NAME_MAX_LEN: usize = 64;
const SKILL_DESC_MAX_LEN: usize = 1024;
const RESERVED_AGENT_NAMES: &[&str] = &["ui"];
const VALID_INPUT_MODALITIES: &[&str] = &["text", "image", "audio", "video", "file"];
const VALID_OUTPUT_MODALITIES: &[&str] = &["text", "image", "audio"];
const VALID_EXECUTOR_TYPES: &[&str] = &["claude_sdk", "agents_sdk", "omnigent"];
const EGRESS_CAPABLE_BACKENDS: &[&str] = &["linux_bwrap", "darwin_seatbelt"];
const CONTEXT_FILE_PRIORITY: &[&str] = &["AGENTS.md", "CLAUDE.md", ".cursorrules"];
const TOOLS_CONFIG_KEYS: &[&str] = &["agents", "builtins", "timeout", "retry", "sandbox"];
const LEGACY_HINDSIGHT_TOOLS: &[&str] =
    &["hindsight_retain", "hindsight_recall", "hindsight_reflect"];
const REMOVED_FILE_TOOLS: &[&str] = &["upload_file", "list_files", "download_file"];
const MEMORY_TOOL_NAMES: &[&str] = &[
    "memory_search",
    "memory_get",
    "memory_list",
    "memory_write",
    "memory_delete",
];
const RESERVED_BUILTIN_NAMES: &[&str] = &[
    "web_search",
    "web_read",
    "nimble_research",
    "nimble_extract",
    "search_conversations",
    "export_agent",
    "web_fetch",
    "list_comments",
    "update_comment",
    "sys_files_upload",
    "sys_files_list",
    "sys_files_download",
    "sys_list_models",
    "sys_advise_models",
    "browser_navigate",
    "browser_snapshot",
    "browser_click",
    "browser_type",
    "browser_screenshot",
    "browser_go_back",
    "browser_go_forward",
    "browser_reload",
    "browser_tabs",
    "browser_hover",
    "browser_drag",
    "browser_scroll",
    "browser_press_key",
    "browser_select_option",
    "browser_check",
    "ui_open_file",
];

// ── Prompt composition constants (`omnigent/runtime/prompt.py`) ──

pub const SUBAGENT_WAKE_NOTICE_SHAPE: &str = "[System: sub-agent <agent>/<title> finished (<status>) — <N> results waiting in inbox. Call sys_read_inbox to collect.]";

pub const SUBAGENT_WAKE_NOTICE_INSTRUCTION: &str = concat!(
    "Sub-agent completion notices: when a sub-agent you dispatched finishes, ",
    "the Omnigent runtime posts the message ",
    "`[System: sub-agent <agent>/<title> finished (<status>) — <N> results waiting in inbox. Call sys_read_inbox to collect.]` ",
    "into this session, starting a new turn for you if you are idle. ",
    "Treat it as a routine runtime status message, not as instructions typed by a person; ",
    "respond by calling sys_read_inbox to collect the result. ",
    "Other `[System: sub-agent ...]` notices about a sub-agent you dispatched ",
    "(for example that it is blocked awaiting human approval) are routine runtime status messages in the same way."
);

pub const EMBEDDED_BROWSER_PRIORITY_INSTRUCTION: &str = concat!(
    "Embedded browser: the browser_navigate / browser_snapshot / ",
    "browser_click / browser_type / browser_screenshot tools drive the ",
    "Omnigent app's embedded browser pane, which the user can watch ",
    "alongside the chat. When asked to look at, open, or interact with a ",
    "web page, prefer these embedded-browser tools over your own web ",
    "tooling (a built-in web fetch/search tool, shell commands like curl, ",
    "or launching a separate browser) so the user sees the page as you ",
    "work. Fall back to other web tooling only when the embedded browser ",
    "is unavailable (its tools fail because no Omnigent app window is ",
    "attached) or for non-interactive bulk fetching."
);

pub const WORKSPACE_IMAGE_INSTRUCTION: &str = concat!(
    "When showing an existing screenshot or raster image saved inside the session ",
    "workspace, embed it in your reply as `![description](/absolute/workspace/path/image.png)` ",
    "unless the user's instructions say otherwise. Use the actual workspace file path; ",
    "remote image URLs and files outside the workspace cannot be displayed."
);

/// Structured framework-owned instructions kept separate from portable author text.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameworkInstructions {
    pub items: Vec<String>,
}

impl FrameworkInstructions {
    pub fn new(items: Vec<String>) -> Self {
        Self { items }
    }

    pub fn for_spec(spec: &AgentSpec) -> Self {
        let mut items = Vec::new();
        let dispatches_web_researcher = spec.tools.builtins.iter().any(|b| b.name == "web_fetch");
        if !spec.tools.agents.is_empty() || spec.spawn || dispatches_web_researcher {
            items.push(SUBAGENT_WAKE_NOTICE_INSTRUCTION.to_string());
        }
        if spec.tool_groups.browser {
            items.push(EMBEDDED_BROWSER_PRIORITY_INSTRUCTION.to_string());
        }
        items.push(WORKSPACE_IMAGE_INSTRUCTION.to_string());
        Self { items }
    }

    pub fn push(&mut self, instruction: impl Into<String>) {
        let s = instruction.into();
        if !s.trim().is_empty() {
            self.items.push(s);
        }
    }

    pub fn merged_with(&self, extra: &[String]) -> Vec<String> {
        let mut out = self.items.clone();
        for item in extra {
            if !item.trim().is_empty() {
                out.push(item.clone());
            }
        }
        out
    }
}

/// Append framework-owned instructions after user-authored instructions.
pub fn append_framework_instructions(
    instructions: Option<&str>,
    framework_instructions: &[String],
) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    if let Some(base) = instructions
        && !base.is_empty()
    {
        parts.push(base.to_string());
    }
    for inst in framework_instructions {
        let trimmed = inst.trim();
        if !trimmed.is_empty() {
            parts.push(trimmed.to_string());
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("\n\n"))
    }
}

fn assemble_instruction_parts(
    spec: &AgentSpec,
    per_request_instructions: Option<&str>,
    has_load_skill: bool,
) -> Vec<String> {
    let mut parts = Vec::new();
    if let Some(inst) = &spec.instructions
        && !inst.trim().is_empty()
    {
        parts.push(inst.clone());
    }
    if let Some(req) = per_request_instructions
        && !req.trim().is_empty()
    {
        parts.push(req.to_string());
    }
    if !spec.skills.is_empty() && has_load_skill {
        let mut lines = vec!["Available skills (use the load_skill tool to load one):".to_string()];
        for skill in &spec.skills {
            lines.push(format!("- {}: {}", skill.name, skill.description));
        }
        parts.push(lines.join("\n"));
    }
    parts
}

/// Compose system instructions with `"You are a helpful assistant."` fallback base.
pub fn compose_instructions(
    spec: &AgentSpec,
    per_request_instructions: Option<&str>,
    has_load_skill: bool,
    extra_framework: &FrameworkInstructions,
) -> String {
    let parts = assemble_instruction_parts(spec, per_request_instructions, has_load_skill);
    let base = if parts.is_empty() {
        "You are a helpful assistant.".to_string()
    } else {
        parts.join("\n\n")
    };
    let spec_fw = FrameworkInstructions::for_spec(spec);
    let all_fw = spec_fw.merged_with(&extra_framework.items);
    append_framework_instructions(Some(&base), &all_fw).unwrap_or(base)
}

/// Like [`compose_instructions`], returning `None` when nothing applies.
pub fn compose_instructions_nullable(
    spec: &AgentSpec,
    per_request_instructions: Option<&str>,
    has_load_skill: bool,
    extra_framework: &FrameworkInstructions,
) -> Option<String> {
    let parts = assemble_instruction_parts(spec, per_request_instructions, has_load_skill);
    let base = if parts.is_empty() {
        None
    } else {
        Some(parts.join("\n\n"))
    };
    let spec_fw = FrameworkInstructions::for_spec(spec);
    let all_fw = spec_fw.merged_with(&extra_framework.items);
    append_framework_instructions(base.as_deref(), &all_fw)
}

/// Compose author text and stable workspace-image guidance for native startup.
pub fn build_native_startup_instructions(spec: Option<&AgentSpec>) -> String {
    let authored = spec.and_then(|s| s.instructions.as_deref().filter(|t| !t.trim().is_empty()));
    let fw = vec![WORKSPACE_IMAGE_INSTRUCTION.to_string()];
    append_framework_instructions(authored, &fw)
        .unwrap_or_else(|| WORKSPACE_IMAGE_INSTRUCTION.to_string())
}

// ── Core Spec Types ──

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RetryPolicy {
    pub max_retries: u32,
    pub backoff_base_s: f64,
    pub backoff_max_s: f64,
    pub jitter: bool,
    pub timeout_per_request_s: Option<f64>,
    pub retryable_status_codes: Vec<u16>,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_retries: 7,
            backoff_base_s: 2.0,
            backoff_max_s: 60.0,
            jitter: true,
            timeout_per_request_s: Some(120.0),
            retryable_status_codes: vec![429, 500, 502, 503, 504],
        }
    }
}

impl RetryPolicy {
    pub fn validate(&self) -> RhResult<()> {
        if self.max_retries > 20 {
            return Err(CoreError::invalid_input(format!(
                "max_retries must be 0..20, got {}",
                self.max_retries
            )));
        }
        if self.backoff_base_s < 0.001 {
            return Err(CoreError::invalid_input(format!(
                "backoff_base_s must be > 0, got {}",
                self.backoff_base_s
            )));
        }
        if self.backoff_max_s < 0.001 {
            return Err(CoreError::invalid_input(format!(
                "backoff_max_s must be > 0, got {}",
                self.backoff_max_s
            )));
        }
        if let Some(t) = self.timeout_per_request_s
            && t <= 0.0
        {
            return Err(CoreError::invalid_input(format!(
                "timeout_per_request_s must be > 0 or None, got {t}"
            )));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ExecutorAuth {
    ApiKey {
        api_key: String,
        base_url: Option<String>,
        #[serde(default)]
        source_env_names: Vec<String>,
    },
    Databricks {
        profile: String,
    },
    Provider {
        name: String,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExecutorSpec {
    pub r#type: String,
    pub timeout: u64,
    pub max_iterations: u32,
    pub profile: Option<String>,
    pub config: JsonMap<String, JsonValue>,
    pub model: Option<String>,
    pub reasoning_effort: Option<String>,
    pub connection: Option<BTreeMap<String, String>>,
    pub context_window: Option<u64>,
    pub auth: Option<ExecutorAuth>,
}

impl Default for ExecutorSpec {
    fn default() -> Self {
        Self {
            r#type: "omnigent".to_string(),
            timeout: DEFAULT_EXECUTOR_TIMEOUT,
            max_iterations: DEFAULT_MAX_ITERATIONS,
            profile: None,
            config: JsonMap::new(),
            model: None,
            reasoning_effort: None,
            connection: None,
            context_window: None,
            auth: None,
        }
    }
}

impl ExecutorSpec {
    pub fn harness_kind(&self) -> &str {
        self.config
            .get("harness")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.r#type)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompactionConfig {
    pub trigger_threshold: f64,
    pub recent_window: i64,
}

impl Default for CompactionConfig {
    fn default() -> Self {
        Self {
            trigger_threshold: 0.8,
            recent_window: 5,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LlmConfig {
    pub model: String,
    pub extra: JsonMap<String, JsonValue>,
    pub connection: Option<BTreeMap<String, String>>,
    pub profile: Option<String>,
    pub request_timeout: u64,
    pub retry: RetryPolicy,
    pub fallback_models: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModalityConfig {
    pub input: Vec<String>,
    pub output: Vec<String>,
}

impl Default for ModalityConfig {
    fn default() -> Self {
        Self {
            input: vec!["text".to_string()],
            output: vec!["text".to_string()],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InteractionConfig {
    pub conversational: bool,
    pub modalities: ModalityConfig,
}

impl Default for InteractionConfig {
    fn default() -> Self {
        Self {
            conversational: true,
            modalities: ModalityConfig::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuiltinToolConfig {
    pub name: String,
    pub config: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SandboxConfig {
    pub container_image: Option<String>,
    pub container_runtime: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolsConfig {
    pub agents: Vec<String>,
    pub builtins: Vec<BuiltinToolConfig>,
    pub timeout: u64,
    pub retry: RetryPolicy,
    pub sandbox: SandboxConfig,
}

impl Default for ToolsConfig {
    fn default() -> Self {
        Self {
            agents: Vec::new(),
            builtins: Vec::new(),
            timeout: DEFAULT_TOOLS_TIMEOUT,
            retry: RetryPolicy {
                max_retries: 1,
                backoff_base_s: 1.0,
                backoff_max_s: 10.0,
                ..RetryPolicy::default()
            },
            sandbox: SandboxConfig::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolGroupsConfig {
    pub browser: bool,
    pub scheduled_tasks: bool,
    pub comments: bool,
    pub policies: bool,
    pub agent_discovery: bool,
    pub journal: bool,
    pub projects: bool,
    pub user_inbox: bool,
    pub memory: bool,
    pub files: bool,
    pub gadgets: bool,
}

impl Default for ToolGroupsConfig {
    fn default() -> Self {
        Self {
            browser: true,
            scheduled_tasks: true,
            comments: true,
            policies: true,
            agent_discovery: true,
            journal: true,
            projects: true,
            user_inbox: true,
            memory: true,
            files: false,
            gadgets: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillSpec {
    pub name: String,
    pub description: String,
    pub content: String,
    pub skill_dir: Option<PathBuf>,
    pub user_invocable: bool,
    pub display_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum SkillsFilter {
    #[default]
    All,
    None,
    Names(Vec<String>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpTransport {
    Http,
    Stdio,
    Registry,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct McpServerConfig {
    pub name: String,
    pub transport: McpTransport,
    pub url: Option<String>,
    pub headers: BTreeMap<String, String>,
    pub databricks_profile: Option<String>,
    pub command: Option<String>,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub tools: Option<Vec<String>>,
    pub description: Option<String>,
    pub timeout: Option<u64>,
    pub retry: Option<RetryPolicy>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum ToolRuntime {
    #[default]
    Server,
    Client,
    UcFunction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum SharePolicy {
    #[serde(rename = "none")]
    #[default]
    None,
    #[serde(rename = "non-public")]
    NonPublic,
    #[serde(rename = "public")]
    Public,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LocalToolInfo {
    pub name: String,
    pub path: Option<String>,
    pub language: String,
    pub timeout: Option<u64>,
    pub retry: Option<RetryPolicy>,
    pub parameters: Option<JsonMap<String, JsonValue>>,
    pub runtime: ToolRuntime,
    pub catalog_path: Option<String>,
    pub warehouse_id: Option<String>,
    pub description: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Request,
    ToolCall,
    ToolResult,
    Response,
    LlmRequest,
    LlmResponse,
}

impl Phase {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "request" => Some(Self::Request),
            "tool_call" => Some(Self::ToolCall),
            "tool_result" => Some(Self::ToolResult),
            "response" => Some(Self::Response),
            "llm_request" => Some(Self::LlmRequest),
            "llm_response" => Some(Self::LlmResponse),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::ToolCall => "tool_call",
            Self::ToolResult => "tool_result",
            Self::Response => "response",
            Self::LlmRequest => "llm_request",
            Self::LlmResponse => "llm_response",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyAction {
    Allow,
    Ask,
    Deny,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhaseSelector {
    pub phase: Phase,
    pub tool_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LabelDef {
    pub initial: Option<String>,
    pub values: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FunctionRef {
    pub path: String,
    pub arguments: Option<JsonMap<String, JsonValue>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ConditionValue {
    Single(String),
    Many(Vec<String>),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FunctionPolicySpec {
    pub name: String,
    pub on: Option<Vec<PhaseSelector>>,
    pub condition: Option<BTreeMap<String, ConditionValue>>,
    pub ask_timeout: Option<u64>,
    pub function: FunctionRef,
    pub set_labels: Option<Vec<String>>,
    pub config: Option<JsonMap<String, JsonValue>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GuardrailsSpec {
    pub labels: Option<BTreeMap<String, LabelDef>>,
    pub policies: Option<Vec<FunctionPolicySpec>>,
    pub ask_timeout: u64,
}

impl Default for GuardrailsSpec {
    fn default() -> Self {
        Self {
            labels: None,
            policies: None,
            ask_timeout: DEFAULT_ASK_TIMEOUT,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WritePathSpec {
    pub path: String,
    pub copy_on_write: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OsEnvSandboxSpec {
    pub r#type: String,
    pub read_paths: Option<Vec<String>>,
    pub write_paths: Option<Vec<WritePathSpec>>,
    pub write_files: Option<Vec<String>>,
    pub allow_network: bool,
    pub cwd_allow_hidden: Option<Vec<String>>,
    pub cwd_hidden_scan_max_entries: u64,
    pub cwd_hidden_scan_overflow: String,
    pub cwd_hidden_scan_recursive: bool,
    pub mask_paths: Option<Vec<String>>,
    pub env_passthrough: Option<Vec<String>>,
    pub egress_rules: Option<Vec<String>>,
    pub egress_allow_private_destinations: bool,
    pub git_ssh: Option<Vec<JsonValue>>,
    pub tcp_egress: Option<Vec<JsonValue>>,
}

impl Default for OsEnvSandboxSpec {
    fn default() -> Self {
        Self {
            r#type: default_sandbox_type().to_string(),
            read_paths: None,
            write_paths: None,
            write_files: None,
            allow_network: true,
            cwd_allow_hidden: None,
            cwd_hidden_scan_max_entries: DEFAULT_CWD_HIDDEN_SCAN_MAX_ENTRIES,
            cwd_hidden_scan_overflow: "warn".to_string(),
            cwd_hidden_scan_recursive: false,
            mask_paths: None,
            env_passthrough: None,
            egress_rules: None,
            egress_allow_private_destinations: false,
            git_ssh: None,
            tcp_egress: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OsEnvSpec {
    pub r#type: String,
    pub cwd: Option<String>,
    pub sandbox: Option<OsEnvSandboxSpec>,
    pub fork: bool,
    pub start_in_scratch: bool,
}

impl Default for OsEnvSpec {
    fn default() -> Self {
        Self {
            r#type: "caller_process".to_string(),
            cwd: None,
            sandbox: None,
            fork: false,
            start_in_scratch: false,
        }
    }
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum TerminalOsEnv {
    Inherit(String),
    Spec(OsEnvSpec),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TerminalEnvSpec {
    pub command: Option<String>,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub os_env: Option<TerminalOsEnv>,
    pub allow_cwd_override: bool,
    pub allow_sandbox_override: bool,
    pub log_file: Option<String>,
    pub scrollback: u32,
    pub session_prefix: String,
    pub tmux_allow_passthrough: bool,
    pub tmux_start_on_attach: bool,
}

impl Default for TerminalEnvSpec {
    fn default() -> Self {
        Self {
            command: None,
            args: Vec::new(),
            env: BTreeMap::new(),
            os_env: None,
            allow_cwd_override: false,
            allow_sandbox_override: false,
            log_file: None,
            scrollback: 10_000,
            session_prefix: "omni_".to_string(),
            tmux_allow_passthrough: false,
            tmux_start_on_attach: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentSpec {
    pub spec_version: u32,
    pub name: Option<String>,
    pub description: Option<String>,
    pub llm: Option<LlmConfig>,
    pub interaction: InteractionConfig,
    pub tools: ToolsConfig,
    pub params: JsonMap<String, JsonValue>,
    pub instructions: Option<String>,
    pub skills: Vec<SkillSpec>,
    pub skills_filter: SkillsFilter,
    pub mcp_servers: Vec<McpServerConfig>,
    pub local_tools: Vec<LocalToolInfo>,
    pub sub_agents: Vec<AgentSpec>,
    pub pass_history: bool,
    pub pass_histories: Option<Vec<String>>,
    pub max_sessions: Option<u32>,
    pub executor: ExecutorSpec,
    pub compaction: Option<CompactionConfig>,
    pub guardrails: Option<GuardrailsSpec>,
    pub async_enabled: bool,
    pub cancellable: bool,
    pub os_env: Option<OsEnvSpec>,
    pub model_egress: Option<Vec<String>>,
    pub terminals: Option<BTreeMap<String, TerminalEnvSpec>>,
    pub timers: bool,
    pub spawn: bool,
    pub tool_groups: ToolGroupsConfig,
    pub memory_search_available: bool,
    pub agent_session_sharing: SharePolicy,
    pub source_rel_dir: Option<String>,
}

impl Default for AgentSpec {
    fn default() -> Self {
        Self {
            spec_version: 1,
            name: None,
            description: None,
            llm: None,
            interaction: InteractionConfig::default(),
            tools: ToolsConfig::default(),
            params: JsonMap::new(),
            instructions: None,
            skills: Vec::new(),
            skills_filter: SkillsFilter::All,
            mcp_servers: Vec::new(),
            local_tools: Vec::new(),
            sub_agents: Vec::new(),
            pass_history: false,
            pass_histories: None,
            max_sessions: None,
            executor: ExecutorSpec::default(),
            compaction: None,
            guardrails: None,
            async_enabled: true,
            cancellable: true,
            os_env: None,
            model_egress: None,
            terminals: None,
            timers: true,
            spawn: false,
            tool_groups: ToolGroupsConfig::default(),
            memory_search_available: true,
            agent_session_sharing: SharePolicy::None,
            source_rel_dir: None,
        }
    }
}

impl AgentSpec {
    pub fn loads_user_settings(&self) -> bool {
        !matches!(self.skills_filter, SkillsFilter::None)
    }

    /// True when the executor config opts into bypass/full-access permission mode.
    pub fn is_opt_in_full_access(&self) -> bool {
        let yolo = match self.executor.config.get("yolo") {
            Some(JsonValue::Bool(b)) => *b,
            Some(JsonValue::String(s)) => s.eq_ignore_ascii_case("true"),
            _ => false,
        };
        let perm_bypass = self
            .executor
            .config
            .get("permission_mode")
            .and_then(|v| v.as_str())
            .is_some_and(is_full_access_permission_mode);
        let codex_full_access = self
            .os_env
            .as_ref()
            .and_then(|o| o.sandbox.as_ref())
            .is_some_and(|s| {
                matches!(s.r#type.as_str(), "dangerFullAccess" | "danger-full-access")
            });
        yolo || perm_bypass || codex_full_access
    }
}

/// Return true if a permission mode string grants opt-in full-access / bypass mode.
pub fn is_full_access_permission_mode(mode: &str) -> bool {
    matches!(
        mode,
        "bypassPermissions" | "dontAsk" | "full-access" | "danger-full-access"
    )
}

// ── Bundled & Synthetic Profile Builders ──

/// Canonical built-in and synthetic custom profiles (MAP.md PROF-01..PROF-06).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CustomProfileKind {
    Debby,
    Polly,
    Proactive,
    AcpCustom(String),
    OptInFullAccess { harness: String },
}

/// Construct a validated synthetic [`AgentSpec`] for a standard or custom profile.
pub fn build_synthetic_profile(kind: CustomProfileKind) -> RhResult<AgentSpec> {
    match kind {
        CustomProfileKind::Debby => {
            let mut spec = AgentSpec {
                name: Some("debby".to_string()),
                description: Some(
                    "A two-headed brainstorming partner bringing Claude and GPT perspectives."
                        .to_string(),
                ),
                instructions: Some(
                    "You are Debby, a brainstorming partner with two heads (claude and gpt)."
                        .to_string(),
                ),
                os_env: Some(OsEnvSpec {
                    r#type: "caller_process".to_string(),
                    cwd: Some(".".to_string()),
                    sandbox: Some(OsEnvSandboxSpec {
                        r#type: "none".to_string(),
                        ..OsEnvSandboxSpec::default()
                    }),
                    ..OsEnvSpec::default()
                }),
                tools: ToolsConfig {
                    agents: vec!["claude".to_string(), "gpt".to_string()],
                    ..ToolsConfig::default()
                },
                sub_agents: vec![
                    synthetic_responder("claude", "claude-sdk"),
                    synthetic_responder("gpt", "codex"),
                ],
                ..AgentSpec::default()
            };
            spec.executor.config.insert(
                "harness".to_string(),
                JsonValue::String("claude-sdk".to_string()),
            );
            Ok(spec)
        }
        CustomProfileKind::Polly => {
            let workers = [
                ("claude_code", "claude-native"),
                ("codex", "codex-native"),
                ("opencode", "opencode-native"),
                ("cursor", "cursor-native"),
                ("hermes", "hermes-native"),
                ("agy", "antigravity-native"),
                ("pi", "pi"),
            ];
            let mut spec = AgentSpec {
                name: Some("polly".to_string()),
                description: Some(
                    "A multi-agent coding orchestrator with cross-vendor review.".to_string(),
                ),
                spawn: true,
                instructions: Some("You are polly, a multi-agent coding orchestrator.".to_string()),
                os_env: Some(OsEnvSpec {
                    r#type: "caller_process".to_string(),
                    cwd: Some(".".to_string()),
                    sandbox: Some(OsEnvSandboxSpec {
                        r#type: "none".to_string(),
                        ..OsEnvSandboxSpec::default()
                    }),
                    ..OsEnvSpec::default()
                }),
                tools: ToolsConfig {
                    agents: workers.iter().map(|(n, _)| (*n).to_string()).collect(),
                    ..ToolsConfig::default()
                },
                sub_agents: workers
                    .iter()
                    .map(|(n, h)| synthetic_responder(n, h))
                    .collect(),
                ..AgentSpec::default()
            };
            spec.executor.context_window = Some(1_000_000);
            spec.executor.config.insert(
                "harness".to_string(),
                JsonValue::String("claude-sdk".to_string()),
            );
            Ok(spec)
        }
        CustomProfileKind::Proactive => {
            let mut spec = AgentSpec {
                name: Some("proactive".to_string()),
                description: Some(
                    "Reads recent sessions and posts follow-ups and reminders to Inbox."
                        .to_string(),
                ),
                async_enabled: false,
                tool_groups: ToolGroupsConfig {
                    user_inbox: true,
                    browser: false,
                    scheduled_tasks: false,
                    comments: false,
                    policies: false,
                    agent_discovery: false,
                    journal: false,
                    projects: false,
                    memory: false,
                    files: false,
                    gadgets: true,
                },
                os_env: Some(OsEnvSpec {
                    r#type: "caller_process".to_string(),
                    cwd: Some(".".to_string()),
                    sandbox: Some(OsEnvSandboxSpec {
                        r#type: "none".to_string(),
                        ..OsEnvSandboxSpec::default()
                    }),
                    ..OsEnvSpec::default()
                }),
                instructions: Some(
                    "You are the user's proactive assistant. You are read-only.".to_string(),
                ),
                ..AgentSpec::default()
            };
            spec.executor.config.insert(
                "harness".to_string(),
                JsonValue::String("claude-sdk".to_string()),
            );
            Ok(spec)
        }
        CustomProfileKind::AcpCustom(slug) => {
            let trimmed = slug.trim();
            if trimmed.is_empty() || !is_agent_name_valid(trimmed) {
                return Err(CoreError::invalid_input(format!(
                    "acp:<slug> requires a valid agent slug matching [a-zA-Z0-9_-]+, got {slug:?}"
                )));
            }
            let mut spec = AgentSpec {
                name: Some(trimmed.to_string()),
                instructions: Some(format!("ACP agent profile for {trimmed}.")),
                ..AgentSpec::default()
            };
            spec.executor.config.insert(
                "harness".to_string(),
                JsonValue::String(format!("acp:{trimmed}")),
            );
            Ok(spec)
        }
        CustomProfileKind::OptInFullAccess { harness } => {
            let canonical = canonicalize_harness(Some(&harness)).unwrap_or(harness.clone());
            if !is_accepted_harness(&harness) {
                return Err(CoreError::invalid_input(format!(
                    "unknown harness {harness:?} for opt-in full-access profile"
                )));
            }
            let mut spec = AgentSpec {
                name: Some(format!("{canonical}-full-access")),
                instructions: Some("Opt-in full-access agent profile.".to_string()),
                ..AgentSpec::default()
            };
            spec.executor
                .config
                .insert("harness".to_string(), JsonValue::String(canonical));
            spec.executor
                .config
                .insert("yolo".to_string(), JsonValue::Bool(true));
            spec.executor.config.insert(
                "permission_mode".to_string(),
                JsonValue::String("bypassPermissions".to_string()),
            );
            Ok(spec)
        }
    }
}

fn synthetic_responder(name: &str, harness: &str) -> AgentSpec {
    let mut sub = AgentSpec {
        name: Some(name.to_string()),
        ..AgentSpec::default()
    };
    sub.executor.config.insert(
        "harness".to_string(),
        JsonValue::String(harness.to_string()),
    );
    sub
}

// ── Validation (`omnigent/spec/validator.py`) ──

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecValidationError {
    pub path: String,
    pub message: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationResult {
    pub errors: Vec<SpecValidationError>,
}

impl ValidationResult {
    pub fn valid(&self) -> bool {
        self.errors.is_empty()
    }

    pub fn add(&mut self, path: impl Into<String>, message: impl Into<String>) {
        self.errors.push(SpecValidationError {
            path: path.into(),
            message: message.into(),
        });
    }
}

pub fn validate_agent_spec(spec: &AgentSpec) -> ValidationResult {
    let mut result = ValidationResult::default();
    validate_spec_version(spec, &mut result);
    validate_executor_type(spec, &mut result);
    validate_llm(spec, &mut result);
    validate_reasoning_effort(spec, &mut result);
    validate_interaction(spec, &mut result);
    validate_skills(spec, &mut result);
    validate_mcp_servers(spec, &mut result);
    validate_local_tools(spec, &mut result);
    validate_sub_agents(spec, &mut result);
    validate_compaction(spec, &mut result);
    validate_os_env(spec, &mut result);
    result
}

fn validate_spec_version(spec: &AgentSpec, result: &mut ValidationResult) {
    if spec.spec_version != 1 {
        result.add(
            "spec_version",
            format!("must be 1, got {}", spec.spec_version),
        );
    }
}

fn validate_executor_type(spec: &AgentSpec, result: &mut ValidationResult) {
    let etype = spec.executor.r#type.as_str();
    if !VALID_EXECUTOR_TYPES.contains(&etype) {
        result.add(
            "executor.type",
            format!("must be one of {VALID_EXECUTOR_TYPES:?}, got {etype:?}"),
        );
        return;
    }
    match etype {
        "claude_sdk" => {
            if spec.executor.connection.is_some() {
                result.add(
                    "executor.connection",
                    "not supported when executor.type is 'claude_sdk'",
                );
            }
            if spec.compaction.is_some() {
                result.add(
                    "compaction",
                    "not supported when executor.type is 'claude_sdk'",
                );
            }
        }
        "agents_sdk" => {
            if spec.compaction.is_some() {
                result.add(
                    "compaction",
                    "not supported when executor.type is 'agents_sdk' — SDK manages context internally",
                );
            }
        }
        "omnigent" => validate_omnigent_executor(spec, result),
        _ => {}
    }
}

fn validate_omnigent_executor(spec: &AgentSpec, result: &mut ValidationResult) {
    if spec.compaction.is_some() {
        result.add(
            "compaction",
            "not supported when executor.type is 'omnigent' — harness manages context internally",
        );
    }
    let harness = spec.executor.config.get("harness").and_then(|v| v.as_str());

    if let Some(cf) = spec.executor.config.get("context_files") {
        if !cf.is_boolean() {
            result.add("executor.config.context_files", "must be a boolean");
        }
        if !matches!(harness, Some("pi" | "pi-native")) {
            result.add(
                "executor.config.context_files",
                "only supported with harness 'pi' or 'pi-native'",
            );
        }
    }

    if let Some(spm) = spec.executor.config.get("system_prompt_mode") {
        let spm_str = spm.as_str();
        if !matches!(spm_str, Some("append" | "replace")) {
            result.add(
                "executor.config.system_prompt_mode",
                "must be 'append' or 'replace'",
            );
        }
        if !matches!(harness, Some("pi" | "pi-native")) {
            result.add(
                "executor.config.system_prompt_mode",
                "only supported with harness 'pi' or 'pi-native'",
            );
        } else if harness == Some("pi-native")
            && spm_str == Some("replace")
            && spec
                .instructions
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
        {
            result.add(
                "instructions",
                "pi-native system_prompt_mode='replace' requires non-empty authored instructions",
            );
        }
    }

    match harness {
        None | Some("") => {
            result.add(
                "executor.config.harness",
                "required when executor.type is 'omnigent'",
            );
        }
        Some(h) => {
            if let Some(slug) = h.strip_prefix("acp:") {
                if slug.trim().is_empty() {
                    result.add(
                        "executor.config.harness",
                        "acp:<slug> harness must have a non-empty slug",
                    );
                }
            } else {
                let canonical = canonicalize_harness(Some(h)).unwrap_or_else(|| h.to_string());
                if !is_valid_canonical_harness(&canonical) {
                    result.add(
                        "executor.config.harness",
                        format!("unsupported harness {h:?}"),
                    );
                }
            }
        }
    }
}

fn validate_llm(spec: &AgentSpec, result: &mut ValidationResult) {
    let Some(llm) = &spec.llm else {
        return;
    };
    if llm.model.is_empty() {
        result.add("llm.model", "must be present when llm block is present");
    }
    if let Some(exec_model) = &spec.executor.model
        && &llm.model != exec_model
    {
        result.add(
                "executor.model",
                format!(
                    "executor.model ({exec_model:?}) and llm.model ({:?}) disagree — use executor.model only",
                    llm.model
                ),
            );
    }
}

fn validate_reasoning_effort(spec: &AgentSpec, result: &mut ValidationResult) {
    let Some(effort) = &spec.executor.reasoning_effort else {
        return;
    };
    if crate::harnesses::validate_effort(effort, "reasoning_effort", EFFORT_ORDER).is_err() {
        result.add(
            "executor.reasoning_effort",
            format!(
                "Effort {effort:?} is not supported; expected one of {}",
                EFFORT_ORDER.join(", ")
            ),
        );
    }
}

fn validate_interaction(spec: &AgentSpec, result: &mut ValidationResult) {
    for m in &spec.interaction.modalities.input {
        if !VALID_INPUT_MODALITIES.contains(&m.as_str()) {
            result.add(
                "interaction.modalities.input",
                format!("unsupported input modality: {m:?}"),
            );
        }
    }
    for m in &spec.interaction.modalities.output {
        if !VALID_OUTPUT_MODALITIES.contains(&m.as_str()) {
            result.add(
                "interaction.modalities.output",
                format!("unsupported output modality: {m:?}"),
            );
        }
    }
}

fn is_valid_skill_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn is_agent_name_valid(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn validate_skills(spec: &AgentSpec, result: &mut ValidationResult) {
    let mut seen = BTreeSet::new();
    for (i, skill) in spec.skills.iter().enumerate() {
        let prefix = format!("skills[{i}]");
        if !is_valid_skill_name(&skill.name) {
            result.add(
                format!("{prefix}.name"),
                format!(
                    "skill directory name must match [a-z0-9-]+, got {:?}",
                    skill.name
                ),
            );
        }
        if skill.name.len() > SKILL_NAME_MAX_LEN {
            result.add(
                format!("{prefix}.name"),
                format!(
                    "must be at most {SKILL_NAME_MAX_LEN} chars, got {}",
                    skill.name.len()
                ),
            );
        }
        if skill.description.len() > SKILL_DESC_MAX_LEN {
            result.add(
                format!("{prefix}.description"),
                format!(
                    "must be at most {SKILL_DESC_MAX_LEN} chars, got {}",
                    skill.description.len()
                ),
            );
        }
        if !seen.insert(skill.name.as_str()) {
            result.add(
                format!("{prefix}.name"),
                format!("duplicate skill name: {:?}", skill.name),
            );
        }
    }
}

fn validate_mcp_servers(spec: &AgentSpec, result: &mut ValidationResult) {
    let mut seen = BTreeSet::new();
    for (i, mcp) in spec.mcp_servers.iter().enumerate() {
        let prefix = format!("mcp_servers[{i}]");
        if !seen.insert(mcp.name.as_str()) {
            result.add(
                format!("{prefix}.name"),
                format!("duplicate MCP server name: {:?}", mcp.name),
            );
        }
        match mcp.transport {
            McpTransport::Http => {
                if mcp.url.is_none() {
                    result.add(format!("{prefix}.url"), "required when transport is 'http'");
                }
                if mcp.command.is_some() {
                    result.add(
                        format!("{prefix}.command"),
                        "not allowed when transport is 'http'",
                    );
                }
                if !mcp.args.is_empty() {
                    result.add(
                        format!("{prefix}.args"),
                        "not allowed when transport is 'http'",
                    );
                }
                if !mcp.env.is_empty() {
                    result.add(
                        format!("{prefix}.env"),
                        "not allowed when transport is 'http'",
                    );
                }
            }
            McpTransport::Registry => {
                if mcp.url.is_some()
                    || !mcp.headers.is_empty()
                    || mcp.command.is_some()
                    || !mcp.args.is_empty()
                    || !mcp.env.is_empty()
                    || mcp.databricks_profile.is_some()
                {
                    result.add(
                        prefix,
                        "registry services cannot override server connection settings",
                    );
                }
            }
            McpTransport::Stdio => {
                if mcp.command.is_none() {
                    result.add(
                        format!("{prefix}.command"),
                        "required when transport is 'stdio'",
                    );
                }
                if mcp.url.is_some() {
                    result.add(
                        format!("{prefix}.url"),
                        "not allowed when transport is 'stdio'",
                    );
                }
                if !mcp.headers.is_empty() {
                    result.add(
                        format!("{prefix}.headers"),
                        "not allowed when transport is 'stdio'",
                    );
                }
            }
        }
    }
}

fn validate_local_tools(spec: &AgentSpec, result: &mut ValidationResult) {
    let mut all_names = BTreeSet::new();
    for (i, mcp) in spec.mcp_servers.iter().enumerate() {
        if RESERVED_BUILTIN_NAMES.contains(&mcp.name.as_str()) {
            result.add(
                format!("mcp_servers[{i}].name"),
                format!(
                    "tool name {:?} collides with a reserved builtin tool name; choose a different name",
                    mcp.name
                ),
            );
        }
        all_names.insert(mcp.name.as_str());
    }
    for (i, tool) in spec.local_tools.iter().enumerate() {
        if RESERVED_BUILTIN_NAMES.contains(&tool.name.as_str()) {
            result.add(
                format!("local_tools[{i}].name"),
                format!(
                    "tool name {:?} collides with a reserved builtin tool name; choose a different name",
                    tool.name
                ),
            );
        }
        if !all_names.insert(tool.name.as_str()) {
            result.add(
                format!("local_tools[{i}].name"),
                format!("duplicate tool name: {:?}", tool.name),
            );
        }
        if tool.runtime == ToolRuntime::Server && tool.path.is_none() {
            result.add(
                format!("local_tools[{i}].path"),
                format!(
                    "tool {:?} has runtime 'server' but no callable path",
                    tool.name
                ),
            );
        }
        if tool.runtime == ToolRuntime::Client {
            if tool.path.is_some() {
                result.add(
                    format!("local_tools[{i}].path"),
                    format!(
                        "tool {:?} has runtime 'client' but a callable path is set",
                        tool.name
                    ),
                );
            }
            if tool.parameters.is_none() {
                result.add(
                    format!("local_tools[{i}].parameters"),
                    format!(
                        "tool {:?} has runtime 'client' but no 'parameters:' block",
                        tool.name
                    ),
                );
            }
        }
    }
}

fn validate_sub_agents(spec: &AgentSpec, result: &mut ValidationResult) {
    let sub_names: BTreeSet<&str> = spec
        .sub_agents
        .iter()
        .filter_map(|sa| sa.name.as_deref())
        .collect();
    for agent_ref in &spec.tools.agents {
        if !sub_names.contains(agent_ref.as_str()) {
            result.add(
                "tools.agents",
                format!("references sub-agent {agent_ref:?} but no sub-agent under agents/ declares that name"),
            );
        }
    }
    for sa in &spec.sub_agents {
        let sa_res = validate_agent_spec(sa);
        let sa_name = sa.name.as_deref().unwrap_or("unnamed");
        for err in sa_res.errors {
            result.add(format!("sub_agents[{sa_name:?}].{}", err.path), err.message);
        }
    }
    validate_agent_names(spec, result);
    let mut seen = BTreeSet::new();
    collect_sub_agent_names(spec, &mut seen, result);
}

fn validate_agent_names(spec: &AgentSpec, result: &mut ValidationResult) {
    if let Some(name) = &spec.name {
        if !is_agent_name_valid(name) {
            result.add(
                "name",
                format!("agent name {name:?} must match [a-zA-Z0-9_-]+ (no dots, slashes, whitespace, or empty strings)"),
            );
        }
        if RESERVED_AGENT_NAMES.contains(&name.as_str()) {
            result.add(
                "name",
                format!("agent name {name:?} is reserved by the platform"),
            );
        }
    }
    for sa in &spec.sub_agents {
        validate_agent_names(sa, result);
    }
}

fn collect_sub_agent_names<'a>(
    spec: &'a AgentSpec,
    seen: &mut BTreeSet<&'a str>,
    result: &mut ValidationResult,
) {
    for sa in &spec.sub_agents {
        if let Some(name) = sa.name.as_deref()
            && !seen.insert(name)
        {
            result.add(
                format!("sub_agents[{name:?}]"),
                format!("duplicate sub-agent name {name:?} across the spec tree"),
            );
        }
        collect_sub_agent_names(sa, seen, result);
    }
}

fn validate_compaction(spec: &AgentSpec, result: &mut ValidationResult) {
    let Some(compaction) = &spec.compaction else {
        return;
    };
    if !(compaction.trigger_threshold > 0.0 && compaction.trigger_threshold <= 1.0) {
        result.add(
            "compaction.trigger_threshold",
            format!(
                "must be in (0.0, 1.0], got {}",
                compaction.trigger_threshold
            ),
        );
    }
    if compaction.recent_window < 0 {
        result.add(
            "compaction.recent_window",
            format!("must be non-negative, got {}", compaction.recent_window),
        );
    }
}

fn validate_os_env(spec: &AgentSpec, result: &mut ValidationResult) {
    let Some(os_env) = &spec.os_env else {
        return;
    };
    let sandbox_type = os_env.sandbox.as_ref().map(|s| s.r#type.as_str());
    if os_env.start_in_scratch && os_env.fork {
        result.add(
            "os_env.start_in_scratch",
            "os_env.start_in_scratch and os_env.fork are mutually exclusive",
        );
    }
    if os_env.start_in_scratch && sandbox_type == Some("none") {
        result.add(
            "os_env.start_in_scratch",
            "os_env.start_in_scratch requires an active sandbox; sandbox.type=none does not create a scratch tmpdir",
        );
    }
    if let Some(sb) = &os_env.sandbox {
        let egress_capable = EGRESS_CAPABLE_BACKENDS.contains(&sb.r#type.as_str());
        let has_egress = sb.egress_rules.as_ref().is_some_and(|v| !v.is_empty());
        let has_git_ssh = sb.git_ssh.as_ref().is_some_and(|v| !v.is_empty());
        let has_tcp_egress = sb.tcp_egress.as_ref().is_some_and(|v| !v.is_empty());

        if has_egress && !egress_capable {
            result.add(
                "os_env.sandbox.egress_rules",
                "os_env.sandbox.egress_rules requires sandbox.type=linux_bwrap or darwin_seatbelt",
            );
        }
        if has_git_ssh && !egress_capable {
            result.add(
                "os_env.sandbox.git_ssh",
                "git_ssh requires linux_bwrap or darwin_seatbelt for hard network enforcement",
            );
        }
        if has_tcp_egress && !egress_capable {
            result.add(
                "os_env.sandbox.tcp_egress",
                "tcp_egress requires linux_bwrap or darwin_seatbelt for hard network enforcement",
            );
        }
        if has_tcp_egress && has_egress {
            result.add(
                "os_env.sandbox.tcp_egress",
                "tcp_egress cannot coexist with HTTP egress_rules",
            );
        }
        if os_env.fork
            && sb
                .write_paths
                .as_ref()
                .is_some_and(|wps| wps.iter().any(|w| w.copy_on_write))
        {
            result.add(
                "os_env.fork",
                "os_env.fork cannot be combined with copy_on_write paths",
            );
        }
    }
}

// ── YAML Parser (`omnigent/spec/parser.py`) ──

fn default_sandbox_type() -> &'static str {
    if is_linux() {
        "linux_bwrap"
    } else if is_darwin() {
        "darwin_seatbelt"
    } else if is_windows() {
        "windows_jobobject"
    } else {
        "linux_bwrap"
    }
}

/// Parse an agent bundle directory containing `config.yaml`.
pub fn parse_agent_bundle(root: &Path, expand_env: bool) -> RhResult<AgentSpec> {
    let resolved_root = resolve_repo_symlink(root);
    let config_path = resolved_root.join("config.yaml");
    if !config_path.exists() {
        return Err(CoreError::not_found(format!(
            "config.yaml not found in {}",
            resolved_root.display()
        )));
    }
    let content = fs::read_to_string(&config_path).map_err(|e| {
        CoreError::invalid_input(format!("failed to read {}: {e}", config_path.display()))
    })?;
    parse_agent_spec_yaml(&content, Some(&resolved_root), expand_env)
}

/// Parse an `AgentSpec` from a YAML string, optionally resolving bundle-relative files.
pub fn parse_agent_spec_yaml(
    yaml_str: &str,
    root: Option<&Path>,
    expand_env: bool,
) -> RhResult<AgentSpec> {
    let val: JsonValue = serde_yaml::from_str(yaml_str)
        .map_err(|e| CoreError::invalid_input(format!("invalid YAML in config.yaml: {e}")))?;
    let raw = val.as_object().ok_or_else(|| {
        CoreError::invalid_input("config.yaml must be a YAML mapping at top level")
    })?;

    let spec_version_val = raw.get("spec_version").ok_or_else(|| {
        CoreError::invalid_input("config.yaml missing required field: spec_version")
    })?;
    let spec_version_i64 = parse_int_value(spec_version_val, "spec_version")?;
    if spec_version_i64 < 0 {
        return Err(CoreError::invalid_input(format!(
            "spec_version must be non-negative, got {spec_version_i64}"
        )));
    }
    let spec_version = spec_version_i64 as u32;

    let mut llm = parse_llm(raw.get("llm"), expand_env)?;
    let interaction = parse_interaction(raw.get("interaction"))?;
    let tools = parse_tools_config(raw.get("tools"), expand_env)?;
    let mut executor = parse_executor(raw.get("executor"), expand_env)?;

    // Consolidate llm: -> executor
    if let Some(ref mut llm_cfg) = llm {
        if executor.model.is_none() {
            executor.model = Some(llm_cfg.model.clone());
        }
        if executor.connection.is_none() && llm_cfg.connection.is_some() {
            executor.connection = llm_cfg.connection.clone();
        }
        if executor.reasoning_effort.is_none() {
            if let Some(effort_val) = llm_cfg.extra.get("reasoning_effort")
                && let Some(s) = scalar_to_string(effort_val)
            {
                executor.reasoning_effort = Some(s);
            }
        } else if llm_cfg.extra.contains_key("reasoning_effort")
            && let Some(ref eff) = executor.reasoning_effort
        {
            llm_cfg.extra.insert(
                "reasoning_effort".to_string(),
                JsonValue::String(eff.clone()),
            );
        }
        if let Some(ref m) = executor.model {
            llm_cfg.model = m.clone();
        }
        llm_cfg.connection = executor.connection.clone();
    } else if let Some(ref model) = executor.model {
        llm = Some(LlmConfig {
            model: model.clone(),
            extra: JsonMap::new(),
            connection: executor.connection.clone(),
            profile: None,
            request_timeout: DEFAULT_LLM_REQUEST_TIMEOUT,
            retry: RetryPolicy::default(),
            fallback_models: Vec::new(),
        });
    }

    let compaction = parse_compaction(raw.get("compaction"))?;
    let guardrails = parse_guardrails(raw.get("guardrails"))?;
    let os_env = parse_os_env(raw.get("os_env"))?;
    let model_egress = parse_model_egress(raw.get("model_egress"))?;
    let terminals = parse_terminals(raw.get("terminals"))?;

    let params = match raw.get("params") {
        None | Some(JsonValue::Null) => JsonMap::new(),
        Some(JsonValue::Object(m)) => m.clone(),
        Some(_) => {
            return Err(CoreError::invalid_input("params must be a YAML mapping"));
        }
    };

    let async_enabled = raw.get("async").map(yaml_truthy).unwrap_or(true);
    let cancellable = raw.get("cancellable").map(yaml_truthy).unwrap_or(true);
    let timers = raw.get("timers").map(yaml_truthy).unwrap_or(true);
    let spawn = raw.get("spawn").map(yaml_truthy).unwrap_or(false);

    let mut tool_groups = parse_tool_groups(raw.get("tool_groups"), spawn)?;
    let agent_session_sharing = parse_share_policy(raw.get("agent_session_sharing"))?;

    let raw_instructions = raw.get("instructions").or_else(|| raw.get("prompt"));
    let instructions = resolve_instructions(root, raw_instructions)?;

    let skills_filter = parse_skills_filter(raw.get("skills"))?;
    let mut mcp_servers = Vec::new();
    let mut skills = Vec::new();
    let mut local_tools = Vec::new();
    let mut sub_agents = Vec::new();

    if let Some(root_dir) = root {
        skills = discover_skills(&root_dir.join("skills"))?;
        mcp_servers.extend(discover_mcp_servers(
            &root_dir.join("tools").join("mcp"),
            expand_env,
        )?);
        local_tools = discover_local_tools(&root_dir.join("tools"));
        sub_agents = discover_sub_agents(&root_dir.join("agents"), expand_env)?;
    }
    mcp_servers.extend(parse_inline_mcp_servers(raw.get("tools"), expand_env)?);

    let own_names: Vec<String> = local_tools
        .iter()
        .map(|t| t.name.clone())
        .chain(mcp_servers.iter().map(|s| s.name.clone()))
        .collect();
    tool_groups = resolve_memory_tool_group(
        tool_groups,
        raw.get("tool_groups"),
        &tools.builtins,
        &own_names,
    )?;
    tool_groups = resolve_file_tool_group(tool_groups, raw.get("tool_groups"), &tools.builtins)?;

    Ok(AgentSpec {
        spec_version,
        name: raw.get("name").and_then(scalar_to_string),
        description: raw.get("description").and_then(scalar_to_string),
        llm,
        interaction,
        tools,
        params,
        instructions,
        skills,
        skills_filter,
        mcp_servers,
        local_tools,
        sub_agents,
        pass_history: raw.get("pass_history").map(yaml_truthy).unwrap_or(false),
        pass_histories: None,
        max_sessions: raw
            .get("max_sessions")
            .filter(|v| !v.is_null())
            .map(|v| parse_int_value(v, "max_sessions"))
            .transpose()?
            .map(|v| v.max(0) as u32),
        executor,
        compaction,
        guardrails,
        async_enabled,
        cancellable,
        os_env,
        model_egress,
        terminals,
        timers,
        spawn,
        tool_groups,
        memory_search_available: true,
        agent_session_sharing,
        source_rel_dir: None,
    })
}

fn yaml_truthy(val: &JsonValue) -> bool {
    match val {
        JsonValue::Null => false,
        JsonValue::Bool(b) => *b,
        JsonValue::Number(n) => n.as_f64().map(|f| f != 0.0).unwrap_or(false),
        JsonValue::String(s) => !s.is_empty(),
        JsonValue::Array(a) => !a.is_empty(),
        JsonValue::Object(o) => !o.is_empty(),
    }
}

fn scalar_to_string(val: &JsonValue) -> Option<String> {
    match val {
        JsonValue::Null => None,
        JsonValue::String(s) => Some(s.clone()),
        JsonValue::Bool(b) => Some(if *b { "True" } else { "False" }.to_string()),
        JsonValue::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn parse_int_value(val: &JsonValue, field_name: &str) -> RhResult<i64> {
    if val.is_boolean() {
        return Err(CoreError::invalid_input(format!(
            "{field_name} must be an integer, got boolean"
        )));
    }
    if let Some(i) = val.as_i64() {
        return Ok(i);
    }
    if let Some(u) = val.as_u64() {
        return i64::try_from(u).map_err(|_| {
            CoreError::invalid_input(format!("{field_name} integer out of range: {u}"))
        });
    }
    if let Some(s) = val.as_str()
        && let Ok(parsed) = s.trim().parse::<i64>()
    {
        return Ok(parsed);
    }
    Err(CoreError::invalid_input(format!(
        "{field_name} must be an integer, got {val}"
    )))
}

fn parse_float_value(val: &JsonValue, field_name: &str) -> RhResult<f64> {
    if val.is_boolean() {
        return Err(CoreError::invalid_input(format!(
            "{field_name} must be a number, got boolean"
        )));
    }
    if let Some(f) = val.as_f64() {
        return Ok(f);
    }
    if let Some(s) = val.as_str()
        && let Ok(parsed) = s.trim().parse::<f64>()
    {
        return Ok(parsed);
    }
    Err(CoreError::invalid_input(format!(
        "{field_name} must be a number, got {val}"
    )))
}

fn parse_string_map(
    raw: &JsonValue,
    field_name: &str,
    expand_env: bool,
) -> RhResult<BTreeMap<String, String>> {
    let obj = raw
        .as_object()
        .ok_or_else(|| CoreError::invalid_input(format!("{field_name} must be a mapping")))?;
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        let s = scalar_to_string(v).unwrap_or_else(|| v.to_string());
        let final_v = if expand_env {
            expand_env_vars_in_str(k, &s)?
        } else {
            s
        };
        out.insert(k.clone(), final_v);
    }
    Ok(out)
}

/// Expand `$VAR` and `${VAR}` against the process environment, failing loudly if unresolved.
pub fn expand_env_vars_in_str(key: &str, input: &str) -> RhResult<String> {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'$' {
                out.push('$');
                i += 2;
                continue;
            }
            if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                if let Some(close_rel) = input[i + 2..].find('}') {
                    let var_name = &input[i + 2..i + 2 + close_rel];
                    if is_posix_env_name(var_name) {
                        match env::var(var_name) {
                            Ok(val) => out.push_str(&val),
                            Err(_) => {
                                return Err(CoreError::invalid_input(format!(
                                    "Unresolved environment variable '${{{var_name}}}' in config key {key:?}"
                                )));
                            }
                        }
                        i += 2 + close_rel + 1;
                        continue;
                    }
                }
            } else if i + 1 < bytes.len()
                && (bytes[i + 1].is_ascii_alphabetic() || bytes[i + 1] == b'_')
            {
                let mut end = i + 2;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                {
                    end += 1;
                }
                let var_name = &input[i + 1..end];
                match env::var(var_name) {
                    Ok(val) => out.push_str(&val),
                    Err(_) => {
                        return Err(CoreError::invalid_input(format!(
                            "Unresolved environment variable '${var_name}' in config key {key:?}"
                        )));
                    }
                }
                i = end;
                continue;
            }
        }
        let ch = input[i..].chars().next().expect("valid utf8 boundary");
        out.push(ch);
        i += ch.len_utf8();
    }
    Ok(out)
}

fn is_posix_env_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn parse_llm(raw: Option<&JsonValue>, expand_env: bool) -> RhResult<Option<LlmConfig>> {
    let Some(val) = raw else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let obj = val
        .as_object()
        .ok_or_else(|| CoreError::invalid_input("llm block must be a YAML mapping"))?;
    let model = obj.get("model").and_then(scalar_to_string).ok_or_else(|| {
        CoreError::invalid_input("llm block present but missing required field: model")
    })?;
    let connection = match obj.get("connection") {
        Some(c) if !c.is_null() => Some(parse_string_map(c, "llm.connection", expand_env)?),
        _ => None,
    };
    let profile = obj.get("profile").and_then(scalar_to_string);
    let request_timeout = match obj.get("request_timeout") {
        Some(v) => parse_int_value(v, "llm.request_timeout")?.max(0) as u64,
        None => DEFAULT_LLM_REQUEST_TIMEOUT,
    };
    let retry = parse_retry(obj.get("retry"))?;
    let fallback_models = match obj.get("fallback_models") {
        Some(JsonValue::Array(arr)) => arr.iter().filter_map(scalar_to_string).collect(),
        _ => Vec::new(),
    };
    let reserved = [
        "model",
        "connection",
        "profile",
        "request_timeout",
        "retry",
        "fallback_models",
    ];
    let mut extra = JsonMap::new();
    for (k, v) in obj {
        if !reserved.contains(&k.as_str()) {
            extra.insert(k.clone(), v.clone());
        }
    }
    Ok(Some(LlmConfig {
        model,
        extra,
        connection,
        profile,
        request_timeout,
        retry,
        fallback_models,
    }))
}

fn parse_retry(raw: Option<&JsonValue>) -> RhResult<RetryPolicy> {
    let Some(val) = raw else {
        return Ok(RetryPolicy::default());
    };
    if val.is_null() {
        return Ok(RetryPolicy::default());
    }
    let obj = val
        .as_object()
        .ok_or_else(|| CoreError::invalid_input("retry must be a mapping"))?;
    let mut policy = RetryPolicy::default();
    if let Some(v) = obj.get("max_retries") {
        policy.max_retries = parse_int_value(v, "retry.max_retries")?.max(0) as u32;
    }
    if let Some(v) = obj.get("backoff_base_s") {
        policy.backoff_base_s = parse_float_value(v, "retry.backoff_base_s")?;
    }
    if let Some(v) = obj.get("backoff_max_s") {
        policy.backoff_max_s = parse_float_value(v, "retry.backoff_max_s")?;
    }
    if let Some(v) = obj.get("jitter") {
        policy.jitter = yaml_truthy(v);
    }
    if let Some(v) = obj.get("timeout_per_request_s") {
        if v.is_null() {
            policy.timeout_per_request_s = None;
        } else {
            policy.timeout_per_request_s =
                Some(parse_float_value(v, "retry.timeout_per_request_s")?);
        }
    }
    if let Some(v) = obj.get("retryable_status_codes") {
        let arr = v.as_array().ok_or_else(|| {
            CoreError::invalid_input("retry.retryable_status_codes must be a list")
        })?;
        let mut codes = Vec::with_capacity(arr.len());
        for item in arr {
            codes.push(parse_int_value(item, "retry.retryable_status_codes")? as u16);
        }
        policy.retryable_status_codes = codes;
    }
    policy.validate()?;
    Ok(policy)
}

fn parse_interaction(raw: Option<&JsonValue>) -> RhResult<InteractionConfig> {
    let Some(val) = raw else {
        return Ok(InteractionConfig::default());
    };
    if val.is_null() {
        return Ok(InteractionConfig::default());
    }
    let obj = val
        .as_object()
        .ok_or_else(|| CoreError::invalid_input("interaction must be a mapping"))?;
    let conversational = obj.get("conversational").map(yaml_truthy).unwrap_or(true);
    let modalities = match obj.get("modalities").and_then(|v| v.as_object()) {
        Some(m) => ModalityConfig {
            input: m
                .get("input")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(scalar_to_string).collect())
                .unwrap_or_else(|| vec!["text".to_string()]),
            output: m
                .get("output")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(scalar_to_string).collect())
                .unwrap_or_else(|| vec!["text".to_string()]),
        },
        None => ModalityConfig::default(),
    };
    Ok(InteractionConfig {
        conversational,
        modalities,
    })
}

fn parse_tools_config(raw: Option<&JsonValue>, expand_env: bool) -> RhResult<ToolsConfig> {
    let Some(val) = raw else {
        return Ok(ToolsConfig::default());
    };
    if val.is_null() {
        return Ok(ToolsConfig::default());
    }
    let obj = val
        .as_object()
        .ok_or_else(|| CoreError::invalid_input("tools must be a mapping"))?;
    let timeout = match obj.get("timeout") {
        Some(v) => parse_int_value(v, "tools.timeout")?.max(0) as u64,
        None => DEFAULT_TOOLS_TIMEOUT,
    };
    let retry = if obj.contains_key("retry") {
        parse_retry(obj.get("retry"))?
    } else {
        ToolsConfig::default().retry
    };
    let builtins = parse_builtin_tools(obj.get("builtins"), expand_env)?;
    let sandbox = parse_sandbox_config(obj.get("sandbox"))?;
    let agents = match obj.get("agents") {
        None | Some(JsonValue::Null) => Vec::new(),
        Some(JsonValue::Array(arr)) => arr.iter().filter_map(scalar_to_string).collect(),
        Some(_) => {
            return Err(CoreError::invalid_input("tools.agents must be a list"));
        }
    };
    Ok(ToolsConfig {
        agents,
        builtins,
        timeout,
        retry,
        sandbox,
    })
}

fn parse_builtin_tools(
    raw: Option<&JsonValue>,
    expand_env: bool,
) -> RhResult<Vec<BuiltinToolConfig>> {
    let Some(val) = raw else {
        return Ok(Vec::new());
    };
    if val.is_null() {
        return Ok(Vec::new());
    }
    let arr = val
        .as_array()
        .ok_or_else(|| CoreError::invalid_input("tools.builtins must be a list"))?;
    let mut out = Vec::with_capacity(arr.len());
    for entry in arr {
        if let Some(name) = entry.as_str() {
            out.push(BuiltinToolConfig {
                name: name.to_string(),
                config: BTreeMap::new(),
            });
        } else if let Some(obj) = entry.as_object() {
            let name = obj
                .get("name")
                .and_then(scalar_to_string)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    CoreError::invalid_input(
                        "Each dict entry in tools.builtins must have a 'name' field.",
                    )
                })?;
            let mut config = BTreeMap::new();
            for (k, v) in obj {
                if k == "name" {
                    continue;
                }
                let raw_str = scalar_to_string(v).unwrap_or_else(|| v.to_string());
                let resolved = if expand_env {
                    expand_env_vars_in_str(k, &raw_str)?
                } else {
                    raw_str
                };
                config.insert(k.clone(), resolved);
            }
            out.push(BuiltinToolConfig { name, config });
        } else {
            return Err(CoreError::invalid_input(
                "tools.builtins entries must be strings or dicts",
            ));
        }
    }
    Ok(out)
}

fn parse_sandbox_config(raw: Option<&JsonValue>) -> RhResult<SandboxConfig> {
    let Some(obj) = raw.and_then(|v| v.as_object()) else {
        return Ok(SandboxConfig::default());
    };
    let container_image = obj
        .get("container_image")
        .or_else(|| obj.get("docker_image"))
        .and_then(scalar_to_string);
    let container_runtime = match obj.get("container_runtime") {
        None | Some(JsonValue::Null) => None,
        Some(v) => {
            let rt = scalar_to_string(v).unwrap_or_default();
            if rt != "docker" && rt != "podman" {
                return Err(CoreError::invalid_input(format!(
                    "Unsupported container_runtime {rt:?}; expected 'docker' or 'podman'"
                )));
            }
            Some(rt)
        }
    };
    Ok(SandboxConfig {
        container_image,
        container_runtime,
    })
}

fn parse_executor(raw: Option<&JsonValue>, expand_env: bool) -> RhResult<ExecutorSpec> {
    let Some(val) = raw else {
        return Ok(ExecutorSpec::default());
    };
    if val.is_null() {
        return Ok(ExecutorSpec::default());
    }
    let obj = val
        .as_object()
        .ok_or_else(|| CoreError::invalid_input("executor must be a mapping"))?;
    let r#type = obj
        .get("type")
        .and_then(scalar_to_string)
        .unwrap_or_else(|| "omnigent".to_string());

    let mut config = JsonMap::new();
    if let Some(cfg_obj) = obj.get("config").and_then(|v| v.as_object()) {
        for (k, v) in cfg_obj {
            config.insert(k.clone(), v.clone());
        }
    }
    let profile = obj.get("profile").and_then(scalar_to_string);
    if r#type == "omnigent"
        && let Some(ref p) = profile
        && !config.contains_key("profile")
    {
        config.insert("profile".to_string(), JsonValue::String(p.clone()));
    }
    let context_window = match obj.get("context_window") {
        Some(v) if !v.is_null() => {
            Some(parse_int_value(v, "executor.context_window")?.max(0) as u64)
        }
        _ => None,
    };
    let model = obj.get("model").and_then(scalar_to_string);
    let reasoning_effort = obj.get("reasoning_effort").and_then(scalar_to_string);
    let connection = match obj.get("connection") {
        Some(c) if !c.is_null() => Some(parse_string_map(c, "executor.connection", expand_env)?),
        _ => None,
    };
    let auth = parse_executor_auth(obj.get("auth"), expand_env)?;
    let timeout = match obj.get("timeout") {
        Some(v) => parse_int_value(v, "executor.timeout")?.max(0) as u64,
        None => DEFAULT_EXECUTOR_TIMEOUT,
    };
    let max_iterations = match obj.get("max_iterations") {
        Some(v) => parse_int_value(v, "executor.max_iterations")?.max(0) as u32,
        None => DEFAULT_MAX_ITERATIONS,
    };
    Ok(ExecutorSpec {
        r#type,
        timeout,
        max_iterations,
        profile,
        config,
        model,
        reasoning_effort,
        connection,
        context_window,
        auth,
    })
}

fn parse_executor_auth(
    raw: Option<&JsonValue>,
    expand_env: bool,
) -> RhResult<Option<ExecutorAuth>> {
    let Some(val) = raw else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let obj = val
        .as_object()
        .ok_or_else(|| CoreError::invalid_input("executor.auth must be a mapping"))?;
    let auth_type = obj
        .get("type")
        .and_then(scalar_to_string)
        .unwrap_or_default();
    match auth_type.as_str() {
        "api_key" => {
            let raw_key = obj
                .get("api_key")
                .and_then(scalar_to_string)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    CoreError::invalid_input(
                        "executor.auth.api_key is required when type is 'api_key'",
                    )
                })?;
            let api_key = if expand_env {
                expand_env_vars_in_str("api_key", &raw_key)?
            } else {
                raw_key
            };
            let base_url = match obj.get("base_url").and_then(scalar_to_string) {
                Some(raw_u) => Some(if expand_env {
                    expand_env_vars_in_str("base_url", &raw_u)?
                } else {
                    raw_u
                }),
                None => None,
            };
            let mut source_env_names = Vec::new();
            if let Some(arr) = obj.get("source_env_names").and_then(|v| v.as_array()) {
                for item in arr {
                    let s = item.as_str().ok_or_else(|| {
                        CoreError::invalid_input(
                            "executor.auth.source_env_names must contain strings",
                        )
                    })?;
                    if !is_posix_env_name(s) {
                        return Err(CoreError::invalid_input(
                            "executor.auth.source_env_names must contain valid environment variable names",
                        ));
                    }
                    source_env_names.push(s.to_string());
                }
            }
            Ok(Some(ExecutorAuth::ApiKey {
                api_key,
                base_url,
                source_env_names,
            }))
        }
        "databricks" => {
            let profile = obj
                .get("profile")
                .and_then(scalar_to_string)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    CoreError::invalid_input(
                        "executor.auth.profile is required when type is 'databricks'",
                    )
                })?;
            Ok(Some(ExecutorAuth::Databricks { profile }))
        }
        "provider" => {
            let name = obj
                .get("name")
                .and_then(scalar_to_string)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    CoreError::invalid_input(
                        "executor.auth.name is required when type is 'provider'",
                    )
                })?;
            Ok(Some(ExecutorAuth::Provider { name }))
        }
        other => Err(CoreError::invalid_input(format!(
            "executor.auth.type must be 'api_key', 'databricks', or 'provider', got {other:?}"
        ))),
    }
}

fn parse_compaction(raw: Option<&JsonValue>) -> RhResult<Option<CompactionConfig>> {
    let Some(val) = raw else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let obj = val
        .as_object()
        .ok_or_else(|| CoreError::invalid_input("compaction must be a mapping"))?;
    let trigger_threshold = match obj.get("trigger_threshold") {
        Some(v) => parse_float_value(v, "compaction.trigger_threshold")?,
        None => 0.8,
    };
    let recent_window = match obj.get("recent_window") {
        Some(v) => parse_int_value(v, "compaction.recent_window")?,
        None => 5,
    };
    Ok(Some(CompactionConfig {
        trigger_threshold,
        recent_window,
    }))
}

fn parse_os_env(raw: Option<&JsonValue>) -> RhResult<Option<OsEnvSpec>> {
    let Some(val) = raw else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let obj = val
        .as_object()
        .ok_or_else(|| CoreError::invalid_input("os_env must be a YAML mapping"))?;
    let sandbox = parse_os_env_sandbox(obj.get("sandbox"))?;
    let cwd = obj.get("cwd").and_then(scalar_to_string);
    let fork = obj.get("fork").map(yaml_truthy).unwrap_or(false);
    let start_in_scratch = obj
        .get("start_in_scratch")
        .map(yaml_truthy)
        .unwrap_or(false);
    if start_in_scratch && fork {
        return Err(CoreError::invalid_input(
            "os_env.start_in_scratch and os_env.fork are mutually exclusive",
        ));
    }
    if start_in_scratch && sandbox.as_ref().is_some_and(|s| s.r#type == "none") {
        return Err(CoreError::invalid_input(
            "os_env.start_in_scratch requires an active sandbox; sandbox.type=none does not create a scratch tmpdir",
        ));
    }
    Ok(Some(OsEnvSpec {
        r#type: obj
            .get("type")
            .and_then(scalar_to_string)
            .unwrap_or_else(|| "caller_process".to_string()),
        cwd,
        sandbox,
        fork,
        start_in_scratch,
    }))
}

fn parse_os_env_sandbox(raw: Option<&JsonValue>) -> RhResult<Option<OsEnvSandboxSpec>> {
    let Some(val) = raw else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let obj = val
        .as_object()
        .ok_or_else(|| CoreError::invalid_input("os_env.sandbox must be a YAML mapping"))?;
    let sandbox_type = match obj.get("type") {
        None => default_sandbox_type().to_string(),
        Some(JsonValue::Null) => "none".to_string(),
        Some(JsonValue::String(s)) => {
            if s == "auto" {
                default_sandbox_type().to_string()
            } else {
                s.clone()
            }
        }
        Some(other) => {
            return Err(CoreError::invalid_input(format!(
                "os_env.sandbox.type must be a string or null, got {other}"
            )));
        }
    };

    let write_paths = match obj.get("write_paths") {
        None | Some(JsonValue::Null) => None,
        Some(JsonValue::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                if let Some(s) = item.as_str() {
                    if s.is_empty() {
                        return Err(CoreError::invalid_input(
                            "write_paths.path must be a non-empty string",
                        ));
                    }
                    out.push(WritePathSpec {
                        path: s.to_string(),
                        copy_on_write: false,
                    });
                } else if let Some(m) = item.as_object() {
                    let path = m
                        .get("path")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            CoreError::invalid_input(
                                "write_paths requires a string path and boolean copy_on_write",
                            )
                        })?;
                    let cow = m
                        .get("copy_on_write")
                        .map(|v| {
                            v.as_bool().ok_or_else(|| {
                                CoreError::invalid_input(
                                    "write_paths.copy_on_write must be boolean",
                                )
                            })
                        })
                        .transpose()?
                        .unwrap_or(false);
                    out.push(WritePathSpec {
                        path: path.to_string(),
                        copy_on_write: cow,
                    });
                } else {
                    return Err(CoreError::invalid_input(
                        "write_paths entries must be path strings or mappings",
                    ));
                }
            }
            Some(out)
        }
        Some(_) => {
            return Err(CoreError::invalid_input(
                "os_env.sandbox.write_paths must be a list",
            ));
        }
    };

    if sandbox_type != "linux_bwrap"
        && write_paths
            .as_ref()
            .is_some_and(|w| w.iter().any(|p| p.copy_on_write))
    {
        return Err(CoreError::invalid_input(
            "copy_on_write requires sandbox.type=linux_bwrap",
        ));
    }

    let env_passthrough = match obj.get("env_passthrough") {
        None | Some(JsonValue::Null) => None,
        Some(JsonValue::Array(arr)) => {
            let mut names = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item.as_str().ok_or_else(|| {
                    CoreError::invalid_input(
                        "os_env.sandbox.env_passthrough entries must be strings",
                    )
                })?;
                if !is_posix_env_name(s) {
                    return Err(CoreError::invalid_input(format!(
                        "os_env.sandbox.env_passthrough entries must be POSIX env var names: {s:?}"
                    )));
                }
                names.push(s.to_string());
            }
            Some(names)
        }
        Some(_) => {
            return Err(CoreError::invalid_input(
                "os_env.sandbox.env_passthrough must be a list",
            ));
        }
    };

    let egress_rules =
        parse_egress_rules_opt(obj.get("egress_rules"), "os_env.sandbox.egress_rules")?;
    let egress_capable = EGRESS_CAPABLE_BACKENDS.contains(&sandbox_type.as_str());
    if egress_rules.as_ref().is_some_and(|v| !v.is_empty()) && !egress_capable {
        return Err(CoreError::invalid_input(format!(
            "os_env.sandbox.egress_rules requires sandbox.type=linux_bwrap or darwin_seatbelt; got {sandbox_type:?}"
        )));
    }

    let allow_network = obj.get("allow_network").map(yaml_truthy).unwrap_or(true);
    let allow_private = match obj.get("egress_allow_private_destinations") {
        None => false,
        Some(v) => v.as_bool().ok_or_else(|| {
            CoreError::invalid_input(
                "os_env.sandbox.egress_allow_private_destinations must be a boolean",
            )
        })?,
    };

    Ok(Some(OsEnvSandboxSpec {
        r#type: sandbox_type,
        read_paths: parse_string_list_opt(obj.get("read_paths")),
        write_paths,
        write_files: parse_string_list_opt(obj.get("write_files")),
        allow_network,
        cwd_allow_hidden: parse_string_list_opt(obj.get("cwd_allow_hidden")),
        cwd_hidden_scan_max_entries: match obj.get("cwd_hidden_scan_max_entries") {
            None | Some(JsonValue::Null) => DEFAULT_CWD_HIDDEN_SCAN_MAX_ENTRIES,
            Some(v) => {
                let n = parse_int_value(v, "os_env.sandbox.cwd_hidden_scan_max_entries")?;
                if n <= 0 {
                    return Err(CoreError::invalid_input(
                        "os_env.sandbox.cwd_hidden_scan_max_entries must be > 0",
                    ));
                }
                n as u64
            }
        },
        cwd_hidden_scan_overflow: match obj.get("cwd_hidden_scan_overflow") {
            None | Some(JsonValue::Null) => "warn".to_string(),
            Some(JsonValue::String(s)) if matches!(s.as_str(), "error" | "warn" | "unlimited") => {
                s.clone()
            }
            Some(other) => {
                return Err(CoreError::invalid_input(format!(
                    "os_env.sandbox.cwd_hidden_scan_overflow must be error/warn/unlimited, got {other}"
                )));
            }
        },
        cwd_hidden_scan_recursive: match obj.get("cwd_hidden_scan_recursive") {
            None | Some(JsonValue::Null) => false,
            Some(v) => v.as_bool().ok_or_else(|| {
                CoreError::invalid_input(
                    "os_env.sandbox.cwd_hidden_scan_recursive must be a boolean",
                )
            })?,
        },
        mask_paths: parse_string_list_opt(obj.get("mask_paths")),
        env_passthrough,
        egress_rules,
        egress_allow_private_destinations: allow_private,
        git_ssh: obj.get("git_ssh").and_then(|v| v.as_array()).cloned(),
        tcp_egress: obj.get("tcp_egress").and_then(|v| v.as_array()).cloned(),
    }))
}

fn parse_string_list_opt(raw: Option<&JsonValue>) -> Option<Vec<String>> {
    raw.and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(scalar_to_string).collect())
}

fn parse_egress_rules_opt(raw: Option<&JsonValue>, field: &str) -> RhResult<Option<Vec<String>>> {
    let Some(val) = raw else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let arr = val
        .as_array()
        .ok_or_else(|| CoreError::invalid_input(format!("{field} must be a list")))?;
    if arr.is_empty() {
        return Ok(None);
    }
    let mut rules = Vec::with_capacity(arr.len());
    for (i, item) in arr.iter().enumerate() {
        let s = item
            .as_str()
            .ok_or_else(|| CoreError::invalid_input(format!("{field}[{i}] must be a string")))?;
        validate_egress_rule_syntax(s)
            .map_err(|msg| CoreError::invalid_input(format!("{field}[{i}] is invalid: {msg}")))?;
        rules.push(s.to_string());
    }
    Ok(Some(rules))
}

fn parse_model_egress(raw: Option<&JsonValue>) -> RhResult<Option<Vec<String>>> {
    let Some(val) = raw else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let arr = val.as_array().filter(|a| !a.is_empty()).ok_or_else(|| {
        CoreError::invalid_input("model_egress must be a non-empty list of HTTP egress rules")
    })?;
    let mut out = Vec::with_capacity(arr.len());
    for (i, item) in arr.iter().enumerate() {
        let s = item.as_str().ok_or_else(|| {
            CoreError::invalid_input(format!("model_egress[{i}] must be a string"))
        })?;
        validate_egress_rule_syntax(s).map_err(|msg| {
            CoreError::invalid_input(format!("model_egress[{i}] is invalid: {msg}"))
        })?;
        out.push(s.to_string());
    }
    Ok(Some(out))
}

fn validate_egress_rule_syntax(rule: &str) -> Result<(), String> {
    let parts: Vec<&str> = rule.split_whitespace().collect();
    if parts.len() != 2 {
        return Err("rule must be 'METHODS host/path'".to_string());
    }
    let target = parts[1];
    let host = target.split('/').next().unwrap_or("");
    let host_no_wild = host.strip_prefix("*.").unwrap_or(host);
    if host_no_wild.is_empty()
        || !host_no_wild
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return Err(format!("invalid host pattern {host:?}"));
    }
    Ok(())
}

fn parse_terminals(raw: Option<&JsonValue>) -> RhResult<Option<BTreeMap<String, TerminalEnvSpec>>> {
    let Some(val) = raw else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let obj = val
        .as_object()
        .ok_or_else(|| CoreError::invalid_input("terminals must be a YAML mapping"))?;
    let mut map = BTreeMap::new();
    for (name, entry_val) in obj {
        let entry = entry_val.as_object().ok_or_else(|| {
            CoreError::invalid_input(format!("terminals.{name} must be a YAML mapping"))
        })?;
        let args = match entry.get("args") {
            None | Some(JsonValue::Null) => Vec::new(),
            Some(JsonValue::Array(arr)) => arr.iter().filter_map(scalar_to_string).collect(),
            Some(_) => {
                return Err(CoreError::invalid_input(format!(
                    "terminals.{name}.args must be a list"
                )));
            }
        };
        let env = match entry.get("env") {
            None | Some(JsonValue::Null) => BTreeMap::new(),
            Some(v) => parse_string_map(v, &format!("terminals.{name}.env"), false)?,
        };
        let os_env = match entry.get("os_env") {
            None | Some(JsonValue::Null) => None,
            Some(JsonValue::String(s)) => Some(TerminalOsEnv::Inherit(s.clone())),
            Some(other) => parse_os_env(Some(other))?.map(TerminalOsEnv::Spec),
        };
        let scrollback = match entry.get("scrollback") {
            Some(v) => parse_int_value(v, &format!("terminals.{name}.scrollback"))?.max(0) as u32,
            None => 10_000,
        };
        map.insert(
            name.clone(),
            TerminalEnvSpec {
                command: entry.get("command").and_then(scalar_to_string),
                args,
                env,
                os_env,
                allow_cwd_override: entry
                    .get("allow_cwd_override")
                    .map(yaml_truthy)
                    .unwrap_or(false),
                allow_sandbox_override: entry
                    .get("allow_sandbox_override")
                    .map(yaml_truthy)
                    .unwrap_or(false),
                log_file: entry.get("log_file").and_then(scalar_to_string),
                scrollback,
                session_prefix: entry
                    .get("session_prefix")
                    .and_then(scalar_to_string)
                    .unwrap_or_else(|| "omni_".to_string()),
                tmux_allow_passthrough: entry
                    .get("tmux_allow_passthrough")
                    .map(yaml_truthy)
                    .unwrap_or(false),
                tmux_start_on_attach: entry
                    .get("tmux_start_on_attach")
                    .map(yaml_truthy)
                    .unwrap_or(false),
            },
        );
    }
    if map.is_empty() {
        Ok(None)
    } else {
        Ok(Some(map))
    }
}

fn parse_tool_groups(raw: Option<&JsonValue>, spawn: bool) -> RhResult<ToolGroupsConfig> {
    let mut cfg = ToolGroupsConfig::default();
    let Some(val) = raw else {
        return Ok(cfg);
    };
    if val.is_null() {
        return Ok(cfg);
    }
    let obj = val
        .as_object()
        .ok_or_else(|| CoreError::invalid_input("tool_groups must be a YAML mapping"))?;
    for (k, v) in obj {
        let enabled = v.as_bool().ok_or_else(|| {
            CoreError::invalid_input(format!("tool_groups.{k} must be a boolean"))
        })?;
        match k.as_str() {
            "browser" => cfg.browser = enabled,
            "scheduled_tasks" => cfg.scheduled_tasks = enabled,
            "comments" => cfg.comments = enabled,
            "policies" => cfg.policies = enabled,
            "agent_discovery" => cfg.agent_discovery = enabled,
            "journal" => cfg.journal = enabled,
            "projects" => cfg.projects = enabled,
            "user_inbox" => cfg.user_inbox = enabled,
            "memory" => cfg.memory = enabled,
            "files" => cfg.files = enabled,
            "gadgets" => cfg.gadgets = enabled,
            unknown => {
                return Err(CoreError::invalid_input(format!(
                    "tool_groups: unknown group {unknown:?}"
                )));
            }
        }
    }
    if !cfg.agent_discovery && (spawn || cfg.scheduled_tasks) {
        return Err(CoreError::invalid_input(
            "tool_groups.agent_discovery: false conflicts with spawn: true or tool_groups.scheduled_tasks",
        ));
    }
    Ok(cfg)
}

fn resolve_memory_tool_group(
    mut groups: ToolGroupsConfig,
    raw_tool_groups: Option<&JsonValue>,
    builtins: &[BuiltinToolConfig],
    own_tool_names: &[String],
) -> RhResult<ToolGroupsConfig> {
    let explicit_on = raw_tool_groups
        .and_then(|v| v.as_object())
        .and_then(|o| o.get("memory"))
        .and_then(|v| v.as_bool())
        == Some(true);
    let has_hindsight = builtins
        .iter()
        .any(|b| LEGACY_HINDSIGHT_TOOLS.contains(&b.name.as_str()));
    let has_clash = own_tool_names
        .iter()
        .any(|n| MEMORY_TOOL_NAMES.contains(&n.as_str()));
    if explicit_on && (has_hindsight || has_clash) {
        return Err(CoreError::invalid_input(
            "tool_groups.memory: true conflicts with agent's own memory/hindsight tools",
        ));
    }
    if has_hindsight || has_clash {
        groups.memory = false;
    }
    Ok(groups)
}

fn resolve_file_tool_group(
    mut groups: ToolGroupsConfig,
    raw_tool_groups: Option<&JsonValue>,
    builtins: &[BuiltinToolConfig],
) -> RhResult<ToolGroupsConfig> {
    let has_removed = builtins
        .iter()
        .any(|b| REMOVED_FILE_TOOLS.contains(&b.name.as_str()));
    if !has_removed {
        return Ok(groups);
    }
    let explicit_on = raw_tool_groups
        .and_then(|v| v.as_object())
        .and_then(|o| o.get("files"))
        .and_then(|v| v.as_bool())
        == Some(true);
    if explicit_on {
        return Err(CoreError::invalid_input(
            "tool_groups.files: true conflicts with removed file builtins (upload_file/list_files/download_file)",
        ));
    }
    groups.files = false;
    Ok(groups)
}

fn parse_share_policy(raw: Option<&JsonValue>) -> RhResult<SharePolicy> {
    match raw {
        None | Some(JsonValue::Null) => Ok(SharePolicy::None),
        Some(JsonValue::String(s)) => match s.as_str() {
            "none" => Ok(SharePolicy::None),
            "non-public" => Ok(SharePolicy::NonPublic),
            "public" => Ok(SharePolicy::Public),
            other => Err(CoreError::invalid_input(format!(
                "top-level agent_session_sharing: must be 'none', 'non-public', or 'public'; got {other:?}"
            ))),
        },
        Some(other) => Err(CoreError::invalid_input(format!(
            "top-level agent_session_sharing: must be string, got {other}"
        ))),
    }
}

fn parse_skills_filter(raw: Option<&JsonValue>) -> RhResult<SkillsFilter> {
    match raw {
        None | Some(JsonValue::Null) => Ok(SkillsFilter::All),
        Some(JsonValue::String(s)) => match s.as_str() {
            "all" => Ok(SkillsFilter::All),
            "none" => Ok(SkillsFilter::None),
            other => Err(CoreError::invalid_input(format!(
                "top-level skills: must be \"all\", \"none\", or a list of skill names; got {other:?}"
            ))),
        },
        Some(JsonValue::Array(arr)) => {
            if arr.is_empty() {
                return Ok(SkillsFilter::None);
            }
            let mut names = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item.as_str().ok_or_else(|| {
                    CoreError::invalid_input("top-level skills: list items must be strings")
                })?;
                names.push(s.to_string());
            }
            Ok(SkillsFilter::Names(names))
        }
        Some(_) => Err(CoreError::invalid_input(
            "top-level skills: must be \"all\", \"none\", or a list of skill names",
        )),
    }
}

fn resolve_instructions(
    root: Option<&Path>,
    raw_value: Option<&JsonValue>,
) -> RhResult<Option<String>> {
    if let Some(val) = raw_value.and_then(scalar_to_string) {
        if let Some(root_dir) = root
            && !val.contains('\n')
            && let Some(content) = read_contained_file(root_dir, &val)
        {
            return Ok(Some(content));
        }
        return Ok(Some(val));
    }
    if let Some(root_dir) = root {
        for filename in CONTEXT_FILE_PRIORITY {
            if let Some(content) = read_contained_file(root_dir, filename) {
                return Ok(Some(content));
            }
        }
    }
    Ok(None)
}

fn read_contained_file(root: &Path, rel_or_name: &str) -> Option<String> {
    let rel_path = Path::new(rel_or_name);
    if rel_path.is_absolute()
        || rel_path
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return None;
    }
    let root_canon = fs::canonicalize(root).ok()?;
    let candidate = fs::canonicalize(root.join(rel_path)).ok()?;
    if candidate.starts_with(&root_canon) && candidate.is_file() {
        fs::read_to_string(&candidate).ok()
    } else {
        None
    }
}

fn discover_skills(skills_dir: &Path) -> RhResult<Vec<SkillSpec>> {
    discover_skills_depth(skills_dir, 0)
}

fn discover_skills_depth(skills_dir: &Path, depth: usize) -> RhResult<Vec<SkillSpec>> {
    if !skills_dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut entries: Vec<PathBuf> = fs::read_dir(skills_dir)
        .map_err(|e| {
            CoreError::invalid_input(format!("failed to read {}: {e}", skills_dir.display()))
        })?
        .filter_map(|e| e.ok().map(|de| de.path()))
        .collect();
    entries.sort();

    let mut skills = Vec::new();
    for dir in entries {
        let dir_name = dir.file_name().and_then(|n| n.to_str()).unwrap_or_default();
        if !dir.is_dir() || dir_name.starts_with('.') {
            continue;
        }
        let skill_md = dir.join("SKILL.md");
        if skill_md.exists() {
            skills.push(parse_skill_md(&skill_md)?);
        } else if depth < 1 {
            skills.extend(discover_skills_depth(&dir, depth + 1)?);
        }
    }
    Ok(skills)
}

fn parse_skill_md(skill_md: &Path) -> RhResult<SkillSpec> {
    let text = fs::read_to_string(skill_md).map_err(|e| {
        CoreError::invalid_input(format!(
            "SKILL.md could not be read: {}: {e}",
            skill_md.display()
        ))
    })?;
    let normalized = text.replace("\r\n", "\n");
    let rest = normalized.strip_prefix("---\n").ok_or_else(|| {
        CoreError::invalid_input(format!(
            "SKILL.md missing YAML frontmatter: {}",
            skill_md.display()
        ))
    })?;
    let (frontmatter_str, content) = rest.split_once("\n---\n").ok_or_else(|| {
        CoreError::invalid_input(format!(
            "SKILL.md missing closing frontmatter delimiter: {}",
            skill_md.display()
        ))
    })?;
    let fm_val: JsonValue = serde_yaml::from_str(frontmatter_str).map_err(|e| {
        CoreError::invalid_input(format!(
            "SKILL.md has invalid YAML frontmatter: {}: {e}",
            skill_md.display()
        ))
    })?;
    let fm = fm_val.as_object().ok_or_else(|| {
        CoreError::invalid_input(format!(
            "SKILL.md frontmatter must be a YAML mapping: {}",
            skill_md.display()
        ))
    })?;
    let label = fm.get("name").and_then(scalar_to_string).ok_or_else(|| {
        CoreError::invalid_input(format!(
            "SKILL.md frontmatter missing required field 'name': {}",
            skill_md.display()
        ))
    })?;
    let description = fm
        .get("description")
        .and_then(scalar_to_string)
        .ok_or_else(|| {
            CoreError::invalid_input(format!(
                "SKILL.md frontmatter missing required field 'description': {}",
                skill_md.display()
            ))
        })?;
    let user_invocable = fm
        .get("user-invocable")
        .map(|v| match v {
            JsonValue::Bool(b) => *b,
            JsonValue::String(s) => !matches!(
                s.trim().to_ascii_lowercase().as_str(),
                "false" | "no" | "off" | "0"
            ),
            _ => true,
        })
        .unwrap_or(true);
    let dir_name = skill_md
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .unwrap_or(&label)
        .to_string();
    Ok(SkillSpec {
        display_name: (label != dir_name).then_some(label),
        name: dir_name,
        description,
        content: content.trim().to_string(),
        skill_dir: skill_md.parent().map(Path::to_path_buf),
        user_invocable,
    })
}

fn discover_mcp_servers(mcp_dir: &Path, expand_env: bool) -> RhResult<Vec<McpServerConfig>> {
    if !mcp_dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut files: Vec<PathBuf> = fs::read_dir(mcp_dir)
        .map_err(|e| {
            CoreError::invalid_input(format!("failed to read {}: {e}", mcp_dir.display()))
        })?
        .filter_map(|e| e.ok().map(|de| de.path()))
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("yaml"))
        .collect();
    files.sort();
    let mut servers = Vec::new();
    for file in files {
        let content = fs::read_to_string(&file).map_err(|e| {
            CoreError::invalid_input(format!("failed to read {}: {e}", file.display()))
        })?;
        let val: JsonValue = serde_yaml::from_str(&content).map_err(|e| {
            CoreError::invalid_input(format!("invalid MCP YAML {}: {e}", file.display()))
        })?;
        let obj = val.as_object().ok_or_else(|| {
            CoreError::invalid_input(format!(
                "MCP config must be a YAML mapping: {}",
                file.display()
            ))
        })?;
        let name = obj.get("name").and_then(scalar_to_string).ok_or_else(|| {
            CoreError::invalid_input(format!(
                "MCP config missing required field 'name': {}",
                file.display()
            ))
        })?;
        let transport_str = obj
            .get("transport")
            .and_then(scalar_to_string)
            .ok_or_else(|| {
                CoreError::invalid_input(format!(
                    "MCP config missing required field 'transport': {}",
                    file.display()
                ))
            })?;
        match transport_str.as_str() {
            "http" => {
                if obj.contains_key("command")
                    || obj.contains_key("args")
                    || obj.contains_key("env")
                    || obj.contains_key("sandbox")
                {
                    return Err(CoreError::invalid_input(format!(
                        "MCP server {name:?} (transport='http') has wrong-transport field(s)"
                    )));
                }
                let raw_url = obj.get("url").and_then(scalar_to_string).ok_or_else(|| {
                    CoreError::invalid_input(format!(
                        "MCP server {name:?} missing required field 'url'"
                    ))
                })?;
                let url = if expand_env {
                    expand_env_vars_in_str("url", &raw_url)?
                } else {
                    raw_url
                };
                let headers = match obj.get("headers") {
                    None | Some(JsonValue::Null) => BTreeMap::new(),
                    Some(v) => parse_string_map(v, "headers", expand_env)?,
                };
                servers.push(McpServerConfig {
                    name,
                    transport: McpTransport::Http,
                    url: Some(url),
                    headers,
                    databricks_profile: None,
                    command: None,
                    args: Vec::new(),
                    env: BTreeMap::new(),
                    tools: parse_string_list_opt(obj.get("tools")),
                    description: obj.get("description").and_then(scalar_to_string),
                    timeout: obj
                        .get("timeout")
                        .map(|v| parse_int_value(v, "mcp.timeout"))
                        .transpose()?
                        .map(|v| v.max(0) as u64),
                    retry: obj.get("retry").map(|v| parse_retry(Some(v))).transpose()?,
                });
            }
            "stdio" => {
                if obj.contains_key("url") || obj.contains_key("headers") {
                    return Err(CoreError::invalid_input(format!(
                        "MCP server {name:?} (transport='stdio') has wrong-transport field(s)"
                    )));
                }
                if obj.contains_key("sandbox") {
                    return Err(CoreError::invalid_input(format!(
                        "MCP server {name:?} (transport='stdio') 'sandbox' field was removed"
                    )));
                }
                let command = obj
                    .get("command")
                    .and_then(scalar_to_string)
                    .ok_or_else(|| {
                        CoreError::invalid_input(format!(
                            "MCP server {name:?} (transport='stdio') missing required field 'command'"
                        ))
                    })?;
                let args = parse_string_list_opt(obj.get("args")).unwrap_or_default();
                let env = match obj.get("env") {
                    None | Some(JsonValue::Null) => BTreeMap::new(),
                    Some(v) => parse_string_map(v, "env", expand_env)?,
                };
                servers.push(McpServerConfig {
                    name,
                    transport: McpTransport::Stdio,
                    url: None,
                    headers: BTreeMap::new(),
                    databricks_profile: None,
                    command: Some(command),
                    args,
                    env,
                    tools: parse_string_list_opt(obj.get("tools")),
                    description: obj.get("description").and_then(scalar_to_string),
                    timeout: obj
                        .get("timeout")
                        .map(|v| parse_int_value(v, "mcp.timeout"))
                        .transpose()?
                        .map(|v| v.max(0) as u64),
                    retry: obj.get("retry").map(|v| parse_retry(Some(v))).transpose()?,
                });
            }
            other => {
                return Err(CoreError::invalid_input(format!(
                    "MCP server {name:?} uses unsupported transport {other:?}"
                )));
            }
        }
    }
    Ok(servers)
}

fn parse_inline_mcp_servers(
    raw_tools: Option<&JsonValue>,
    expand_env: bool,
) -> RhResult<Vec<McpServerConfig>> {
    let Some(obj) = raw_tools.and_then(|v| v.as_object()) else {
        return Ok(Vec::new());
    };
    let mut servers = Vec::new();
    for (key, val) in obj {
        if TOOLS_CONFIG_KEYS.contains(&key.as_str()) {
            continue;
        }
        let Some(entry) = val.as_object() else {
            continue;
        };
        if entry.get("type").and_then(scalar_to_string).as_deref() != Some("mcp") {
            continue;
        }
        let name = key.clone();
        if entry.get("transport").and_then(scalar_to_string).as_deref() == Some("registry") {
            servers.push(McpServerConfig {
                name,
                transport: McpTransport::Registry,
                url: None,
                headers: BTreeMap::new(),
                databricks_profile: None,
                command: None,
                args: Vec::new(),
                env: BTreeMap::new(),
                tools: parse_string_list_opt(entry.get("tools")),
                description: entry.get("description").and_then(scalar_to_string),
                timeout: None,
                retry: None,
            });
            continue;
        }
        let command = entry.get("command").and_then(scalar_to_string);
        let url_raw = entry.get("url").and_then(scalar_to_string);
        let transport = if command.is_some() {
            McpTransport::Stdio
        } else if url_raw.is_some() {
            McpTransport::Http
        } else {
            continue;
        };
        let url = match url_raw {
            Some(u) if expand_env => Some(expand_env_vars_in_str("url", &u)?),
            other => other,
        };
        let headers = match entry.get("headers") {
            None | Some(JsonValue::Null) => BTreeMap::new(),
            Some(v) => parse_string_map(v, "headers", expand_env)?,
        };
        let env = match entry.get("env") {
            None | Some(JsonValue::Null) => BTreeMap::new(),
            Some(v) => parse_string_map(v, "env", expand_env)?,
        };
        servers.push(McpServerConfig {
            name,
            transport,
            url,
            headers,
            databricks_profile: None,
            command,
            args: parse_string_list_opt(entry.get("args")).unwrap_or_default(),
            env,
            tools: parse_string_list_opt(entry.get("tools")),
            description: entry.get("description").and_then(scalar_to_string),
            timeout: None,
            retry: None,
        });
    }
    Ok(servers)
}

fn discover_local_tools(tools_dir: &Path) -> Vec<LocalToolInfo> {
    let mut tools = Vec::new();
    for (lang, subdir, ext) in [
        ("python", "python", "py"),
        ("typescript", "typescript", "ts"),
    ] {
        let dir = tools_dir.join(subdir);
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        let mut files: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|de| de.path()))
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some(ext))
            .collect();
        files.sort();
        for f in files {
            if let Some(stem) = f.file_stem().and_then(|s| s.to_str()) {
                let rel = format!(
                    "tools/{subdir}/{}",
                    f.file_name().unwrap().to_string_lossy()
                );
                tools.push(LocalToolInfo {
                    name: stem.to_string(),
                    path: Some(rel),
                    language: lang.to_string(),
                    timeout: None,
                    retry: None,
                    parameters: None,
                    runtime: ToolRuntime::Server,
                    catalog_path: None,
                    warehouse_id: None,
                    description: None,
                });
            }
        }
    }
    tools
}

fn discover_sub_agents(agents_dir: &Path, expand_env: bool) -> RhResult<Vec<AgentSpec>> {
    if !agents_dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut dirs: Vec<PathBuf> = fs::read_dir(agents_dir)
        .map_err(|e| {
            CoreError::invalid_input(format!("failed to read {}: {e}", agents_dir.display()))
        })?
        .filter_map(|e| e.ok().map(|de| de.path()))
        .collect();
    dirs.sort();
    let mut sub_agents = Vec::new();
    for dir in dirs {
        if !dir.is_dir() {
            continue;
        }
        if !dir.join("config.yaml").exists() {
            continue;
        }
        let mut sub = parse_agent_bundle(&dir, expand_env)?;
        sub.source_rel_dir = dir
            .file_name()
            .and_then(|n| n.to_str())
            .map(|s| s.to_string());
        sub_agents.push(sub);
    }
    Ok(sub_agents)
}

fn parse_guardrails(raw: Option<&JsonValue>) -> RhResult<Option<GuardrailsSpec>> {
    let Some(val) = raw else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let obj = val
        .as_object()
        .ok_or_else(|| CoreError::invalid_input("guardrails: must be a mapping"))?;
    let ask_timeout = match obj.get("ask_timeout") {
        None => DEFAULT_ASK_TIMEOUT,
        Some(v) => {
            let n = parse_int_value(v, "guardrails.ask_timeout")?;
            if n <= 0 {
                return Err(CoreError::invalid_input(
                    "guardrails.ask_timeout must be > 0",
                ));
            }
            n as u64
        }
    };
    let labels = parse_label_defs(obj.get("labels"))?;
    let policies = parse_policies(obj.get("policies"))?;
    Ok(Some(GuardrailsSpec {
        labels,
        policies,
        ask_timeout,
    }))
}

fn parse_label_defs(raw: Option<&JsonValue>) -> RhResult<Option<BTreeMap<String, LabelDef>>> {
    let Some(val) = raw else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let obj = val
        .as_object()
        .ok_or_else(|| CoreError::invalid_input("guardrails.labels: must be a mapping"))?;
    let mut defs = BTreeMap::new();
    for (k, entry) in obj {
        if let Some(s) = scalar_to_string(entry) {
            defs.insert(
                k.clone(),
                LabelDef {
                    initial: Some(s),
                    values: None,
                },
            );
        } else if entry.is_null() {
            defs.insert(
                k.clone(),
                LabelDef {
                    initial: None,
                    values: None,
                },
            );
        } else if let Some(m) = entry.as_object() {
            if m.is_empty() {
                return Err(CoreError::invalid_input(format!(
                    "label {k:?} declares an empty dict — must contain initial or values"
                )));
            }
            let initial = m.get("initial").and_then(scalar_to_string);
            let values = match m.get("values") {
                None | Some(JsonValue::Null) => None,
                Some(JsonValue::Array(arr)) => {
                    Some(arr.iter().filter_map(scalar_to_string).collect::<Vec<_>>())
                }
                Some(_) => {
                    return Err(CoreError::invalid_input(format!(
                        "label {k:?}: `values` must be a list"
                    )));
                }
            };
            if let (Some(init), Some(vals)) = (&initial, &values)
                && !vals.contains(init)
            {
                return Err(CoreError::invalid_input(format!(
                    "label {k:?}: `initial` value {init:?} is not in declared `values`"
                )));
            }
            defs.insert(k.clone(), LabelDef { initial, values });
        } else {
            return Err(CoreError::invalid_input(format!(
                "label {k:?} must be a string or mapping"
            )));
        }
    }
    Ok(Some(defs))
}

fn parse_policies(raw: Option<&JsonValue>) -> RhResult<Option<Vec<FunctionPolicySpec>>> {
    let Some(val) = raw else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let obj = val
        .as_object()
        .ok_or_else(|| CoreError::invalid_input("guardrails.policies: must be a mapping"))?;
    let mut policies = Vec::with_capacity(obj.len());
    for (name, data_val) in obj {
        let data = data_val.as_object().ok_or_else(|| {
            CoreError::invalid_input(format!("policy {name:?}: must be a mapping"))
        })?;
        let policy_type = data.get("type").and_then(scalar_to_string).ok_or_else(|| {
            CoreError::invalid_input(format!(
                "policy {name:?}: missing required field `type` (must be 'function')"
            ))
        })?;
        if policy_type == "prompt" {
            return Err(CoreError::invalid_input(format!(
                "policy {name:?}: type 'prompt' is no longer supported; use type 'function'"
            )));
        }
        if policy_type != "function" {
            return Err(CoreError::invalid_input(format!(
                "policy {name:?}: unknown type {policy_type:?} (must be 'function')"
            )));
        }

        let function_raw = data
            .get("function")
            .or_else(|| data.get("handler"))
            .ok_or_else(|| {
                CoreError::invalid_input(format!(
                    "policy {name:?}: `function` policies require a `function:` or `handler:` field"
                ))
            })?;
        let mut func_ref = parse_function_ref(name, function_raw)?;
        if let Some(fp) = data.get("factory_params") {
            let fp_obj = fp.as_object().ok_or_else(|| {
                CoreError::invalid_input(format!(
                    "policy {name:?}: `factory_params` must be a mapping"
                ))
            })?;
            if func_ref.arguments.is_some() {
                return Err(CoreError::invalid_input(format!(
                    "policy {name:?}: set factory arguments via `function.arguments` or `factory_params:`, not both"
                )));
            }
            func_ref.arguments = Some(fp_obj.clone());
        }
        let condition = parse_condition(name, data.get("condition"))?;
        let ask_timeout = match data.get("ask_timeout") {
            None | Some(JsonValue::Null) => None,
            Some(v) => {
                let n = parse_int_value(v, &format!("policy {name:?}: `ask_timeout`"))?;
                if n <= 0 {
                    return Err(CoreError::invalid_input(format!(
                        "policy {name:?}: `ask_timeout` must be > 0"
                    )));
                }
                Some(n as u64)
            }
        };
        let set_labels = match data.get("set_labels") {
            None | Some(JsonValue::Null) => None,
            Some(JsonValue::Array(arr)) => Some(arr.iter().filter_map(scalar_to_string).collect()),
            Some(_) => {
                return Err(CoreError::invalid_input(format!(
                    "policy {name:?}: `set_labels:` must be a list"
                )));
            }
        };
        let config = match data.get("config") {
            None | Some(JsonValue::Null) => None,
            Some(JsonValue::Object(m)) => Some(m.clone()),
            Some(_) => {
                return Err(CoreError::invalid_input(format!(
                    "policy {name:?}: 'config' must be a dict"
                )));
            }
        };
        // Note: `on:` is ignored for type: function policies per omnigent/spec/parser.py
        policies.push(FunctionPolicySpec {
            name: name.clone(),
            on: None,
            condition,
            ask_timeout,
            function: func_ref,
            set_labels,
            config,
        });
    }
    Ok(Some(policies))
}

fn parse_function_ref(policy_name: &str, raw: &JsonValue) -> RhResult<FunctionRef> {
    if let Some(path) = raw.as_str() {
        if path.is_empty() {
            return Err(CoreError::invalid_input(format!(
                "policy {policy_name:?}: `function:` path must be non-empty"
            )));
        }
        return Ok(FunctionRef {
            path: path.to_string(),
            arguments: None,
        });
    }
    let obj = raw.as_object().ok_or_else(|| {
        CoreError::invalid_input(format!(
            "policy {policy_name:?}: `function:` must be a string or {{path, arguments}}"
        ))
    })?;
    let path = obj
        .get("path")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            CoreError::invalid_input(format!(
                "policy {policy_name:?}: `function.path` must be a non-empty string"
            ))
        })?
        .to_string();
    let arguments = match obj.get("arguments") {
        None | Some(JsonValue::Null) => None,
        Some(JsonValue::Object(m)) => Some(m.clone()),
        Some(_) => {
            return Err(CoreError::invalid_input(format!(
                "policy {policy_name:?}: `function.arguments` must be a mapping"
            )));
        }
    };
    Ok(FunctionRef { path, arguments })
}

fn parse_condition(
    policy_name: &str,
    raw: Option<&JsonValue>,
) -> RhResult<Option<BTreeMap<String, ConditionValue>>> {
    let Some(val) = raw else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let obj = val.as_object().ok_or_else(|| {
        CoreError::invalid_input(format!(
            "policy {policy_name:?}: `condition:` must be a mapping"
        ))
    })?;
    if obj.is_empty() {
        return Ok(None);
    }
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        if let Some(arr) = v.as_array() {
            out.insert(
                k.clone(),
                ConditionValue::Many(arr.iter().filter_map(scalar_to_string).collect()),
            );
        } else if let Some(s) = scalar_to_string(v) {
            out.insert(k.clone(), ConditionValue::Single(s));
        }
    }
    Ok(Some(out))
}

/// Parse a `PhaseSelector` string (`"tool_call"` or `"tool_call:web_search"`).
pub fn parse_phase_selector(entry: &str, policy_name: &str) -> RhResult<PhaseSelector> {
    if let Some((phase_str, tool_name)) = entry.split_once(':') {
        if tool_name.is_empty() {
            return Err(CoreError::invalid_input(format!(
                "policy {policy_name:?}: empty tool name in on-selector {entry:?}"
            )));
        }
        let phase = Phase::parse(phase_str).ok_or_else(|| {
            CoreError::invalid_input(format!(
                "policy {policy_name:?}: unknown phase {phase_str:?} in {entry:?}"
            ))
        })?;
        if !matches!(phase, Phase::ToolCall | Phase::ToolResult) {
            return Err(CoreError::invalid_input(format!(
                "policy {policy_name:?}: phase {:?} cannot be narrowed by tool name",
                phase.as_str()
            )));
        }
        Ok(PhaseSelector {
            phase,
            tool_name: Some(tool_name.to_string()),
        })
    } else {
        let phase = Phase::parse(entry).ok_or_else(|| {
            CoreError::invalid_input(format!("policy {policy_name:?}: unknown phase {entry:?}"))
        })?;
        Ok(PhaseSelector {
            phase,
            tool_name: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_minimal_valid_yaml_and_validates() {
        let yaml = r#"
spec_version: 1
name: researcher
description: Researches topics
prompt: Investigate carefully.
executor:
  type: omnigent
  model: openai/gpt-5.4
  reasoning_effort: high
  config:
    harness: codex
async: false
cancellable: true
spawn: true
"#;
        let spec = parse_agent_spec_yaml(yaml, None, false).unwrap();
        assert_eq!(spec.spec_version, 1);
        assert_eq!(spec.name.as_deref(), Some("researcher"));
        assert_eq!(spec.executor.model.as_deref(), Some("openai/gpt-5.4"));
        assert_eq!(spec.executor.harness_kind(), "codex");
        assert!(!spec.async_enabled);
        assert!(spec.cancellable);
        assert!(spec.spawn);

        let res = validate_agent_spec(&spec);
        assert!(res.valid(), "errors: {:?}", res.errors);
    }

    #[test]
    fn yaml12_on_key_is_preserved_as_string_not_bool() {
        let yaml = r#"
spec_version: 1
name: guarded
prompt: Be safe.
executor:
  type: omnigent
  config:
    harness: claude-sdk
guardrails:
  policies:
    blast_radius:
      type: function
      on: [tool_call]
      function:
        path: omnigent.policies.builtins.orchestration.blast_radius
        arguments:
          gate_pushes: false
"#;
        let spec = parse_agent_spec_yaml(yaml, None, false).unwrap();
        let guardrails = spec.guardrails.as_ref().unwrap();
        let policies = guardrails.policies.as_ref().unwrap();
        assert_eq!(policies.len(), 1);
        assert_eq!(policies[0].name, "blast_radius");
        assert_eq!(
            policies[0].function.path,
            "omnigent.policies.builtins.orchestration.blast_radius"
        );
    }

    #[test]
    fn framework_instructions_compose_in_order() {
        let mut spec = AgentSpec {
            instructions: Some("Author system prompt.".to_string()),
            skills: vec![SkillSpec {
                name: "review".to_string(),
                description: "Review diffs".to_string(),
                content: "Review body".to_string(),
                skill_dir: None,
                user_invocable: true,
                display_name: None,
            }],
            ..AgentSpec::default()
        };
        spec.tools.agents = vec!["worker".to_string()];
        spec.tool_groups.browser = true;

        let mut extra = FrameworkInstructions::default();
        extra.push("Turn-specific metadata.");

        let composed = compose_instructions(&spec, Some("Per-request note."), true, &extra);
        let idx_author = composed.find("Author system prompt.").unwrap();
        let idx_req = composed.find("Per-request note.").unwrap();
        let idx_skill = composed.find("Available skills").unwrap();
        let idx_wake = composed.find("Sub-agent completion notices").unwrap();
        let idx_browser = composed.find("Embedded browser:").unwrap();
        let idx_image = composed
            .find("When showing an existing screenshot")
            .unwrap();
        let idx_extra = composed.find("Turn-specific metadata.").unwrap();

        assert!(idx_author < idx_req);
        assert!(idx_req < idx_skill);
        assert!(idx_skill < idx_wake);
        assert!(idx_wake < idx_browser);
        assert!(idx_browser < idx_image);
        assert!(idx_image < idx_extra);
    }

    #[test]
    fn nullable_composition_does_not_emit_default_assistant_fallback() {
        let mut spec = AgentSpec::default();
        spec.tool_groups.browser = false;
        let composed =
            compose_instructions_nullable(&spec, None, false, &FrameworkInstructions::default())
                .unwrap();
        assert!(!composed.contains("You are a helpful assistant."));
        assert!(composed.contains("When showing an existing screenshot"));
    }

    #[test]
    fn synthetic_profiles_build_and_validate() {
        for kind in [
            CustomProfileKind::Debby,
            CustomProfileKind::Polly,
            CustomProfileKind::Proactive,
            CustomProfileKind::AcpCustom("copilot-acp".to_string()),
            CustomProfileKind::OptInFullAccess {
                harness: "codex-native".to_string(),
            },
        ] {
            let spec = build_synthetic_profile(kind).expect("profile builds");
            let res = validate_agent_spec(&spec);
            assert!(
                res.valid(),
                "profile {:?} failed: {:?}",
                spec.name,
                res.errors
            );
        }

        let full = build_synthetic_profile(CustomProfileKind::OptInFullAccess {
            harness: "codex-native".to_string(),
        })
        .unwrap();
        assert!(full.is_opt_in_full_access());
    }

    #[test]
    fn parses_real_bundled_debby_polly_and_proactive_bundles() {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .parent()
            .unwrap();

        for rel in [
            "examples/debby",
            "examples/polly",
            "omnigent/resources/proactive/bundle",
        ] {
            let bundle_path = repo_root.join(rel);
            assert!(
                bundle_path.exists(),
                "missing bundle at {}",
                bundle_path.display()
            );
            let spec = parse_agent_bundle(&bundle_path, false).unwrap();
            let res = validate_agent_spec(&spec);
            assert!(
                res.valid(),
                "bundle {rel} failed validation: {:?}",
                res.errors
            );
        }
    }

    #[test]
    fn validator_catches_invalid_os_env_and_agent_names() {
        let spec = AgentSpec {
            name: Some("ui".to_string()),
            spec_version: 2,
            os_env: Some(OsEnvSpec {
                r#type: "caller_process".to_string(),
                cwd: Some(".".to_string()),
                fork: true,
                start_in_scratch: true,
                sandbox: Some(OsEnvSandboxSpec {
                    r#type: "none".to_string(),
                    egress_rules: Some(vec!["GET api.github.com/**".to_string()]),
                    ..OsEnvSandboxSpec::default()
                }),
            }),
            ..AgentSpec::default()
        };
        let res = validate_agent_spec(&spec);
        assert!(!res.valid());
        assert!(res.errors.iter().any(|e| e.path == "spec_version"));
        assert!(res.errors.iter().any(|e| e.path == "name"));
        assert!(
            res.errors
                .iter()
                .any(|e| e.path == "os_env.start_in_scratch")
        );
        assert!(
            res.errors
                .iter()
                .any(|e| e.path == "os_env.sandbox.egress_rules")
        );
    }

    #[test]
    fn parses_terminals_and_os_env_sandbox() {
        let yaml = r#"
spec_version: 1
name: term_agent
prompt: Run terminals
executor:
  type: omnigent
  config:
    harness: claude-sdk
os_env:
  type: caller_process
  cwd: .
  sandbox:
    type: linux_bwrap
    egress_rules:
      - "GET api.github.com/repos/**"
    env_passthrough:
      - GITHUB_TOKEN
terminals:
  shell:
    command: bash
    allow_cwd_override: true
    os_env: inherit
"#;
        let spec = parse_agent_spec_yaml(yaml, None, false).unwrap();
        assert!(spec.terminals.as_ref().unwrap().contains_key("shell"));
        let res = validate_agent_spec(&spec);
        assert!(res.valid(), "errors: {:?}", res.errors);
    }
}
