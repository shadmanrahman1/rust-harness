//! Native CLI command/env builders, stream-JSON/line-protocol parsers, and adapter.
//!
//! Covers all 12 native CLIs (`claude-native`, `codex-native`, `opencode-native`,
//! `pi-native`, `cursor-native`, `devin-native`, `kiro-native`, `goose-native`,
//! `hermes-native`, `antigravity-native`, `qwen-native`, `kimi-native`) and
//! enforces ADR-005 strict model & effort pinning without silent fallback.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rh_core::{
    CoreError, EffortPin, HarnessCapabilities, KIMI_AUTH_UNSUPPORTED_MESSAGE, ModelPin,
    canonicalize_harness, harness_capabilities, validate_effort_for_harness,
};
use rh_pty::{ProcessSpawnOptions, run_isolated};
use serde::{Deserialize, Serialize};
use serde_json::{Value as JsonValue, json};

use crate::registry::HarnessDiagnostics;
use crate::{
    BoxFuture, HarnessAdapter, HarnessError, HarnessEvent, HarnessLaunchRequest,
    HarnessTurnReceipt, HarnessUsage,
};

/// Canonical native CLI variants (all 12 built-in native wrappers).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NativeCliKind {
    Claude,
    Codex,
    OpenCode,
    Pi,
    Cursor,
    Devin,
    Kiro,
    Goose,
    Hermes,
    Antigravity,
    Qwen,
    Kimi,
}

impl NativeCliKind {
    /// All 12 native CLI kinds in stable order.
    pub const ALL: [Self; 12] = [
        Self::Claude,
        Self::Codex,
        Self::OpenCode,
        Self::Pi,
        Self::Cursor,
        Self::Devin,
        Self::Kiro,
        Self::Goose,
        Self::Hermes,
        Self::Antigravity,
        Self::Qwen,
        Self::Kimi,
    ];

    /// Canonical harness id (e.g. `"claude-native"`).
    pub const fn as_harness_id(self) -> &'static str {
        match self {
            Self::Claude => "claude-native",
            Self::Codex => "codex-native",
            Self::OpenCode => "opencode-native",
            Self::Pi => "pi-native",
            Self::Cursor => "cursor-native",
            Self::Devin => "devin-native",
            Self::Kiro => "kiro-native",
            Self::Goose => "goose-native",
            Self::Hermes => "hermes-native",
            Self::Antigravity => "antigravity-native",
            Self::Qwen => "qwen-native",
            Self::Kimi => "kimi-native",
        }
    }

    /// Parse a canonical harness id or alias into a [`NativeCliKind`].
    pub fn from_harness_id(harness: &str) -> Option<Self> {
        let canonical = canonicalize_harness(Some(harness))?;
        let stripped = canonical.strip_prefix("native-").unwrap_or(&canonical);
        match stripped {
            "claude-native" | "claude" if canonical.contains("native") => Some(Self::Claude),
            "codex-native" | "codex" if canonical.contains("native") => Some(Self::Codex),
            "opencode-native" | "opencode" => Some(Self::OpenCode),
            "pi-native" | "pi" if canonical.contains("native") => Some(Self::Pi),
            "cursor-native" | "cursor" if canonical.contains("native") => Some(Self::Cursor),
            "devin-native" | "devin" if canonical.contains("native") => Some(Self::Devin),
            "kiro-native" | "kiro" if canonical.contains("native") => Some(Self::Kiro),
            "goose-native" | "goose" if canonical.contains("native") => Some(Self::Goose),
            "hermes-native" | "hermes" if canonical.contains("native") => Some(Self::Hermes),
            "antigravity-native" | "antigravity" | "agy" if canonical.contains("native") => {
                Some(Self::Antigravity)
            }
            "qwen-native" | "qwen" if canonical.contains("native") => Some(Self::Qwen),
            "kimi-native" | "kimi" if canonical.contains("native") => Some(Self::Kimi),
            _ => None,
        }
    }

    /// Default executable binary name on `PATH`.
    pub const fn default_binary(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::OpenCode => "opencode",
            Self::Pi => "pi",
            Self::Cursor => "cursor-agent",
            Self::Devin => "devin",
            Self::Kiro => "kiro-cli",
            Self::Goose => "goose",
            Self::Hermes => "hermes",
            Self::Antigravity => "agy",
            Self::Qwen => "qwen",
            Self::Kimi => "kimi",
        }
    }

    /// Terminal resource short name.
    pub const fn terminal_name(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::OpenCode => "opencode",
            Self::Pi => "pi",
            Self::Cursor => "cursor",
            Self::Devin => "devin",
            Self::Kiro => "kiro",
            Self::Goose => "goose",
            Self::Hermes => "hermes",
            Self::Antigravity => "antigravity",
            Self::Qwen => "qwen",
            Self::Kimi => "kimi",
        }
    }
}

/// Codex flags that consume the next argv token as a value.
const CODEX_VALUE_FLAGS: &[&str] = &[
    "-c",
    "--config",
    "-s",
    "--sandbox",
    "-a",
    "--ask-for-approval",
    "-p",
    "--profile",
    "--add-dir",
    "-m",
    "--model",
    "-C",
    "--cd",
    "-i",
    "--image",
    "--local-provider",
    "--enable",
    "--disable",
    "--remote-auth-token-env",
];

/// Codex transport tokens owned by the runner (forbidden in caller pass-through args).
const RESERVED_CODEX_TRANSPORT_TOKENS: &[&str] =
    &["app-server", "--listen", "--remote", "--remote-control"];

/// OpenCode env vars stripped from inherited environment so global state never leaks.
const OPENCODE_ENV_DENYLIST: &[&str] = &[
    "OPENCODE_CONFIG",
    "OPENCODE_CONFIG_CONTENT",
    "OPENCODE_CONFIG_DIR",
    "OPENCODE_DB",
    "OPENCODE_PASSWORD",
    "OPENCODE_SERVER_PASSWORD",
];

/// Return the first reserved Codex transport token in `extra_args`, ignoring option values.
pub fn reserved_codex_transport_arg(args: &[String]) -> Option<&str> {
    let mut index = 0;
    while index < args.len() {
        let arg = args[index].as_str();
        if arg == "--" {
            break;
        }
        let flag = arg.split('=').next().unwrap_or(arg);
        if CODEX_VALUE_FLAGS.contains(&flag) {
            index += if arg.contains('=') { 1 } else { 2 };
            continue;
        }
        if RESERVED_CODEX_TRANSPORT_TOKENS.contains(&flag) {
            return Some(flag);
        }
        index += 1;
    }
    None
}

/// Launch parameters used to construct a native CLI command and environment.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NativeLaunchOptions {
    pub kind: NativeCliKind,
    pub executable_override: Option<String>,
    pub cwd: Option<PathBuf>,
    pub session_id: String,
    pub bridge_dir: Option<PathBuf>,
    pub bridge_id: Option<String>,
    pub resume_id: Option<String>,
    pub resume: bool,
    pub prompt: Option<String>,
    pub system_instructions: Option<String>,
    pub model_pin: Option<ModelPin>,
    pub effort_pin: Option<EffortPin>,
    pub permission_mode: Option<String>,
    pub headless: bool,
    pub extra_args: Vec<String>,
    pub env_overrides: BTreeMap<String, String>,
    pub server_port: Option<u16>,
    pub auth_secret: Option<String>,
    pub pi_version: Option<(u32, u32, u32)>,
    pub has_per_invocation_auth: bool,
    pub stream_json: bool,
}

impl NativeLaunchOptions {
    /// Construct launch options from a [`HarnessLaunchRequest`] and [`NativeCliKind`].
    pub fn from_request(kind: NativeCliKind, req: &HarnessLaunchRequest) -> Self {
        Self {
            kind,
            executable_override: None,
            cwd: req.cwd.clone(),
            session_id: req.session_id.clone(),
            bridge_dir: None,
            bridge_id: None,
            resume_id: req.resume_id.clone(),
            resume: req.resume_id.is_some(),
            prompt: if req.prompt.is_empty() {
                None
            } else {
                Some(req.prompt.clone())
            },
            system_instructions: req.system_prompt.clone(),
            model_pin: req.model_pin.clone(),
            effort_pin: req.effort_pin.clone(),
            permission_mode: req.permission_mode.clone(),
            headless: req.headless,
            extra_args: req.extra_args.clone(),
            env_overrides: req.env_overrides.clone(),
            server_port: None,
            auth_secret: None,
            pi_version: None,
            has_per_invocation_auth: false,
            stream_json: req.stream,
        }
    }
}

/// Materialized command line and environment for spawning a native CLI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeLaunchCommand {
    pub harness: String,
    pub executable: String,
    pub argv: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub env_unset: Vec<String>,
    pub cwd: Option<PathBuf>,
    pub model_pin: Option<ModelPin>,
    pub effort_pin: Option<EffortPin>,
}

impl NativeLaunchCommand {
    /// Convert into [`rh_pty::ProcessSpawnOptions`] for isolated process-tree spawning.
    pub fn to_process_spawn_options(&self) -> ProcessSpawnOptions {
        let mut opts = ProcessSpawnOptions::new(&self.executable).args(&self.argv);
        opts.cwd = self.cwd.clone();
        opts.env = self.env.clone();
        opts.create_no_window = true;
        opts
    }
}

/// Build argv and environment overrides for any of the 12 native CLIs under ADR-005.
pub fn build_native_launch(
    opts: &NativeLaunchOptions,
) -> Result<NativeLaunchCommand, HarnessError> {
    let harness_id = opts.kind.as_harness_id();
    let executable = opts
        .executable_override
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| opts.kind.default_binary())
        .to_string();

    // Enforce ADR-005: validate effort against the target harness's declared family.
    let validated_effort = match opts.effort_pin.as_ref() {
        Some(pin) => Some(
            validate_effort_for_harness(&pin.requested_effort, Some(harness_id))
                .map_err(|err| HarnessError::InvalidPin(err.message))?,
        ),
        None => None,
    };

    let pinned_model = opts.model_pin.as_ref().map(|p| p.requested_model.as_str());
    let mut argv: Vec<String> = Vec::new();
    let mut env = opts.env_overrides.clone();
    let mut env_unset: Vec<String> = Vec::new();
    let is_bypass = matches!(
        opts.permission_mode.as_deref(),
        Some("bypassPermissions" | "full-access" | "danger-full-access")
    );

    match opts.kind {
        NativeCliKind::Claude => {
            if let Some(model) = pinned_model {
                argv.extend(["--model".to_string(), model.to_string()]);
                env.insert("ANTHROPIC_MODEL".to_string(), model.to_string());
            }
            if let Some(effort) = validated_effort.as_deref() {
                argv.extend(["--effort".to_string(), effort.to_string()]);
            }
            if let Some(mode) = opts.permission_mode.as_deref().filter(|s| !s.is_empty()) {
                argv.extend(["--permission-mode".to_string(), mode.to_string()]);
            }
            if opts.resume
                && let Some(ref id) = opts.resume_id
            {
                argv.extend(["--resume".to_string(), id.clone()]);
            }
            if let Some(ref inst) = opts.system_instructions
                && !inst.trim().is_empty()
            {
                argv.extend(["--append-system-prompt".to_string(), inst.clone()]);
            }
            if let Some(ref bridge) = opts.bridge_dir {
                argv.extend([
                    "--mcp-config".to_string(),
                    bridge.join("mcp.json").to_string_lossy().into_owned(),
                ]);
                env.insert(
                    "HARNESS_CLAUDE_NATIVE_BRIDGE_DIR".to_string(),
                    bridge.to_string_lossy().into_owned(),
                );
            }
            env.insert(
                "HARNESS_CLAUDE_NATIVE_REQUEST_SESSION_ID".to_string(),
                opts.session_id.clone(),
            );
            if opts.stream_json && opts.headless {
                argv.extend([
                    "--output-format".to_string(),
                    "stream-json".to_string(),
                    "--verbose".to_string(),
                ]);
            }
            env_unset.push("CLAUDECODE".to_string());
            argv.extend(opts.extra_args.clone());
            if let Some(ref prompt) = opts.prompt
                && opts.headless
            {
                argv.extend(["-p".to_string(), prompt.clone()]);
            }
        }
        NativeCliKind::Codex => {
            if let Some(reserved) = reserved_codex_transport_arg(&opts.extra_args) {
                return Err(HarnessError::NotConfigured(format!(
                    "terminal_launch_args may not contain runner-owned Codex transport token {reserved:?}"
                )));
            }
            if opts.headless
                && let Some(ref prompt) = opts.prompt
            {
                if opts.resume {
                    let resume_id = opts
                        .resume_id
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                        .ok_or_else(|| {
                            HarnessError::InvalidPin(
                                "resuming a codex session requires a non-empty thread/session id"
                                    .to_string(),
                            )
                        })?;
                    argv.extend([
                        "exec".to_string(),
                        "resume".to_string(),
                        "--json".to_string(),
                        "--skip-git-repo-check".to_string(),
                    ]);
                    if let Some(model) = pinned_model {
                        argv.extend(["-c".to_string(), format!("model=\"{model}\"")]);
                    }
                    if let Some(effort) = validated_effort.as_deref() {
                        argv.extend([
                            "-c".to_string(),
                            format!("model_reasoning_effort=\"{effort}\""),
                        ]);
                    }
                    if is_bypass {
                        argv.push("--dangerously-bypass-approvals-and-sandbox".to_string());
                    }
                    argv.extend(opts.extra_args.clone());
                    argv.push(resume_id.to_string());
                    argv.push(prompt.clone());
                } else {
                    argv.extend([
                        "exec".to_string(),
                        "--json".to_string(),
                        "--skip-git-repo-check".to_string(),
                    ]);
                    if let Some(model) = pinned_model {
                        argv.extend(["-c".to_string(), format!("model=\"{model}\"")]);
                    }
                    if let Some(effort) = validated_effort.as_deref() {
                        argv.extend([
                            "-c".to_string(),
                            format!("model_reasoning_effort=\"{effort}\""),
                        ]);
                    }
                    if let Some(ref cwd) = opts.cwd {
                        argv.extend(["-C".to_string(), cwd.to_string_lossy().into_owned()]);
                    }
                    if is_bypass {
                        argv.push("--dangerously-bypass-approvals-and-sandbox".to_string());
                    } else {
                        argv.extend(["-s".to_string(), "workspace-write".to_string()]);
                    }
                    argv.extend(opts.extra_args.clone());
                    argv.push(prompt.clone());
                }
            } else {
                if let Some(model) = pinned_model {
                    argv.extend(["-c".to_string(), format!("model=\"{model}\"")]);
                }
                if let Some(effort) = validated_effort.as_deref() {
                    argv.extend([
                        "-c".to_string(),
                        format!("model_reasoning_effort=\"{effort}\""),
                    ]);
                }
                if let Some(ref cwd) = opts.cwd {
                    let cwd_str = cwd.to_string_lossy();
                    let quoted_cwd = serde_json::to_string(cwd_str.as_ref()).unwrap_or_default();
                    if !quoted_cwd.is_empty() {
                        argv.extend([
                            "-c".to_string(),
                            format!("projects.{quoted_cwd}.trust_level=\"trusted\""),
                        ]);
                    }
                }
                if is_bypass {
                    argv.push("--dangerously-bypass-approvals-and-sandbox".to_string());
                } else if let Some(mode) = opts.permission_mode.as_deref().filter(|s| !s.is_empty())
                {
                    argv.extend(["-a".to_string(), mode.to_string()]);
                }
                if opts.resume
                    && let Some(ref id) = opts.resume_id
                {
                    argv.extend(["resume".to_string(), id.clone()]);
                }
                argv.extend(opts.extra_args.clone());
                if let Some(ref prompt) = opts.prompt
                    && !prompt.trim().is_empty()
                {
                    argv.push(prompt.clone());
                }
            }
            if let Some(ref bridge) = opts.bridge_dir {
                env.insert(
                    "HARNESS_CODEX_NATIVE_BRIDGE_DIR".to_string(),
                    bridge.to_string_lossy().into_owned(),
                );
                env.insert(
                    "CODEX_HOME".to_string(),
                    bridge.join("codex-home").to_string_lossy().into_owned(),
                );
            }
            env.insert(
                "HARNESS_CODEX_NATIVE_REQUEST_SESSION_ID".to_string(),
                opts.session_id.clone(),
            );
        }
        NativeCliKind::OpenCode => {
            if opts.headless
                && opts.server_port.is_none()
                && let Some(ref prompt) = opts.prompt
            {
                argv.extend([
                    "run".to_string(),
                    "--standalone".to_string(),
                    "--format".to_string(),
                    "json".to_string(),
                ]);
                if let Some(model) = pinned_model {
                    argv.extend(["-m".to_string(), model.to_string()]);
                }
                if opts.resume
                    && let Some(ref id) = opts.resume_id
                    && !id.trim().is_empty()
                {
                    argv.extend(["-s".to_string(), id.clone()]);
                }
                if (is_bypass || opts.headless) && !opts.extra_args.iter().any(|a| a == "--auto") {
                    argv.push("--auto".to_string());
                }
                argv.extend(opts.extra_args.clone());
                argv.push(prompt.clone());
            } else {
                let port = opts.server_port.unwrap_or(4096);
                argv.extend([
                    "serve".to_string(),
                    "--hostname".to_string(),
                    "127.0.0.1".to_string(),
                    "--port".to_string(),
                    port.to_string(),
                    "--stdio".to_string(),
                ]);
                argv.extend(opts.extra_args.clone());
                for key in OPENCODE_ENV_DENYLIST {
                    env_unset.push((*key).to_string());
                }
                if let Some(ref secret) = opts.auth_secret {
                    env.insert("OPENCODE_PASSWORD".to_string(), secret.clone());
                    env.insert("OPENCODE_SERVER_PASSWORD".to_string(), secret.clone());
                }
                if let Some(model) = pinned_model {
                    env.insert("OPENCODE_MODEL".to_string(), model.to_string());
                }
            }
            if let Some(ref bridge) = opts.bridge_dir {
                env.insert(
                    "HARNESS_OPENCODE_NATIVE_BRIDGE_DIR".to_string(),
                    bridge.to_string_lossy().into_owned(),
                );
                env.insert(
                    "OPENCODE_DB".to_string(),
                    bridge.join("opencode.db").to_string_lossy().into_owned(),
                );
                env.insert(
                    "XDG_DATA_HOME".to_string(),
                    bridge.join("xdg-data").to_string_lossy().into_owned(),
                );
                env.insert(
                    "XDG_CONFIG_HOME".to_string(),
                    bridge.join("xdg-config").to_string_lossy().into_owned(),
                );
            }
        }
        NativeCliKind::Pi => {
            if let Some(model) = pinned_model {
                argv.extend(["--model".to_string(), model.to_string()]);
            }
            if let Some(effort) = validated_effort.as_deref() {
                argv.extend(["--thinking".to_string(), effort.to_string()]);
            }
            let approve_supported = opts.pi_version.map(|v| v >= (0, 79, 0)).unwrap_or(false);
            if approve_supported || is_bypass {
                argv.push("--approve".to_string());
            }
            if opts.resume
                && let Some(ref id) = opts.resume_id
            {
                argv.extend(["--session".to_string(), id.clone()]);
            }
            if let Some(ref bridge) = opts.bridge_dir {
                env.insert(
                    "PI_CODING_AGENT_DIR".to_string(),
                    bridge.join("pi-agent").to_string_lossy().into_owned(),
                );
                env.insert(
                    "HARNESS_PI_NATIVE_BRIDGE_DIR".to_string(),
                    bridge.to_string_lossy().into_owned(),
                );
            }
            if opts.headless {
                argv.extend(["--mode".to_string(), "rpc".to_string()]);
            }
            argv.extend(opts.extra_args.clone());
        }
        NativeCliKind::Antigravity => {
            let has_csrf = opts
                .extra_args
                .iter()
                .any(|a| a == "--csrf_token" || a.starts_with("--csrf_token="));
            if !has_csrf {
                argv.push(format!("--csrf_token={}", uuid::Uuid::new_v4().simple()));
            }
            if let Some(ref bridge) = opts.bridge_dir {
                argv.push(format!(
                    "--gemini_dir={}",
                    bridge.join("agy-home/.gemini").to_string_lossy()
                ));
                argv.push(format!(
                    "--log-file={}",
                    bridge
                        .join(format!("agy-{}.log", opts.session_id))
                        .to_string_lossy()
                ));
            }
            if opts.resume {
                let conv = opts
                    .resume_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        HarnessError::InvalidPin(
                            "resuming an agy conversation requires a non-empty conversation id"
                                .to_string(),
                        )
                    })?;
                argv.extend(["--conversation".to_string(), conv.to_string()]);
            }
            if let Some(model) = pinned_model {
                argv.extend(["--model".to_string(), model.to_string()]);
            }
            if let Some(effort) = validated_effort.as_deref() {
                argv.extend(["--effort".to_string(), effort.to_string()]);
                env.insert("AGY_REASONING_EFFORT".to_string(), effort.to_string());
            }
            if opts.headless
                && opts.prompt.is_some()
                && !opts
                    .extra_args
                    .iter()
                    .any(|a| a == "--output-format" || a.starts_with("--output-format="))
            {
                argv.extend(["--output-format".to_string(), "stream-json".to_string()]);
            }
            if opts.permission_mode.as_deref() == Some("accept-edits") && !is_bypass {
                argv.extend(["--mode".to_string(), "accept-edits".to_string()]);
            } else if (is_bypass || opts.headless)
                && !opts
                    .extra_args
                    .iter()
                    .any(|a| a == "--dangerously-skip-permissions")
            {
                argv.push("--dangerously-skip-permissions".to_string());
            }
            argv.extend(opts.extra_args.clone());
            if opts.headless
                && let Some(ref prompt) = opts.prompt
            {
                argv.extend(["-p".to_string(), prompt.clone()]);
            }
        }
        NativeCliKind::Cursor => {
            if let Some(model) = pinned_model {
                argv.extend(["--model".to_string(), model.to_string()]);
            }
            if opts.resume
                && let Some(ref id) = opts.resume_id
            {
                argv.extend(["--resume".to_string(), id.clone()]);
            }
            if is_bypass {
                argv.push("--force".to_string());
            }
            argv.extend(opts.extra_args.clone());
            if opts.headless
                && let Some(ref prompt) = opts.prompt
            {
                argv.extend(["-p".to_string(), prompt.clone()]);
            }
        }
        NativeCliKind::Devin => {
            if let Some(model) = pinned_model {
                let composed = match validated_effort.as_deref() {
                    Some(effort) => format!("{model}-{effort}"),
                    None => model.to_string(),
                };
                argv.extend(["--model".to_string(), composed]);
            }
            if let Some(mode) = opts.permission_mode.as_deref().filter(|s| !s.is_empty()) {
                argv.extend(["--permission-mode".to_string(), mode.to_string()]);
            }
            if opts.resume
                && let Some(ref id) = opts.resume_id
            {
                argv.extend(["--resume".to_string(), id.clone()]);
            }
            if let Some(ref bridge) = opts.bridge_dir {
                env.insert(
                    "HARNESS_DEVIN_NATIVE_BRIDGE_DIR".to_string(),
                    bridge.to_string_lossy().into_owned(),
                );
            }
            argv.extend(opts.extra_args.clone());
        }
        NativeCliKind::Kiro => {
            argv.extend(["chat".to_string(), "--tui".to_string()]);
            if opts.resume
                && let Some(ref id) = opts.resume_id
            {
                argv.extend(["--resume-id".to_string(), id.clone()]);
            }
            if let Some(model) = pinned_model {
                argv.extend(["--model".to_string(), model.to_string()]);
            }
            argv.extend(opts.extra_args.clone());
            if let Some(ref prompt) = opts.prompt {
                argv.push(prompt.clone());
            }
        }
        NativeCliKind::Goose => {
            argv.push("session".to_string());
            if opts.resume
                && let Some(ref id) = opts.resume_id
            {
                argv.extend(["--name".to_string(), id.clone(), "--resume".to_string()]);
            }
            if let Some(model) = pinned_model {
                env.insert("GOOSE_MODEL".to_string(), model.to_string());
            }
            argv.extend(opts.extra_args.clone());
        }
        NativeCliKind::Hermes => {
            if opts.resume
                && let Some(ref id) = opts.resume_id
            {
                argv.extend(["--resume".to_string(), id.clone()]);
            }
            if let Some(model) = pinned_model {
                argv.extend(["--model".to_string(), model.to_string()]);
            }
            argv.extend(opts.extra_args.clone());
        }
        NativeCliKind::Qwen => {
            if opts.resume
                && let Some(ref id) = opts.resume_id
            {
                argv.extend(["--resume".to_string(), id.clone()]);
            }
            if let Some(model) = pinned_model {
                argv.extend(["--model".to_string(), model.to_string()]);
            }
            argv.extend(opts.extra_args.clone());
        }
        NativeCliKind::Kimi => {
            if opts.has_per_invocation_auth {
                return Err(HarnessError::from(CoreError::kimi_auth_configuration()));
            }
            if opts.resume
                && let Some(ref id) = opts.resume_id
            {
                argv.extend(["--session".to_string(), id.clone()]);
            }
            if let Some(model) = pinned_model {
                argv.extend(["--model".to_string(), model.to_string()]);
            }
            argv.extend(opts.extra_args.clone());
        }
    }

    Ok(NativeLaunchCommand {
        harness: harness_id.to_string(),
        executable,
        argv,
        env,
        env_unset,
        cwd: opts.cwd.clone(),
        model_pin: opts.model_pin.clone(),
        effort_pin: opts.effort_pin.clone(),
    })
}

/// Stateful parser for native CLI stream-JSON / SSE / line-protocol stdout.
#[derive(Debug, Clone)]
pub struct NativeStreamParser {
    pub kind: NativeCliKind,
    pub response_text: String,
    pub external_session_id: Option<String>,
    pub reported_model: Option<String>,
    pub reported_effort: Option<String>,
    pub usage: Option<HarnessUsage>,
    pub events: Vec<HarnessEvent>,
    /// True once the CLI emits its terminal turn-completion record (e.g. `result`,
    /// `turn.completed`, or OpenCode `step_finish` with non-tool-call reason), even
    /// if a background child process keeps stdout open.
    pub turn_finished: bool,
    seen_tools: BTreeSet<String>,
    completed_agy_steps: BTreeSet<String>,
}

impl NativeStreamParser {
    pub fn new(kind: NativeCliKind) -> Self {
        Self {
            kind,
            response_text: String::new(),
            external_session_id: None,
            reported_model: None,
            reported_effort: None,
            usage: None,
            events: Vec::new(),
            turn_finished: false,
            seen_tools: BTreeSet::new(),
            completed_agy_steps: BTreeSet::new(),
        }
    }

    /// Feed a single stdout line and return any newly decoded events.
    pub fn feed_line(&mut self, raw_line: &str) -> Vec<HarnessEvent> {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with(':') {
            return Vec::new();
        }
        let payload_str = trimmed
            .strip_prefix("data:")
            .map(str::trim)
            .unwrap_or(trimmed);
        if payload_str == "[DONE]" {
            return Vec::new();
        }

        let mut emitted = Vec::new();
        if let Ok(json) = serde_json::from_str::<JsonValue>(payload_str) {
            self.parse_json_event(&json, &mut emitted);
        } else {
            self.parse_plain_line(trimmed, &mut emitted);
        }
        self.events.extend(emitted.clone());
        emitted
    }

    fn note_model(&mut self, model: Option<&str>, out: &mut Vec<HarnessEvent>) {
        if let Some(m) = model.map(str::trim).filter(|s| !s.is_empty()) {
            self.reported_model = Some(m.to_string());
            out.push(HarnessEvent::ModelReported {
                model: m.to_string(),
            });
        }
    }

    fn note_effort(&mut self, effort: Option<&str>, out: &mut Vec<HarnessEvent>) {
        if let Some(e) = effort.map(str::trim).filter(|s| !s.is_empty()) {
            self.reported_effort = Some(e.to_string());
            out.push(HarnessEvent::EffortReported {
                effort: e.to_string(),
            });
        }
    }

    fn parse_agy_tool_step(
        &mut self,
        step: &serde_json::Map<String, JsonValue>,
        out: &mut Vec<HarnessEvent>,
    ) {
        let Some(tool) = step.get("tool_info").and_then(JsonValue::as_object) else {
            return;
        };
        let Some(index) = step.get("step_index").and_then(JsonValue::as_u64) else {
            return;
        };
        let name = step
            .get("tool_name")
            .or_else(|| tool.get("name"))
            .and_then(JsonValue::as_str)
            .unwrap_or("tool");
        let conversation = self.external_session_id.as_deref().unwrap_or("local");
        let id = format!("agy:{conversation}:{index}");
        if self.seen_tools.insert(id.clone()) {
            out.push(HarnessEvent::ToolCallStart {
                call_id: Some(id.clone()),
                name: name.to_owned(),
                args: tool.get("parameters").cloned().unwrap_or(JsonValue::Null),
                internally_executed: true,
            });
        }
        let success = match step.get("state").and_then(JsonValue::as_str) {
            Some("DONE") => tool.get("error").is_none_or(JsonValue::is_null),
            Some("ERROR" | "FAILED" | "CANCELED" | "CANCELLED") => false,
            _ => return,
        };
        if self.completed_agy_steps.insert(id.clone()) {
            out.push(HarnessEvent::ToolCallResult {
                call_id: Some(id),
                name: name.to_owned(),
                success,
                output: tool
                    .get(if success { "output" } else { "error" })
                    .or_else(|| tool.get("output"))
                    .cloned()
                    .unwrap_or(JsonValue::Null),
            });
        }
    }

    fn parse_json_event(&mut self, json: &JsonValue, out: &mut Vec<HarnessEvent>) {
        let Some(obj) = json.as_object() else {
            return;
        };

        if let Some(ext_id) = obj
            .get("thread_id")
            .or_else(|| obj.get("conversation_id"))
            .or_else(|| obj.get("sessionID"))
            .or_else(|| obj.get("session_id"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            self.external_session_id = Some(ext_id.to_string());
        }

        // Top-level model/effort echoes present across multiple dialects.
        let direct_model = obj
            .get("model")
            .and_then(|v| v.as_str())
            .or_else(|| obj.get("modelID").and_then(|v| v.as_str()))
            .or_else(|| {
                obj.get("message")
                    .and_then(|m| m.get("model"))
                    .and_then(|v| v.as_str())
            });
        self.note_model(direct_model, out);

        let direct_effort = obj
            .get("effort")
            .and_then(|v| v.as_str())
            .or_else(|| obj.get("reasoning_effort").and_then(|v| v.as_str()))
            .or_else(|| obj.get("thinkingLevel").and_then(|v| v.as_str()));
        self.note_effort(direct_effort, out);

        // Codex app-server / `codex exec --json` events, OpenCode `run --format json`, Agy `stream-json`.
        let method = obj.get("method").and_then(|v| v.as_str()).unwrap_or("");
        let ev_type = obj.get("type").and_then(|v| v.as_str()).unwrap_or("");
        let agy_event = obj.get("event").and_then(|v| v.as_str()).unwrap_or("");

        match (self.kind, method, ev_type) {
            (NativeCliKind::Codex, _, "thread.started") => {
                if let Some(tid) = obj
                    .get("thread_id")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    self.external_session_id = Some(tid.to_string());
                }
            }
            (NativeCliKind::Codex, _, "item.started") => {
                if let Some(item) = obj.get("item").and_then(|v| v.as_object()) {
                    let call_id = item.get("id").and_then(|v| v.as_str()).map(str::to_string);
                    let item_type = item.get("type").and_then(|v| v.as_str()).unwrap_or("");
                    match item_type {
                        "command_execution" => {
                            let cmd = item.get("command").and_then(|v| v.as_str()).unwrap_or("");
                            if let Some(ref cid) = call_id {
                                self.seen_tools.insert(cid.clone());
                            }
                            out.push(HarnessEvent::ToolCallStart {
                                call_id,
                                name: "command_execution".to_string(),
                                args: json!({ "command": cmd }),
                                internally_executed: true,
                            });
                        }
                        "mcp_tool_call" => {
                            let server = item.get("server").and_then(|v| v.as_str()).unwrap_or("");
                            let tool = item.get("tool").and_then(|v| v.as_str()).unwrap_or("mcp");
                            let full_name = if server.is_empty() {
                                tool.to_string()
                            } else {
                                format!("{server}/{tool}")
                            };
                            if let Some(ref cid) = call_id {
                                self.seen_tools.insert(cid.clone());
                            }
                            out.push(HarnessEvent::ToolCallStart {
                                call_id,
                                name: full_name,
                                args: item.get("arguments").cloned().unwrap_or(JsonValue::Null),
                                internally_executed: true,
                            });
                        }
                        _ => {}
                    }
                }
            }
            (NativeCliKind::Codex, _, "item.completed") => {
                if let Some(item) = obj.get("item").and_then(|v| v.as_object()) {
                    let call_id = item.get("id").and_then(|v| v.as_str()).map(str::to_string);
                    let item_type = item.get("type").and_then(|v| v.as_str()).unwrap_or("");
                    match item_type {
                        "agent_message" => {
                            if let Some(text) = item.get("text").and_then(|v| v.as_str()) {
                                if !self.response_text.is_empty() && !text.is_empty() {
                                    self.response_text.push('\n');
                                }
                                self.response_text.push_str(text);
                                out.push(HarnessEvent::TextDelta {
                                    text: text.to_string(),
                                });
                            }
                        }
                        "reasoning" => {
                            if let Some(text) = item.get("text").and_then(|v| v.as_str()) {
                                out.push(HarnessEvent::ReasoningDelta {
                                    delta: text.to_string(),
                                });
                            }
                        }
                        "command_execution" => {
                            let cmd = item.get("command").and_then(|v| v.as_str()).unwrap_or("");
                            let unseen = call_id
                                .as_ref()
                                .map(|cid| self.seen_tools.insert(cid.clone()))
                                .unwrap_or(true);
                            if unseen {
                                out.push(HarnessEvent::ToolCallStart {
                                    call_id: call_id.clone(),
                                    name: "command_execution".to_string(),
                                    args: json!({ "command": cmd }),
                                    internally_executed: true,
                                });
                            }
                            let exit_code =
                                item.get("exit_code").and_then(|v| v.as_i64()).unwrap_or(0);
                            out.push(HarnessEvent::ToolCallResult {
                                call_id,
                                name: "command_execution".to_string(),
                                success: exit_code == 0,
                                output: item
                                    .get("aggregated_output")
                                    .cloned()
                                    .unwrap_or(JsonValue::Null),
                            });
                        }
                        "mcp_tool_call" => {
                            let server = item.get("server").and_then(|v| v.as_str()).unwrap_or("");
                            let tool = item.get("tool").and_then(|v| v.as_str()).unwrap_or("mcp");
                            let full_name = if server.is_empty() {
                                tool.to_string()
                            } else {
                                format!("{server}/{tool}")
                            };
                            let unseen = call_id
                                .as_ref()
                                .map(|cid| self.seen_tools.insert(cid.clone()))
                                .unwrap_or(true);
                            if unseen {
                                out.push(HarnessEvent::ToolCallStart {
                                    call_id: call_id.clone(),
                                    name: full_name.clone(),
                                    args: item.get("arguments").cloned().unwrap_or(JsonValue::Null),
                                    internally_executed: true,
                                });
                            }
                            let failed = item.get("error").is_some_and(|e| !e.is_null());
                            out.push(HarnessEvent::ToolCallResult {
                                call_id,
                                name: full_name,
                                success: !failed,
                                output: item
                                    .get("result")
                                    .cloned()
                                    .or_else(|| item.get("error").cloned())
                                    .unwrap_or(JsonValue::Null),
                            });
                        }
                        "file_change" => {
                            out.push(HarnessEvent::ToolCallStart {
                                call_id: call_id.clone(),
                                name: "file_change".to_string(),
                                args: item.get("changes").cloned().unwrap_or(JsonValue::Null),
                                internally_executed: true,
                            });
                            out.push(HarnessEvent::ToolCallResult {
                                call_id,
                                name: "file_change".to_string(),
                                success: item.get("status").and_then(|v| v.as_str())
                                    != Some("failed"),
                                output: item.get("changes").cloned().unwrap_or(JsonValue::Null),
                            });
                        }
                        _ => {}
                    }
                }
            }
            (NativeCliKind::Codex, _, "turn.completed") => {
                self.turn_finished = true;
                if let Some(u) = parse_usage_object(obj.get("usage")) {
                    self.usage = Some(u.clone());
                    out.push(HarnessEvent::UsageUpdate {
                        context_window: None,
                        usage: Some(u),
                    });
                }
            }
            (NativeCliKind::Codex, _, "turn.failed") => {
                self.turn_finished = true;
                let msg = obj
                    .get("error")
                    .and_then(|e| e.get("message"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("codex turn failed");
                out.push(HarnessEvent::Error {
                    message: msg.to_string(),
                    retryable: false,
                });
            }
            (NativeCliKind::Codex, "item/agentMessage/delta", _) => {
                if let Some(delta) = obj
                    .get("params")
                    .and_then(|p| p.get("delta"))
                    .and_then(|v| v.as_str())
                {
                    self.response_text.push_str(delta);
                    out.push(HarnessEvent::TextDelta {
                        text: delta.to_string(),
                    });
                }
            }
            (NativeCliKind::Codex, "item/reasoning/summaryTextDelta", _) => {
                if let Some(delta) = obj
                    .get("params")
                    .and_then(|p| p.get("delta"))
                    .and_then(|v| v.as_str())
                {
                    out.push(HarnessEvent::ReasoningDelta {
                        delta: delta.to_string(),
                    });
                }
            }
            (NativeCliKind::Codex, "turn/completed", _) => {
                if let Some(params) = obj.get("params").and_then(|p| p.as_object()) {
                    self.note_model(params.get("model").and_then(|v| v.as_str()), out);
                    self.note_effort(
                        params
                            .get("reasoning_effort")
                            .and_then(|v| v.as_str())
                            .or_else(|| params.get("effort").and_then(|v| v.as_str())),
                        out,
                    );
                    if let Some(u) = parse_usage_object(params.get("usage")) {
                        self.usage = Some(u.clone());
                        out.push(HarnessEvent::UsageUpdate {
                            context_window: None,
                            usage: Some(u),
                        });
                    }
                }
            }
            (NativeCliKind::OpenCode, _, "text") => {
                if let Some(part) = obj.get("part").and_then(|p| p.as_object())
                    && let Some(text) = part.get("text").and_then(|v| v.as_str())
                {
                    self.response_text.push_str(text);
                    out.push(HarnessEvent::TextDelta {
                        text: text.to_string(),
                    });
                }
            }
            (NativeCliKind::OpenCode, _, "reasoning") => {
                if let Some(part) = obj.get("part").and_then(|p| p.as_object())
                    && let Some(text) = part.get("text").and_then(|v| v.as_str())
                {
                    out.push(HarnessEvent::ReasoningDelta {
                        delta: text.to_string(),
                    });
                }
            }
            (NativeCliKind::OpenCode, _, "tool_use") => {
                if let Some(part) = obj.get("part").and_then(|p| p.as_object()) {
                    let call_id = part
                        .get("callID")
                        .and_then(|v| v.as_str())
                        .map(str::to_string);
                    let tool = part
                        .get("tool")
                        .and_then(|v| v.as_str())
                        .unwrap_or("tool")
                        .to_string();
                    let state = part.get("state").and_then(|s| s.as_object());
                    let input = state
                        .and_then(|s| s.get("input"))
                        .cloned()
                        .unwrap_or(JsonValue::Null);
                    let unseen = call_id
                        .as_ref()
                        .map(|cid| self.seen_tools.insert(cid.clone()))
                        .unwrap_or(true);
                    if unseen {
                        out.push(HarnessEvent::ToolCallStart {
                            call_id: call_id.clone(),
                            name: tool.clone(),
                            args: input,
                            internally_executed: true,
                        });
                    }
                    if let Some(st) = state
                        && let Some(status) = st.get("status").and_then(|v| v.as_str())
                        && matches!(status, "completed" | "error")
                    {
                        out.push(HarnessEvent::ToolCallResult {
                            call_id,
                            name: tool,
                            success: status == "completed",
                            output: st.get("output").cloned().unwrap_or(JsonValue::Null),
                        });
                    }
                }
            }
            (NativeCliKind::OpenCode, _, "step_finish") => {
                if let Some(part) = obj.get("part").and_then(|p| p.as_object()) {
                    let reason = part
                        .get("reason")
                        .and_then(|v| v.as_str())
                        .unwrap_or("stop");
                    if matches!(reason, "error" | "failed" | "cancelled" | "canceled") {
                        self.turn_finished = true;
                        out.push(HarnessEvent::Error {
                            message: format!("opencode turn ended with reason {reason}"),
                            retryable: false,
                        });
                    } else if !matches!(
                        reason,
                        "tool-calls" | "tool_calls" | "tool-use" | "tool_use"
                    ) {
                        self.turn_finished = true;
                    }
                }
                if let Some(part) = obj.get("part").and_then(|p| p.as_object())
                    && let Some(tokens) = part.get("tokens").and_then(|t| t.as_object())
                {
                    let input = tokens.get("input").and_then(|v| v.as_u64());
                    let output = tokens.get("output").and_then(|v| v.as_u64());
                    let cache = tokens.get("cache").and_then(|c| c.as_object());
                    let cache_read = cache.and_then(|c| c.get("read")).and_then(|v| v.as_u64());
                    let cache_write = cache.and_then(|c| c.get("write")).and_then(|v| v.as_u64());
                    let u = HarnessUsage {
                        input_tokens: input,
                        output_tokens: output,
                        total_tokens: input.zip(output).map(|(i, o)| i + o),
                        cache_read_input_tokens: cache_read,
                        cache_creation_input_tokens: cache_write,
                        model: self.reported_model.clone(),
                    };
                    self.usage = Some(u.clone());
                    out.push(HarnessEvent::UsageUpdate {
                        context_window: None,
                        usage: Some(u),
                    });
                }
            }
            (NativeCliKind::OpenCode, _, "session.text.delta") => {
                if let Some(delta) = obj
                    .get("data")
                    .and_then(|d| d.get("delta").or_else(|| d.get("text")))
                    .and_then(|v| v.as_str())
                {
                    self.response_text.push_str(delta);
                    out.push(HarnessEvent::TextDelta {
                        text: delta.to_string(),
                    });
                }
            }
            (NativeCliKind::OpenCode, _, "session.reasoning.delta") => {
                if let Some(delta) = obj
                    .get("data")
                    .and_then(|d| d.get("delta").or_else(|| d.get("text")))
                    .and_then(|v| v.as_str())
                {
                    out.push(HarnessEvent::ReasoningDelta {
                        delta: delta.to_string(),
                    });
                }
            }
            (NativeCliKind::OpenCode, _, "message.updated") => {
                if let Some(data) = obj.get("data") {
                    self.note_model(
                        data.get("modelID")
                            .and_then(|v| v.as_str())
                            .or_else(|| data.get("model").and_then(|v| v.as_str())),
                        out,
                    );
                }
            }
            (NativeCliKind::OpenCode, _, "session.error") => {
                let msg = obj
                    .get("data")
                    .and_then(|d| d.get("message").or_else(|| d.get("error")))
                    .and_then(|v| v.as_str())
                    .unwrap_or("opencode session error");
                out.push(HarnessEvent::Error {
                    message: msg.to_string(),
                    retryable: false,
                });
            }
            (NativeCliKind::Pi, _, "message_update") => {
                if let Some(ev) = obj.get("assistantMessageEvent").and_then(|v| v.as_object()) {
                    let sub = ev.get("type").and_then(|v| v.as_str()).unwrap_or("");
                    if sub == "text_delta" {
                        if let Some(delta) = ev.get("delta").and_then(|v| v.as_str()) {
                            self.response_text.push_str(delta);
                            out.push(HarnessEvent::TextDelta {
                                text: delta.to_string(),
                            });
                        }
                    } else if sub == "thinking_delta"
                        && let Some(delta) = ev.get("delta").and_then(|v| v.as_str())
                    {
                        out.push(HarnessEvent::ReasoningDelta {
                            delta: delta.to_string(),
                        });
                    }
                }
            }
            (NativeCliKind::Pi, _, "tool_execution_start") => {
                let call_id = obj
                    .get("toolCallId")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                let name = obj
                    .get("toolName")
                    .and_then(|v| v.as_str())
                    .unwrap_or("tool")
                    .to_string();
                let args = obj.get("args").cloned().unwrap_or(JsonValue::Null);
                if let Some(ref cid) = call_id {
                    self.seen_tools.insert(cid.clone());
                }
                out.push(HarnessEvent::ToolCallStart {
                    call_id,
                    name,
                    args,
                    internally_executed: true,
                });
            }
            (NativeCliKind::Pi, _, "tool_execution_end") => {
                let call_id = obj
                    .get("toolCallId")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                let name = obj
                    .get("toolName")
                    .and_then(|v| v.as_str())
                    .unwrap_or("tool")
                    .to_string();
                let success = !obj
                    .get("isError")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let output = obj.get("result").cloned().unwrap_or(JsonValue::Null);
                out.push(HarnessEvent::ToolCallResult {
                    call_id,
                    name,
                    success,
                    output,
                });
            }
            (NativeCliKind::Claude, _, "content_block_delta") => {
                if let Some(delta) = obj.get("delta").and_then(|d| d.as_object()) {
                    if let Some(text) = delta.get("text").and_then(|v| v.as_str()) {
                        self.response_text.push_str(text);
                        out.push(HarnessEvent::TextDelta {
                            text: text.to_string(),
                        });
                    } else if let Some(thinking) = delta.get("thinking").and_then(|v| v.as_str()) {
                        out.push(HarnessEvent::ReasoningDelta {
                            delta: thinking.to_string(),
                        });
                    }
                }
            }
            (NativeCliKind::Claude, _, "assistant") => {
                if let Some(content) = obj
                    .get("message")
                    .and_then(|m| m.get("content"))
                    .and_then(|v| v.as_array())
                {
                    for block in content {
                        if let Some(bobj) = block.as_object() {
                            match bobj.get("type").and_then(|v| v.as_str()) {
                                Some("text") => {
                                    if let Some(text) = bobj.get("text").and_then(|v| v.as_str()) {
                                        self.response_text.push_str(text);
                                        out.push(HarnessEvent::TextDelta {
                                            text: text.to_string(),
                                        });
                                    }
                                }
                                Some("tool_use") => {
                                    let call_id =
                                        bobj.get("id").and_then(|v| v.as_str()).map(str::to_string);
                                    let name = bobj
                                        .get("name")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("tool")
                                        .to_string();
                                    let args = bobj
                                        .get("input")
                                        .cloned()
                                        .unwrap_or_else(|| JsonValue::Object(Default::default()));
                                    out.push(HarnessEvent::ToolCallStart {
                                        call_id,
                                        name,
                                        args,
                                        internally_executed: true,
                                    });
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
            (NativeCliKind::Claude, _, "result") => {
                self.turn_finished = true;
                if obj.get("is_error").and_then(|v| v.as_bool()) == Some(true) {
                    let msg = obj
                        .get("result")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or("claude turn failed");
                    out.push(HarnessEvent::Error {
                        message: msg.to_string(),
                        retryable: false,
                    });
                } else if let Some(res_text) = obj.get("result").and_then(|v| v.as_str())
                    && self.response_text.is_empty()
                {
                    self.response_text.push_str(res_text);
                }
                if let Some(u) = parse_usage_object(obj.get("usage")) {
                    self.usage = Some(u.clone());
                    out.push(HarnessEvent::UsageUpdate {
                        context_window: None,
                        usage: Some(u),
                    });
                }
            }
            (NativeCliKind::Antigravity, _, "PLANNER_RESPONSE" | "planner_response") => {
                if let Some(text) = obj
                    .get("text")
                    .or_else(|| obj.get("response"))
                    .and_then(|v| v.as_str())
                {
                    self.response_text.push_str(text);
                    out.push(HarnessEvent::TextDelta {
                        text: text.to_string(),
                    });
                }
            }
            (NativeCliKind::Antigravity, _, _) if !agy_event.is_empty() => match agy_event {
                "init" => {
                    if let Some(init) = obj.get("init").and_then(|v| v.as_object()) {
                        self.note_model(init.get("model").and_then(|v| v.as_str()), out);
                    }
                }
                "step_update" => {
                    if let Some(su) = obj.get("step_update").and_then(|v| v.as_object()) {
                        if let Some(cid) = su
                            .get("conversation_id")
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.is_empty())
                        {
                            self.external_session_id = Some(cid.to_string());
                        }
                        if let Some(delta) = su.get("text_delta").and_then(|v| v.as_str()) {
                            self.response_text.push_str(delta);
                            out.push(HarnessEvent::TextDelta {
                                text: delta.to_string(),
                            });
                        }
                        if let Some(thinking) = su.get("thinking_delta").and_then(|v| v.as_str()) {
                            out.push(HarnessEvent::ReasoningDelta {
                                delta: thinking.to_string(),
                            });
                        }
                        if let Some(tool_calls) = su.get("tool_calls").and_then(|v| v.as_array()) {
                            for tc in tool_calls {
                                if let Some(tc_obj) = tc.as_object() {
                                    let call_id = tc_obj
                                        .get("id")
                                        .and_then(|v| v.as_str())
                                        .map(str::to_string);
                                    let name = tc_obj
                                        .get("name")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("tool")
                                        .to_string();
                                    let unseen = call_id
                                        .as_ref()
                                        .map(|cid| self.seen_tools.insert(cid.clone()))
                                        .unwrap_or(true);
                                    if unseen {
                                        out.push(HarnessEvent::ToolCallStart {
                                            call_id: call_id.clone(),
                                            name: name.clone(),
                                            args: tc_obj
                                                .get("args")
                                                .or_else(|| tc_obj.get("arguments"))
                                                .cloned()
                                                .unwrap_or(JsonValue::Null),
                                            internally_executed: true,
                                        });
                                    }
                                    if let Some(resp) = tc_obj.get("result") {
                                        out.push(HarnessEvent::ToolCallResult {
                                            call_id,
                                            name,
                                            success: true,
                                            output: resp.clone(),
                                        });
                                    }
                                }
                            }
                        }
                        if su.get("step_type").and_then(JsonValue::as_str) == Some("tool")
                            && !su.get("tool_calls").is_some_and(JsonValue::is_array)
                        {
                            self.parse_agy_tool_step(su, out);
                        }
                        if let Some(u) = parse_usage_object(su.get("usage")) {
                            self.usage = Some(u.clone());
                            out.push(HarnessEvent::UsageUpdate {
                                context_window: None,
                                usage: Some(u),
                            });
                        }
                    }
                }
                "result" => {
                    self.turn_finished = true;
                    if let Some(res) = obj.get("result").and_then(|v| v.as_object()) {
                        if let Some(cid) = res
                            .get("conversation_id")
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.is_empty())
                        {
                            self.external_session_id = Some(cid.to_string());
                        }
                        let status_failed =
                            res.get("status").and_then(|v| v.as_str()).is_some_and(|s| {
                                !s.eq_ignore_ascii_case("SUCCESS") && !s.eq_ignore_ascii_case("OK")
                            });
                        if let Some(err) = res
                            .get("error")
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.trim().is_empty())
                        {
                            out.push(HarnessEvent::Error {
                                message: err.to_string(),
                                retryable: false,
                            });
                        } else if status_failed {
                            let st = res
                                .get("status")
                                .and_then(|v| v.as_str())
                                .unwrap_or("ERROR");
                            out.push(HarnessEvent::Error {
                                message: format!("antigravity turn failed with status {st}"),
                                retryable: false,
                            });
                        } else if let Some(resp) = res
                            .get("response")
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.is_empty())
                        {
                            if self.response_text.is_empty() {
                                self.response_text.push_str(resp);
                                out.push(HarnessEvent::TextDelta {
                                    text: resp.to_string(),
                                });
                            } else if resp.trim() != self.response_text.trim()
                                && let Some(suffix) = resp.strip_prefix(&self.response_text)
                                && !suffix.trim().is_empty()
                            {
                                self.response_text.push_str(suffix);
                                out.push(HarnessEvent::TextDelta {
                                    text: suffix.to_string(),
                                });
                            }
                        }
                        if let Some(u) = parse_usage_object(res.get("usage")) {
                            self.usage = Some(u.clone());
                            out.push(HarnessEvent::UsageUpdate {
                                context_window: None,
                                usage: Some(u),
                            });
                        }
                    }
                }
                _ => {}
            },
            _ => {
                // Generic JSON event handling for all 12 CLIs (`text`, `delta`, `error`, `usage`).
                if ev_type == "error" {
                    let msg = obj
                        .get("message")
                        .and_then(|v| v.as_str())
                        .unwrap_or("native CLI error");
                    out.push(HarnessEvent::Error {
                        message: msg.to_string(),
                        retryable: false,
                    });
                } else if let Some(text) = obj
                    .get("delta")
                    .and_then(|v| v.as_str())
                    .or_else(|| obj.get("text").and_then(|v| v.as_str()))
                    && !text.is_empty()
                {
                    self.response_text.push_str(text);
                    out.push(HarnessEvent::TextDelta {
                        text: text.to_string(),
                    });
                }
                if let Some(u) = parse_usage_object(obj.get("usage")) {
                    self.usage = Some(u.clone());
                    out.push(HarnessEvent::UsageUpdate {
                        context_window: None,
                        usage: Some(u),
                    });
                }
            }
        }
    }

    fn parse_plain_line(&mut self, line: &str, out: &mut Vec<HarnessEvent>) {
        if !self.response_text.is_empty() {
            self.response_text.push('\n');
        }
        self.response_text.push_str(line);
        out.push(HarnessEvent::TextDelta {
            text: line.to_string(),
        });
    }
}

fn parse_usage_object(val: Option<&JsonValue>) -> Option<HarnessUsage> {
    let obj = val?.as_object()?;
    let input_tokens = obj
        .get("input_tokens")
        .or_else(|| obj.get("inputTokens"))
        .and_then(|v| v.as_u64());
    let output_tokens = obj
        .get("output_tokens")
        .or_else(|| obj.get("outputTokens"))
        .and_then(|v| v.as_u64());
    let total_tokens = obj
        .get("total_tokens")
        .or_else(|| obj.get("totalTokens"))
        .and_then(|v| v.as_u64());
    let cache_read_input_tokens = obj
        .get("cache_read_input_tokens")
        .or_else(|| obj.get("cached_input_tokens"))
        .or_else(|| obj.get("cachedReadTokens"))
        .and_then(|v| v.as_u64());
    let cache_creation_input_tokens = obj
        .get("cache_creation_input_tokens")
        .or_else(|| obj.get("cachedWriteTokens"))
        .and_then(|v| v.as_u64());
    let model = obj
        .get("model")
        .and_then(|v| v.as_str())
        .map(str::to_string);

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
        model,
    })
}

/// Raw process output captured from executing a native CLI turn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeRawOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Execution backend for [`NativeCliAdapter`].
pub trait NativeTurnRunner: Send + Sync {
    fn execute(
        &self,
        cmd: &NativeLaunchCommand,
        timeout: Duration,
    ) -> Result<NativeRawOutput, HarnessError>;
}

/// Default runner invoking the native CLI via [`rh_pty::run_isolated`].
#[derive(Debug, Default)]
pub struct ProcessNativeTurnRunner;

impl NativeTurnRunner for ProcessNativeTurnRunner {
    fn execute(
        &self,
        cmd: &NativeLaunchCommand,
        timeout: Duration,
    ) -> Result<NativeRawOutput, HarnessError> {
        let spawn_opts = cmd.to_process_spawn_options();
        let out = run_isolated(&spawn_opts, Some(timeout))?;
        Ok(NativeRawOutput {
            exit_code: out.exit_code.unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }
}

/// Scripted mock runner for unit testing native adapters without external CLIs.
#[derive(Debug, Default)]
pub struct MockNativeTurnRunner {
    pub responses: Mutex<Vec<Result<NativeRawOutput, String>>>,
    pub recorded_commands: Mutex<Vec<NativeLaunchCommand>>,
}

impl MockNativeTurnRunner {
    pub fn with_output(
        stdout: impl Into<String>,
        stderr: impl Into<String>,
        exit_code: i32,
    ) -> Self {
        Self {
            responses: Mutex::new(vec![Ok(NativeRawOutput {
                exit_code,
                stdout: stdout.into(),
                stderr: stderr.into(),
            })]),
            recorded_commands: Mutex::new(Vec::new()),
        }
    }

    pub fn recorded(&self) -> Vec<NativeLaunchCommand> {
        self.recorded_commands.lock().unwrap().clone()
    }
}

impl NativeTurnRunner for MockNativeTurnRunner {
    fn execute(
        &self,
        cmd: &NativeLaunchCommand,
        _timeout: Duration,
    ) -> Result<NativeRawOutput, HarnessError> {
        self.recorded_commands.lock().unwrap().push(cmd.clone());
        let mut guard = self.responses.lock().unwrap();
        if guard.is_empty() {
            return Err(HarnessError::TransportClosed {
                message: "mock native runner has no queued responses".to_string(),
                replay_safe: true,
            });
        }
        match guard.remove(0) {
            Ok(out) => Ok(out),
            Err(msg) => Err(HarnessError::TransportClosed {
                message: msg,
                replay_safe: false,
            }),
        }
    }
}

/// Adapter driving any of the 12 native coding-agent CLIs.
pub struct NativeCliAdapter {
    kind: NativeCliKind,
    executable_override: Option<String>,
    runner: Arc<dyn NativeTurnRunner>,
    cancelled_sessions: Mutex<BTreeSet<String>>,
}

impl NativeCliAdapter {
    /// Create a native adapter backed by [`ProcessNativeTurnRunner`].
    pub fn new(kind: NativeCliKind) -> Self {
        Self {
            kind,
            executable_override: None,
            runner: Arc::new(ProcessNativeTurnRunner),
            cancelled_sessions: Mutex::new(BTreeSet::new()),
        }
    }

    /// Create a native adapter with a custom [`NativeTurnRunner`] (e.g. for tests).
    pub fn with_runner(kind: NativeCliKind, runner: Arc<dyn NativeTurnRunner>) -> Self {
        Self {
            kind,
            executable_override: None,
            runner,
            cancelled_sessions: Mutex::new(BTreeSet::new()),
        }
    }

    /// Override the resolved binary path.
    pub fn with_executable(mut self, executable: impl Into<String>) -> Self {
        self.executable_override = Some(executable.into());
        self
    }

    pub fn kind(&self) -> NativeCliKind {
        self.kind
    }

    /// Build launch command for a [`HarnessLaunchRequest`].
    pub fn build_command(
        &self,
        req: &HarnessLaunchRequest,
    ) -> Result<NativeLaunchCommand, HarnessError> {
        let mut opts = NativeLaunchOptions::from_request(self.kind, req);
        opts.executable_override = self.executable_override.clone();
        if let Some(ref model_pin) = opts.model_pin
            && model_pin.requested_model.trim().is_empty()
        {
            return Err(HarnessError::InvalidPin(
                "model pin must not be empty".to_string(),
            ));
        }
        if opts.kind == NativeCliKind::Kimi && opts.env_overrides.contains_key("KIMI_API_KEY") {
            return Err(HarnessError::NotConfigured(
                KIMI_AUTH_UNSUPPORTED_MESSAGE.to_string(),
            ));
        }
        build_native_launch(&opts)
    }
}

impl HarnessAdapter for NativeCliAdapter {
    fn harness_id(&self) -> &str {
        self.kind.as_harness_id()
    }

    fn capabilities(&self) -> Option<HarnessCapabilities> {
        harness_capabilities(self.kind.as_harness_id())
    }

    fn validate_launch(&self, req: &HarnessLaunchRequest) -> Result<(), HarnessError> {
        let _ = self.build_command(req)?;
        Ok(())
    }

    fn run_turn<'a>(
        &'a self,
        req: &'a HarnessLaunchRequest,
    ) -> BoxFuture<'a, Result<HarnessTurnReceipt, HarnessError>> {
        Box::pin(async move {
            let cmd = self.build_command(req)?;
            let timeout = Duration::from_secs_f64(req.timeout_s.unwrap_or(300.0).max(1.0));
            let raw = self.runner.execute(&cmd, timeout)?;

            let mut parser = NativeStreamParser::new(self.kind);
            for line in raw.stdout.lines() {
                parser.feed_line(line);
            }

            let mut receipt = HarnessTurnReceipt::from_request(req);
            receipt.exit_code = Some(raw.exit_code);
            receipt.response_text = parser.response_text.clone();
            receipt.external_session_id = parser.external_session_id.clone();
            receipt.events = parser.events.clone();
            receipt.usage = parser.usage.clone();

            if !raw.stderr.trim().is_empty() {
                let stderr_lines: Vec<String> = raw.stderr.lines().map(str::to_string).collect();
                let tail = HarnessDiagnostics::bounded_diagnostic_tail(&stderr_lines);
                receipt.diagnostics_tail = Some(tail.tail);
            }

            if raw.exit_code != 0 {
                let err_detail = receipt
                    .diagnostics_tail
                    .clone()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("native CLI exited with status {}", raw.exit_code));
                if let Some(ref pin) = req.model_pin {
                    let lower = err_detail.to_ascii_lowercase();
                    if lower.contains("model")
                        && (lower.contains("not found")
                            || lower.contains("unsupported")
                            || lower.contains("invalid")
                            || lower.contains("unknown"))
                    {
                        return Err(HarnessError::ModelRejected {
                            harness: self.harness_id().to_string(),
                            requested: pin.requested_model.clone(),
                            reason: err_detail,
                        });
                    }
                }
                return Err(HarnessError::TransportClosed {
                    message: err_detail,
                    replay_safe: false,
                });
            }

            // Enforce ADR-005 strict identity verification (reject silent substitution).
            receipt.finalize_identity(
                parser.reported_model.as_deref(),
                parser.reported_effort.as_deref(),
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

    #[test]
    fn builds_launch_commands_for_all_12_native_clis() {
        for kind in NativeCliKind::ALL {
            let mut req = HarnessLaunchRequest::new(kind.as_harness_id(), "hello world")
                .with_cwd("/tmp/work")
                .with_model_pin("test-model", None)
                .unwrap();

            // Harnesses that support effort accept a valid rung.
            if matches!(
                kind,
                NativeCliKind::Claude
                    | NativeCliKind::Codex
                    | NativeCliKind::Pi
                    | NativeCliKind::Antigravity
                    | NativeCliKind::Devin
            ) {
                req = req.with_effort_pin("high").unwrap();
            }

            let adapter = NativeCliAdapter::new(kind);
            let cmd = adapter.build_command(&req).unwrap();
            assert_eq!(cmd.executable, kind.default_binary());
            assert_eq!(cmd.harness, kind.as_harness_id());
        }
    }

    #[test]
    fn codex_rejects_reserved_transport_tokens_but_allows_option_values() {
        let bad = HarnessLaunchRequest::new("codex-native", "hi")
            .with_extra_args(["--remote", "ws://127.0.0.1:9000"]);
        let adapter = NativeCliAdapter::new(NativeCliKind::Codex);
        let err = adapter.build_command(&bad).unwrap_err();
        assert!(matches!(err, HarnessError::NotConfigured(_)));

        // `--model app-server` uses app-server as a value, not a subcommand.
        let ok = HarnessLaunchRequest::new("codex-native", "hi")
            .with_extra_args(["--model", "app-server"]);
        assert!(adapter.build_command(&ok).is_ok());
    }

    #[test]
    fn antigravity_opencode_claude_pi_launch_details_match_upstream() {
        // Antigravity: --csrf_token, --conversation on resume, --dangerously-skip-permissions
        let mut agy_opts = NativeLaunchOptions::from_request(
            NativeCliKind::Antigravity,
            &HarnessLaunchRequest::new("antigravity-native", "hi")
                .with_model_pin("gemini-2.5-pro", Some("gemini"))
                .unwrap()
                .with_effort_pin("medium")
                .unwrap(),
        );
        agy_opts.resume = true;
        agy_opts.resume_id = Some("68caaeac-1234".to_string());
        agy_opts.bridge_dir = Some(PathBuf::from("/tmp/agy-bridge"));
        let agy_cmd = build_native_launch(&agy_opts).unwrap();
        assert!(agy_cmd.argv.iter().any(|a| a.starts_with("--csrf_token=")));
        assert!(agy_cmd.argv.iter().any(|a| a.starts_with("--gemini_dir=")));
        assert!(
            agy_cmd
                .argv
                .windows(2)
                .any(|w| w == ["--conversation", "68caaeac-1234"])
        );
        assert!(
            agy_cmd
                .argv
                .windows(2)
                .any(|w| w == ["--model", "gemini-2.5-pro"])
        );
        assert!(
            agy_cmd
                .argv
                .contains(&"--dangerously-skip-permissions".to_string())
        );

        // Missing resume_id on resume=true fails loudly.
        agy_opts.resume_id = None;
        assert!(build_native_launch(&agy_opts).is_err());

        // OpenCode: serve --hostname 127.0.0.1 --port ... --stdio + env denylist
        let mut oc_opts = NativeLaunchOptions::from_request(
            NativeCliKind::OpenCode,
            &HarnessLaunchRequest::new("opencode-native", "hi"),
        );
        oc_opts.server_port = Some(49231);
        oc_opts.auth_secret = Some("secret-pw".to_string());
        let oc_cmd = build_native_launch(&oc_opts).unwrap();
        assert_eq!(
            oc_cmd.argv,
            vec![
                "serve",
                "--hostname",
                "127.0.0.1",
                "--port",
                "49231",
                "--stdio"
            ]
        );
        assert!(oc_cmd.env_unset.contains(&"OPENCODE_CONFIG".to_string()));
        assert_eq!(
            oc_cmd.env.get("OPENCODE_PASSWORD").map(String::as_str),
            Some("secret-pw")
        );

        // Claude: --model, --effort, --append-system-prompt, unsets CLAUDECODE
        let claude_req = HarnessLaunchRequest::new("claude-native", "hi")
            .with_model_pin("claude-sonnet-4-5", None)
            .unwrap()
            .with_effort_pin("xhigh")
            .unwrap()
            .with_system_prompt("be concise");
        let claude_cmd = NativeCliAdapter::new(NativeCliKind::Claude)
            .build_command(&claude_req)
            .unwrap();
        assert!(
            claude_cmd
                .argv
                .windows(2)
                .any(|w| w == ["--model", "claude-sonnet-4-5"])
        );
        assert!(
            claude_cmd
                .argv
                .windows(2)
                .any(|w| w == ["--effort", "xhigh"])
        );
        assert!(claude_cmd.env_unset.contains(&"CLAUDECODE".to_string()));

        // Pi: --thinking, --approve gated by version >= 0.79.0
        let mut pi_opts = NativeLaunchOptions::from_request(
            NativeCliKind::Pi,
            &HarnessLaunchRequest::new("pi-native", "hi")
                .with_effort_pin("ultra")
                .unwrap(),
        );
        pi_opts.pi_version = Some((0, 84, 2));
        let pi_cmd = build_native_launch(&pi_opts).unwrap();
        assert!(pi_cmd.argv.windows(2).any(|w| w == ["--thinking", "ultra"]));
        assert!(pi_cmd.argv.contains(&"--approve".to_string()));
    }

    #[test]
    fn rejects_unsupported_effort_pins_without_silent_fallback() {
        let err = HarnessLaunchRequest::new("opencode-native", "hi")
            .with_effort_pin("high")
            .unwrap_err();
        assert!(matches!(err, HarnessError::InvalidPin(_)));
    }

    #[tokio::test]
    async fn native_adapter_parses_events_and_enforces_model_pin() {
        let stdout = concat!(
            "{\"method\":\"item/agentMessage/delta\",\"params\":{\"delta\":\"Hello \"}}\n",
            "{\"method\":\"item/agentMessage/delta\",\"params\":{\"delta\":\"Codex\"}}\n",
            "{\"method\":\"turn/completed\",\"params\":{\"model\":\"gpt-5.4\",\"reasoning_effort\":\"high\",\"usage\":{\"input_tokens\":10,\"output_tokens\":5}}}\n"
        );
        let runner = Arc::new(MockNativeTurnRunner::with_output(stdout, "", 0));
        let adapter = NativeCliAdapter::with_runner(NativeCliKind::Codex, runner);

        let req = HarnessLaunchRequest::new("codex-native", "say hi")
            .with_model_pin("gpt-5.4", Some("openai"))
            .unwrap()
            .with_effort_pin("high")
            .unwrap();

        let receipt = adapter.run_turn(&req).await.unwrap();
        assert_eq!(receipt.response_text, "Hello Codex");
        assert_eq!(receipt.model_status, ReportedIdentityStatus::Confirmed);
        assert_eq!(receipt.effort_status, ReportedIdentityStatus::Confirmed);
        assert_eq!(receipt.usage.as_ref().unwrap().input_tokens, Some(10));

        // Silent substitution must fail loudly with ProtocolViolation!
        let mismatch_stdout =
            "{\"method\":\"turn/completed\",\"params\":{\"model\":\"gpt-4o-mini\"}}\n";
        let mismatch_runner = Arc::new(MockNativeTurnRunner::with_output(mismatch_stdout, "", 0));
        let mismatch_adapter = NativeCliAdapter::with_runner(NativeCliKind::Codex, mismatch_runner);
        let err = mismatch_adapter.run_turn(&req).await.unwrap_err();
        assert!(matches!(err, HarnessError::ProtocolViolation(_)));
    }

    #[tokio::test]
    async fn all_12_native_harnesses_execute_with_mock_runner_and_stream_parsers() {
        for kind in NativeCliKind::ALL {
            assert_eq!(
                NativeCliKind::from_harness_id(kind.as_harness_id()),
                Some(kind)
            );
            let stdout = match kind {
                NativeCliKind::Claude => concat!(
                    "{\"type\":\"system\",\"model\":\"pinned-m\"}\n",
                    "{\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"ok-claude\"}}\n",
                    "{\"type\":\"result\",\"usage\":{\"input_tokens\":3,\"output_tokens\":2}}\n"
                ),
                NativeCliKind::Codex => concat!(
                    "{\"method\":\"item/agentMessage/delta\",\"params\":{\"delta\":\"ok-codex\"}}\n",
                    "{\"method\":\"turn/completed\",\"params\":{\"model\":\"pinned-m\"}}\n"
                ),
                NativeCliKind::OpenCode => concat!(
                    "data: {\"type\":\"message.updated\",\"data\":{\"modelID\":\"pinned-m\"}}\n",
                    "data: {\"type\":\"session.text.delta\",\"data\":{\"delta\":\"ok-opencode\"}}\n"
                ),
                NativeCliKind::Pi => concat!(
                    "{\"type\":\"response\",\"model\":\"pinned-m\"}\n",
                    "{\"type\":\"message_update\",\"assistantMessageEvent\":{\"type\":\"text_delta\",\"delta\":\"ok-pi\"}}\n"
                ),
                NativeCliKind::Antigravity => {
                    "{\"type\":\"PLANNER_RESPONSE\",\"model\":\"pinned-m\",\"text\":\"ok-agy\"}\n"
                }
                _ => "plain line response\n",
            };

            let runner = Arc::new(MockNativeTurnRunner::with_output(stdout, "", 0));
            let adapter = NativeCliAdapter::with_runner(kind, runner);
            let req = HarnessLaunchRequest::new(kind.as_harness_id(), "hello")
                .with_model_pin("pinned-m", None)
                .unwrap();
            let receipt = adapter.run_turn(&req).await.unwrap();
            assert!(
                !receipt.response_text.is_empty(),
                "empty response for {kind:?}"
            );
            if matches!(
                kind,
                NativeCliKind::Claude
                    | NativeCliKind::Codex
                    | NativeCliKind::OpenCode
                    | NativeCliKind::Pi
                    | NativeCliKind::Antigravity
            ) {
                assert_eq!(receipt.model_status, ReportedIdentityStatus::Confirmed);
            } else {
                assert_eq!(receipt.model_status, ReportedIdentityStatus::Unverified);
            }
        }
    }

    #[test]
    fn kimi_rejects_per_invocation_auth_and_devin_composes_effort() {
        let kimi_req =
            HarnessLaunchRequest::new("kimi-native", "hi").with_env("KIMI_API_KEY", "sk-kimi");
        let kimi_err = NativeCliAdapter::new(NativeCliKind::Kimi)
            .build_command(&kimi_req)
            .unwrap_err();
        assert!(matches!(kimi_err, HarnessError::NotConfigured(_)));

        let devin_req = HarnessLaunchRequest::new("devin-native", "hi")
            .with_model_pin("claude-sonnet-4", None)
            .unwrap()
            .with_effort_pin("xhigh")
            .unwrap();
        let devin_cmd = NativeCliAdapter::new(NativeCliKind::Devin)
            .build_command(&devin_req)
            .unwrap();
        assert!(
            devin_cmd
                .argv
                .windows(2)
                .any(|w| w == ["--model", "claude-sonnet-4-xhigh"])
        );
    }

    #[test]
    fn antigravity_tool_updates_pair_start_and_result_once_per_step() {
        let mut parser = NativeStreamParser::new(NativeCliKind::Antigravity);
        let active = r#"{"event":"step_update","step_update":{"conversation_id":"fixture","step_index":2,"state":"ACTIVE","step_type":"tool","tool_name":"read_file","tool_info":{"name":"read_file","parameters":{"Path":"sample.txt"}}}}"#;
        let done = r#"{"event":"step_update","step_update":{"conversation_id":"fixture","step_index":2,"state":"DONE","step_type":"tool","tool_name":"read_file","tool_info":{"name":"read_file","parameters":{"Path":"sample.txt"},"output":"1 lines, 23 bytes"}}}"#;
        let started = parser.feed_line(active);
        assert!(matches!(
            started.as_slice(),
            [HarnessEvent::ToolCallStart { call_id: Some(id), name, args, .. }]
                if id == "agy:fixture:2" && name == "read_file" && args["Path"] == "sample.txt"
        ));
        assert!(parser.feed_line(active).is_empty());
        let completed = parser.feed_line(done);
        assert!(matches!(
            completed.as_slice(),
            [HarnessEvent::ToolCallResult { call_id: Some(id), success: true, output, .. }]
                if id == "agy:fixture:2" && output == "1 lines, 23 bytes"
        ));
        assert!(parser.feed_line(done).is_empty());

        let failed = r#"{"event":"step_update","step_update":{"conversation_id":"fixture","step_index":3,"state":"ERROR","step_type":"tool","tool_info":{"name":"read_file","error":"missing"}}}"#;
        assert!(matches!(
            parser.feed_line(failed).as_slice(),
            [
                HarnessEvent::ToolCallStart { call_id: Some(start), .. },
                HarnessEvent::ToolCallResult { call_id: Some(end), success: false, output, .. }
            ] if start == end && output == "missing"
        ));
    }

    #[tokio::test]
    async fn parses_real_codex_opencode_and_agy_json_streams_with_external_ids() {
        // 1. Codex `exec --json` & `exec resume`
        let codex_stdout = concat!(
            "{\"type\":\"thread.started\",\"thread_id\":\"019d7001-0000-7000-8000-000000000001\"}\n",
            "{\"type\":\"turn.started\"}\n",
            "{\"type\":\"item.started\",\"item\":{\"id\":\"item_1\",\"type\":\"command_execution\",\"command\":\"ls\"}}\n",
            "{\"type\":\"item.completed\",\"item\":{\"id\":\"item_1\",\"type\":\"command_execution\",\"command\":\"ls\",\"exit_code\":0,\"aggregated_output\":\"a.txt\"}}\n",
            "{\"type\":\"item.completed\",\"item\":{\"id\":\"item_2\",\"type\":\"agent_message\",\"text\":\"codex ok\"}}\n",
            "{\"type\":\"turn.completed\",\"usage\":{\"input_tokens\":10,\"cached_input_tokens\":4,\"output_tokens\":2}}\n"
        );
        let codex_runner = Arc::new(MockNativeTurnRunner::with_output(codex_stdout, "", 0));
        let codex_adapter =
            NativeCliAdapter::with_runner(NativeCliKind::Codex, codex_runner.clone());
        let mut codex_req = HarnessLaunchRequest::new("codex-native", "check files")
            .with_cwd("/tmp/work")
            .with_model_pin("gpt-5.4", None)
            .unwrap();
        codex_req.permission_mode = Some("full-access".to_string());
        let codex_receipt = codex_adapter.run_turn(&codex_req).await.unwrap();
        assert_eq!(codex_receipt.response_text, "codex ok");
        assert_eq!(
            codex_receipt.external_session_id.as_deref(),
            Some("019d7001-0000-7000-8000-000000000001")
        );
        assert_eq!(
            codex_receipt.usage.as_ref().and_then(|u| u.input_tokens),
            Some(10)
        );
        assert_eq!(
            codex_receipt
                .usage
                .as_ref()
                .and_then(|u| u.cache_read_input_tokens),
            Some(4)
        );
        let recorded = codex_runner.recorded();
        assert!(
            recorded[0]
                .argv
                .starts_with(&["exec".to_string(), "--json".to_string()])
        );
        assert!(
            recorded[0]
                .argv
                .contains(&"--dangerously-bypass-approvals-and-sandbox".to_string())
        );

        // Resume omits -C and uses `exec resume <id> <prompt>`
        let mut codex_resume_opts =
            NativeLaunchOptions::from_request(NativeCliKind::Codex, &codex_req);
        codex_resume_opts.resume = true;
        codex_resume_opts.resume_id = codex_receipt.external_session_id.clone();
        let codex_resume_cmd = build_native_launch(&codex_resume_opts).unwrap();
        assert!(
            codex_resume_cmd
                .argv
                .starts_with(&["exec".to_string(), "resume".to_string()])
        );
        assert!(!codex_resume_cmd.argv.contains(&"-C".to_string()));
        assert!(!codex_resume_cmd.argv.contains(&"-s".to_string()));

        // 2. OpenCode `run --standalone --format json`
        let oc_stdout = concat!(
            "{\"type\":\"step_start\",\"sessionID\":\"ses_oc_123\"}\n",
            "{\"type\":\"text\",\"sessionID\":\"ses_oc_123\",\"part\":{\"type\":\"text\",\"text\":\"opencode ok\"}}\n",
            "{\"type\":\"step_finish\",\"sessionID\":\"ses_oc_123\",\"part\":{\"tokens\":{\"input\":50,\"output\":5,\"cache\":{\"read\":12,\"write\":0}}}}\n"
        );
        let oc_runner = Arc::new(MockNativeTurnRunner::with_output(oc_stdout, "", 0));
        let oc_adapter = NativeCliAdapter::with_runner(NativeCliKind::OpenCode, oc_runner.clone());
        let oc_req = HarnessLaunchRequest::new("opencode-native", "hi")
            .with_model_pin("opencode/deepseek-v4.1-flash-free", None)
            .unwrap();
        let oc_receipt = oc_adapter.run_turn(&oc_req).await.unwrap();
        assert_eq!(oc_receipt.response_text, "opencode ok");
        assert_eq!(
            oc_receipt.external_session_id.as_deref(),
            Some("ses_oc_123")
        );
        assert_eq!(
            oc_receipt.usage.as_ref().and_then(|u| u.input_tokens),
            Some(50)
        );
        let oc_cmd = &oc_runner.recorded()[0];
        assert!(
            oc_cmd
                .argv
                .starts_with(&["run".to_string(), "--standalone".to_string()])
        );
        assert!(oc_cmd.argv.windows(2).any(|w| w == ["--format", "json"]));

        // 3. Antigravity `agy --output-format stream-json --effort low -p <prompt>`
        let agy_stdout = concat!(
            "{\"event\":\"init\",\"conversation_id\":\"24d2574f-53eb-42b8-bf94-ccbad5f77e15\",\"init\":{\"model\":\"Gemini 4 Hydrogen (Low)\",\"permission_mode\":\"always-proceed\"}}\n",
            "{\"event\":\"step_update\",\"step_update\":{\"conversation_id\":\"24d2574f-53eb-42b8-bf94-ccbad5f77e15\",\"step_type\":\"agent_response\",\"text_delta\":\"agy \",\"usage\":{\"inputTokens\":20,\"outputTokens\":1}}}\n",
            "{\"event\":\"result\",\"result\":{\"conversation_id\":\"24d2574f-53eb-42b8-bf94-ccbad5f77e15\",\"status\":\"SUCCESS\",\"response\":\"agy ok\",\"usage\":{\"inputTokens\":20,\"outputTokens\":2,\"cachedReadTokens\":5}}}\n"
        );
        let agy_runner = Arc::new(MockNativeTurnRunner::with_output(agy_stdout, "", 0));
        let agy_adapter =
            NativeCliAdapter::with_runner(NativeCliKind::Antigravity, agy_runner.clone());
        let agy_req = HarnessLaunchRequest::new("antigravity-native", "hello")
            .with_model_pin("Gemini 4 Hydrogen (Low)", None)
            .unwrap()
            .with_effort_pin("low")
            .unwrap();
        let agy_receipt = agy_adapter.run_turn(&agy_req).await.unwrap();
        assert_eq!(agy_receipt.response_text, "agy ok");
        assert_eq!(agy_receipt.model_status, ReportedIdentityStatus::Confirmed);
        assert_eq!(
            agy_receipt.external_session_id.as_deref(),
            Some("24d2574f-53eb-42b8-bf94-ccbad5f77e15")
        );
        assert_eq!(
            agy_receipt
                .usage
                .as_ref()
                .and_then(|u| u.cache_read_input_tokens),
            Some(5)
        );
        let agy_cmd = &agy_runner.recorded()[0];
        assert!(
            agy_cmd
                .argv
                .windows(2)
                .any(|w| w == ["--output-format", "stream-json"])
        );
        assert!(agy_cmd.argv.windows(2).any(|w| w == ["--effort", "low"]));
        assert!(agy_cmd.argv.windows(2).any(|w| w == ["-p", "hello"]));
    }
}
