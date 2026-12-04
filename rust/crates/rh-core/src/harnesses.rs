//! Canonical harness identifiers, capability registry, and strict ADR-005 pinning.
//!
//! Mirrors `omnigent/harness_aliases.py`, `omnigent/harness_plugins.py`,
//! `omnigent/harness_capabilities.py`, `omnigent/util/reasoning_effort.py`,
//! and ADR-005 (`rust/DECISIONS.md`).

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, ErrorCategory, ErrorCode, RhResult};

/// Canonical built-in harness identifiers.
pub const VALID_HARNESSES: &[&str] = &[
    "acp",
    "antigravity",
    "antigravity-native",
    "claude-native",
    "claude-sdk",
    "codex",
    "codex-native",
    "copilot",
    "cursor",
    "cursor-native",
    "devin-native",
    "goose",
    "goose-native",
    "grok",
    "hermes",
    "hermes-native",
    "jcode",
    "kimi",
    "kimi-native",
    "kiro-native",
    "open-responses",
    "openai-agents",
    "opencode-native",
    "pi",
    "pi-native",
    "qwen",
    "qwen-native",
];

/// Accepted harness aliases mapped to canonical harness identifiers.
pub const HARNESS_ALIASES: &[(&str, &str)] = &[
    ("agy", "antigravity"),
    ("agy-native", "antigravity-native"),
    ("claude", "claude-sdk"),
    ("devin", "devin-native"),
    ("devin-acp", "devin-native"),
    ("github-copilot", "copilot"),
    ("google-antigravity", "antigravity"),
    ("grok-build", "grok"),
    ("kimi-code", "kimi"),
    ("native-agy", "antigravity-native"),
    ("native-antigravity", "antigravity-native"),
    ("native-devin", "devin-native"),
    ("native-goose", "goose-native"),
    ("native-hermes", "hermes-native"),
    ("native-kimi", "kimi-native"),
    ("native-kiro", "kiro-native"),
    ("native-opencode", "opencode-native"),
    ("native-pi", "pi-native"),
    ("native-qwen", "qwen-native"),
    ("openai-agents-sdk", "openai-agents"),
    ("opencode", "opencode-native"),
    ("qwen-code", "qwen"),
];

/// Native CLI / server-backed TUI harness spellings (canonical + reversed aliases).
pub const NATIVE_HARNESSES: &[&str] = &[
    "agy-native",
    "antigravity-native",
    "claude-native",
    "codex-native",
    "cursor-native",
    "devin-native",
    "goose-native",
    "hermes-native",
    "kimi-native",
    "kiro-native",
    "native-agy",
    "native-antigravity",
    "native-claude",
    "native-codex",
    "native-cursor",
    "native-devin",
    "native-goose",
    "native-hermes",
    "native-kimi",
    "native-kiro",
    "native-opencode",
    "native-pi",
    "native-qwen",
    "opencode-native",
    "pi-native",
    "qwen-native",
];

/// Canonicalize a harness identifier (`acp:<slug>` -> `"acp"`, aliases folded).
///
/// Unknown names are returned unchanged so callers can produce normal
/// validation errors.
pub fn canonicalize_harness(harness: Option<&str>) -> Option<String> {
    let h = harness?;
    if h.starts_with("acp:") {
        return Some("acp".to_string());
    }
    for &(alias, canonical) in HARNESS_ALIASES {
        if alias == h {
            return Some(canonical.to_string());
        }
    }
    Some(h.to_string())
}

/// Extract the `<slug>` from a namespaced `acp:<slug>` harness string, if non-empty.
pub fn acp_slug(harness: &str) -> Option<&str> {
    harness
        .strip_prefix("acp:")
        .filter(|slug| !slug.trim().is_empty())
}

/// Return `true` when `harness` is a built-in valid canonical harness id.
pub fn is_valid_canonical_harness(harness: &str) -> bool {
    VALID_HARNESSES.contains(&harness)
}

/// Return `true` when `harness` (or its canonical form, including `acp:<slug>`) is accepted.
pub fn is_accepted_harness(harness: &str) -> bool {
    if let Some(slug) = harness.strip_prefix("acp:") {
        return !slug.trim().is_empty();
    }
    if let Some(canonical) = canonicalize_harness(Some(harness)) {
        return is_valid_canonical_harness(&canonical);
    }
    false
}

/// Return `true` for the canonical Claude SDK harness and aliases (`claude`, `claude-sdk`).
pub fn is_claude_sdk_harness_name(harness: Option<&str>) -> bool {
    canonicalize_harness(harness).as_deref() == Some("claude-sdk")
}

/// Return whether `harness` is a native CLI harness.
pub fn is_native_harness(harness: Option<&str>) -> bool {
    let Some(raw) = harness else {
        return false;
    };
    let candidate = canonicalize_harness(Some(raw)).unwrap_or_else(|| raw.to_string());
    NATIVE_HARNESSES.contains(&candidate.as_str())
}

/// Return the account-metadata family shared by a harness and its aliases.
pub fn harness_account_key(harness: Option<&str>) -> Option<&'static str> {
    match canonicalize_harness(harness).as_deref() {
        Some("claude" | "claude-sdk" | "claude-native") => Some("claude"),
        Some("codex" | "codex-native") => Some("codex"),
        Some("pi" | "pi-native") => Some("pi"),
        Some("opencode" | "opencode-native") => Some("opencode"),
        _ => None,
    }
}

/// Return the tmux terminal short-name a native harness runs its CLI in.
pub fn native_terminal_name(harness: Option<&str>) -> Option<String> {
    let raw = harness?;
    if !is_native_harness(Some(raw)) {
        return None;
    }
    let canonical = canonicalize_harness(Some(raw)).unwrap_or_else(|| raw.to_string());
    let stripped = canonical.strip_suffix("-native").unwrap_or(&canonical);
    let stripped = stripped.strip_prefix("native-").unwrap_or(stripped);
    Some(stripped.to_string())
}

/// How the harness runs the vendor agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IntegrationMode {
    SdkInProcess,
    CliSubprocess,
    AcpSubprocess,
    NativeTui,
    NativeServer,
}

/// How a policy ASK / tool-approval is surfaced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Elicitation {
    None,
    Hook,
    Jsonrpc,
    ApprovalMirror,
    SsePermission,
}

/// Whether a prior conversation is reattached or rebuilt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Resume {
    None,
    WarmReattach,
    ColdOnly,
}

/// Which reasoning-effort vocabulary applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EffortFamily {
    None,
    Anthropic,
    Openai,
    Gemini,
    Copilot,
    Pi,
    CodexNative,
}

/// Which model vendors the harness accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ModelFamily {
    Claude,
    Gpt,
    Gemini,
    Multi,
}

/// Where the harness's credentials come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuthModel {
    OmnigentCredential,
    OwnAuth,
    SessionScopedConfig,
}

/// How a fork carries prior history into the harness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ForkHistory {
    None,
    Rebuild,
    Preamble,
}

/// Whether and how `AgentSpec.instructions` reach the vendor agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum InstructionDelivery {
    ComposedPerTurn,
    ComposedSessionSnapshot,
    AgentStartupAdditive,
    FirstUserPrefix,
    NotDelivered,
    Unknown,
}

/// Declared capability set for a built-in harness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarnessCapabilities {
    pub integration_mode: IntegrationMode,
    pub elicitation: Elicitation,
    pub resume: Resume,
    pub effort: EffortFamily,
    pub model_family: ModelFamily,
    pub auth: AuthModel,
    pub subagents: bool,
    pub interrupt: bool,
    pub streaming: bool,
    pub steering: Option<bool>,
    pub live_queue: Option<bool>,
    pub images: Option<bool>,
    pub compaction: Option<bool>,
    pub fork_history: ForkHistory,
    pub instruction_delivery: InstructionDelivery,
    pub workspace_file_mentions: Option<bool>,
}

#[allow(clippy::too_many_arguments)]
const fn cap(
    integration_mode: IntegrationMode,
    elicitation: Elicitation,
    resume: Resume,
    effort: EffortFamily,
    model_family: ModelFamily,
    auth: AuthModel,
    subagents: bool,
    streaming: bool,
    fork_history: ForkHistory,
    instruction_delivery: InstructionDelivery,
) -> HarnessCapabilities {
    HarnessCapabilities {
        integration_mode,
        elicitation,
        resume,
        effort,
        model_family,
        auth,
        subagents,
        interrupt: true,
        streaming,
        steering: None,
        live_queue: None,
        images: None,
        compaction: None,
        fork_history,
        instruction_delivery,
        workspace_file_mentions: None,
    }
}

/// Return declared capabilities for a harness id or alias.
pub fn harness_capabilities(harness: &str) -> Option<HarnessCapabilities> {
    let canonical = canonicalize_harness(Some(harness))?;
    let mut c = match canonical.as_str() {
        "claude-native" => cap(
            IntegrationMode::NativeTui,
            Elicitation::Hook,
            Resume::WarmReattach,
            EffortFamily::Anthropic,
            ModelFamily::Claude,
            AuthModel::OmnigentCredential,
            true,
            true,
            ForkHistory::Rebuild,
            InstructionDelivery::AgentStartupAdditive,
        ),
        "codex-native" => cap(
            IntegrationMode::NativeTui,
            Elicitation::Jsonrpc,
            Resume::WarmReattach,
            EffortFamily::CodexNative,
            ModelFamily::Gpt,
            AuthModel::OmnigentCredential,
            true,
            true,
            ForkHistory::Rebuild,
            InstructionDelivery::AgentStartupAdditive,
        ),
        "pi-native" => cap(
            IntegrationMode::NativeTui,
            Elicitation::None,
            Resume::WarmReattach,
            EffortFamily::Pi,
            ModelFamily::Multi,
            AuthModel::SessionScopedConfig,
            false,
            true,
            ForkHistory::Rebuild,
            InstructionDelivery::AgentStartupAdditive,
        ),
        "cursor-native" => cap(
            IntegrationMode::NativeTui,
            Elicitation::ApprovalMirror,
            Resume::WarmReattach,
            EffortFamily::None,
            ModelFamily::Multi,
            AuthModel::OwnAuth,
            false,
            false,
            ForkHistory::Preamble,
            InstructionDelivery::NotDelivered,
        ),
        "kiro-native" => cap(
            IntegrationMode::NativeTui,
            Elicitation::ApprovalMirror,
            Resume::WarmReattach,
            EffortFamily::None,
            ModelFamily::Multi,
            AuthModel::OwnAuth,
            false,
            false,
            ForkHistory::None,
            InstructionDelivery::NotDelivered,
        ),
        "antigravity-native" => cap(
            IntegrationMode::NativeTui,
            Elicitation::None,
            Resume::WarmReattach,
            EffortFamily::Gemini,
            ModelFamily::Gemini,
            AuthModel::OwnAuth,
            false,
            true,
            ForkHistory::None,
            InstructionDelivery::AgentStartupAdditive,
        ),
        "goose-native" => cap(
            IntegrationMode::NativeTui,
            Elicitation::ApprovalMirror,
            Resume::WarmReattach,
            EffortFamily::None,
            ModelFamily::Multi,
            AuthModel::OwnAuth,
            false,
            true,
            ForkHistory::None,
            InstructionDelivery::NotDelivered,
        ),
        "qwen-native" => cap(
            IntegrationMode::NativeTui,
            Elicitation::ApprovalMirror,
            Resume::WarmReattach,
            EffortFamily::None,
            ModelFamily::Multi,
            AuthModel::OwnAuth,
            false,
            false,
            ForkHistory::Rebuild,
            InstructionDelivery::NotDelivered,
        ),
        "kimi-native" => cap(
            IntegrationMode::NativeTui,
            Elicitation::Hook,
            Resume::WarmReattach,
            EffortFamily::None,
            ModelFamily::Multi,
            AuthModel::SessionScopedConfig,
            false,
            true,
            ForkHistory::None,
            InstructionDelivery::NotDelivered,
        ),
        "opencode-native" => {
            let mut c = cap(
                IntegrationMode::NativeServer,
                Elicitation::SsePermission,
                Resume::WarmReattach,
                EffortFamily::None,
                ModelFamily::Multi,
                AuthModel::OwnAuth,
                true,
                true,
                ForkHistory::Preamble,
                InstructionDelivery::ComposedSessionSnapshot,
            );
            c.steering = Some(true);
            c.live_queue = Some(true);
            c.images = Some(true);
            c.compaction = Some(true);
            c
        }
        "devin-native" => {
            let mut c = cap(
                IntegrationMode::NativeTui,
                Elicitation::Hook,
                Resume::WarmReattach,
                EffortFamily::Anthropic,
                ModelFamily::Multi,
                AuthModel::OwnAuth,
                true,
                false,
                ForkHistory::Preamble,
                InstructionDelivery::AgentStartupAdditive,
            );
            c.steering = Some(true);
            c.live_queue = Some(true);
            c.images = Some(true);
            c.compaction = Some(true);
            c
        }
        "hermes-native" => cap(
            IntegrationMode::NativeTui,
            Elicitation::ApprovalMirror,
            Resume::WarmReattach,
            EffortFamily::None,
            ModelFamily::Multi,
            AuthModel::OwnAuth,
            false,
            true,
            ForkHistory::Rebuild,
            InstructionDelivery::NotDelivered,
        ),
        "claude-sdk" => cap(
            IntegrationMode::SdkInProcess,
            Elicitation::None,
            Resume::ColdOnly,
            EffortFamily::Anthropic,
            ModelFamily::Claude,
            AuthModel::OmnigentCredential,
            false,
            true,
            ForkHistory::None,
            InstructionDelivery::ComposedSessionSnapshot,
        ),
        "codex" => cap(
            IntegrationMode::CliSubprocess,
            Elicitation::Jsonrpc,
            Resume::WarmReattach,
            EffortFamily::Openai,
            ModelFamily::Gpt,
            AuthModel::OmnigentCredential,
            false,
            true,
            ForkHistory::None,
            InstructionDelivery::ComposedPerTurn,
        ),
        "pi" => cap(
            IntegrationMode::CliSubprocess,
            Elicitation::None,
            Resume::ColdOnly,
            EffortFamily::Pi,
            ModelFamily::Multi,
            AuthModel::OmnigentCredential,
            false,
            true,
            ForkHistory::None,
            InstructionDelivery::ComposedPerTurn,
        ),
        "openai-agents" => cap(
            IntegrationMode::SdkInProcess,
            Elicitation::None,
            Resume::ColdOnly,
            EffortFamily::Openai,
            ModelFamily::Multi,
            AuthModel::OmnigentCredential,
            false,
            true,
            ForkHistory::None,
            InstructionDelivery::ComposedPerTurn,
        ),
        "cursor" => cap(
            IntegrationMode::SdkInProcess,
            Elicitation::None,
            Resume::WarmReattach,
            EffortFamily::None,
            ModelFamily::Multi,
            AuthModel::OwnAuth,
            false,
            true,
            ForkHistory::None,
            InstructionDelivery::FirstUserPrefix,
        ),
        "antigravity" => cap(
            IntegrationMode::SdkInProcess,
            Elicitation::None,
            Resume::ColdOnly,
            EffortFamily::None,
            ModelFamily::Gemini,
            AuthModel::OwnAuth,
            false,
            true,
            ForkHistory::None,
            InstructionDelivery::ComposedPerTurn,
        ),
        "acp" | "grok" | "jcode" | "goose" | "qwen" => cap(
            IntegrationMode::AcpSubprocess,
            Elicitation::SsePermission,
            Resume::ColdOnly,
            EffortFamily::None,
            ModelFamily::Multi,
            AuthModel::OwnAuth,
            false,
            true,
            ForkHistory::None,
            InstructionDelivery::FirstUserPrefix,
        ),
        "kimi" => cap(
            IntegrationMode::CliSubprocess,
            Elicitation::None,
            Resume::WarmReattach,
            EffortFamily::None,
            ModelFamily::Multi,
            AuthModel::SessionScopedConfig,
            false,
            true,
            ForkHistory::None,
            InstructionDelivery::NotDelivered,
        ),
        "hermes" => cap(
            IntegrationMode::CliSubprocess,
            Elicitation::Hook,
            Resume::ColdOnly,
            EffortFamily::None,
            ModelFamily::Multi,
            AuthModel::OwnAuth,
            false,
            true,
            ForkHistory::None,
            InstructionDelivery::FirstUserPrefix,
        ),
        "copilot" => cap(
            IntegrationMode::SdkInProcess,
            Elicitation::None,
            Resume::ColdOnly,
            EffortFamily::Copilot,
            ModelFamily::Multi,
            AuthModel::OwnAuth,
            false,
            true,
            ForkHistory::None,
            InstructionDelivery::ComposedPerTurn,
        ),
        "open-responses" => cap(
            IntegrationMode::SdkInProcess,
            Elicitation::None,
            Resume::ColdOnly,
            EffortFamily::Openai,
            ModelFamily::Multi,
            AuthModel::OmnigentCredential,
            false,
            true,
            ForkHistory::None,
            InstructionDelivery::ComposedPerTurn,
        ),
        _ => return None,
    };
    if c.integration_mode == IntegrationMode::NativeTui
        || canonical == "opencode-native"
        || canonical == "claude-sdk"
    {
        c.workspace_file_mentions = Some(true);
    }
    Some(c)
}

/// All recognized reasoning-effort levels in ascending order.
pub const EFFORT_ORDER: &[&str] = &[
    "none", "minimal", "low", "medium", "high", "xhigh", "max", "ultra",
];

/// Sentinel strings that explicitly clear a model or effort override.
pub const CLEAR_OVERRIDE_VALUES: &[&str] = &["default", "off", "reset"];

pub const OPENAI_EFFORTS: &[&str] = &["none", "minimal", "low", "medium", "high", "xhigh"];
pub const ANTHROPIC_EFFORTS: &[&str] = &["low", "medium", "high", "xhigh", "max"];
pub const GEMINI_EFFORTS: &[&str] = &["low", "medium", "high"];
pub const COPILOT_EFFORTS: &[&str] = &["low", "medium", "high", "xhigh"];
pub const PI_EFFORTS: &[&str] = EFFORT_ORDER;
pub const CODEX_NATIVE_EFFORTS: &[&str] = EFFORT_ORDER;

pub fn is_clear_override_value(value: &str) -> bool {
    let normalized = value.trim().to_ascii_lowercase();
    CLEAR_OVERRIDE_VALUES.contains(&normalized.as_str())
}

/// Return the accepted effort vocabulary for a harness, or `None` when unknown.
pub fn efforts_for_harness(harness: Option<&str>) -> Option<&'static [&'static str]> {
    let h = harness?;
    let caps = harness_capabilities(h)?;
    let list: &'static [&'static str] = match caps.effort {
        EffortFamily::Anthropic => ANTHROPIC_EFFORTS,
        EffortFamily::Openai => OPENAI_EFFORTS,
        EffortFamily::Gemini => GEMINI_EFFORTS,
        EffortFamily::Copilot => COPILOT_EFFORTS,
        EffortFamily::Pi => PI_EFFORTS,
        EffortFamily::CodexNative => CODEX_NATIVE_EFFORTS,
        EffortFamily::None => &[],
    };
    Some(list)
}

/// Validate `effort` against `supported`, applying documented `ultra`/`max` -> `xhigh` aliases
/// only when the raw value is unsupported by the target ladder and `xhigh` is supported.
pub fn validate_effort(effort: &str, provider: &str, supported: &[&str]) -> RhResult<String> {
    let trimmed = effort.trim();
    if trimmed.is_empty() {
        return Err(CoreError::invalid_input(
            "reasoning_effort must not be empty",
        ));
    }
    if supported.contains(&trimmed) {
        return Ok(trimmed.to_string());
    }
    if matches!(trimmed, "ultra" | "max") && supported.contains(&"xhigh") {
        return Ok("xhigh".to_string());
    }
    let supported_ordered: Vec<&str> = EFFORT_ORDER
        .iter()
        .copied()
        .filter(|v| supported.contains(v))
        .collect();
    Err(CoreError::invalid_input(format!(
        "Effort {trimmed:?} is not supported by {provider}; supported values: {}",
        supported_ordered.join(", ")
    )))
}

/// Validate an explicitly requested effort against a harness's declared family.
pub fn validate_effort_for_harness(effort: &str, harness: Option<&str>) -> RhResult<String> {
    let canonical = canonicalize_harness(harness);
    let label = canonical.as_deref().or(harness).unwrap_or("unknown");
    let supported = efforts_for_harness(harness).unwrap_or(&[]);
    if supported.is_empty() {
        return Err(CoreError::invalid_input(format!(
            "harness {label:?} does not support a reasoning-effort override"
        )));
    }
    validate_effort(effort, label, supported)
}

/// Verification status of a provider/CLI-reported model or effort (ADR-005).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportedIdentityStatus {
    Confirmed,
    Unverified,
    Mismatch,
}

/// Strict model pin without silent fallback (ADR-005).
///
/// Records both the requested model/provider/account and what the underlying
/// adapter reported. Silent substitution to another model or provider is
/// forbidden: mismatches fail loudly and unconfirmed adapters are marked
/// `Unverified`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelPin {
    pub requested_model: String,
    pub harness: Option<String>,
    pub provider: Option<String>,
    pub account_key: Option<String>,
    pub reported_model: Option<String>,
    pub status: ReportedIdentityStatus,
}

impl ModelPin {
    /// Pin an explicit non-empty model identifier verbatim.
    pub fn new(
        requested_model: impl Into<String>,
        harness: Option<&str>,
        provider: Option<&str>,
    ) -> RhResult<Self> {
        let raw = requested_model.into();
        let trimmed = raw.trim();
        if trimmed.is_empty() || is_clear_override_value(trimmed) {
            return Err(CoreError::invalid_input(
                "model pin requires an explicit non-empty model identifier (use ModelPin::resolve_override to clear)",
            ));
        }
        let canonical_harness = canonicalize_harness(harness);
        let account_key = harness_account_key(canonical_harness.as_deref()).map(|s| s.to_string());
        Ok(Self {
            requested_model: trimmed.to_string(),
            harness: canonical_harness,
            provider: provider
                .map(|p| p.trim().to_string())
                .filter(|p| !p.is_empty()),
            account_key,
            reported_model: None,
            status: ReportedIdentityStatus::Unverified,
        })
    }

    /// Update or clear a pin according to ADR-005: only explicit `None` or a clear
    /// sentinel (`"default"`, `"off"`, `"reset"`) clears the pin; otherwise returns
    /// the newly pinned model without silent fallback.
    pub fn resolve_override(
        requested: Option<&str>,
        harness: Option<&str>,
        provider: Option<&str>,
    ) -> RhResult<Option<Self>> {
        match requested {
            None => Ok(None),
            Some(val) => {
                let trimmed = val.trim();
                if trimmed.is_empty() {
                    return Err(CoreError::invalid_input(
                        "model override cannot be an empty string; pass null or 'default'/'off'/'reset' to clear",
                    ));
                }
                if is_clear_override_value(trimmed) {
                    return Ok(None);
                }
                Ok(Some(Self::new(trimmed, harness, provider)?))
            }
        }
    }

    /// Record the model identifier reported back by the CLI/SDK adapter.
    ///
    /// - `None` marks `status = Unverified` (adapter did not echo a model).
    /// - Exact match marks `status = Confirmed`.
    /// - Any differing reported model marks `status = Mismatch` and returns an error
    ///   (ADR-005: never silently substitute another model).
    pub fn verify_reported(&mut self, reported: Option<&str>) -> RhResult<ReportedIdentityStatus> {
        let Some(rep) = reported.map(str::trim).filter(|s| !s.is_empty()) else {
            self.reported_model = None;
            self.status = ReportedIdentityStatus::Unverified;
            return Ok(self.status);
        };
        self.reported_model = Some(rep.to_string());
        if rep == self.requested_model {
            self.status = ReportedIdentityStatus::Confirmed;
            Ok(self.status)
        } else {
            self.status = ReportedIdentityStatus::Mismatch;
            Err(CoreError::new(
                ErrorCode::HarnessProtocolViolation,
                format!(
                    "model pin violation (ADR-005): requested {:?}, adapter reported {:?}",
                    self.requested_model, rep
                ),
            )
            .with_category(ErrorCategory::Runner))
        }
    }
}

/// Strict reasoning-effort pin without silent fallback (ADR-005).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffortPin {
    pub requested_effort: String,
    pub harness: Option<String>,
    pub reported_effort: Option<String>,
    pub status: ReportedIdentityStatus,
}

impl EffortPin {
    /// Pin an explicit reasoning effort, validating against `harness` when provided.
    pub fn new(requested_effort: impl Into<String>, harness: Option<&str>) -> RhResult<Self> {
        let raw = requested_effort.into();
        let trimmed = raw.trim();
        if trimmed.is_empty() || is_clear_override_value(trimmed) {
            return Err(CoreError::invalid_input(
                "effort pin requires a concrete reasoning effort (use EffortPin::resolve_override to clear)",
            ));
        }
        let canonical_harness = canonicalize_harness(harness);
        let validated = if canonical_harness.is_some() {
            validate_effort_for_harness(trimmed, canonical_harness.as_deref())?
        } else {
            validate_effort(trimmed, "generic", EFFORT_ORDER)?
        };
        Ok(Self {
            requested_effort: validated,
            harness: canonical_harness,
            reported_effort: None,
            status: ReportedIdentityStatus::Unverified,
        })
    }

    /// Resolve a per-turn / session effort override, clearing only on `None` or
    /// `"default"` / `"off"` / `"reset"`.
    pub fn resolve_override(
        requested: Option<&str>,
        harness: Option<&str>,
    ) -> RhResult<Option<Self>> {
        match requested {
            None => Ok(None),
            Some(val) => {
                let trimmed = val.trim();
                if trimmed.is_empty() {
                    return Err(CoreError::invalid_input(
                        "reasoning_effort override cannot be empty; pass null or 'default'/'off'/'reset' to clear",
                    ));
                }
                if is_clear_override_value(trimmed) {
                    return Ok(None);
                }
                Ok(Some(Self::new(trimmed, harness)?))
            }
        }
    }

    /// Verify the effort reported by the adapter (ADR-005).
    pub fn verify_reported(&mut self, reported: Option<&str>) -> RhResult<ReportedIdentityStatus> {
        let Some(rep) = reported.map(str::trim).filter(|s| !s.is_empty()) else {
            self.reported_effort = None;
            self.status = ReportedIdentityStatus::Unverified;
            return Ok(self.status);
        };
        self.reported_effort = Some(rep.to_string());
        if rep == self.requested_effort {
            self.status = ReportedIdentityStatus::Confirmed;
            Ok(self.status)
        } else {
            self.status = ReportedIdentityStatus::Mismatch;
            Err(CoreError::new(
                ErrorCode::HarnessProtocolViolation,
                format!(
                    "effort pin violation (ADR-005): requested {:?}, adapter reported {:?}",
                    self.requested_effort, rep
                ),
            )
            .with_category(ErrorCategory::Runner))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalize_and_aliases_match_upstream() {
        assert_eq!(canonicalize_harness(None), None);
        assert_eq!(
            canonicalize_harness(Some("claude")).as_deref(),
            Some("claude-sdk")
        );
        assert_eq!(
            canonicalize_harness(Some("agy")).as_deref(),
            Some("antigravity")
        );
        assert_eq!(
            canonicalize_harness(Some("opencode")).as_deref(),
            Some("opencode-native")
        );
        assert_eq!(
            canonicalize_harness(Some("github-copilot")).as_deref(),
            Some("copilot")
        );
        assert_eq!(
            canonicalize_harness(Some("acp:my-agent")).as_deref(),
            Some("acp")
        );
        assert_eq!(acp_slug("acp:my-agent"), Some("my-agent"));
        assert_eq!(acp_slug("acp:"), None);
        assert_eq!(
            canonicalize_harness(Some("unknown-thing")).as_deref(),
            Some("unknown-thing")
        );
    }

    #[test]
    fn native_and_account_key_resolution() {
        assert!(is_native_harness(Some("codex-native")));
        assert!(is_native_harness(Some("native-codex")));
        assert!(is_native_harness(Some("opencode")));
        assert!(!is_native_harness(Some("claude-sdk")));
        assert!(!is_native_harness(None));

        assert_eq!(
            native_terminal_name(Some("claude-native")).as_deref(),
            Some("claude")
        );
        assert_eq!(
            native_terminal_name(Some("native-codex")).as_deref(),
            Some("codex")
        );
        assert_eq!(
            native_terminal_name(Some("opencode")).as_deref(),
            Some("opencode")
        );
        assert_eq!(native_terminal_name(Some("claude-sdk")), None);

        assert_eq!(harness_account_key(Some("claude")), Some("claude"));
        assert_eq!(harness_account_key(Some("claude-native")), Some("claude"));
        assert_eq!(harness_account_key(Some("codex-native")), Some("codex"));
        assert_eq!(harness_account_key(Some("pi")), Some("pi"));
        assert_eq!(harness_account_key(Some("opencode")), Some("opencode"));
        assert_eq!(harness_account_key(Some("cursor")), None);
    }

    #[test]
    fn effort_validation_respects_harness_families() {
        assert_eq!(
            validate_effort_for_harness("high", Some("claude")).unwrap(),
            "high"
        );
        assert_eq!(
            validate_effort_for_harness("max", Some("claude-sdk")).unwrap(),
            "max"
        );
        // Codex SDK folds ultra/max -> xhigh.
        assert_eq!(
            validate_effort_for_harness("ultra", Some("codex")).unwrap(),
            "xhigh"
        );
        // Codex native preserves ultra.
        assert_eq!(
            validate_effort_for_harness("ultra", Some("codex-native")).unwrap(),
            "ultra"
        );
        // Harness with EffortFamily::None rejects explicit overrides.
        let err = validate_effort_for_harness("high", Some("cursor")).unwrap_err();
        assert_eq!(err.code, "invalid_input");
    }

    #[test]
    fn adr005_model_and_effort_pins_forbid_silent_fallback() {
        let mut pin = ModelPin::new("openai/gpt-5.4", Some("codex"), Some("openai")).unwrap();
        assert_eq!(pin.status, ReportedIdentityStatus::Unverified);
        assert_eq!(pin.account_key.as_deref(), Some("codex"));

        // Missing reported model stays Unverified instead of claiming Confirmed.
        assert_eq!(
            pin.verify_reported(None).unwrap(),
            ReportedIdentityStatus::Unverified
        );
        // Exact match confirms.
        assert_eq!(
            pin.verify_reported(Some("openai/gpt-5.4")).unwrap(),
            ReportedIdentityStatus::Confirmed
        );
        // Silent substitution fails loudly.
        let mismatch = pin.verify_reported(Some("openai/gpt-4o")).unwrap_err();
        assert_eq!(mismatch.code, "harness_protocol_violation");
        assert_eq!(pin.status, ReportedIdentityStatus::Mismatch);

        // Clear only via None or explicit clear sentinel.
        assert_eq!(
            ModelPin::resolve_override(Some("default"), Some("codex"), None).unwrap(),
            None
        );
        assert_eq!(
            ModelPin::resolve_override(Some("off"), Some("codex"), None).unwrap(),
            None
        );
        assert!(ModelPin::resolve_override(Some("  "), Some("codex"), None).is_err());

        let mut epin = EffortPin::new("high", Some("claude-sdk")).unwrap();
        assert_eq!(
            epin.verify_reported(Some("high")).unwrap(),
            ReportedIdentityStatus::Confirmed
        );
        assert!(epin.verify_reported(Some("low")).is_err());
    }
}
