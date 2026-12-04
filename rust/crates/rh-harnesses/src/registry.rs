//! Harness plugin registry, readiness diagnostics, and diagnostic sanitization.
//!
//! Mirrors `omnigent/harness_plugins.py`, `omnigent/acp_cli_harnesses.py`,
//! `omnigent/onboarding/harness_readiness.py`, and `omnigent/harnesses/diagnostics.py`.

use std::collections::BTreeMap;
use std::env;
use std::path::PathBuf;

use rh_core::{
    AuthModel, HarnessCapabilities, IntegrationMode, acp_slug, canonicalize_harness,
    harness_capabilities, resolve_cli_binary,
};
use rh_policy::redact_secrets;
use serde::{Deserialize, Serialize};

/// 64 KiB UTF-8 export budget for bounded diagnostic tails.
pub const DIAGNOSTIC_TAIL_BYTES: usize = 64 * 1024;

/// High-level harness integration category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HarnessCategory {
    NativeCli,
    Sdk,
    Acp,
}

/// Wire metadata for a native coding-agent TUI/server wrapper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeAgentMetadata {
    pub key: String,
    pub display_name: String,
    pub agent_name: String,
    pub wrapper_label: String,
    pub terminal_name: String,
    pub subagent_wrapper_label: Option<String>,
    pub bridge_id_label_key: Option<String>,
}

/// Preset launch specification for a built-in or user-registered ACP agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcpPreset {
    pub slug: String,
    pub display_name: String,
    pub command: String,
    pub args: Vec<String>,
    pub env_passthrough: Vec<String>,
    pub omnigent_mcp: bool,
}

/// Complete catalog entry for a registered harness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarnessEntry {
    pub id: String,
    pub display_name: String,
    pub category: HarnessCategory,
    pub binary: Option<String>,
    pub binary_env_override: Option<String>,
    pub model_env_key: Option<String>,
    pub min_version: Option<String>,
    pub max_version_exclusive: Option<String>,
    pub aliases: Vec<String>,
    pub capabilities: Option<HarnessCapabilities>,
    pub native_metadata: Option<NativeAgentMetadata>,
    pub acp_preset: Option<AcpPreset>,
}

/// Authentication readiness status returned by an [`AuthCheckHook`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum AuthCheckStatus {
    Authenticated,
    NeedsAuth { reason: String },
    Unsupported,
}

impl AuthCheckStatus {
    pub fn is_authenticated(&self) -> bool {
        matches!(self, Self::Authenticated)
    }
}

/// Pluggable authentication check hook for harness readiness diagnostics.
pub trait AuthCheckHook: Send + Sync {
    fn check_auth(&self, entry: &HarnessEntry) -> AuthCheckStatus;
}

/// Default environment-inspecting auth check hook.
#[derive(Debug, Clone, Default)]
pub struct DefaultAuthCheckHook {
    pub env_overrides: BTreeMap<String, String>,
}

impl DefaultAuthCheckHook {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env_overrides.insert(key.into(), value.into());
        self
    }

    fn has_nonempty_env(&self, key: &str) -> bool {
        if let Some(val) = self.env_overrides.get(key) {
            return !val.trim().is_empty();
        }
        env::var(key).map(|v| !v.trim().is_empty()).unwrap_or(false)
    }

    fn home_dir(&self) -> Option<PathBuf> {
        if let Some(h) = self.env_overrides.get("HOME")
            && !h.trim().is_empty()
        {
            return Some(PathBuf::from(h));
        }
        env::var_os("HOME")
            .or_else(|| env::var_os("USERPROFILE"))
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    }
}

impl AuthCheckHook for DefaultAuthCheckHook {
    fn check_auth(&self, entry: &HarnessEntry) -> AuthCheckStatus {
        let Some(caps) = entry.capabilities else {
            return AuthCheckStatus::Unsupported;
        };
        let canonical = entry.id.as_str();
        let home = self.home_dir();
        if canonical == "copilot" || canonical == "acp:github-copilot-cli" {
            for key in ["COPILOT_GITHUB_TOKEN", "GH_TOKEN", "GITHUB_TOKEN"] {
                if self.has_nonempty_env(key) {
                    return AuthCheckStatus::Authenticated;
                }
            }
            if let Some(ref h) = home
                && (h.join(".local/lib/omnigent/copilot-cli/launch").is_file()
                    || h.join(".config/gh/hosts.yml").is_file())
            {
                return AuthCheckStatus::Authenticated;
            }
            return AuthCheckStatus::NeedsAuth {
                reason: "set COPILOT_GITHUB_TOKEN, GH_TOKEN, or GITHUB_TOKEN".to_string(),
            };
        }
        if matches!(canonical, "antigravity" | "antigravity-native") {
            if self.has_nonempty_env("GEMINI_API_KEY") || self.has_nonempty_env("GOOGLE_API_KEY") {
                return AuthCheckStatus::Authenticated;
            }
            if let Some(ref h) = home
                && (h.join(".gemini/antigravity-cli").exists()
                    || h.join(".gemini/oauth_creds.json").is_file())
            {
                return AuthCheckStatus::Authenticated;
            }
            return AuthCheckStatus::NeedsAuth {
                reason: "GEMINI_API_KEY not set and no cached OAuth credential verified"
                    .to_string(),
            };
        }
        if matches!(canonical, "claude-sdk" | "claude-native") {
            if self.has_nonempty_env("ANTHROPIC_API_KEY")
                || self.has_nonempty_env("CLAUDE_CODE_USE_BEDROCK")
            {
                return AuthCheckStatus::Authenticated;
            }
            return AuthCheckStatus::NeedsAuth {
                reason: "ANTHROPIC_API_KEY not set and no active CLI login verified".to_string(),
            };
        }
        if matches!(
            canonical,
            "codex" | "codex-native" | "openai-agents" | "open-responses"
        ) {
            if self.has_nonempty_env("OPENAI_API_KEY") {
                return AuthCheckStatus::Authenticated;
            }
            if matches!(canonical, "codex" | "codex-native")
                && let Some(ref h) = home
                && h.join(".codex/auth.json").is_file()
            {
                return AuthCheckStatus::Authenticated;
            }
            return AuthCheckStatus::NeedsAuth {
                reason: "OPENAI_API_KEY not set and no Codex login verified".to_string(),
            };
        }
        if canonical == "grok" {
            if self.has_nonempty_env("XAI_API_KEY") {
                return AuthCheckStatus::Authenticated;
            }
            return AuthCheckStatus::NeedsAuth {
                reason: "XAI_API_KEY not set and no `grok login` verified".to_string(),
            };
        }
        match caps.auth {
            AuthModel::OmnigentCredential => AuthCheckStatus::NeedsAuth {
                reason: "configured provider credential required".to_string(),
            },
            AuthModel::OwnAuth | AuthModel::SessionScopedConfig => AuthCheckStatus::Authenticated,
        }
    }
}

/// Closure-backed [`AuthCheckHook`] for tests and custom integrations.
pub struct FnAuthCheckHook<F>(pub F);

impl<F> AuthCheckHook for FnAuthCheckHook<F>
where
    F: Fn(&HarnessEntry) -> AuthCheckStatus + Send + Sync,
{
    fn check_auth(&self, entry: &HarnessEntry) -> AuthCheckStatus {
        (self.0)(entry)
    }
}

/// Readiness diagnostic snapshot for a harness on the current host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarnessReadiness {
    pub harness: String,
    pub canonical_harness: String,
    pub category: HarnessCategory,
    pub available: bool,
    pub binary_required: bool,
    pub resolved_binary: Option<PathBuf>,
    pub auth_status: AuthCheckStatus,
    pub unavailable_reason: Option<String>,
    pub capabilities: Option<HarnessCapabilities>,
}

/// Complete registry of built-in native, SDK, and ACP harnesses.
#[derive(Debug, Clone)]
pub struct HarnessRegistry {
    entries: BTreeMap<String, HarnessEntry>,
    aliases: BTreeMap<String, String>,
}

impl Default for HarnessRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl HarnessRegistry {
    /// Construct the built-in harness registry covering all 12 native CLIs,
    /// SDK harnesses, and ACP presets (`acp`, `acp:github-copilot-cli`).
    pub fn new() -> Self {
        let mut reg = Self {
            entries: BTreeMap::new(),
            aliases: BTreeMap::new(),
        };
        reg.register_builtins();
        reg
    }

    fn register_entry(&mut self, entry: HarnessEntry) {
        let id = entry.id.clone();
        for alias in &entry.aliases {
            self.aliases.insert(alias.clone(), id.clone());
        }
        self.entries.insert(id, entry);
    }

    fn register_builtins(&mut self) {
        // ── 12 Native CLI harnesses ──
        let natives = [
            (
                "claude-native",
                "claude",
                "Claude",
                "claude-native-ui",
                "claude-code-native-ui",
                Some("claude-code-native-ui-subagent"),
                Some("omnigent.claude_native.bridge_id"),
                "claude",
                None,
                Some("2.1.161"),
                None,
                vec!["native-claude"],
            ),
            (
                "codex-native",
                "codex",
                "Codex",
                "codex-native-ui",
                "codex-native-ui",
                Some("codex-native-ui-subagent"),
                Some("omnigent.codex_native.bridge_id"),
                "codex",
                None,
                Some("0.137.0"),
                None,
                vec!["native-codex"],
            ),
            (
                "opencode-native",
                "opencode",
                "OpenCode",
                "opencode-native-ui",
                "opencode-native-ui",
                Some("opencode-native-ui-subagent"),
                Some("omnigent.opencode_native.bridge_id"),
                "opencode",
                Some("OMNIGENT_OPENCODE_PATH"),
                Some("2.0.18"),
                Some("2.1.0"),
                vec!["opencode", "native-opencode"],
            ),
            (
                "pi-native",
                "pi",
                "Pi",
                "pi-native-ui",
                "pi-native-ui",
                None,
                None,
                "pi",
                Some("OMNIGENT_PI_PATH"),
                Some("0.84.2"),
                None,
                vec!["native-pi"],
            ),
            (
                "cursor-native",
                "cursor",
                "Cursor",
                "cursor-native-ui",
                "cursor-native-ui",
                None,
                None,
                "cursor-agent",
                Some("OMNIGENT_CURSOR_PATH"),
                Some("2026.06.02"),
                None,
                vec!["native-cursor"],
            ),
            (
                "devin-native",
                "devin",
                "Devin",
                "devin-native-ui",
                "devin-native-ui",
                Some("devin-native-ui-subagent"),
                None,
                "devin",
                Some("OMNIGENT_DEVIN_PATH"),
                None,
                None,
                vec!["devin", "devin-acp", "native-devin"],
            ),
            (
                "kiro-native",
                "kiro",
                "Kiro",
                "kiro-native-ui",
                "kiro-native-ui",
                None,
                None,
                "kiro-cli",
                Some("OMNIGENT_KIRO_PATH"),
                Some("2.10.0"),
                None,
                vec!["native-kiro"],
            ),
            (
                "goose-native",
                "goose",
                "Goose",
                "goose-native-ui",
                "goose-native-ui",
                None,
                None,
                "goose",
                Some("OMNIGENT_GOOSE_PATH"),
                Some("1.38.0"),
                None,
                vec!["native-goose"],
            ),
            (
                "hermes-native",
                "hermes",
                "Hermes",
                "hermes-native-ui",
                "hermes-native-ui",
                None,
                None,
                "hermes",
                Some("OMNIGENT_HERMES_PATH"),
                Some("0.17.0"),
                None,
                vec!["native-hermes"],
            ),
            (
                "antigravity-native",
                "antigravity",
                "Antigravity",
                "antigravity-native-ui",
                "antigravity-native-ui",
                None,
                Some("omnigent.antigravity_native.bridge_id"),
                "agy",
                Some("OMNIGENT_AGY_PATH"),
                Some("1.1.13"),
                None,
                vec!["agy-native", "native-agy", "native-antigravity"],
            ),
            (
                "qwen-native",
                "qwen",
                "Qwen Code",
                "qwen-native-ui",
                "qwen-native-ui",
                None,
                None,
                "qwen",
                Some("OMNIGENT_QWEN_PATH"),
                Some("0.18.1"),
                None,
                vec!["native-qwen"],
            ),
            (
                "kimi-native",
                "kimi",
                "Kimi",
                "kimi-native-ui",
                "kimi-native-ui",
                None,
                None,
                "kimi",
                Some("OMNIGENT_KIMI_PATH"),
                Some("0.7.0"),
                None,
                vec!["native-kimi"],
            ),
        ];

        for (
            id,
            key,
            display_name,
            agent_name,
            wrapper_label,
            subagent_wrapper_label,
            bridge_id_label_key,
            binary,
            binary_env_override,
            min_version,
            max_version_exclusive,
            aliases,
        ) in natives
        {
            self.register_entry(HarnessEntry {
                id: id.to_string(),
                display_name: display_name.to_string(),
                category: HarnessCategory::NativeCli,
                binary: Some(binary.to_string()),
                binary_env_override: binary_env_override.map(str::to_string),
                model_env_key: None,
                min_version: min_version.map(str::to_string),
                max_version_exclusive: max_version_exclusive.map(str::to_string),
                aliases: aliases.into_iter().map(str::to_string).collect(),
                capabilities: harness_capabilities(id),
                native_metadata: Some(NativeAgentMetadata {
                    key: key.to_string(),
                    display_name: display_name.to_string(),
                    agent_name: agent_name.to_string(),
                    wrapper_label: wrapper_label.to_string(),
                    terminal_name: key.to_string(),
                    subagent_wrapper_label: subagent_wrapper_label.map(str::to_string),
                    bridge_id_label_key: bridge_id_label_key.map(str::to_string),
                }),
                acp_preset: None,
            });
        }

        // ── SDK & subprocess harnesses ──
        struct SdkSeed<'a> {
            id: &'a str,
            display_name: &'a str,
            binary: Option<&'a str>,
            model_env_key: Option<&'a str>,
            aliases: &'a [&'a str],
        }
        let sdks = [
            SdkSeed {
                id: "claude-sdk",
                display_name: "Claude SDK",
                binary: None,
                model_env_key: Some("HARNESS_CLAUDE_SDK_MODEL"),
                aliases: &["claude"],
            },
            SdkSeed {
                id: "codex",
                display_name: "Codex",
                binary: Some("codex"),
                model_env_key: Some("HARNESS_CODEX_MODEL"),
                aliases: &[],
            },
            SdkSeed {
                id: "pi",
                display_name: "Pi",
                binary: Some("pi"),
                model_env_key: Some("HARNESS_PI_MODEL"),
                aliases: &[],
            },
            SdkSeed {
                id: "openai-agents",
                display_name: "OpenAI Agents",
                binary: None,
                model_env_key: Some("HARNESS_OPENAI_AGENTS_MODEL"),
                aliases: &["openai-agents-sdk"],
            },
            SdkSeed {
                id: "antigravity",
                display_name: "Antigravity",
                binary: None,
                model_env_key: Some("HARNESS_ANTIGRAVITY_MODEL"),
                aliases: &["agy", "google-antigravity"],
            },
            SdkSeed {
                id: "cursor",
                display_name: "Cursor",
                binary: None,
                model_env_key: Some("HARNESS_CURSOR_MODEL"),
                aliases: &[],
            },
            SdkSeed {
                id: "goose",
                display_name: "Goose",
                binary: Some("goose"),
                model_env_key: Some("HARNESS_GOOSE_MODEL"),
                aliases: &[],
            },
            SdkSeed {
                id: "qwen",
                display_name: "Qwen Code",
                binary: Some("qwen"),
                model_env_key: Some("HARNESS_QWEN_MODEL"),
                aliases: &["qwen-code"],
            },
            SdkSeed {
                id: "kimi",
                display_name: "Kimi",
                binary: Some("kimi"),
                model_env_key: Some("HARNESS_KIMI_MODEL"),
                aliases: &["kimi-code"],
            },
            SdkSeed {
                id: "hermes",
                display_name: "Hermes",
                binary: Some("hermes"),
                model_env_key: Some("HARNESS_HERMES_MODEL"),
                aliases: &[],
            },
            SdkSeed {
                id: "copilot",
                display_name: "Copilot",
                binary: None,
                model_env_key: Some("HARNESS_COPILOT_MODEL"),
                aliases: &["github-copilot"],
            },
            SdkSeed {
                id: "open-responses",
                display_name: "Open Responses",
                binary: None,
                model_env_key: None,
                aliases: &[],
            },
        ];

        for SdkSeed {
            id,
            display_name,
            binary,
            model_env_key,
            aliases,
        } in sdks
        {
            let category = match harness_capabilities(id).map(|c| c.integration_mode) {
                Some(IntegrationMode::AcpSubprocess) => HarnessCategory::Acp,
                _ => HarnessCategory::Sdk,
            };
            let acp_preset = match id {
                "goose" => Some(AcpPreset {
                    slug: "goose".to_string(),
                    display_name: "Goose".to_string(),
                    command: "goose acp".to_string(),
                    args: vec!["acp".to_string()],
                    env_passthrough: Vec::new(),
                    omnigent_mcp: true,
                }),
                "qwen" => Some(AcpPreset {
                    slug: "qwen".to_string(),
                    display_name: "Qwen Code".to_string(),
                    command: "qwen --acp".to_string(),
                    args: vec!["--acp".to_string()],
                    env_passthrough: Vec::new(),
                    omnigent_mcp: true,
                }),
                _ => None,
            };
            self.register_entry(HarnessEntry {
                id: id.to_string(),
                display_name: display_name.to_string(),
                category,
                binary: binary.map(str::to_string),
                binary_env_override: None,
                model_env_key: model_env_key.map(str::to_string),
                min_version: None,
                max_version_exclusive: None,
                aliases: aliases.iter().map(|s| (*s).to_string()).collect(),
                capabilities: harness_capabilities(id),
                native_metadata: None,
                acp_preset,
            });
        }

        // ── Built-in ACP harnesses (`acp`, `acp:github-copilot-cli`, `grok`, `jcode`) ──
        self.register_entry(HarnessEntry {
            id: "acp".to_string(),
            display_name: "ACP".to_string(),
            category: HarnessCategory::Acp,
            binary: None,
            binary_env_override: None,
            model_env_key: Some("HARNESS_ACP_MODEL".to_string()),
            min_version: None,
            max_version_exclusive: None,
            aliases: Vec::new(),
            capabilities: harness_capabilities("acp"),
            native_metadata: None,
            acp_preset: None,
        });

        self.register_entry(HarnessEntry {
            id: "acp:github-copilot-cli".to_string(),
            display_name: "GitHub Copilot CLI (ACP)".to_string(),
            category: HarnessCategory::Acp,
            binary: Some("copilot".to_string()),
            binary_env_override: None,
            model_env_key: Some("HARNESS_ACP_MODEL".to_string()),
            min_version: None,
            max_version_exclusive: None,
            aliases: vec!["copilot-acp".to_string()],
            capabilities: harness_capabilities("acp"),
            native_metadata: None,
            acp_preset: Some(AcpPreset {
                slug: "github-copilot-cli".to_string(),
                display_name: "GitHub Copilot CLI".to_string(),
                command: "copilot --acp".to_string(),
                args: vec!["--acp".to_string()],
                env_passthrough: vec![
                    "COPILOT_GITHUB_TOKEN".to_string(),
                    "GH_TOKEN".to_string(),
                    "GITHUB_TOKEN".to_string(),
                ],
                omnigent_mcp: true,
            }),
        });

        self.register_entry(HarnessEntry {
            id: "grok".to_string(),
            display_name: "Grok Build".to_string(),
            category: HarnessCategory::Acp,
            binary: Some("grok".to_string()),
            binary_env_override: None,
            model_env_key: Some("HARNESS_ACP_MODEL".to_string()),
            min_version: None,
            max_version_exclusive: None,
            aliases: vec!["grok-build".to_string()],
            capabilities: harness_capabilities("grok"),
            native_metadata: None,
            acp_preset: Some(AcpPreset {
                slug: "grok".to_string(),
                display_name: "Grok Build".to_string(),
                command: "grok agent stdio".to_string(),
                args: vec!["agent".to_string(), "stdio".to_string()],
                env_passthrough: vec!["XAI_API_KEY".to_string()],
                omnigent_mcp: true,
            }),
        });

        self.register_entry(HarnessEntry {
            id: "jcode".to_string(),
            display_name: "Jcode".to_string(),
            category: HarnessCategory::Acp,
            binary: Some("jcode".to_string()),
            binary_env_override: None,
            model_env_key: Some("HARNESS_ACP_MODEL".to_string()),
            min_version: None,
            max_version_exclusive: None,
            aliases: Vec::new(),
            capabilities: harness_capabilities("jcode"),
            native_metadata: None,
            acp_preset: Some(AcpPreset {
                slug: "jcode".to_string(),
                display_name: "Jcode".to_string(),
                command: "jcode acp".to_string(),
                args: vec!["acp".to_string()],
                env_passthrough: Vec::new(),
                omnigent_mcp: false,
            }),
        });
    }

    /// Register a user-configured `acp:<slug>` entry.
    pub fn register_acp_agent(
        &mut self,
        slug: impl Into<String>,
        display_name: impl Into<String>,
        command: impl Into<String>,
        env_passthrough: Vec<String>,
        omnigent_mcp: bool,
    ) {
        let slug_str = slug.into();
        let cmd_str = command.into();
        let parts: Vec<String> = cmd_str.split_whitespace().map(str::to_string).collect();
        let binary = parts.first().cloned();
        let args = if parts.len() > 1 {
            parts[1..].to_vec()
        } else {
            Vec::new()
        };
        let id = format!("acp:{slug_str}");
        let name = display_name.into();
        self.register_entry(HarnessEntry {
            id,
            display_name: name.clone(),
            category: HarnessCategory::Acp,
            binary,
            binary_env_override: None,
            model_env_key: Some("HARNESS_ACP_MODEL".to_string()),
            min_version: None,
            max_version_exclusive: None,
            aliases: Vec::new(),
            capabilities: harness_capabilities("acp"),
            native_metadata: None,
            acp_preset: Some(AcpPreset {
                slug: slug_str,
                display_name: name,
                command: cmd_str,
                args,
                env_passthrough,
                omnigent_mcp,
            }),
        });
    }

    /// Resolve a harness identifier, alias, or `acp:<slug>` string.
    pub fn resolve(&self, id_or_alias: &str) -> Option<HarnessEntry> {
        let trimmed = id_or_alias.trim();
        if trimmed.is_empty() {
            return None;
        }
        if let Some(entry) = self.entries.get(trimmed) {
            return Some(entry.clone());
        }
        if let Some(target) = self.aliases.get(trimmed) {
            return self.entries.get(target).cloned();
        }
        if let Some(slug) = acp_slug(trimmed) {
            let mut base = self.entries.get("acp")?.clone();
            base.id = format!("acp:{slug}");
            base.display_name = format!("ACP ({slug})");
            base.acp_preset = Some(AcpPreset {
                slug: slug.to_string(),
                display_name: slug.to_string(),
                command: String::new(),
                args: Vec::new(),
                env_passthrough: Vec::new(),
                omnigent_mcp: true,
            });
            return Some(base);
        }
        if let Some(canonical) = canonicalize_harness(Some(trimmed)) {
            return self.entries.get(&canonical).cloned();
        }
        None
    }

    /// Return all 12 registered native CLI harnesses.
    pub fn list_native(&self) -> Vec<&HarnessEntry> {
        self.entries
            .values()
            .filter(|e| e.category == HarnessCategory::NativeCli)
            .collect()
    }

    /// Return all registered SDK harnesses.
    pub fn list_sdk(&self) -> Vec<&HarnessEntry> {
        self.entries
            .values()
            .filter(|e| e.category == HarnessCategory::Sdk)
            .collect()
    }

    /// Return all registered ACP entries (`acp`, `acp:github-copilot-cli`, etc.).
    pub fn list_acp(&self) -> Vec<&HarnessEntry> {
        self.entries
            .values()
            .filter(|e| e.category == HarnessCategory::Acp)
            .collect()
    }

    /// Return every registered entry sorted by canonical id.
    pub fn list_all(&self) -> Vec<&HarnessEntry> {
        self.entries.values().collect()
    }

    /// Run readiness diagnostics using [`rh_core::resolve_cli_binary`] and `auth_hook`.
    pub fn diagnose_readiness(
        &self,
        id_or_alias: &str,
        auth_hook: &dyn AuthCheckHook,
    ) -> Option<HarnessReadiness> {
        self.diagnose_readiness_with_resolver(id_or_alias, auth_hook, |bin, env_var| {
            resolve_cli_binary(bin, env_var)
        })
    }

    /// Testable readiness check accepting a custom CLI binary resolver.
    pub fn diagnose_readiness_with_resolver<F>(
        &self,
        id_or_alias: &str,
        auth_hook: &dyn AuthCheckHook,
        resolver: F,
    ) -> Option<HarnessReadiness>
    where
        F: Fn(&str, Option<&str>) -> Option<PathBuf>,
    {
        let entry = self.resolve(id_or_alias)?;
        let binary_required = entry.binary.is_some();
        let resolved_binary = entry
            .binary
            .as_deref()
            .and_then(|bin| resolver(bin, entry.binary_env_override.as_deref()));

        let auth_status = auth_hook.check_auth(&entry);

        let (available, unavailable_reason) = if binary_required && resolved_binary.is_none() {
            (false, Some("binary_missing".to_string()))
        } else if matches!(auth_status, AuthCheckStatus::NeedsAuth { .. }) {
            (false, Some("needs_auth".to_string()))
        } else {
            (true, None)
        };

        let canonical_harness =
            canonicalize_harness(Some(&entry.id)).unwrap_or_else(|| entry.id.clone());

        Some(HarnessReadiness {
            harness: entry.id,
            canonical_harness,
            category: entry.category,
            available,
            binary_required,
            resolved_binary,
            auth_status,
            unavailable_reason,
            capabilities: entry.capabilities,
        })
    }
}

/// Bounded UTF-8 diagnostic tail produced by [`HarnessDiagnostics::bounded_diagnostic_tail`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundedDiagnosticTail {
    pub tail: String,
    pub truncated: bool,
    pub lines_omitted: usize,
    pub bytes_omitted: usize,
}

/// Sign-in / device-code prompt detected in launcher terminal output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignInPrompt {
    pub url: String,
    pub code: Option<String>,
}

/// Shared text sanitization, bounded stderr tails, and launcher prompt detection.
pub struct HarnessDiagnostics;

impl HarnessDiagnostics {
    /// Strip terminal ANSI/OSC escapes, normalize control characters, and redact credentials.
    pub fn sanitize_diagnostic_text(text: &str) -> String {
        let stripped = strip_terminal_escapes(text);
        let mut normalized = String::with_capacity(stripped.len());
        let replaced = stripped.replace("\r\n", "\n").replace('\r', "\n");
        for ch in replaced.chars() {
            match ch {
                '\n' => normalized.push('\n'),
                '\t' | '\x0b' | '\x0c' => normalized.push(' '),
                c if c.is_control() => {}
                c => normalized.push(c),
            }
        }
        let trimmed = normalized.trim_end();
        redact_secrets(trimmed)
    }

    /// Retain recent redacted entries within [`DIAGNOSTIC_TAIL_BYTES`] (64 KiB).
    pub fn bounded_diagnostic_tail(entries: &[String]) -> BoundedDiagnosticTail {
        let lines: Vec<String> = entries
            .iter()
            .map(|entry| Self::sanitize_diagnostic_text(entry))
            .collect();
        let total_bytes = lines.join("\n").len();
        let mut retained: Vec<String> = Vec::new();
        let mut remaining = DIAGNOSTIC_TAIL_BYTES;

        for line in lines.iter().rev() {
            let encoded = line.as_bytes();
            let separator = usize::from(!retained.is_empty());
            let required = encoded.len() + separator;
            if required > remaining {
                if retained.is_empty() && remaining > 0 {
                    let start = encoded.len().saturating_sub(remaining);
                    // Advance to a valid UTF-8 boundary so slicing never panics.
                    let mut idx = start;
                    while idx < encoded.len() && !is_utf8_char_boundary(encoded[idx]) {
                        idx += 1;
                    }
                    retained.push(String::from_utf8_lossy(&encoded[idx..]).into_owned());
                }
                break;
            }
            retained.push(line.clone());
            remaining -= required;
        }

        retained.reverse();
        let tail = retained.join("\n");
        let omitted_bytes = total_bytes.saturating_sub(tail.len());
        BoundedDiagnosticTail {
            tail,
            truncated: omitted_bytes > 0,
            lines_omitted: lines.len().saturating_sub(retained.len()),
            bytes_omitted: omitted_bytes,
        }
    }

    /// Detect a pending OAuth or device-code sign-in prompt in ANSI-stripped terminal text.
    pub fn detect_sign_in_prompt(screen: &str) -> Option<SignInPrompt> {
        if screen.trim().is_empty() {
            return None;
        }
        let lines: Vec<&str> = screen.lines().collect();
        let mut addresses: Vec<(usize, String)> = Vec::new();
        for (idx, line) in lines.iter().enumerate() {
            for url in extract_http_urls(line) {
                addresses.push((idx, url));
            }
        }
        if addresses.is_empty() {
            return None;
        }

        let endpoints: Vec<(usize, String)> = addresses
            .iter()
            .filter(|(_, url)| is_auth_endpoint(url))
            .cloned()
            .collect();
        let cued: Vec<(usize, String)> = addresses
            .iter()
            .filter(|(idx, _)| has_sign_in_cue(&nearby_lines(&lines, *idx)))
            .cloned()
            .collect();

        if endpoints.is_empty() && cued.is_empty() {
            return None;
        }

        let url = endpoints
            .last()
            .map(|(_, u)| u.clone())
            .unwrap_or_else(|| cued[0].1.clone());
        let first_idx = endpoints.iter().chain(cued.iter()).map(|(i, _)| *i).min()?;

        for line in &lines[first_idx + 1..] {
            let cleaned = strip_echoed_escape_markers(line);
            if cleaned.chars().any(|c| c.is_alphanumeric())
                && !is_sign_in_trailer(&cleaned)
                && !is_reprint(&cleaned, &url)
            {
                return None;
            }
        }

        let mut code = None;
        for line in &lines {
            if contains_ascii_ci(line, "code")
                && let Some(found) = extract_device_code(line)
            {
                code = Some(found);
                break;
            }
        }
        Some(SignInPrompt { url, code })
    }

    /// Return `true` when another launcher process currently holds the sign-in lock.
    pub fn sign_in_running_elsewhere(screen: &str) -> bool {
        let lower = screen.to_ascii_lowercase();
        lower.contains("waiting for another process to finish oauth")
            || lower.contains("waiting for another process to finish sign-in")
            || lower.contains("waiting for another process to finish sign in")
            || lower.contains("waiting for another process to finish log-in")
            || lower.contains("waiting for another process to finish login")
    }

    /// Return `true` when the last non-blank terminal line is a password prompt.
    pub fn launcher_password_prompt(screen: &str) -> bool {
        let Some(last) = screen.lines().rev().find(|l| !l.trim().is_empty()) else {
            return false;
        };
        let lower = last.trim_end().to_ascii_lowercase();
        lower.ends_with("password:") || (lower.contains("password for ") && lower.ends_with(':'))
    }

    /// Return `true` when the screen tail ends on an installation `[y/n]` confirmation.
    pub fn launcher_install_prompt(screen: &str) -> bool {
        let non_empty: Vec<&str> = screen
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        if non_empty.is_empty() {
            return false;
        }
        let start = non_empty.len().saturating_sub(3);
        let tail = non_empty[start..].join(" ").to_ascii_lowercase();
        tail.contains("install")
            && (tail.ends_with("[y/n]")
                || tail.ends_with("[y/n]:")
                || tail.ends_with("[n/y]")
                || tail.ends_with("[n/y]:"))
    }
}

fn is_utf8_char_boundary(byte: u8) -> bool {
    (byte as i8) >= -0x40
}

fn strip_terminal_escapes(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b {
            i += 1;
            if i >= bytes.len() {
                break;
            }
            match bytes[i] {
                b'[' => {
                    i += 1;
                    while i < bytes.len() && !(0x40..=0x7e).contains(&bytes[i]) {
                        i += 1;
                    }
                    if i < bytes.len() {
                        i += 1;
                    }
                }
                b']' | b'P' | b'^' | b'_' => {
                    i += 1;
                    while i < bytes.len() {
                        if bytes[i] == 0x07 {
                            i += 1;
                            break;
                        }
                        if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                            i += 2;
                            break;
                        }
                        i += 1;
                    }
                }
                _ => {
                    i += 1;
                }
            }
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn extract_http_urls(line: &str) -> Vec<String> {
    let mut urls = Vec::new();
    let mut search_from = 0;
    while let Some(pos) = line[search_from..].find("http") {
        let abs = search_from + pos;
        let rest = &line[abs..];
        if rest.starts_with("https://") || rest.starts_with("http://") {
            let end = rest
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, '<' | '>' | '"' | '\'' | '`' | ')' | ']')
                })
                .unwrap_or(rest.len());
            let candidate = rest[..end].trim_end_matches(['.', ',', ';', ':']);
            if !candidate.is_empty() {
                urls.push(candidate.to_string());
            }
            search_from = abs + end.max(1);
        } else {
            search_from = abs + 4;
        }
    }
    urls
}

fn is_auth_endpoint(url: &str) -> bool {
    let after_scheme = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .unwrap_or(url);
    let path_and_query = after_scheme
        .find(['/', '?', '#'])
        .map(|idx| &after_scheme[idx..])
        .unwrap_or("");
    let lower = path_and_query.to_ascii_lowercase();
    [
        "oauth",
        "authoriz",
        "/login",
        "signin",
        "sign-in",
        "/sso",
        "/device",
        "devicelogin",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn nearby_lines(lines: &[&str], index: usize) -> String {
    let start = index.saturating_sub(3);
    let end = (index + 3).min(lines.len());
    lines[start..end].join("\n")
}

fn has_sign_in_cue(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    [
        "sign in",
        "sign-in",
        "log in",
        "log-in",
        "logging in",
        "authenticat",
        "verification code",
        "one-time code",
        "device code",
        "enter code",
        "enter the code",
        "enter this code",
        "enter your code",
        "open the following",
        "open this url",
        "open this link",
        "open this address",
    ]
    .iter()
    .any(|cue| lower.contains(cue))
}

fn is_sign_in_trailer(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    [
        "code",
        "waiting",
        "wait for",
        "press ",
        "browser",
        "expire",
        "sign in",
        "sign-in",
        "log in",
        "log-in",
        "authenticat",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

fn is_reprint(line: &str, url: &str) -> bool {
    let trimmed = line.trim().trim_end_matches(['.', ',', ';', ':']);
    trimmed == url
        || (extract_http_urls(trimmed).as_slice() == [trimmed] && is_auth_endpoint(trimmed))
}

fn strip_echoed_escape_markers(line: &str) -> String {
    line.replace("^[[A", "")
        .replace("^[[B", "")
        .replace("^[[C", "")
        .replace("^[[D", "")
        .replace("^[", "")
}

fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    haystack
        .to_ascii_lowercase()
        .contains(&needle.to_ascii_lowercase())
}

fn extract_device_code(line: &str) -> Option<String> {
    let mut scrubbed = line.to_string();
    for url in extract_http_urls(line) {
        scrubbed = scrubbed.replace(&url, " ");
    }
    for token in scrubbed.split(|c: char| !c.is_ascii_alphanumeric() && c != '-') {
        let token = token.trim_matches('-');
        if token.is_empty() {
            continue;
        }
        if let Some((left, right)) = token.split_once('-') {
            if !right.contains('-')
                && (4..=8).contains(&left.len())
                && (4..=8).contains(&right.len())
                && left
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
                && right
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
            {
                return Some(token.to_string());
            }
        } else if (6..=9).contains(&token.len())
            && token
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
            && token.chars().any(|c| c.is_ascii_digit())
            && token.chars().any(|c| c.is_ascii_uppercase())
        {
            return Some(token.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_covers_all_12_native_sdks_and_acp() {
        let reg = HarnessRegistry::new();
        let native_ids: Vec<&str> = reg.list_native().iter().map(|e| e.id.as_str()).collect();
        for expected in [
            "claude-native",
            "codex-native",
            "opencode-native",
            "pi-native",
            "cursor-native",
            "devin-native",
            "kiro-native",
            "goose-native",
            "hermes-native",
            "antigravity-native",
            "qwen-native",
            "kimi-native",
        ] {
            assert!(native_ids.contains(&expected), "missing native {expected}");
        }
        assert_eq!(native_ids.len(), 12);

        for sdk in [
            "claude-sdk",
            "codex",
            "pi",
            "openai-agents",
            "antigravity",
            "cursor",
            "goose",
            "qwen",
            "kimi",
            "hermes",
            "copilot",
        ] {
            assert!(reg.resolve(sdk).is_some(), "missing sdk/cli {sdk}");
        }

        assert!(reg.resolve("acp").is_some());
        let copilot_acp = reg.resolve("acp:github-copilot-cli").unwrap();
        assert_eq!(copilot_acp.category, HarnessCategory::Acp);
        assert_eq!(
            copilot_acp.acp_preset.as_ref().unwrap().command,
            "copilot --acp"
        );
        let custom_acp = reg.resolve("acp:my-custom-agent").unwrap();
        assert_eq!(custom_acp.id, "acp:my-custom-agent");
        assert_eq!(custom_acp.category, HarnessCategory::Acp);

        // Aliases resolve cleanly.
        assert_eq!(reg.resolve("claude").unwrap().id, "claude-sdk");
        assert_eq!(reg.resolve("opencode").unwrap().id, "opencode-native");
        assert_eq!(reg.resolve("agy-native").unwrap().id, "antigravity-native");
    }

    #[test]
    fn readiness_diagnostics_detects_missing_binary_and_auth() {
        let reg = HarnessRegistry::new();
        let ok_auth = FnAuthCheckHook(|_: &HarnessEntry| AuthCheckStatus::Authenticated);

        let missing = reg
            .diagnose_readiness_with_resolver("codex-native", &ok_auth, |_, _| None)
            .unwrap();
        assert!(!missing.available);
        assert_eq!(
            missing.unavailable_reason.as_deref(),
            Some("binary_missing")
        );

        let present = reg
            .diagnose_readiness_with_resolver("codex-native", &ok_auth, |bin, _| {
                Some(PathBuf::from(format!("/usr/local/bin/{bin}")))
            })
            .unwrap();
        assert!(present.available);
        assert_eq!(
            present.resolved_binary,
            Some(PathBuf::from("/usr/local/bin/codex"))
        );

        let default_auth = DefaultAuthCheckHook::new();
        let needs_auth = reg
            .diagnose_readiness_with_resolver("openai-agents", &default_auth, |_, _| None)
            .unwrap();
        assert!(!needs_auth.available);
        assert_eq!(needs_auth.unavailable_reason.as_deref(), Some("needs_auth"));

        let authed = DefaultAuthCheckHook::new().with_env("OPENAI_API_KEY", "sk-test");
        let ready = reg
            .diagnose_readiness_with_resolver("openai-agents", &authed, |_, _| None)
            .unwrap();
        assert!(ready.available);
    }

    #[test]
    fn diagnostics_sanitizes_ansi_secrets_and_caps_tail() {
        let dirty =
            "\x1b[31mERROR\x1b[0m OPENAI_API_KEY=sk-secret123 https://alice:pass@example.com/path";
        let clean = HarnessDiagnostics::sanitize_diagnostic_text(dirty);
        assert!(!clean.contains("sk-secret123"), "{clean}");
        assert!(!clean.contains("pass"), "{clean}");
        assert!(!clean.contains("\x1b["), "{clean}");
        assert!(clean.contains("ERROR"));

        let big_lines: Vec<String> = (0..3000)
            .map(|i| format!("line-{i:04}: {}", "x".repeat(40)))
            .collect();
        let tail = HarnessDiagnostics::bounded_diagnostic_tail(&big_lines);
        assert!(tail.truncated);
        assert!(tail.tail.len() <= DIAGNOSTIC_TAIL_BYTES);
        assert!(tail.lines_omitted > 0);
    }

    #[test]
    fn diagnostics_detects_sign_in_and_launcher_prompts() {
        let screen = "Open https://sso.example.com/device and sign in\nEnter code: HQ7M-2KPD\nWaiting for browser...";
        let prompt = HarnessDiagnostics::detect_sign_in_prompt(screen).unwrap();
        assert_eq!(prompt.url, "https://sso.example.com/device");
        assert_eq!(prompt.code.as_deref(), Some("HQ7M-2KPD"));

        assert!(HarnessDiagnostics::sign_in_running_elsewhere(
            "Waiting for another process to finish OAuth on port 8020..."
        ));
        assert!(HarnessDiagnostics::launcher_password_prompt(
            "[sudo] password for alice:"
        ));
        assert!(HarnessDiagnostics::launcher_install_prompt(
            "Install tool now? [y/n]"
        ));
    }

    #[test]
    fn registry_registers_custom_acp_and_lists_categories() {
        let mut reg = HarnessRegistry::new();
        reg.register_acp_agent(
            "custom-cli",
            "Custom CLI",
            "custom-cli --acp",
            vec!["CUSTOM_TOKEN".to_string()],
            false,
        );
        let entry = reg.resolve("acp:custom-cli").unwrap();
        assert_eq!(entry.category, HarnessCategory::Acp);
        assert_eq!(entry.binary.as_deref(), Some("custom-cli"));
        assert!(!entry.acp_preset.as_ref().unwrap().omnigent_mcp);
        assert!(reg.list_sdk().len() >= 10);
        assert!(
            reg.list_acp()
                .iter()
                .any(|e| e.id == "acp:github-copilot-cli")
        );
    }
}
