//! Core domain models, configuration, platform helpers, harness metadata, and spec parsing for Rust Harness.

pub mod config;
pub mod error;
pub mod harnesses;
pub mod platform;
pub mod spec;

/// Upstream baseline version preserved by Rust Harness V1.
pub const UPSTREAM_COMPAT_VERSION: &str = "0.24.0";

/// Product brand name.
pub const PRODUCT_NAME: &str = "Rust Harness";

/// URL/package-safe product slug.
pub const PRODUCT_SLUG: &str = "rust-harness";

/// CLI binary entrypoints and compatibility aliases (ADR-004).
pub const CLI_ALIASES: &[&str] = &["rust-harness", "rh", "omnigent", "omni"];

/// Brand and compatibility metadata exposed by the CLI and server info endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BrandMetadata {
    pub product_name: &'static str,
    pub product_slug: &'static str,
    pub upstream_compat_version: &'static str,
    pub cli_aliases: &'static [&'static str],
    pub config_dir_name: &'static str,
}

/// Static brand metadata for Rust Harness V1.
pub const BRAND_METADATA: BrandMetadata = BrandMetadata {
    product_name: PRODUCT_NAME,
    product_slug: PRODUCT_SLUG,
    upstream_compat_version: UPSTREAM_COMPAT_VERSION,
    cli_aliases: CLI_ALIASES,
    config_dir_name: ".omnigent",
};

/// Return the Rust Harness brand metadata descriptor.
pub const fn brand_metadata() -> BrandMetadata {
    BRAND_METADATA
}

pub use config::{
    PluginIdentity, PreferenceContext, PreferenceIdentity, PreferenceKey, PreferenceKind,
    PreferenceLayer, PreferenceScope, PreferenceValue, ResolvePathOptions, ResolvedConfig,
    ResolvedPreference, RhConfig, RhConfigPaths, global_config_path, ignored_project_harness_keys,
    load_global_config, load_local_config, merge_effective_config, preferences_from_config,
    resolve_effective_config, resolve_paths, resolve_paths_with, resolve_preferences,
    set_github_account_preference,
};
pub use error::{
    CodexSignerFailureReason, CoreError, ElicitationDeclinedError, ErrorCategory, ErrorCode,
    ErrorImpact, ErrorPhase, HarnessTransportClosedError, KIMI_AUTH_UNSUPPORTED_MESSAGE, RhResult,
    SESSION_AGENT_BUNDLE_MISSING_MESSAGE, SESSION_AGENT_MISSING_MESSAGE, category_for_code,
    http_status_for_code, impact_for_code, is_before_harness_start, phase_for_code,
};
pub use harnesses::{
    AuthModel, EffortFamily, EffortPin, Elicitation, ForkHistory, HARNESS_ALIASES,
    HarnessCapabilities, InstructionDelivery, IntegrationMode, ModelFamily, ModelPin,
    NATIVE_HARNESSES, ReportedIdentityStatus, Resume, VALID_HARNESSES, acp_slug,
    canonicalize_harness, efforts_for_harness, harness_account_key, harness_capabilities,
    is_accepted_harness, is_claude_sdk_harness_name, is_clear_override_value, is_native_harness,
    is_valid_canonical_harness, native_terminal_name, validate_effort, validate_effort_for_harness,
};
pub use platform::{
    WINDOWS_ENV_PASSTHROUGH, cli_fallback_dirs, default_interactive_shell, default_shell_argv,
    home_dir, installed_interactive_shells, is_darwin, is_linux, is_posix, is_windows, is_wsl,
    normalize_interactive_shells, resolve_cli_binary, resolve_repo_symlink, stable_user_id,
};
pub use spec::{
    AgentSpec, BuiltinToolConfig, CompactionConfig, ConditionValue, CustomProfileKind,
    ExecutorAuth, ExecutorSpec, FrameworkInstructions, FunctionPolicySpec, FunctionRef,
    GuardrailsSpec, InteractionConfig, LabelDef, LlmConfig, LocalToolInfo, McpServerConfig,
    McpTransport, ModalityConfig, OsEnvSandboxSpec, OsEnvSpec, Phase, PhaseSelector, PolicyAction,
    RetryPolicy, SandboxConfig, SharePolicy, SkillSpec, SkillsFilter, SpecValidationError,
    TerminalEnvSpec, TerminalOsEnv, ToolGroupsConfig, ToolRuntime, ToolsConfig, ValidationResult,
    WritePathSpec, append_framework_instructions, build_native_startup_instructions,
    build_synthetic_profile, compose_instructions, compose_instructions_nullable,
    expand_env_vars_in_str, is_full_access_permission_mode, parse_agent_bundle,
    parse_agent_spec_yaml, parse_phase_selector, validate_agent_spec,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn brand_metadata_matches_v1_baseline() {
        let meta = brand_metadata();
        assert_eq!(meta.product_name, "Rust Harness");
        assert_eq!(meta.upstream_compat_version, "0.24.0");
        assert!(meta.cli_aliases.contains(&"rust-harness"));
        assert!(meta.cli_aliases.contains(&"omnigent"));
    }
}
