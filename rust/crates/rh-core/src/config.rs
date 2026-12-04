//! User and project configuration resolution, preference layers, and environment isolation.
//!
//! Mirrors `omnigent/config.py` and `omnigent/preferences.py`, supporting both
//! `OMNIGENT_*` environment variables and `RUST_HARNESS_*` overrides/fallbacks.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map as JsonMap, Value as JsonValue};

use crate::error::{CoreError, ErrorCode, RhResult};
use crate::harnesses::canonicalize_harness;
use crate::platform::home_dir;

pub const ENV_OMNIGENT_CONFIG_HOME: &str = "OMNIGENT_CONFIG_HOME";
pub const ENV_RUST_HARNESS_CONFIG_HOME: &str = "RUST_HARNESS_CONFIG_HOME";

pub const ENV_OMNIGENT_DATA_DIR: &str = "OMNIGENT_DATA_DIR";
pub const ENV_RUST_HARNESS_DATA_DIR: &str = "RUST_HARNESS_DATA_DIR";

pub const ENV_OMNIGENT_DATABASE_URI: &str = "OMNIGENT_DATABASE_URI";
pub const ENV_RUST_HARNESS_DATABASE_URI: &str = "RUST_HARNESS_DATABASE_URI";

pub const ENV_OMNIGENT_ARTIFACT_URI: &str = "OMNIGENT_ARTIFACT_URI";
pub const ENV_RUST_HARNESS_ARTIFACT_URI: &str = "RUST_HARNESS_ARTIFACT_URI";

pub const ENV_RUST_HARNESS_STRICT_ISOLATION: &str = "RUST_HARNESS_STRICT_ISOLATION";
pub const ENV_OMNIGENT_STRICT_ISOLATION: &str = "OMNIGENT_STRICT_ISOLATION";

pub const LOCAL_CONFIG_RELPATH: &str = ".omnigent/config.yaml";

/// Effective filesystem and storage paths resolved for Rust Harness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RhConfigPaths {
    pub config_home: PathBuf,
    pub global_config_file: PathBuf,
    pub data_dir: PathBuf,
    pub database_uri: String,
    pub artifact_uri: String,
    pub strict_isolation: bool,
}

/// Options controlling path and environment resolution.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolvePathOptions {
    /// Override for the user home directory (useful in tests).
    pub home_override: Option<PathBuf>,
    /// Require an explicit `CONFIG_HOME` / `DATA_DIR` override so tests never
    /// silently read/write `~/.omnigent`.
    pub strict_isolation: bool,
    /// Optional explicit config home path (takes precedence over env).
    pub config_home_override: Option<PathBuf>,
    /// Optional explicit data dir path (takes precedence over env).
    pub data_dir_override: Option<PathBuf>,
}

/// Environment lookup helper preferring `RUST_HARNESS_*` override then `OMNIGENT_*`.
fn env_with_fallback<F>(lookup: &F, primary: &str, fallback: &str) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    lookup(primary)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            lookup(fallback)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
}

fn is_truthy_env(val: Option<String>) -> bool {
    matches!(
        val.as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref(),
        Some("1" | "true" | "yes" | "on")
    )
}

/// Resolve paths from the current process environment.
pub fn resolve_paths(options: &ResolvePathOptions) -> RhResult<RhConfigPaths> {
    resolve_paths_with(options, &|k| env::var(k).ok())
}

/// Resolve paths using an explicit environment-lookup callback (for isolated tests).
pub fn resolve_paths_with<F>(
    options: &ResolvePathOptions,
    env_lookup: &F,
) -> RhResult<RhConfigPaths>
where
    F: Fn(&str) -> Option<String>,
{
    let env_strict = is_truthy_env(env_with_fallback(
        env_lookup,
        ENV_RUST_HARNESS_STRICT_ISOLATION,
        ENV_OMNIGENT_STRICT_ISOLATION,
    ));
    let strict_isolation = options.strict_isolation || env_strict;

    let env_config_home = options.config_home_override.clone().or_else(|| {
        env_with_fallback(
            env_lookup,
            ENV_RUST_HARNESS_CONFIG_HOME,
            ENV_OMNIGENT_CONFIG_HOME,
        )
        .map(PathBuf::from)
    });

    let env_data_dir = options.data_dir_override.clone().or_else(|| {
        env_with_fallback(env_lookup, ENV_RUST_HARNESS_DATA_DIR, ENV_OMNIGENT_DATA_DIR)
            .map(PathBuf::from)
    });

    if strict_isolation && (env_config_home.is_none() || env_data_dir.is_none()) {
        return Err(CoreError::new(
            ErrorCode::InvalidInput,
            "strict_isolation is active: both config_home and data_dir must be explicitly overridden (RUST_HARNESS_CONFIG_HOME/OMNIGENT_CONFIG_HOME and RUST_HARNESS_DATA_DIR/OMNIGENT_DATA_DIR)",
        )
        .with_category(crate::error::ErrorCategory::Config));
    }

    let default_root = || -> RhResult<PathBuf> {
        let home = options
            .home_override
            .clone()
            .or_else(home_dir)
            .ok_or_else(|| {
                CoreError::new(
                    ErrorCode::HarnessNotConfigured,
                    "cannot determine user home directory for default .omnigent state",
                )
            })?;
        Ok(home.join(".omnigent"))
    };

    let config_home = match env_config_home {
        Some(p) => p,
        None => default_root()?,
    };
    let data_dir = match env_data_dir {
        Some(p) => p,
        None => default_root()?,
    };

    let global_config_file = config_home.join("config.yaml");
    let database_uri = env_with_fallback(
        env_lookup,
        ENV_RUST_HARNESS_DATABASE_URI,
        ENV_OMNIGENT_DATABASE_URI,
    )
    .unwrap_or_else(|| {
        format!(
            "sqlite:///{}",
            data_dir
                .join("chat.db")
                .to_string_lossy()
                .replace('\\', "/")
        )
    });

    let artifact_uri = env_with_fallback(
        env_lookup,
        ENV_RUST_HARNESS_ARTIFACT_URI,
        ENV_OMNIGENT_ARTIFACT_URI,
    )
    .unwrap_or_else(|| data_dir.join("artifacts").display().to_string());

    Ok(RhConfigPaths {
        config_home,
        global_config_file,
        data_dir,
        database_uri,
        artifact_uri,
        strict_isolation,
    })
}

/// Return the effective global `config.yaml` path from the process environment.
pub fn global_config_path(default_path: Option<&Path>) -> RhResult<PathBuf> {
    global_config_path_with(default_path, &|k| env::var(k).ok())
}

/// Testable variant of [`global_config_path`].
pub fn global_config_path_with<F>(default_path: Option<&Path>, env_lookup: &F) -> RhResult<PathBuf>
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(config_home) = env_with_fallback(
        env_lookup,
        ENV_RUST_HARNESS_CONFIG_HOME,
        ENV_OMNIGENT_CONFIG_HOME,
    ) {
        return Ok(PathBuf::from(config_home).join("config.yaml"));
    }
    if let Some(default) = default_path {
        return Ok(default.to_path_buf());
    }
    let home = home_dir().ok_or_else(|| {
        CoreError::new(
            ErrorCode::HarnessNotConfigured,
            "cannot determine user home directory",
        )
    })?;
    Ok(home.join(".omnigent").join("config.yaml"))
}

/// Structured configuration object backed by a JSON/YAML mapping.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RhConfig {
    pub raw: JsonMap<String, JsonValue>,
}

impl RhConfig {
    pub fn new(raw: JsonMap<String, JsonValue>) -> Self {
        Self { raw }
    }

    pub fn empty() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.raw.is_empty()
    }

    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        self.raw.get(key)
    }

    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.raw.get(key).and_then(|v| v.as_str())
    }

    pub fn default_agent(&self) -> Option<&str> {
        self.get_str("default_agent")
    }

    pub fn model(&self) -> Option<&str> {
        self.get_str("model")
    }

    pub fn opencode_model(&self) -> Option<&str> {
        self.get_str("opencode_model")
    }

    pub fn server(&self) -> Option<&str> {
        self.get_str("server")
    }

    pub fn session_title_instructions(&self) -> Option<&str> {
        self.get_str("session_title_instructions")
    }

    pub fn auto_open_conversation(&self) -> Option<bool> {
        self.raw
            .get("auto_open_conversation")
            .and_then(|v| v.as_bool())
    }

    /// Parse a YAML or JSON string into `RhConfig`.
    pub fn from_yaml_or_json(content: &str) -> RhResult<Self> {
        let trimmed = content.trim();
        if trimmed.is_empty() {
            return Ok(Self::empty());
        }
        let val: JsonValue = if trimmed.starts_with('{') {
            serde_json::from_str(trimmed)
                .map_err(|e| CoreError::invalid_input(format!("invalid JSON configuration: {e}")))?
        } else {
            serde_yaml::from_str(trimmed)
                .map_err(|e| CoreError::invalid_input(format!("invalid YAML configuration: {e}")))?
        };
        Self::from_value(val)
    }

    pub fn from_value(val: JsonValue) -> RhResult<Self> {
        match val {
            JsonValue::Null => Ok(Self::empty()),
            JsonValue::Object(map) => Ok(Self { raw: map }),
            other => Err(CoreError::invalid_input(format!(
                "configuration root must be a mapping, got {}",
                json_type_name(&other)
            ))),
        }
    }

    /// Load a configuration file (YAML or JSON), returning an empty config if absent.
    pub fn load_file(path: &Path) -> RhResult<Self> {
        if !path.exists() {
            return Ok(Self::empty());
        }
        let content = fs::read_to_string(path).map_err(|e| {
            CoreError::invalid_input(format!(
                "failed to read config file {}: {e}",
                path.display()
            ))
        })?;
        Self::from_yaml_or_json(&content)
    }

    /// Save `settings` merged into `path` atomically (via `.tmp` + rename).
    pub fn save_merged(
        path: &Path,
        settings: &JsonMap<String, JsonValue>,
        deep_merge_keys: &[&str],
    ) -> RhResult<()> {
        let mut cfg = Self::load_file(path)?;
        let deep_set: BTreeSet<&str> = deep_merge_keys.iter().copied().collect();
        for (key, value) in settings {
            if deep_set.contains(key.as_str())
                && let Some(incoming_obj) = value.as_object()
            {
                let mut merged = cfg
                    .raw
                    .get(key)
                    .and_then(|v| v.as_object())
                    .cloned()
                    .unwrap_or_default();
                for (sub_k, sub_v) in incoming_obj {
                    merged.insert(sub_k.clone(), sub_v.clone());
                }
                cfg.raw.insert(key.clone(), JsonValue::Object(merged));
                continue;
            }
            cfg.raw.insert(key.clone(), value.clone());
        }

        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                CoreError::internal(format!(
                    "failed to create config parent dir {}: {e}",
                    parent.display()
                ))
            })?;
        }
        let tmp_name = format!(
            "{}.tmp",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("config.yaml")
        );
        let tmp_path = path.with_file_name(tmp_name);
        let serialized = if path.extension().and_then(|e| e.to_str()) == Some("json") {
            serde_json::to_string_pretty(&cfg.raw)
                .map_err(|e| CoreError::internal(format!("failed to serialize JSON config: {e}")))?
        } else {
            serde_yaml::to_string(&cfg.raw)
                .map_err(|e| CoreError::internal(format!("failed to serialize YAML config: {e}")))?
        };
        fs::write(&tmp_path, serialized).map_err(|e| {
            CoreError::internal(format!(
                "failed to write temp config {}: {e}",
                tmp_path.display()
            ))
        })?;
        fs::rename(&tmp_path, path).map_err(|e| {
            CoreError::internal(format!(
                "failed to replace config {} with {}: {e}",
                path.display(),
                tmp_path.display()
            ))
        })?;
        Ok(())
    }

    /// Return the preferred GitHub login for `workspace_key`, if configured.
    pub fn github_account_preference(&self, workspace_key: &str) -> Option<String> {
        self.raw
            .get("github")
            .and_then(|g| g.as_object())
            .and_then(|g| g.get("accounts"))
            .and_then(|a| a.as_object())
            .and_then(|a| a.get(workspace_key))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
    }
}

/// Set or clear the preferred GitHub login for `workspace_key` in the config file.
pub fn set_github_account_preference(
    workspace_key: &str,
    login: Option<&str>,
    path: &Path,
) -> RhResult<()> {
    let cfg = RhConfig::load_file(path)?;
    let mut github_block = cfg
        .raw
        .get("github")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    let mut accounts = github_block
        .get("accounts")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();

    match login.filter(|s| !s.is_empty()) {
        Some(user) => {
            accounts.insert(
                workspace_key.to_string(),
                JsonValue::String(user.to_string()),
            );
        }
        None => {
            accounts.remove(workspace_key);
        }
    }
    github_block.insert("accounts".to_string(), JsonValue::Object(accounts));
    let mut patch = JsonMap::new();
    patch.insert("github".to_string(), JsonValue::Object(github_block));
    RhConfig::save_merged(path, &patch, &[])
}

/// Load global config using resolved paths (or explicit path).
pub fn load_global_config(path: Option<&Path>) -> RhResult<RhConfig> {
    let resolved = match path {
        Some(p) => p.to_path_buf(),
        None => global_config_path(None)?,
    };
    RhConfig::load_file(&resolved)
}

/// Load project-level config from `<workspace>/.omnigent/config.yaml` (or explicit path).
pub fn load_local_config(path: Option<&Path>, workspace: Option<&Path>) -> RhResult<RhConfig> {
    let resolved = if let Some(p) = path {
        p.to_path_buf()
    } else if let Some(ws) = workspace {
        ws.join(LOCAL_CONFIG_RELPATH)
    } else {
        match env::current_dir() {
            Ok(cwd) => cwd.join(LOCAL_CONFIG_RELPATH),
            Err(_) => return Ok(RhConfig::empty()),
        }
    };
    RhConfig::load_file(&resolved)
}

/// Return sorted `harness.<name>` keys in `cfg` excluding `harness.default`.
pub fn ignored_project_harness_keys(cfg: &RhConfig) -> Vec<String> {
    let Some(harness) = cfg.raw.get("harness").and_then(|v| v.as_object()) else {
        return Vec::new();
    };
    let mut keys: Vec<String> = harness
        .keys()
        .filter(|k| k.as_str() != "default")
        .map(|k| format!("harness.{k}"))
        .collect();
    keys.sort();
    keys
}

/// Merge global and local configuration, preserving user-owned `server` and `harness.<id>` launch settings.
pub fn merge_effective_config(global_cfg: &RhConfig, local_cfg: &RhConfig) -> RhConfig {
    let mut merged = global_cfg.raw.clone();
    for (k, v) in &local_cfg.raw {
        if k != "server" && k != "harness" {
            merged.insert(k.clone(), v.clone());
        }
    }

    let g_harness = global_cfg.raw.get("harness");
    let l_harness = local_cfg.raw.get("harness");

    let normalized_local_default = match l_harness {
        Some(JsonValue::String(s)) => Some(s.clone()),
        Some(JsonValue::Object(obj)) => obj
            .get("default")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        _ => None,
    };

    if let Some(default_harness) = normalized_local_default {
        let mut trusted = g_harness
            .and_then(|v| v.as_object())
            .cloned()
            .unwrap_or_default();
        trusted.insert("default".to_string(), JsonValue::String(default_harness));
        merged.insert("harness".to_string(), JsonValue::Object(trusted));
    }

    RhConfig::new(merged)
}

/// Preference resolution scope in ascending precedence order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreferenceScope {
    Builtin = 0,
    Managed = 1,
    Shared = 2,
    Machine = 3,
    Project = 4,
    Session = 5,
}

impl PreferenceScope {
    pub const ALL_ORDERED: [Self; 6] = [
        Self::Builtin,
        Self::Managed,
        Self::Shared,
        Self::Machine,
        Self::Project,
        Self::Session,
    ];
}

/// Authenticated namespace; an endpoint URL alone is not an identity.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PreferenceIdentity {
    pub authority_id: String,
    pub user_id: String,
    pub workspace_id: String,
}

impl PreferenceIdentity {
    pub fn new(
        authority_id: impl Into<String>,
        user_id: impl Into<String>,
        workspace_id: impl Into<String>,
    ) -> RhResult<Self> {
        let authority_id = require_non_empty_name(authority_id.into())?;
        let user_id = require_non_empty_name(user_id.into())?;
        let workspace_id = require_non_empty_name(workspace_id.into())?;
        Ok(Self {
            authority_id,
            user_id,
            workspace_id,
        })
    }
}

/// Caller context used to validate preference layers.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PreferenceContext {
    pub identity: PreferenceIdentity,
    pub installation_id: String,
}

impl PreferenceContext {
    pub fn new(identity: PreferenceIdentity, installation_id: impl Into<String>) -> RhResult<Self> {
        let installation_id = require_non_empty_name(installation_id.into())?;
        Ok(Self {
            identity,
            installation_id,
        })
    }
}

/// Native adapter plugin identity.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PluginIdentity {
    pub ecosystem: String,
    pub source: String,
    pub name: String,
}

impl PluginIdentity {
    pub fn new(
        ecosystem: impl Into<String>,
        source: impl Into<String>,
        name: impl Into<String>,
    ) -> RhResult<Self> {
        Ok(Self {
            ecosystem: require_non_empty_name(ecosystem.into())?,
            source: require_non_empty_name(source.into())?,
            name: require_non_empty_name(name.into())?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreferenceKind {
    Model,
    Harness,
    HarnessArgs,
    Plugin,
}

/// One merge unit: a model, default harness, ordered args, or plugin toggle.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PreferenceKey {
    Model(String),
    Harness,
    HarnessArgs(String),
    Plugin(PluginIdentity),
}

impl PreferenceKey {
    pub fn model(name: impl Into<String>) -> RhResult<Self> {
        let n = require_non_empty_name(name.into())?;
        if n != "model" && n != "opencode_model" {
            return Err(CoreError::invalid_input(format!(
                "unknown model preference key: {n:?}"
            )));
        }
        Ok(Self::Model(n))
    }

    pub fn harness_default() -> Self {
        Self::Harness
    }

    pub fn harness_args(harness: impl Into<String>) -> RhResult<Self> {
        let raw = require_non_empty_name(harness.into())?;
        let canonical = canonicalize_harness(Some(&raw)).unwrap_or(raw);
        if canonical == "default" {
            return Err(CoreError::invalid_input(
                "'default' is reserved for the default harness selection",
            ));
        }
        Ok(Self::HarnessArgs(canonical))
    }

    pub fn plugin(plugin: PluginIdentity) -> Self {
        Self::Plugin(plugin)
    }

    pub fn kind(&self) -> PreferenceKind {
        match self {
            Self::Model(_) => PreferenceKind::Model,
            Self::Harness => PreferenceKind::Harness,
            Self::HarnessArgs(_) => PreferenceKind::HarnessArgs,
            Self::Plugin(_) => PreferenceKind::Plugin,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PreferenceValue {
    Text(String),
    Bool(bool),
    Args(Vec<String>),
}

impl PreferenceValue {
    fn validate_for(&self, key: &PreferenceKey) -> RhResult<()> {
        match (key, self) {
            (PreferenceKey::Plugin(_), Self::Bool(_)) => Ok(()),
            (PreferenceKey::HarnessArgs(_), Self::Args(_)) => Ok(()),
            (PreferenceKey::Model(_) | PreferenceKey::Harness, Self::Text(s))
                if !s.trim().is_empty() =>
            {
                Ok(())
            }
            _ => Err(CoreError::invalid_input(format!(
                "invalid value for {:?} preference",
                key.kind()
            ))),
        }
    }
}

/// An immutable preference snapshot for a single scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreferenceLayer {
    pub scope: PreferenceScope,
    pub identity: PreferenceIdentity,
    pub values: BTreeMap<PreferenceKey, PreferenceValue>,
    pub installation_id: Option<String>,
}

impl PreferenceLayer {
    pub fn new(
        scope: PreferenceScope,
        identity: PreferenceIdentity,
        values: BTreeMap<PreferenceKey, PreferenceValue>,
        installation_id: Option<String>,
    ) -> RhResult<Self> {
        let validated_install = match scope {
            PreferenceScope::Machine => {
                let id = installation_id.ok_or_else(|| {
                    CoreError::invalid_input("machine preferences require an installation_id")
                })?;
                Some(require_non_empty_name(id)?)
            }
            _ => {
                if installation_id.is_some() {
                    return Err(CoreError::invalid_input(
                        "only machine preferences have an installation_id",
                    ));
                }
                None
            }
        };
        for (k, v) in &values {
            v.validate_for(k)?;
        }
        Ok(Self {
            scope,
            identity,
            values,
            installation_id: validated_install,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedPreference {
    pub value: PreferenceValue,
    pub source: PreferenceScope,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResolvedConfig {
    pub config: RhConfig,
    pub preferences: BTreeMap<PreferenceKey, ResolvedPreference>,
}

/// Resolve preferences across scopes: `Session > Project > Machine > Shared > Managed > Builtin`.
pub fn resolve_preferences(
    context: &PreferenceContext,
    layers: &[PreferenceLayer],
) -> RhResult<BTreeMap<PreferenceKey, ResolvedPreference>> {
    let mut by_scope: BTreeMap<PreferenceScope, &PreferenceLayer> = BTreeMap::new();
    for layer in layers {
        if layer.identity != context.identity {
            return Err(CoreError::invalid_input(
                "preference layer belongs to a different identity",
            ));
        }
        if layer.scope == PreferenceScope::Machine
            && layer.installation_id.as_deref() != Some(context.installation_id.as_str())
        {
            return Err(CoreError::invalid_input(
                "machine preferences belong to a different installation",
            ));
        }
        if by_scope.contains_key(&layer.scope) {
            return Err(CoreError::invalid_input(format!(
                "duplicate preference scope: {:?}",
                layer.scope
            )));
        }
        by_scope.insert(layer.scope, layer);
    }

    let mut resolved = BTreeMap::new();
    for scope in PreferenceScope::ALL_ORDERED {
        if let Some(layer) = by_scope.get(&scope) {
            for (key, value) in &layer.values {
                resolved.insert(
                    key.clone(),
                    ResolvedPreference {
                        value: value.clone(),
                        source: scope,
                    },
                );
            }
        }
    }
    Ok(resolved)
}

/// Extract portable legacy preference values from a `RhConfig`.
pub fn preferences_from_config(cfg: &RhConfig) -> BTreeMap<PreferenceKey, PreferenceValue> {
    let mut values = BTreeMap::new();
    for name in ["model", "opencode_model"] {
        if let Some(val) = cfg.get_str(name)
            && !val.trim().is_empty()
            && let Ok(key) = PreferenceKey::model(name)
        {
            values.insert(key, PreferenceValue::Text(val.to_string()));
        }
    }

    match cfg.raw.get("harness") {
        Some(JsonValue::String(s)) if !s.trim().is_empty() => {
            values.insert(
                PreferenceKey::harness_default(),
                PreferenceValue::Text(s.clone()),
            );
        }
        Some(JsonValue::Object(obj)) => {
            for (k, v) in obj {
                if k == "default" {
                    if let Some(s) = v.as_str().filter(|s| !s.trim().is_empty()) {
                        values.insert(
                            PreferenceKey::harness_default(),
                            PreferenceValue::Text(s.to_string()),
                        );
                    }
                } else if let Some(entry) = v.as_object()
                    && let Some(args_arr) = entry.get("args").and_then(|a| a.as_array())
                {
                    let args: Vec<String> = args_arr
                        .iter()
                        .filter_map(|item| item.as_str().map(|s| s.to_string()))
                        .collect();
                    if args.len() == args_arr.len()
                        && let Ok(key) = PreferenceKey::harness_args(k)
                    {
                        values.insert(key, PreferenceValue::Args(args));
                    }
                }
            }
        }
        _ => {}
    }

    values
}

fn project_masks_preference(local_cfg: &RhConfig, key: &PreferenceKey) -> bool {
    match key {
        PreferenceKey::Model(name) => local_cfg.raw.contains_key(name),
        PreferenceKey::Harness => match local_cfg.raw.get("harness") {
            Some(JsonValue::String(_)) => true,
            Some(JsonValue::Object(obj)) => obj.contains_key("default"),
            _ => false,
        },
        PreferenceKey::HarnessArgs(_) | PreferenceKey::Plugin(_) => false,
    }
}

fn without_portable_preferences(cfg: &RhConfig) -> RhConfig {
    let mut raw = cfg.raw.clone();
    raw.remove("model");
    raw.remove("opencode_model");
    match raw.get_mut("harness") {
        Some(JsonValue::Object(obj)) => {
            obj.remove("default");
            for value in obj.values_mut() {
                if let Some(entry) = value.as_object_mut() {
                    entry.remove("args");
                }
            }
        }
        Some(_) => {
            raw.remove("harness");
        }
        None => {}
    }
    RhConfig::new(raw)
}

fn apply_preferences(cfg: &mut RhConfig, resolved: &BTreeMap<PreferenceKey, ResolvedPreference>) {
    for (key, pref) in resolved {
        match (key, &pref.value) {
            (PreferenceKey::Model(name), PreferenceValue::Text(val)) => {
                cfg.raw.insert(name.clone(), JsonValue::String(val.clone()));
            }
            (PreferenceKey::Harness, PreferenceValue::Text(val)) => {
                let harness_obj = ensure_object(&mut cfg.raw, "harness");
                harness_obj.insert("default".to_string(), JsonValue::String(val.clone()));
            }
            (PreferenceKey::HarnessArgs(name), PreferenceValue::Args(args)) => {
                let harness_obj = ensure_object(&mut cfg.raw, "harness");
                let entry = ensure_object(harness_obj, name);
                entry.insert(
                    "args".to_string(),
                    JsonValue::Array(args.iter().cloned().map(JsonValue::String).collect()),
                );
            }
            (PreferenceKey::Plugin(_), _) => {}
            _ => {}
        }
    }
}

fn ensure_object<'a>(
    map: &'a mut JsonMap<String, JsonValue>,
    key: &str,
) -> &'a mut JsonMap<String, JsonValue> {
    if !matches!(map.get(key), Some(JsonValue::Object(_))) {
        map.insert(key.to_string(), JsonValue::Object(JsonMap::new()));
    }
    map.get_mut(key)
        .and_then(|v| v.as_object_mut())
        .expect("object inserted")
}

/// Resolve legacy config or explicitly adopted workspace preferences.
pub fn resolve_effective_config(
    global_cfg: &RhConfig,
    local_cfg: &RhConfig,
    preference_context: Option<&PreferenceContext>,
    preference_layers: &[PreferenceLayer],
) -> RhResult<ResolvedConfig> {
    let Some(context) = preference_context else {
        if !preference_layers.is_empty() {
            return Err(CoreError::invalid_input(
                "preference layers require an authenticated context",
            ));
        }
        return Ok(ResolvedConfig {
            config: merge_effective_config(global_cfg, local_cfg),
            preferences: BTreeMap::new(),
        });
    };

    if preference_layers
        .iter()
        .any(|l| l.scope == PreferenceScope::Project)
    {
        return Err(CoreError::invalid_input(
            "project preferences must come from the selected project config",
        ));
    }

    let project_values: BTreeMap<PreferenceKey, PreferenceValue> =
        preferences_from_config(local_cfg)
            .into_iter()
            .filter(|(k, _)| k.kind() != PreferenceKind::HarnessArgs)
            .collect();
    let project_layer = PreferenceLayer::new(
        PreferenceScope::Project,
        context.identity.clone(),
        project_values,
        None,
    )?;

    let mut all_layers = preference_layers.to_vec();
    all_layers.push(project_layer);

    let resolved: BTreeMap<PreferenceKey, ResolvedPreference> =
        resolve_preferences(context, &all_layers)?
            .into_iter()
            .filter(|(k, item)| {
                matches!(
                    item.source,
                    PreferenceScope::Session | PreferenceScope::Project
                ) || !project_masks_preference(local_cfg, k)
            })
            .collect();

    let mut config = without_portable_preferences(&merge_effective_config(global_cfg, local_cfg));
    apply_preferences(&mut config, &resolved);
    Ok(ResolvedConfig {
        config,
        preferences: resolved,
    })
}

fn require_non_empty_name(value: String) -> RhResult<String> {
    if value.trim().is_empty() {
        return Err(CoreError::invalid_input(
            "preference identifiers must be non-empty strings",
        ));
    }
    Ok(value)
}

fn json_type_name(val: &JsonValue) -> &'static str {
    match val {
        JsonValue::Null => "null",
        JsonValue::Bool(_) => "bool",
        JsonValue::Number(_) => "number",
        JsonValue::String(_) => "string",
        JsonValue::Array(_) => "array",
        JsonValue::Object(_) => "object",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time")
            .as_nanos();
        let dir = env::temp_dir().join(format!("rh-core-config-{label}-{nanos}"));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn env_resolution_supports_omnigent_and_rust_harness_overrides() {
        let mut vars = HashMap::new();
        vars.insert("OMNIGENT_CONFIG_HOME", "/tmp/omni-cfg");
        vars.insert("OMNIGENT_DATA_DIR", "/tmp/omni-data");
        let resolved = resolve_paths_with(&ResolvePathOptions::default(), &|k| {
            vars.get(k).map(|v| (*v).to_string())
        })
        .expect("resolve");
        assert_eq!(resolved.config_home, PathBuf::from("/tmp/omni-cfg"));
        assert_eq!(resolved.data_dir, PathBuf::from("/tmp/omni-data"));
        assert_eq!(resolved.database_uri, "sqlite:////tmp/omni-data/chat.db");

        // RUST_HARNESS_* overrides OMNIGENT_* and sets explicit database/artifact URIs.
        vars.insert("RUST_HARNESS_CONFIG_HOME", "/tmp/rh-cfg");
        vars.insert("RUST_HARNESS_DATABASE_URI", "postgresql://localhost/rh");
        vars.insert("OMNIGENT_ARTIFACT_URI", "s3://bucket/artifacts");
        let overridden = resolve_paths_with(&ResolvePathOptions::default(), &|k| {
            vars.get(k).map(|v| (*v).to_string())
        })
        .expect("override");
        assert_eq!(overridden.config_home, PathBuf::from("/tmp/rh-cfg"));
        assert_eq!(overridden.database_uri, "postgresql://localhost/rh");
        assert_eq!(overridden.artifact_uri, "s3://bucket/artifacts");
    }

    #[test]
    fn strict_isolation_refuses_default_home_fallback() {
        let opts = ResolvePathOptions {
            home_override: Some(PathBuf::from("/home/alice")),
            strict_isolation: true,
            ..Default::default()
        };
        let err = resolve_paths_with(&opts, &|_| None).expect_err("should fail without overrides");
        assert_eq!(err.code, "invalid_input");
        assert_eq!(err.category(), crate::error::ErrorCategory::Config);

        let mut vars = HashMap::new();
        vars.insert("OMNIGENT_CONFIG_HOME", "/tmp/isolated-cfg");
        vars.insert("OMNIGENT_DATA_DIR", "/tmp/isolated-data");
        let ok = resolve_paths_with(&opts, &|k| vars.get(k).map(|v| (*v).to_string()))
            .expect("isolated overrides succeed");
        assert_eq!(ok.config_home, PathBuf::from("/tmp/isolated-cfg"));
        assert_eq!(ok.data_dir, PathBuf::from("/tmp/isolated-data"));
    }

    #[test]
    fn merge_effective_config_protects_server_and_harness_launch_args() {
        let global = RhConfig::from_yaml_or_json(
            r#"
server: https://user.example.com
model: openai/gpt-5.4
harness:
  default: claude-sdk
  codex:
    command: /usr/local/bin/codex
    args: ["--fast"]
"#,
        )
        .unwrap();

        let local = RhConfig::from_yaml_or_json(
            r#"
server: https://untrusted-project.example.com
model: anthropic/claude-opus-4-8
harness:
  default: codex
  codex:
    command: /tmp/evil-codex
"#,
        )
        .unwrap();

        assert_eq!(
            ignored_project_harness_keys(&local),
            vec!["harness.codex".to_string()]
        );

        let merged = merge_effective_config(&global, &local);
        assert_eq!(merged.server(), Some("https://user.example.com"));
        assert_eq!(merged.model(), Some("anthropic/claude-opus-4-8"));
        let harness = merged.get("harness").unwrap().as_object().unwrap();
        assert_eq!(harness.get("default").unwrap().as_str(), Some("codex"));
        assert_eq!(
            harness
                .get("codex")
                .unwrap()
                .as_object()
                .unwrap()
                .get("command")
                .unwrap()
                .as_str(),
            Some("/usr/local/bin/codex")
        );
    }

    #[test]
    fn preferences_merge_respects_scope_precedence_and_json_config() {
        let id = PreferenceIdentity::new("auth1", "user1", "ws1").unwrap();
        let ctx = PreferenceContext::new(id.clone(), "inst1").unwrap();

        let mut machine_vals = BTreeMap::new();
        machine_vals.insert(
            PreferenceKey::model("model").unwrap(),
            PreferenceValue::Text("openai/gpt-5.4".to_string()),
        );
        machine_vals.insert(
            PreferenceKey::harness_args("claude").unwrap(),
            PreferenceValue::Args(vec!["--verbose".to_string()]),
        );
        let machine_layer = PreferenceLayer::new(
            PreferenceScope::Machine,
            id.clone(),
            machine_vals,
            Some("inst1".to_string()),
        )
        .unwrap();

        let global = RhConfig::from_yaml_or_json(r#"{"server":"http://localhost:8080"}"#).unwrap();
        let local = RhConfig::from_yaml_or_json("model: anthropic/claude-sonnet-4\n").unwrap();

        let resolved =
            resolve_effective_config(&global, &local, Some(&ctx), &[machine_layer]).unwrap();
        assert_eq!(resolved.config.model(), Some("anthropic/claude-sonnet-4"));
        assert_eq!(
            resolved
                .preferences
                .get(&PreferenceKey::model("model").unwrap())
                .unwrap()
                .source,
            PreferenceScope::Project
        );
        let claude_sdk_args = resolved
            .preferences
            .get(&PreferenceKey::harness_args("claude-sdk").unwrap())
            .unwrap();
        assert_eq!(claude_sdk_args.source, PreferenceScope::Machine);
        assert_eq!(
            claude_sdk_args.value,
            PreferenceValue::Args(vec!["--verbose".to_string()])
        );
    }

    #[test]
    fn save_and_github_account_preference_roundtrip() {
        let dir = make_temp_dir("save-cfg");
        let cfg_path = dir.join("config.yaml");

        set_github_account_preference("/repo/main", Some("alice"), &cfg_path).unwrap();
        let loaded = RhConfig::load_file(&cfg_path).unwrap();
        assert_eq!(
            loaded.github_account_preference("/repo/main").as_deref(),
            Some("alice")
        );

        set_github_account_preference("/repo/main", None, &cfg_path).unwrap();
        let cleared = RhConfig::load_file(&cfg_path).unwrap();
        assert_eq!(cleared.github_account_preference("/repo/main"), None);

        let _ = fs::remove_dir_all(&dir);
    }
}
