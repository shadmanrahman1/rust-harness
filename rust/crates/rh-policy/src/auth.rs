//! Authentication, password hashing, HS256 JWTs, device grants, and session authorization.
//!
//! Mirrors `omnigent/server/auth.py`, `omnigent/server/passwords.py`,
//! `omnigent/server/permissions.py`, `omnigent/server/oidc.py`,
//! `omnigent/server/sharing_settings.py`, and `omnigent/server/device_grant_store.py`.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::Mutex;

use argon2::password_hash::SaltString;
use argon2::{Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use hmac::{Hmac, Mac};
use jsonwebtoken::{Algorithm as JwtAlgorithm, DecodingKey, EncodingKey, Header, Validation};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use thiserror::Error;

type HmacSha256 = Hmac<Sha256>;

/// Reserved identity for local single-user mode.
pub const RESERVED_USER_LOCAL: &str = "local";

/// Reserved identity for public (anyone-with-the-link) access grants.
pub const RESERVED_USER_PUBLIC: &str = "__public__";

/// Default proxy identity header name.
pub const DEFAULT_AUTH_HEADER: &str = "X-Forwarded-Email";

/// Path prefixes reachable by a scoped (delegated / machine) access token.
pub const DELEGATED_ALLOWED_PREFIXES: &[&str] = &[
    "/health",
    "/v1/agents",
    "/v1/hosts",
    "/v1/sessions",
    "/v1/mcp",
    "/v1/skills",
    "/v1/runners",
    "/v1/workflows",
    "/oauth/token",
    "/oauth/revoke",
];

const HOME_PARENT_DIRS: &[&str] = &["/home", "/Users", "/var/home"];
const BLOCKED_WORKSPACE_ROOTS: &[&str] = &["/", "/root"];
const USER_CODE_ALPHABET: &[u8] = b"BCDFGHJKLMNPQRSTVWXZ23456789";

/// Authentication and authorization errors.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AuthError {
    #[error("invalid username or password")]
    InvalidPassword,

    #[error("failed to hash password: {0}")]
    HashFailed(String),

    #[error("failed to sign JWT: {0}")]
    TokenSignFailed(String),

    #[error("invalid or malformed token")]
    InvalidToken,

    #[error("token has expired")]
    TokenExpired,

    #[error("cannot mint token for empty or reserved user '{0}'")]
    ReservedUser(String),

    #[error("device grant error: {0}")]
    GrantError(String),
}

/// Session permission level ordered from lowest (`None`) to highest (`Owner`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionLevel {
    None = 0,
    Read = 1,
    Edit = 2,
    Manage = 3,
    Owner = 4,
}

impl PermissionLevel {
    /// Convert a numeric level (`0..=4`) to [`PermissionLevel`].
    pub const fn from_level(level: i32) -> Option<Self> {
        match level {
            0 => Some(Self::None),
            1 => Some(Self::Read),
            2 => Some(Self::Edit),
            3 => Some(Self::Manage),
            4 => Some(Self::Owner),
            _ => None,
        }
    }

    /// Parse a case-insensitive string representation.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "none" => Some(Self::None),
            "read" => Some(Self::Read),
            "edit" => Some(Self::Edit),
            "manage" => Some(Self::Manage),
            "owner" => Some(Self::Owner),
            _ => None,
        }
    }

    /// Numeric rank matching upstream `LEVEL_*` constants.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Canonical lowercase name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Read => "read",
            Self::Edit => "edit",
            Self::Manage => "manage",
            Self::Owner => "owner",
        }
    }
}

impl fmt::Display for PermissionLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Server authentication source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthProviderMode {
    #[default]
    Header,
    Oidc,
    Accounts,
}

/// Server policy for creating new session permission grants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SharingMode {
    Off,
    ReadOnly,
    RestrictedReadOnly,
    #[default]
    On,
}

impl SharingMode {
    /// Parse a sharing mode string, defaulting to `On` when unrecognized.
    pub fn coerce(raw: Option<&str>) -> Self {
        match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
            Some("off") => Self::Off,
            Some("read_only") => Self::ReadOnly,
            Some("restricted_read_only") => Self::RestrictedReadOnly,
            Some("on") => Self::On,
            _ => Self::On,
        }
    }
}

/// Maximum effective permission granted via `__public__` links.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PublicSharingMaxLevel {
    #[default]
    Read,
    Edit,
}

impl PublicSharingMaxLevel {
    pub const fn level(self) -> PermissionLevel {
        match self {
            Self::Read => PermissionLevel::Read,
            Self::Edit => PermissionLevel::Edit,
        }
    }
}

/// HS256 JWT claims minted and validated by [`AuthService`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwtClaims {
    pub sub: String,
    pub iat: i64,
    pub exp: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_generation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cli_login_ticket: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
}

/// Options when minting a session or delegated JWT.
#[derive(Debug, Clone, Default)]
pub struct TokenMintOptions {
    pub provider: Option<String>,
    pub account_generation: Option<String>,
    pub cli_login_ticket: Option<String>,
    pub grant_id: Option<String>,
    pub scope: Option<String>,
}

/// State of an RFC 8628 OAuth 2.0 device authorization grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceGrantStatus {
    Pending,
    Approved,
    Denied,
    Redeemed,
    Revoked,
}

/// Persisted or in-memory device authorization grant record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceGrant {
    pub id: String,
    pub user_code: String,
    pub device_code_hash: String,
    pub status: DeviceGrantStatus,
    pub client_id: Option<String>,
    pub user_id: Option<String>,
    pub refresh_token_hash: Option<String>,
    pub prev_refresh_token_hash: Option<String>,
    pub created_at: i64,
    pub expires_at: i64,
    pub approved_at: Option<i64>,
    pub last_polled_at: Option<i64>,
    pub account_generation: Option<String>,
}

/// Outcome of polling `/oauth/token` for a device authorization grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DevicePollOutcome {
    NotFound,
    Expired(DeviceGrant),
    SlowDown(DeviceGrant),
    Pending(DeviceGrant),
    Denied(DeviceGrant),
    Approved(DeviceGrant),
    Revoked(DeviceGrant),
    Redeemed(DeviceGrant),
}

/// Generated device authorization code bundle (raw codes + HMAC digest).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedDeviceCode {
    pub grant_id: String,
    pub device_code: String,
    pub device_code_hash: String,
    pub user_code: String,
}

/// Resolved session permission inputs for one `(user, conversation)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SessionAccess {
    pub is_admin: bool,
    pub admin_view_enabled: bool,
    pub user_grant_level: Option<PermissionLevel>,
    pub public_grant_level: Option<PermissionLevel>,
    pub public_max_level: PublicSharingMaxLevel,
}

impl SessionAccess {
    /// Whether the caller effectively holds admin privileges (`is_admin && admin_view_enabled`).
    pub const fn effective_admin(&self) -> bool {
        self.is_admin && self.admin_view_enabled
    }

    /// Effective public permission capped by `public_max_level`.
    pub fn effective_public_level(&self) -> Option<PermissionLevel> {
        self.public_grant_level
            .filter(|lvl| *lvl > PermissionLevel::None)
            .map(|lvl| lvl.min(self.public_max_level.level()))
    }

    /// Effective permission level for UI display and enforcement.
    pub fn resolved_level(&self) -> PermissionLevel {
        if self.effective_admin() {
            return PermissionLevel::Owner;
        }
        let direct = self.user_grant_level.unwrap_or(PermissionLevel::None);
        let public = self
            .effective_public_level()
            .unwrap_or(PermissionLevel::None);
        direct.max(public)
    }

    /// Whether this snapshot grants at least `required_level`.
    pub fn allows(&self, required_level: PermissionLevel) -> bool {
        if required_level == PermissionLevel::None {
            return true;
        }
        self.resolved_level() >= required_level
    }
}

/// Conversation hierarchy + permission lookup abstraction for `check_session_access`.
pub trait SessionAuthorizationStore {
    /// Whether `user_id` is an admin.
    fn is_admin(&self, user_id: &str) -> bool;

    /// Parent conversation id when `conversation_id` is a sub-agent; `None` for root or missing.
    /// Returning `Err(())` indicates the conversation does not exist.
    #[allow(clippy::result_unit_err)]
    fn parent_conversation_id(&self, conversation_id: &str) -> Result<Option<String>, ()>;

    /// Resolve direct + public grants for `(user_id, conversation_id)`.
    fn session_access(&self, user_id: Option<&str>, conversation_id: &str)
    -> Option<SessionAccess>;
}

/// Check whether `user_id` may access `conversation_id` at `required_level`,
/// following sub-agent parent delegation (`omnigent/server/permissions.py`).
pub fn check_session_access<S: SessionAuthorizationStore>(
    store: &S,
    user_id: Option<&str>,
    conversation_id: &str,
    required_level: PermissionLevel,
    admin_view_enabled: bool,
) -> bool {
    if required_level == PermissionLevel::None {
        return true;
    }
    if let Some(uid) = user_id
        && admin_view_enabled
        && store.is_admin(uid)
    {
        return true;
    }

    let mut current_id = conversation_id.to_owned();
    let mut visited = HashSet::new();
    loop {
        if !visited.insert(current_id.clone()) {
            return false;
        }
        match store.parent_conversation_id(&current_id) {
            Ok(Some(parent)) => {
                current_id = parent;
            }
            Ok(None) => break,
            Err(()) => return false,
        }
    }

    let Some(mut access) = store.session_access(user_id, &current_id) else {
        return false;
    };
    access.admin_view_enabled = admin_view_enabled;
    access.allows(required_level)
}

/// Return `true` if `user_id` is reserved (`"local"` or `"__public__"`).
pub fn is_reserved_user(user_id: &str) -> bool {
    matches!(user_id, RESERVED_USER_LOCAL | RESERVED_USER_PUBLIC)
}

/// Return `true` if a delegated / scoped token may access `path`.
pub fn delegated_path_allowed(path: &str) -> bool {
    DELEGATED_ALLOWED_PREFIXES
        .iter()
        .any(|prefix| path == *prefix || path.starts_with(&format!("{prefix}/")))
}

/// Return `true` when `workspace` is `/` or a user home directory that cannot
/// be shared under `SharingMode::RestrictedReadOnly`.
pub fn workspace_sharing_blocked(workspace: Option<&str>) -> bool {
    let Some(raw) = workspace.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let normalized = normalize_posix_path(raw);
    if BLOCKED_WORKSPACE_ROOTS.contains(&normalized.as_str()) {
        return true;
    }
    if let Some((parent, leaf)) = normalized.rsplit_once('/') {
        return !leaf.is_empty() && HOME_PARENT_DIRS.contains(&parent);
    }
    false
}

fn normalize_posix_path(raw: &str) -> String {
    let is_abs = raw.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if is_abs || parts.last().is_some_and(|p| *p != "..") {
                    parts.pop();
                } else {
                    parts.push("..");
                }
            }
            other => parts.push(other),
        }
    }
    if is_abs {
        if parts.is_empty() {
            "/".to_owned()
        } else {
            format!("/{}", parts.join("/"))
        }
    } else if parts.is_empty() {
        ".".to_owned()
    } else {
        parts.join("/")
    }
}

/// Hash a plaintext password using Argon2id.
pub fn hash_password(plaintext: &str) -> Result<String, AuthError> {
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::default();
    argon2
        .hash_password(plaintext.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| AuthError::HashFailed(e.to_string()))
}

/// Verify a plaintext password against an encoded Argon2 hash.
/// Collapses malformed hashes and mismatches into [`AuthError::InvalidPassword`].
pub fn verify_password(plaintext: &str, password_hash: &str) -> Result<(), AuthError> {
    let parsed = PasswordHash::new(password_hash).map_err(|_| AuthError::InvalidPassword)?;
    Argon2::default()
        .verify_password(plaintext.as_bytes(), &parsed)
        .map_err(|_| AuthError::InvalidPassword)
}

/// Return `true` if `password_hash` uses outdated Argon2 algorithm, version, or parameters.
pub fn needs_rehash(password_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(password_hash) else {
        return true;
    };
    if parsed.algorithm != Algorithm::Argon2id.ident() {
        return true;
    }
    if parsed.version != Some(Version::V0x13.into()) {
        return true;
    }
    let expected = Params::default();
    let Ok(actual) = Params::try_from(&parsed) else {
        return true;
    };
    actual.m_cost() != expected.m_cost()
        || actual.t_cost() != expected.t_cost()
        || actual.p_cost() != expected.p_cost()
}

/// Compute hex-encoded HMAC-SHA256 digest of `secret` under `key`.
pub fn hmac_digest(secret: &str, key: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(secret.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// Generate a random URL-safe secret token of `num_bytes` entropy.
pub fn generate_random_token(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    OsRng.fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(&buf)
}

/// Generate a human-readable RFC 8628 user verification code (e.g. `ABCD-EFGH`).
pub fn generate_user_code() -> String {
    let mut raw = [0u8; 8];
    OsRng.fill_bytes(&mut raw);
    let mut chars = String::with_capacity(9);
    for (idx, byte) in raw.iter().enumerate() {
        if idx == 4 {
            chars.push('-');
        }
        let ch = USER_CODE_ALPHABET[(*byte as usize) % USER_CODE_ALPHABET.len()] as char;
        chars.push(ch);
    }
    chars
}

/// Authentication, JWT, password, and device-grant service.
#[derive(Debug, Clone)]
pub struct AuthService {
    jwt_secret: Vec<u8>,
    mode: AuthProviderMode,
    local_single_user: bool,
    header_name: String,
    header_strip_prefix: String,
}

impl AuthService {
    /// Construct an [`AuthService`] with an HS256 signing secret.
    pub fn new(jwt_secret: impl Into<Vec<u8>>) -> Self {
        Self {
            jwt_secret: jwt_secret.into(),
            mode: AuthProviderMode::Accounts,
            local_single_user: false,
            header_name: DEFAULT_AUTH_HEADER.to_owned(),
            header_strip_prefix: String::new(),
        }
    }

    /// Configure the auth provider mode.
    pub fn with_mode(mut self, mode: AuthProviderMode) -> Self {
        self.mode = mode;
        self
    }

    /// Enable or disable single-user local fallback in header mode.
    pub fn with_local_single_user(mut self, enabled: bool) -> Self {
        self.local_single_user = enabled;
        self
    }

    /// Configure trusted proxy header name and optional prefix to strip.
    pub fn with_header_config(
        mut self,
        header_name: impl Into<String>,
        strip_prefix: impl Into<String>,
    ) -> Self {
        self.header_name = header_name.into();
        self.header_strip_prefix = strip_prefix.into();
        self
    }

    /// Active auth mode.
    pub const fn mode(&self) -> AuthProviderMode {
        self.mode
    }

    /// Configured proxy identity header name.
    pub fn header_name(&self) -> &str {
        &self.header_name
    }

    /// Hash a password with Argon2id.
    pub fn hash_password(&self, plaintext: &str) -> Result<String, AuthError> {
        hash_password(plaintext)
    }

    /// Verify a password against an Argon2id hash.
    pub fn verify_password(&self, plaintext: &str, password_hash: &str) -> Result<(), AuthError> {
        verify_password(plaintext, password_hash)
    }

    /// Check if a stored hash should be upgraded.
    pub fn needs_rehash(&self, password_hash: &str) -> bool {
        needs_rehash(password_hash)
    }

    /// Mint an HS256-signed JWT for `user_id` with `ttl_seconds` lifetime.
    pub fn sign_jwt(
        &self,
        user_id: &str,
        ttl_seconds: i64,
        options: TokenMintOptions,
    ) -> Result<String, AuthError> {
        if user_id.is_empty() || is_reserved_user(user_id) {
            return Err(AuthError::ReservedUser(user_id.to_owned()));
        }
        let now = Utc::now().timestamp();
        self.sign_jwt_at(user_id, now, ttl_seconds, options)
    }

    /// Mint an HS256-signed JWT anchored at explicit timestamp `now_epoch` (for deterministic tests).
    pub fn sign_jwt_at(
        &self,
        user_id: &str,
        now_epoch: i64,
        ttl_seconds: i64,
        options: TokenMintOptions,
    ) -> Result<String, AuthError> {
        if user_id.is_empty() || is_reserved_user(user_id) {
            return Err(AuthError::ReservedUser(user_id.to_owned()));
        }
        let claims = JwtClaims {
            sub: user_id.to_owned(),
            iat: now_epoch,
            exp: now_epoch.saturating_add(ttl_seconds),
            provider: options.provider,
            account_generation: options.account_generation,
            cli_login_ticket: options.cli_login_ticket,
            grant_id: options.grant_id,
            scope: options.scope,
        };
        let header = Header::new(JwtAlgorithm::HS256);
        jsonwebtoken::encode(
            &header,
            &claims,
            &EncodingKey::from_secret(&self.jwt_secret),
        )
        .map_err(|e| AuthError::TokenSignFailed(e.to_string()))
    }

    /// Verify an HS256 JWT against the current wall-clock time.
    pub fn verify_jwt(&self, token: &str) -> Result<JwtClaims, AuthError> {
        let mut validation = Validation::new(JwtAlgorithm::HS256);
        validation.leeway = 0;
        validation.validate_exp = true;
        let data = jsonwebtoken::decode::<JwtClaims>(
            token,
            &DecodingKey::from_secret(&self.jwt_secret),
            &validation,
        )
        .map_err(|err| match err.kind() {
            jsonwebtoken::errors::ErrorKind::ExpiredSignature => AuthError::TokenExpired,
            _ => AuthError::InvalidToken,
        })?;
        if data.claims.sub.is_empty() || is_reserved_user(&data.claims.sub) {
            return Err(AuthError::InvalidToken);
        }
        Ok(data.claims)
    }

    /// Verify an HS256 JWT at an explicit `now_epoch` timestamp (for deterministic expiry tests).
    pub fn verify_jwt_at(&self, token: &str, now_epoch: i64) -> Result<JwtClaims, AuthError> {
        let mut validation = Validation::new(JwtAlgorithm::HS256);
        validation.validate_exp = false;
        let data = jsonwebtoken::decode::<JwtClaims>(
            token,
            &DecodingKey::from_secret(&self.jwt_secret),
            &validation,
        )
        .map_err(|_| AuthError::InvalidToken)?;
        if data.claims.sub.is_empty() || is_reserved_user(&data.claims.sub) {
            return Err(AuthError::InvalidToken);
        }
        if data.claims.exp <= now_epoch {
            return Err(AuthError::TokenExpired);
        }
        Ok(data.claims)
    }

    /// Compute the HMAC-SHA256 digest of a secret/token using this service's key.
    pub fn hash_secret(&self, secret: &str) -> String {
        hmac_digest(secret, &self.jwt_secret)
    }

    /// Generate a fresh device authorization code pair + user verification code.
    pub fn generate_device_code(&self) -> GeneratedDeviceCode {
        let grant_id = format!("dg_{}", generate_random_token(12));
        let device_code = generate_random_token(32);
        let device_code_hash = self.hash_secret(&device_code);
        let user_code = generate_user_code();
        GeneratedDeviceCode {
            grant_id,
            device_code,
            device_code_hash,
            user_code,
        }
    }

    /// Extract identity in header-auth mode from an incoming header value.
    pub fn check_header_identity(&self, header_value: Option<&str>) -> Option<String> {
        if let Some(raw) = header_value.map(str::trim).filter(|s| !s.is_empty()) {
            let stripped = if !self.header_strip_prefix.is_empty() {
                raw.strip_prefix(&self.header_strip_prefix).unwrap_or(raw)
            } else {
                raw
            };
            if stripped.is_empty() || is_reserved_user(stripped) {
                return None;
            }
            return Some(stripped.to_owned());
        }
        if self.local_single_user {
            Some(RESERVED_USER_LOCAL.to_owned())
        } else {
            None
        }
    }

    /// Check session authorization using [`check_session_access`].
    pub fn check_session_access<S: SessionAuthorizationStore>(
        &self,
        store: &S,
        user_id: Option<&str>,
        conversation_id: &str,
        required_level: PermissionLevel,
        admin_view_enabled: bool,
    ) -> bool {
        check_session_access(
            store,
            user_id,
            conversation_id,
            required_level,
            admin_view_enabled,
        )
    }
}

/// In-memory RFC 8628 device-authorization grant store matching `device_grant_store.py`.
#[derive(Debug, Default)]
pub struct DeviceGrantStore {
    grants: Mutex<HashMap<String, DeviceGrant>>,
}

impl DeviceGrantStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Persist a new `pending` grant.
    pub fn create_grant(
        &self,
        grant_id: impl Into<String>,
        device_code_hash: impl Into<String>,
        user_code: impl Into<String>,
        client_id: Option<String>,
        created_at: i64,
        expires_at: i64,
    ) -> Result<DeviceGrant, AuthError> {
        let mut guard = self
            .grants
            .lock()
            .map_err(|_| AuthError::GrantError("lock poisoned".to_owned()))?;
        let grant = DeviceGrant {
            id: grant_id.into(),
            user_code: user_code.into(),
            device_code_hash: device_code_hash.into(),
            status: DeviceGrantStatus::Pending,
            client_id,
            user_id: None,
            refresh_token_hash: None,
            prev_refresh_token_hash: None,
            created_at,
            expires_at,
            approved_at: None,
            last_polled_at: None,
            account_generation: None,
        };
        guard.insert(grant.id.clone(), grant.clone());
        Ok(grant)
    }

    /// Look up a grant by its short user verification code.
    pub fn get_by_user_code(&self, user_code: &str) -> Option<DeviceGrant> {
        let guard = self.grants.lock().ok()?;
        guard.values().find(|g| g.user_code == user_code).cloned()
    }

    /// Look up a grant by id.
    pub fn get_by_id(&self, grant_id: &str) -> Option<DeviceGrant> {
        let guard = self.grants.lock().ok()?;
        guard.get(grant_id).cloned()
    }

    /// Atomically bind a `pending` grant to `user_id` if unexpired.
    pub fn approve(
        &self,
        grant_id: &str,
        user_id: impl Into<String>,
        account_generation: Option<String>,
        now_epoch_seconds: i64,
    ) -> Option<DeviceGrant> {
        let mut guard = self.grants.lock().ok()?;
        let grant = guard.get_mut(grant_id)?;
        if grant.status != DeviceGrantStatus::Pending || grant.expires_at <= now_epoch_seconds {
            return None;
        }
        grant.status = DeviceGrantStatus::Approved;
        grant.user_id = Some(user_id.into());
        grant.account_generation = account_generation;
        grant.approved_at = Some(now_epoch_seconds);
        Some(grant.clone())
    }

    /// Mark a `pending` grant as `denied`.
    pub fn deny(&self, grant_id: &str) -> bool {
        let Ok(mut guard) = self.grants.lock() else {
            return false;
        };
        let Some(grant) = guard.get_mut(grant_id) else {
            return false;
        };
        if grant.status != DeviceGrantStatus::Pending {
            return false;
        }
        grant.status = DeviceGrantStatus::Denied;
        true
    }

    /// Resolve a token poll by `device_code_hash`, enforcing `min_interval_seconds`.
    pub fn poll_for_token(
        &self,
        device_code_hash: &str,
        now_epoch_seconds: i64,
        min_interval_seconds: i64,
    ) -> DevicePollOutcome {
        let Ok(mut guard) = self.grants.lock() else {
            return DevicePollOutcome::NotFound;
        };
        let Some(grant) = guard
            .values_mut()
            .find(|g| g.device_code_hash == device_code_hash)
        else {
            return DevicePollOutcome::NotFound;
        };
        if let Some(last) = grant.last_polled_at
            && now_epoch_seconds - last < min_interval_seconds
        {
            grant.last_polled_at = Some(now_epoch_seconds);
            return DevicePollOutcome::SlowDown(grant.clone());
        }
        grant.last_polled_at = Some(now_epoch_seconds);
        match grant.status {
            DeviceGrantStatus::Denied => DevicePollOutcome::Denied(grant.clone()),
            DeviceGrantStatus::Revoked => DevicePollOutcome::Revoked(grant.clone()),
            DeviceGrantStatus::Redeemed => DevicePollOutcome::Redeemed(grant.clone()),
            DeviceGrantStatus::Approved => {
                if grant.expires_at <= now_epoch_seconds {
                    DevicePollOutcome::Expired(grant.clone())
                } else {
                    DevicePollOutcome::Approved(grant.clone())
                }
            }
            DeviceGrantStatus::Pending => {
                if grant.expires_at <= now_epoch_seconds {
                    DevicePollOutcome::Expired(grant.clone())
                } else {
                    DevicePollOutcome::Pending(grant.clone())
                }
            }
        }
    }

    /// Atomically transition an unexpired `approved` grant to `redeemed`.
    pub fn redeem_approved(
        &self,
        grant_id: &str,
        refresh_token_hash: impl Into<String>,
        now_epoch_seconds: i64,
    ) -> Option<DeviceGrant> {
        let mut guard = self.grants.lock().ok()?;
        let grant = guard.get_mut(grant_id)?;
        if grant.status != DeviceGrantStatus::Approved || grant.expires_at <= now_epoch_seconds {
            return None;
        }
        grant.status = DeviceGrantStatus::Redeemed;
        grant.refresh_token_hash = Some(refresh_token_hash.into());
        Some(grant.clone())
    }

    /// Atomically rotate a refresh token; revokes the grant if an old token is replayed.
    pub fn rotate_refresh_token(
        &self,
        grant_id: &str,
        presented_hash: &str,
        new_hash: impl Into<String>,
        now_epoch_seconds: i64,
        max_lifetime_seconds: i64,
    ) -> Option<DeviceGrant> {
        let mut guard = self.grants.lock().ok()?;
        let grant = guard.get_mut(grant_id)?;
        if grant.status != DeviceGrantStatus::Redeemed {
            return None;
        }
        if grant.prev_refresh_token_hash.as_deref() == Some(presented_hash) {
            // Replay of already-rotated refresh token -> theft signal -> revoke.
            grant.status = DeviceGrantStatus::Revoked;
            grant.refresh_token_hash = None;
            grant.prev_refresh_token_hash = None;
            return None;
        }
        if grant.refresh_token_hash.as_deref() != Some(presented_hash) {
            return None;
        }
        let min_approved_at = now_epoch_seconds.saturating_sub(max_lifetime_seconds);
        let approved_at = grant.approved_at?;
        if approved_at <= min_approved_at {
            return None;
        }
        grant.prev_refresh_token_hash = grant.refresh_token_hash.take();
        grant.refresh_token_hash = Some(new_hash.into());
        Some(grant.clone())
    }

    /// Revoke a grant by id. Returns `true` if transitioned from non-revoked.
    pub fn revoke(&self, grant_id: &str) -> bool {
        let Ok(mut guard) = self.grants.lock() else {
            return false;
        };
        let Some(grant) = guard.get_mut(grant_id) else {
            return false;
        };
        if grant.status == DeviceGrantStatus::Revoked {
            return false;
        }
        grant.status = DeviceGrantStatus::Revoked;
        grant.refresh_token_hash = None;
        grant.prev_refresh_token_hash = None;
        true
    }

    /// Return `true` if `grant_id` is unknown or revoked (fail-closed).
    pub fn is_revoked(&self, grant_id: &str) -> bool {
        let Ok(guard) = self.grants.lock() else {
            return true;
        };
        match guard.get(grant_id) {
            None => true,
            Some(g) => g.status == DeviceGrantStatus::Revoked,
        }
    }
}
