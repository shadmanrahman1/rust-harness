//! Local authenticated envelope secret cipher, 0600 key storage fallback, and log/error redaction.
//!
//! Mirrors `omnigent/stores/credential_store/secret_cipher.py`,
//! `omnigent/cli_auth.py` (`0o600` atomic writes), and
//! `omnigent/process_logging.py` / `omnigent/cli_diagnostics.py` redaction.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use hmac::{Hmac, Mac};
use rand::RngCore;
use rand::rngs::OsRng;
use regex::Regex;
use sha2::{Digest, Sha256};
use thiserror::Error;

type HmacSha256 = Hmac<Sha256>;

/// Envelope string prefix identifying version-1 local secret envelopes.
pub const ENVELOPE_PREFIX_V1: &str = "rhsec:v1:";

/// Envelope binary format version 1.
pub const ENVELOPE_VERSION_V1: u8 = 0x01;

/// Maximum plaintext byte length accepted by [`SecretCipher`] (64 KiB).
pub const MAX_SECRET_BYTES: usize = 64 * 1024;

/// Minimum master key length in bytes.
pub const MIN_MASTER_KEY_BYTES: usize = 32;

/// Replacement token emitted by [`Redactor`].
pub const REDACTED: &str = "[REDACTED]";

const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 16;
const TAG_LEN: usize = 32;
const HEADER_LEN: usize = 1 + 2 + SALT_LEN + NONCE_LEN + TAG_LEN;

/// Identity binding context for per-row secret encryption.
pub type SecretContext = BTreeMap<String, String>;

/// Errors returned by secret encryption and key storage operations.
#[derive(Debug, Error)]
pub enum SecretError {
    #[error("secret exceeds maximum size of {max} bytes")]
    TooLarge { max: usize },

    #[error("invalid cipher master key: {0}")]
    InvalidKey(String),

    #[error("system keyring unavailable: {0}")]
    KeyringUnavailable(String),

    #[error("secret storage I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Optional system keyring abstraction for master key retrieval and persistence.
pub trait KeyringProvider {
    fn get_secret(&self, service: &str, account: &str) -> Result<Option<Vec<u8>>, SecretError>;
    fn set_secret(&self, service: &str, account: &str, secret: &[u8]) -> Result<(), SecretError>;
}

/// Marker keyring provider used when no OS keyring daemon is available.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnavailableKeyring;

impl KeyringProvider for UnavailableKeyring {
    fn get_secret(&self, _service: &str, _account: &str) -> Result<Option<Vec<u8>>, SecretError> {
        Err(SecretError::KeyringUnavailable(
            "no system keyring configured".to_owned(),
        ))
    }

    fn set_secret(
        &self,
        _service: &str,
        _account: &str,
        _secret: &[u8],
    ) -> Result<(), SecretError> {
        Err(SecretError::KeyringUnavailable(
            "no system keyring configured".to_owned(),
        ))
    }
}

/// Authenticated SHA-256-CTR + HMAC-SHA256 local envelope cipher with versioned keys.
#[derive(Clone)]
pub struct SecretCipher {
    active_version: u16,
    keys: BTreeMap<u16, Vec<u8>>,
    max_plaintext_bytes: usize,
}

impl fmt::Debug for SecretCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretCipher")
            .field("active_version", &self.active_version)
            .field("key_versions", &self.keys.keys().collect::<Vec<_>>())
            .field("max_plaintext_bytes", &self.max_plaintext_bytes)
            .finish()
    }
}

impl SecretCipher {
    /// Construct a cipher with a single version-1 master key (at least 32 bytes).
    pub fn new(master_key: impl Into<Vec<u8>>) -> Result<Self, SecretError> {
        Self::with_version(1, master_key)
    }

    /// Construct a cipher with an explicit active key version.
    pub fn with_version(version: u16, master_key: impl Into<Vec<u8>>) -> Result<Self, SecretError> {
        let key = master_key.into();
        if key.len() < MIN_MASTER_KEY_BYTES {
            return Err(SecretError::InvalidKey(format!(
                "master key must be at least {MIN_MASTER_KEY_BYTES} bytes, got {}",
                key.len()
            )));
        }
        let mut keys = BTreeMap::new();
        keys.insert(version, key);
        Ok(Self {
            active_version: version,
            keys,
            max_plaintext_bytes: MAX_SECRET_BYTES,
        })
    }

    /// Register a rotated/historical key version so older envelopes remain decryptable.
    pub fn add_legacy_key(
        mut self,
        version: u16,
        master_key: impl Into<Vec<u8>>,
    ) -> Result<Self, SecretError> {
        let key = master_key.into();
        if key.len() < MIN_MASTER_KEY_BYTES {
            return Err(SecretError::InvalidKey(format!(
                "master key must be at least {MIN_MASTER_KEY_BYTES} bytes, got {}",
                key.len()
            )));
        }
        self.keys.insert(version, key);
        Ok(self)
    }

    /// Override the maximum accepted plaintext byte length.
    pub fn with_max_plaintext_bytes(mut self, max_bytes: usize) -> Self {
        self.max_plaintext_bytes = max_bytes;
        self
    }

    /// Active key version used for new encryptions.
    pub const fn active_version(&self) -> u16 {
        self.active_version
    }

    /// Load a master key from `keyring`, or fall back to a `0o600` key file on disk
    /// (creating one atomically if absent) when the keyring is unavailable.
    pub fn load_or_init<K: KeyringProvider>(
        keyring: &K,
        service: &str,
        account: &str,
        fallback_key_path: &Path,
    ) -> Result<Self, SecretError> {
        match keyring.get_secret(service, account) {
            Ok(Some(key)) => return Self::new(key),
            Ok(None) => {
                let mut key = vec![0u8; MIN_MASTER_KEY_BYTES];
                OsRng.fill_bytes(&mut key);
                if keyring.set_secret(service, account, &key).is_ok() {
                    return Self::new(key);
                }
                // Fall through to 0600 file storage if keyring write fails.
                let hex_key = hex::encode(&key);
                write_file_0600_atomic(fallback_key_path, hex_key.as_bytes())?;
                return Self::new(key);
            }
            Err(SecretError::KeyringUnavailable(_)) => {}
            Err(err) => return Err(err),
        }

        if fallback_key_path.exists() {
            let raw = fs::read_to_string(fallback_key_path)?;
            let trimmed = raw.trim();
            let decoded = hex::decode(trimmed).map_err(|e| {
                SecretError::InvalidKey(format!(
                    "corrupt key file {}: {e}",
                    fallback_key_path.display()
                ))
            })?;
            return Self::new(decoded);
        }

        let mut key = vec![0u8; MIN_MASTER_KEY_BYTES];
        OsRng.fill_bytes(&mut key);
        let hex_key = hex::encode(&key);
        write_file_0600_atomic(fallback_key_path, hex_key.as_bytes())?;
        Self::new(key)
    }

    /// Encrypt `plaintext` bound to `context`, returning a versioned envelope string.
    pub fn encrypt(&self, plaintext: &str, context: &SecretContext) -> Result<String, SecretError> {
        let bytes = plaintext.as_bytes();
        if bytes.len() > self.max_plaintext_bytes {
            return Err(SecretError::TooLarge {
                max: self.max_plaintext_bytes,
            });
        }
        let master_key = self
            .keys
            .get(&self.active_version)
            .ok_or_else(|| SecretError::InvalidKey("missing active key".to_owned()))?;

        let mut salt = [0u8; SALT_LEN];
        let mut nonce = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut nonce);

        let aad = canonical_context_bytes(context);
        let (enc_key, mac_key) = derive_envelope_keys(
            master_key,
            ENVELOPE_VERSION_V1,
            self.active_version,
            &salt,
            &aad,
        );

        let ciphertext = ctr_xor(&enc_key, &nonce, bytes);
        let tag = compute_mac(
            &mac_key,
            ENVELOPE_VERSION_V1,
            self.active_version,
            &salt,
            &nonce,
            &aad,
            &ciphertext,
        );

        let mut blob = Vec::with_capacity(HEADER_LEN + ciphertext.len());
        blob.push(ENVELOPE_VERSION_V1);
        blob.extend_from_slice(&self.active_version.to_be_bytes());
        blob.extend_from_slice(&salt);
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&tag);
        blob.extend_from_slice(&ciphertext);

        Ok(format!("{ENVELOPE_PREFIX_V1}{}", BASE64_STD.encode(&blob)))
    }

    /// Decrypt an envelope string under `context`.
    ///
    /// Returns `Ok(None)` on corrupt data, wrong key version, or mismatched context
    /// so callers can degrade cleanly to reconnect flows.
    pub fn decrypt(
        &self,
        envelope: &str,
        context: &SecretContext,
    ) -> Result<Option<String>, SecretError> {
        let Some(encoded) = envelope.strip_prefix(ENVELOPE_PREFIX_V1) else {
            return Ok(None);
        };
        let Ok(blob) = BASE64_STD.decode(encoded.as_bytes()) else {
            return Ok(None);
        };
        if blob.len() < HEADER_LEN {
            return Ok(None);
        }
        let format_version = blob[0];
        if format_version != ENVELOPE_VERSION_V1 {
            return Ok(None);
        }
        let key_version = u16::from_be_bytes([blob[1], blob[2]]);
        let Some(master_key) = self.keys.get(&key_version) else {
            return Ok(None);
        };

        let salt: [u8; SALT_LEN] = blob[3..3 + SALT_LEN].try_into().expect("slice len");
        let nonce_start = 3 + SALT_LEN;
        let nonce: [u8; NONCE_LEN] = blob[nonce_start..nonce_start + NONCE_LEN]
            .try_into()
            .expect("slice len");
        let tag_start = nonce_start + NONCE_LEN;
        let tag: [u8; TAG_LEN] = blob[tag_start..tag_start + TAG_LEN]
            .try_into()
            .expect("slice len");
        let ciphertext = &blob[HEADER_LEN..];

        let aad = canonical_context_bytes(context);
        let (enc_key, mac_key) =
            derive_envelope_keys(master_key, format_version, key_version, &salt, &aad);

        if !verify_mac(
            &mac_key,
            format_version,
            key_version,
            &salt,
            &nonce,
            &aad,
            ciphertext,
            &tag,
        ) {
            return Ok(None);
        }

        let plaintext = ctr_xor(&enc_key, &nonce, ciphertext);
        match String::from_utf8(plaintext) {
            Ok(s) => Ok(Some(s)),
            Err(_) => Ok(None),
        }
    }
}

/// Atomically write `contents` to `path` with owner-only `0o600` permissions
/// (and `0o700` parent directory permissions on Unix).
pub fn write_file_0600_atomic(path: &Path, contents: &[u8]) -> Result<(), SecretError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    harden_dir_0700(parent);

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("secret");
    let mut suffix = [0u8; 8];
    OsRng.fill_bytes(&mut suffix);
    let tmp_path = parent.join(format!(".{file_name}.{}.tmp", hex::encode(suffix)));

    let write_res = (|| -> std::io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(contents)?;
        file.sync_all()?;
        set_mode_0600(&tmp_path)?;
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res?;
    Ok(())
}

#[cfg(unix)]
fn harden_dir_0700(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
}

#[cfg(not(unix))]
fn harden_dir_0700(_dir: &Path) {}

#[cfg(unix)]
fn set_mode_0600(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
fn set_mode_0600(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

fn canonical_context_bytes(context: &SecretContext) -> Vec<u8> {
    // Drop empty values consistently on encrypt/decrypt (matching KMS context rule).
    let mut out = Vec::new();
    for (k, v) in context {
        if v.is_empty() {
            continue;
        }
        let kb = k.as_bytes();
        let vb = v.as_bytes();
        out.extend_from_slice(&(kb.len() as u32).to_be_bytes());
        out.extend_from_slice(kb);
        out.extend_from_slice(&(vb.len() as u32).to_be_bytes());
        out.extend_from_slice(vb);
    }
    out
}

fn derive_envelope_keys(
    master_key: &[u8],
    format_version: u8,
    key_version: u16,
    salt: &[u8; SALT_LEN],
    aad: &[u8],
) -> ([u8; 32], [u8; 32]) {
    let mut prk_mac = HmacSha256::new_from_slice(master_key).expect("HMAC accepts any key size");
    prk_mac.update(b"rh-secret-envelope");
    prk_mac.update(&[format_version]);
    prk_mac.update(&key_version.to_be_bytes());
    prk_mac.update(salt);
    prk_mac.update(aad);
    let prk = prk_mac.finalize().into_bytes();

    let mut enc_mac = HmacSha256::new_from_slice(&prk).expect("32-byte key");
    enc_mac.update(b"enc\x01");
    let enc_key: [u8; 32] = enc_mac.finalize().into_bytes().into();

    let mut auth_mac = HmacSha256::new_from_slice(&prk).expect("32-byte key");
    auth_mac.update(b"mac\x01");
    let mac_key: [u8; 32] = auth_mac.finalize().into_bytes().into();

    (enc_key, mac_key)
}

fn ctr_xor(enc_key: &[u8; 32], nonce: &[u8; NONCE_LEN], input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut counter: u64 = 0;
    for chunk in input.chunks(32) {
        let mut hasher = Sha256::new();
        hasher.update(enc_key);
        hasher.update(nonce);
        hasher.update(counter.to_be_bytes());
        let block = hasher.finalize();
        for (b, k) in chunk.iter().zip(block.iter()) {
            out.push(b ^ k);
        }
        counter = counter.wrapping_add(1);
    }
    out
}

fn compute_mac(
    mac_key: &[u8; 32],
    format_version: u8,
    key_version: u16,
    salt: &[u8; SALT_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> [u8; TAG_LEN] {
    let mut mac = HmacSha256::new_from_slice(mac_key).expect("32-byte key");
    mac.update(&[format_version]);
    mac.update(&key_version.to_be_bytes());
    mac.update(salt);
    mac.update(nonce);
    mac.update(&(aad.len() as u32).to_be_bytes());
    mac.update(aad);
    mac.update(ciphertext);
    mac.finalize().into_bytes().into()
}

#[allow(clippy::too_many_arguments)]
fn verify_mac(
    mac_key: &[u8; 32],
    format_version: u8,
    key_version: u16,
    salt: &[u8; SALT_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; TAG_LEN],
) -> bool {
    let mut mac = HmacSha256::new_from_slice(mac_key).expect("32-byte key");
    mac.update(&[format_version]);
    mac.update(&key_version.to_be_bytes());
    mac.update(salt);
    mac.update(nonce);
    mac.update(&(aad.len() as u32).to_be_bytes());
    mac.update(aad);
    mac.update(ciphertext);
    mac.verify_slice(tag).is_ok()
}

// ── Log and Error Redaction ───────────────────────────────────────────────────

/// Log and error secret redactor matching `omnigent/process_logging.py` and
/// `omnigent/cli_diagnostics.py`.
#[derive(Debug, Clone)]
pub struct Redactor {
    authorization_re: Regex,
    named_secret_re: Regex,
    whitespace_secret_re: Regex,
    whitespace_prose_guard_re: Regex,
    bearer_re: Regex,
    url_userinfo_re: Regex,
    provider_token_res: Vec<Regex>,
    opaque_token_re: Regex,
}

impl Default for Redactor {
    fn default() -> Self {
        Self::new()
    }
}

impl Redactor {
    /// Build a [`Redactor`] with the default secret-detection patterns.
    pub fn new() -> Self {
        let auth_val = r#"(?:"[^"\r\n]*"|'[^'\r\n]*'|(?:[Bb][Ee][Aa][Rr][Ee][Rr]\s+)?\S+)"#;
        let authorization_re = Regex::new(&format!(
            r#"(?i)(\bauthorization\b["']?\s*[:=]\s*)({auth_val})"#
        ))
        .expect("valid authorization regex");

        let named_secret_re = Regex::new(&format!(
            r#"(?i)([A-Za-z0-9_.-]*(?:token|api(?:[_-]|[ \t]+)?key|secret|password|passwd|credential)\b["']?\s*[:=]\s*)({auth_val})"#
        ))
        .expect("valid named secret regex");

        let whitespace_secret_re = Regex::new(&format!(
            r#"(?i)([A-Za-z0-9_.-]*(?:password|passwd|api(?:[_-]|[ \t]+)?key|(?:access|refresh|auth)(?:[_-]|[ \t]+)token|client(?:[_-]|[ \t]+)secret)|[A-Za-z0-9_.-]+(?:token|secret|credential))\b["']?[ \t]+({auth_val})"#
        ))
        .expect("valid whitespace secret regex");

        let whitespace_prose_guard_re = Regex::new(
            r"(?i)^(?:(?:is|was)[ \t]+(?:missing|invalid|required|expired|not[ \t]+(?:set|found|configured))|has[ \t]+expired|(?:authentication|validation|refresh)[ \t]+failed)\b",
        )
        .expect("valid prose guard regex");

        let bearer_re = Regex::new(r"(?i)(\bbearer\s+)\S+").expect("valid bearer regex");
        let url_userinfo_re = Regex::new(r"(://)[^\s/?#@]+@").expect("valid url userinfo regex");

        let provider_token_res = vec![
            Regex::new(r"\bsk-[A-Za-z0-9_-]{10,}\b").expect("sk regex"),
            Regex::new(r"\bdapi[A-Za-z0-9]{10,}\b").expect("dapi regex"),
            Regex::new(r"\bgh[pousr]_[A-Za-z0-9]{16,}\b").expect("github token regex"),
            Regex::new(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b").expect("slack token regex"),
            Regex::new(r"\bAIza[A-Za-z0-9_-]{20,}\b").expect("google key regex"),
            Regex::new(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b")
                .expect("jwt regex"),
        ];

        let opaque_token_re = Regex::new(r"\b[A-Za-z0-9_]{32,}\b").expect("opaque token regex");

        Self {
            authorization_re,
            named_secret_re,
            whitespace_secret_re,
            whitespace_prose_guard_re,
            bearer_re,
            url_userinfo_re,
            provider_token_res,
            opaque_token_re,
        }
    }

    /// Redact credentials and token shapes from arbitrary log or error text.
    pub fn redact(&self, text: &str) -> String {
        self.redact_inner(text, false)
    }

    /// Redact credentials including whitespace-separated labels (e.g. `password secret123`).
    pub fn redact_diagnostics(&self, text: &str) -> String {
        self.redact_inner(text, true)
    }

    /// Redact any `Display` error message.
    pub fn redact_error<E: fmt::Display>(&self, err: &E) -> String {
        self.redact(&err.to_string())
    }

    /// Strip userinfo, query string, and fragment from a URL for safe logging.
    pub fn redact_url(&self, url: &str) -> String {
        let redacted_userinfo = self
            .url_userinfo_re
            .replace_all(url, format!("${{1}}{REDACTED}@"));
        let without_frag = redacted_userinfo
            .split('#')
            .next()
            .unwrap_or(&redacted_userinfo);
        without_frag
            .split('?')
            .next()
            .unwrap_or(without_frag)
            .to_owned()
    }

    fn redact_inner(&self, text: &str, include_whitespace_credentials: bool) -> String {
        let mut current = replace_named_matches(&self.authorization_re, text).into_owned();
        current = replace_named_matches(&self.named_secret_re, &current).into_owned();
        if include_whitespace_credentials {
            current = self
                .whitespace_secret_re
                .replace_all(&current, |caps: &regex::Captures<'_>| {
                    let full = caps.get(0).map(|m| m.as_str()).unwrap_or("");
                    let prefix_match = caps.get(1).map(|m| m.as_str()).unwrap_or("");
                    let val = caps.get(2).map(|m| m.as_str()).unwrap_or("");
                    let sep_end = full.len().saturating_sub(val.len());
                    let tail = &full[prefix_match.len()..];
                    if !val.starts_with(['"', '\''])
                        && !val.starts_with([':', '='])
                        && self.whitespace_prose_guard_re.is_match(tail.trim_start())
                    {
                        return full.to_owned();
                    }
                    let prefix_with_ws = &full[..sep_end];
                    format!("{prefix_with_ws}{}", format_redacted_value(val))
                })
                .into_owned();
        }
        current = self
            .bearer_re
            .replace_all(&current, format!("${{1}}{REDACTED}"))
            .into_owned();
        current = self
            .url_userinfo_re
            .replace_all(&current, format!("${{1}}{REDACTED}@"))
            .into_owned();
        for pattern in &self.provider_token_res {
            current = pattern.replace_all(&current, REDACTED).into_owned();
        }
        current = self
            .opaque_token_re
            .replace_all(&current, |caps: &regex::Captures<'_>| {
                let candidate = caps.get(0).map(|m| m.as_str()).unwrap_or("");
                if is_high_entropy_opaque_token(candidate) {
                    REDACTED.to_owned()
                } else {
                    candidate.to_owned()
                }
            })
            .into_owned();
        current
    }
}

fn replace_named_matches<'a>(re: &Regex, text: &'a str) -> Cow<'a, str> {
    re.replace_all(text, |caps: &regex::Captures<'_>| {
        let prefix = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let value = caps.get(2).map(|m| m.as_str()).unwrap_or("");
        format!("{prefix}{}", format_redacted_value(value))
    })
}

fn format_redacted_value(value: &str) -> String {
    if value.len() >= 2 {
        let bytes = value.as_bytes();
        if (bytes[0] == b'"' || bytes[0] == b'\'') && bytes[0] == bytes[bytes.len() - 1] {
            let quote = bytes[0] as char;
            return format!("{quote}{REDACTED}{quote}");
        }
    }
    REDACTED.to_owned()
}

fn is_high_entropy_opaque_token(candidate: &str) -> bool {
    let has_lower = candidate.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = candidate.bytes().any(|b| b.is_ascii_uppercase());
    let has_digit = candidate.bytes().any(|b| b.is_ascii_digit());
    has_lower && has_upper && has_digit
}

/// Convenience helper redacting secrets with default [`Redactor`] rules.
pub fn redact_secrets(text: &str) -> String {
    static DEFAULT_REDACTOR: std::sync::OnceLock<Redactor> = std::sync::OnceLock::new();
    DEFAULT_REDACTOR.get_or_init(Redactor::new).redact(text)
}
