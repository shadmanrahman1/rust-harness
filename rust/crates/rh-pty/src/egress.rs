//! Egress HTTP/HTTPS proxy configuration, CA bundle wiring, and loopback guards.
//!
//! Mirrors `omnigent/inner/egress/controller.py`, `omnigent/inner/egress/rules.py`,
//! `omnigent/util/tls.py`, and `tests/test_loopback_proxy_guards.py`.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fmt;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// CA bundle environment variables wired for sandboxed/proxied workers.
pub const CA_ENV_KEYS: &[&str] = &[
    "SSL_CERT_FILE",
    "REQUESTS_CA_BUNDLE",
    "NODE_EXTRA_CA_CERTS",
    "CURL_CA_BUNDLE",
    "PIP_CERT",
    "GIT_SSL_CAINFO",
];

const STANDARD_UNIX_CA_PATHS: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/cert.pem",
    "/etc/ssl/ca-bundle.pem",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
];

const VALID_HTTP_METHODS: &[&str] = &[
    "GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE", "*",
];

/// Errors produced when validating or applying egress/loopback configuration.
#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum EgressConfigError {
    #[error("egress relay port must be non-zero")]
    InvalidRelayPort,

    #[error("egress relay host {host:?} must be a loopback address")]
    NonLoopbackRelayHost { host: String },

    #[error("egress proxy auth token contains invalid control or whitespace characters")]
    InvalidAuthToken,

    #[error("CA bundle path {path:?} does not exist or is empty")]
    InvalidCaBundle { path: PathBuf },

    #[error("no usable CA bundle found in environment or standard OS trust paths")]
    CaBundleNotFound,

    #[error("invalid egress rule {rule:?}: {reason}")]
    InvalidEgressRule { rule: String, reason: String },

    #[error(
        "server client targeting loopback URL {base_url:?} must disable environment proxy lookup (trust_env=false)"
    )]
    LoopbackProxyConflict { base_url: String },
}

/// Policy controlling whether an outbound HTTP client may consult environment proxies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LoopbackClientPolicy {
    /// Loopback server targets must bypass `HTTP_PROXY`/`HTTPS_PROXY` (`trust_env=false`).
    BypassEnvProxy,
    /// Non-loopback targets may use environment proxies (`trust_env=true`).
    TrustEnv,
}

impl LoopbackClientPolicy {
    /// Determine the safe proxy policy for a client pinned to `base_url`.
    pub fn for_server_base_url(base_url: &str) -> Self {
        if is_loopback_url(base_url) {
            Self::BypassEnvProxy
        } else {
            Self::TrustEnv
        }
    }

    pub const fn trust_env(self) -> bool {
        matches!(self, Self::TrustEnv)
    }
}

/// Validate that a server-bound HTTP client targeting `base_url` does not use
/// environment proxies when `base_url` points to loopback.
pub fn validate_outbound_server_proxy_setting(
    base_url: &str,
    trust_env: bool,
) -> Result<(), EgressConfigError> {
    if trust_env && is_loopback_url(base_url) {
        return Err(EgressConfigError::LoopbackProxyConflict {
            base_url: base_url.to_string(),
        });
    }
    Ok(())
}

/// Return `true` iff `url` addresses this machine's loopback interface.
///
/// Mirrors `omnigent_client._http.is_loopback_url`:
/// returns `true` for `localhost`, any `*.localhost` name, `127.0.0.0/8`,
/// or `::1`; `false` for everything else including malformed URLs or missing hosts.
pub fn is_loopback_url(url: &str) -> bool {
    let Some(host) = extract_url_host(url) else {
        return false;
    };
    let lower = host.to_ascii_lowercase();
    if lower == "localhost" || lower.ends_with(".localhost") {
        return true;
    }
    match lower.parse::<IpAddr>() {
        Ok(ip) => ip.is_loopback(),
        Err(_) => false,
    }
}

fn extract_url_host(url: &str) -> Option<&str> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return None;
    }
    let after_scheme = {
        let idx = trimmed.find("://")?;
        let scheme = &trimmed[..idx];
        if scheme.is_empty()
            || !scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        {
            return None;
        }
        &trimmed[idx + 3..]
    };
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    if authority.is_empty() {
        return None;
    }
    let host_port = match authority.rsplit_once('@') {
        Some((_, hp)) => hp,
        None => authority,
    };
    if host_port.is_empty() {
        return None;
    }
    if let Some(rest) = host_port.strip_prefix('[') {
        let close = rest.find(']')?;
        let inner = &rest[..close];
        if inner.is_empty() {
            return None;
        }
        let trailing = &rest[close + 1..];
        if !trailing.is_empty() && !trailing.starts_with(':') {
            return None;
        }
        return Some(inner);
    }
    if host_port.contains(']') {
        return None;
    }
    let host = match host_port.split_once(':') {
        Some((h, port_str)) => {
            if port_str.contains(':')
                || (!port_str.is_empty() && !port_str.chars().all(|c| c.is_ascii_digit()))
            {
                return None;
            }
            h
        }
        None => host_port,
    };
    if host.is_empty() { None } else { Some(host) }
}

/// Return `true` iff `host` contains only strict DNS-safe ASCII bytes `[A-Za-z0-9.-]`.
///
/// Prevents parser-differential smuggling (`\0`, `%`, `\r`, `\n`, whitespace, etc.).
pub fn is_dns_safe_host(host: &str) -> bool {
    !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

/// Parsed HTTP(S) egress allow-rule (`"METHODS host/path/glob"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressRule {
    pub methods: BTreeSet<String>,
    pub host_pattern: String,
    pub path_pattern: String,
}

impl EgressRule {
    /// Parse a single egress rule string such as `"GET api.github.com/repos/org/**"`.
    pub fn parse(rule_str: &str) -> Result<Self, EgressConfigError> {
        let trimmed = rule_str.trim();
        if trimmed.is_empty() {
            return Err(EgressConfigError::InvalidEgressRule {
                rule: rule_str.to_string(),
                reason: "empty egress rule".to_string(),
            });
        }

        let mut split = trimmed.splitn(2, char::is_whitespace);
        let methods_str = split.next().unwrap_or("");
        let url_part = split.next().unwrap_or("").trim_start();
        if url_part.is_empty() {
            return Err(EgressConfigError::InvalidEgressRule {
                rule: rule_str.to_string(),
                reason: "must be 'METHODS host/path'".to_string(),
            });
        }

        let mut methods = BTreeSet::new();
        for raw_method in methods_str.split(',') {
            let m = raw_method.trim().to_ascii_uppercase();
            if m.is_empty() {
                return Err(EgressConfigError::InvalidEgressRule {
                    rule: rule_str.to_string(),
                    reason: "empty HTTP method".to_string(),
                });
            }
            if !VALID_HTTP_METHODS.contains(&m.as_str()) {
                return Err(EgressConfigError::InvalidEgressRule {
                    rule: rule_str.to_string(),
                    reason: format!("invalid HTTP method {m:?}"),
                });
            }
            methods.insert(m);
        }

        let (host_pattern, mut path_pattern) = match url_part.find('/') {
            Some(idx) => (url_part[..idx].to_string(), url_part[idx..].to_string()),
            None => (url_part.to_string(), "/**".to_string()),
        };

        if host_pattern.is_empty() {
            return Err(EgressConfigError::InvalidEgressRule {
                rule: rule_str.to_string(),
                reason: "empty host".to_string(),
            });
        }
        let host_check = host_pattern.strip_prefix("*.").unwrap_or(&host_pattern);
        if !is_dns_safe_host(host_check) {
            return Err(EgressConfigError::InvalidEgressRule {
                rule: rule_str.to_string(),
                reason: "unsafe characters in host pattern".to_string(),
            });
        }
        if !path_pattern.starts_with('/') {
            path_pattern.insert(0, '/');
        }

        Ok(Self {
            methods,
            host_pattern,
            path_pattern,
        })
    }

    /// Return whether `method`, `host`, and `path` match this allow-rule.
    pub fn matches(&self, method: &str, host: &str, path: &str) -> bool {
        self.method_matches(method) && self.host_matches(host) && self.path_matches(path)
    }

    /// Return whether `host` matches this rule (for pre-TLS `CONNECT` filtering).
    pub fn host_matches(&self, host: &str) -> bool {
        if !is_dns_safe_host(host) {
            return false;
        }
        let host_lower = host.to_ascii_lowercase();
        let pattern_lower = self.host_pattern.to_ascii_lowercase();
        if let Some(domain) = pattern_lower.strip_prefix("*.") {
            let suffix = format!(".{domain}");
            host_lower.ends_with(&suffix) || host_lower == domain
        } else {
            host_lower == pattern_lower
        }
    }

    fn method_matches(&self, method: &str) -> bool {
        self.methods.contains("*") || self.methods.contains(&method.to_ascii_uppercase())
    }

    fn path_matches(&self, path: &str) -> bool {
        let normalized = if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{path}")
        };
        glob_match(&self.path_pattern, &normalized)
    }
}

fn glob_match(pattern: &str, value: &str) -> bool {
    glob_match_bytes(pattern.as_bytes(), value.as_bytes())
}

fn glob_match_bytes(pat: &[u8], val: &[u8]) -> bool {
    if pat.is_empty() {
        return val.is_empty();
    }
    if pat.starts_with(b"**") {
        let rest_pat = if pat.len() > 2 && pat[2] == b'/' {
            &pat[3..]
        } else {
            &pat[2..]
        };
        for idx in 0..=val.len() {
            if glob_match_bytes(rest_pat, &val[idx..]) {
                return true;
            }
        }
        return false;
    }
    match pat[0] {
        b'*' => {
            let mut idx = 0;
            loop {
                if glob_match_bytes(&pat[1..], &val[idx..]) {
                    return true;
                }
                if idx >= val.len() || val[idx] == b'/' {
                    return false;
                }
                idx += 1;
            }
        }
        b'?' => !val.is_empty() && val[0] != b'/' && glob_match_bytes(&pat[1..], &val[1..]),
        ch => !val.is_empty() && val[0] == ch && glob_match_bytes(&pat[1..], &val[1..]),
    }
}

/// Egress HTTP/HTTPS proxy configuration and CA bundle environment wiring.
///
/// Wires `HTTP_PROXY`, `HTTPS_PROXY`, `http_proxy`, `https_proxy`, and TLS CA
/// trust variables (`SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`,
/// `CURL_CA_BUNDLE`, `PIP_CERT`, `GIT_SSL_CAINFO`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressProxyConfig {
    /// Loopback host the local relay listens on (default `"127.0.0.1"`).
    pub relay_host: String,
    /// Ephemeral loopback TCP port for the relay.
    pub relay_port: u16,
    /// Path to the MITM or trust CA bundle file wired into client env vars.
    pub ca_bundle_path: Option<PathBuf>,
    /// Optional Basic-auth token embedded in proxy URL (`http://omnigent:<token>@host:port`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_token: Option<String>,
    /// Optional `NO_PROXY` hosts (comma-joined when applied).
    #[serde(default)]
    pub no_proxy: Vec<String>,
    /// Optional L7 HTTP(S) egress allow-rules.
    #[serde(default)]
    pub rules: Vec<EgressRule>,
    /// Whether private/RFC1918/loopback upstream destinations are permitted.
    #[serde(default)]
    pub allow_private_destinations: bool,
}

impl fmt::Debug for EgressProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EgressProxyConfig")
            .field("relay_host", &self.relay_host)
            .field("relay_port", &self.relay_port)
            .field("ca_bundle_path", &self.ca_bundle_path)
            .field(
                "auth_token",
                &self.auth_token.as_ref().map(|_| "<redacted>"),
            )
            .field("no_proxy", &self.no_proxy)
            .field("rules", &self.rules)
            .field(
                "allow_private_destinations",
                &self.allow_private_destinations,
            )
            .finish()
    }
}

impl EgressProxyConfig {
    /// Construct a loopback egress proxy config for `relay_port` and optional `ca_bundle_path`.
    pub fn new(relay_port: u16, ca_bundle_path: Option<PathBuf>) -> Self {
        Self {
            relay_host: "127.0.0.1".to_string(),
            relay_port,
            ca_bundle_path,
            auth_token: None,
            no_proxy: Vec::new(),
            rules: Vec::new(),
            allow_private_destinations: false,
        }
    }

    pub fn with_auth_token(mut self, token: impl Into<String>) -> Self {
        self.auth_token = Some(token.into());
        self
    }

    pub fn with_no_proxy<I, S>(mut self, entries: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.no_proxy = entries.into_iter().map(Into::into).collect();
        self
    }

    pub fn with_rules(mut self, rules: Vec<EgressRule>) -> Self {
        self.rules = rules;
        self
    }

    /// Validate relay port, loopback host invariant, and token syntax.
    pub fn validate(&self) -> Result<(), EgressConfigError> {
        if self.relay_port == 0 {
            return Err(EgressConfigError::InvalidRelayPort);
        }
        if !is_loopback_host(&self.relay_host) {
            return Err(EgressConfigError::NonLoopbackRelayHost {
                host: self.relay_host.clone(),
            });
        }
        if let Some(token) = &self.auth_token
            && (token.is_empty()
                || token
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace() || c == '@' || c == ':'))
        {
            return Err(EgressConfigError::InvalidAuthToken);
        }
        Ok(())
    }

    /// Validate [`Self::validate`] plus verify that any configured `ca_bundle_path` exists and is non-empty.
    pub fn validate_with_ca_bundle(&self) -> Result<(), EgressConfigError> {
        self.validate()?;
        if let Some(bundle) = &self.ca_bundle_path
            && !is_non_empty_file(bundle)
        {
            return Err(EgressConfigError::InvalidCaBundle {
                path: bundle.clone(),
            });
        }
        Ok(())
    }

    /// Build the proxy URL (`http://[omnigent:<token>@]<loopback>:<port>`).
    pub fn proxy_url(&self) -> Result<String, EgressConfigError> {
        self.validate()?;
        let host_part = if self.relay_host.contains(':') && !self.relay_host.starts_with('[') {
            format!("[{}]", self.relay_host)
        } else {
            self.relay_host.clone()
        };
        let url = match &self.auth_token {
            Some(token) => format!("http://omnigent:{token}@{host_part}:{}", self.relay_port),
            None => format!("http://{host_part}:{}", self.relay_port),
        };
        Ok(url)
    }

    /// Compute environment variables for spawned/sandboxed workers.
    pub fn env_vars(&self) -> Result<BTreeMap<String, String>, EgressConfigError> {
        let proxy_url = self.proxy_url()?;
        let mut out = BTreeMap::new();
        out.insert("HTTP_PROXY".to_string(), proxy_url.clone());
        out.insert("HTTPS_PROXY".to_string(), proxy_url.clone());
        out.insert("http_proxy".to_string(), proxy_url.clone());
        out.insert("https_proxy".to_string(), proxy_url);

        if let Some(bundle) = &self.ca_bundle_path {
            let bundle_str = bundle.to_string_lossy().into_owned();
            for &key in CA_ENV_KEYS {
                out.insert(key.to_string(), bundle_str.clone());
            }
        }

        if !self.no_proxy.is_empty() {
            let joined = self.no_proxy.join(",");
            out.insert("NO_PROXY".to_string(), joined.clone());
            out.insert("no_proxy".to_string(), joined);
        }

        Ok(out)
    }

    /// Insert egress proxy and CA bundle env vars into `env`.
    pub fn apply_to_env_map(
        &self,
        env: &mut BTreeMap<String, String>,
    ) -> Result<(), EgressConfigError> {
        let vars = self.env_vars()?;
        env.extend(vars);
        Ok(())
    }

    /// Apply egress proxy and CA bundle env vars to a [`std::process::Command`].
    pub fn apply_to_command(&self, cmd: &mut Command) -> Result<(), EgressConfigError> {
        let vars = self.env_vars()?;
        cmd.envs(vars);
        Ok(())
    }
}

/// Resolve a usable, non-empty CA bundle path from an optional override,
/// environment variables (`SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`),
/// or standard system trust paths.
pub fn resolve_ca_bundle(override_path: Option<&Path>) -> Result<PathBuf, EgressConfigError> {
    resolve_ca_bundle_with(override_path, |key| env::var(key).ok())
}

/// Testable core for [`resolve_ca_bundle`].
pub fn resolve_ca_bundle_with<F>(
    override_path: Option<&Path>,
    env_lookup: F,
) -> Result<PathBuf, EgressConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(path) = override_path {
        if is_non_empty_file(path) {
            return Ok(path.to_path_buf());
        }
        return Err(EgressConfigError::InvalidCaBundle {
            path: path.to_path_buf(),
        });
    }

    for env_key in ["SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"] {
        if let Some(val) = env_lookup(env_key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                let candidate = Path::new(trimmed);
                if is_non_empty_file(candidate) {
                    return Ok(candidate.to_path_buf());
                }
            }
        }
    }

    for &sys_path in STANDARD_UNIX_CA_PATHS {
        let candidate = Path::new(sys_path);
        if is_non_empty_file(candidate) {
            return Ok(candidate.to_path_buf());
        }
    }

    Err(EgressConfigError::CaBundleNotFound)
}

fn is_non_empty_file(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.is_file() && m.len() > 0)
}

fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    let lower = trimmed.to_ascii_lowercase();
    if lower == "localhost" || lower.ends_with(".localhost") {
        return true;
    }
    lower.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_file(label: &str, contents: &[u8]) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let path = env::temp_dir().join(format!("rh-pty-egress-{label}-{nanos}.pem"));
        fs::write(&path, contents).expect("write temp file");
        path
    }

    #[test]
    fn loopback_url_classification_matches_upstream() {
        assert!(is_loopback_url("http://127.0.0.1:6767"));
        assert!(is_loopback_url("https://127.0.0.42:8443/v1"));
        assert!(is_loopback_url("http://localhost:8000"));
        assert!(is_loopback_url("http://api.localhost:3000"));
        assert!(is_loopback_url("http://[::1]:6767/ws"));
        assert!(is_loopback_url("http://user:pass@[::1]:8080"));

        assert!(!is_loopback_url("http://0.0.0.0:8000"));
        assert!(!is_loopback_url("http://10.0.0.1:8000"));
        assert!(!is_loopback_url("https://example.com"));
        assert!(!is_loopback_url("http://[::1/bad"));
        assert!(!is_loopback_url("not-a-url"));
        assert!(!is_loopback_url(""));
    }

    #[test]
    fn loopback_client_policy_enforces_bypass_for_local_server() {
        assert_eq!(
            LoopbackClientPolicy::for_server_base_url("http://127.0.0.1:6767"),
            LoopbackClientPolicy::BypassEnvProxy
        );
        assert!(!LoopbackClientPolicy::BypassEnvProxy.trust_env());
        assert_eq!(
            LoopbackClientPolicy::for_server_base_url("https://api.example.com"),
            LoopbackClientPolicy::TrustEnv
        );
        assert!(LoopbackClientPolicy::TrustEnv.trust_env());

        assert!(validate_outbound_server_proxy_setting("http://127.0.0.1:6767", false).is_ok());
        let err = validate_outbound_server_proxy_setting("http://localhost:6767", true)
            .expect_err("loopback with trust_env=true must be rejected");
        assert!(matches!(
            err,
            EgressConfigError::LoopbackProxyConflict { .. }
        ));
    }

    #[test]
    fn egress_proxy_config_wires_proxy_and_ca_env_vars_and_redacts_debug() {
        let ca = make_temp_file(
            "ca",
            b"-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----\n",
        );
        let cfg = EgressProxyConfig::new(43210, Some(ca.clone()))
            .with_auth_token("secret-token-xyz")
            .with_no_proxy(["localhost", "127.0.0.1"]);

        cfg.validate_with_ca_bundle().expect("valid config");
        let debug_str = format!("{cfg:?}");
        assert!(!debug_str.contains("secret-token-xyz"));
        assert!(debug_str.contains("<redacted>"));

        let vars = cfg.env_vars().expect("env vars");
        assert_eq!(
            vars.get("HTTP_PROXY").map(String::as_str),
            Some("http://omnigent:secret-token-xyz@127.0.0.1:43210")
        );
        assert_eq!(vars.get("HTTPS_PROXY"), vars.get("HTTP_PROXY"));
        assert_eq!(vars.get("http_proxy"), vars.get("HTTP_PROXY"));
        assert_eq!(vars.get("https_proxy"), vars.get("HTTP_PROXY"));
        for &key in CA_ENV_KEYS {
            assert_eq!(
                vars.get(key).map(String::as_str),
                Some(ca.to_str().unwrap())
            );
        }
        assert_eq!(
            vars.get("NO_PROXY").map(String::as_str),
            Some("localhost,127.0.0.1")
        );

        let _ = fs::remove_file(&ca);
    }

    #[test]
    fn egress_proxy_config_rejects_non_loopback_and_zero_port() {
        let zero_port = EgressProxyConfig::new(0, None);
        assert_eq!(
            zero_port.validate(),
            Err(EgressConfigError::InvalidRelayPort)
        );

        let mut remote = EgressProxyConfig::new(8080, None);
        remote.relay_host = "192.168.1.50".to_string();
        assert!(matches!(
            remote.validate(),
            Err(EgressConfigError::NonLoopbackRelayHost { .. })
        ));
    }

    #[test]
    fn resolve_ca_bundle_prefers_override_then_env() {
        let ca = make_temp_file("override", b"CERT");
        let resolved = resolve_ca_bundle_with(Some(&ca), |_| None).expect("override");
        assert_eq!(resolved, ca);

        let from_env = resolve_ca_bundle_with(None, |k| {
            (k == "NODE_EXTRA_CA_CERTS")
                .then_some(None)
                .flatten()
                .or_else(|| (k == "SSL_CERT_FILE").then(|| ca.to_string_lossy().into_owned()))
        })
        .expect("from env");
        assert_eq!(from_env, ca);

        let empty_ca = make_temp_file("empty", b"");
        let err =
            resolve_ca_bundle_with(Some(&empty_ca), |_| None).expect_err("empty file must fail");
        assert!(matches!(err, EgressConfigError::InvalidCaBundle { .. }));

        let _ = fs::remove_file(&ca);
        let _ = fs::remove_file(&empty_ca);
    }

    #[test]
    fn egress_rule_parsing_and_matching_blocks_smuggling() {
        let rule = EgressRule::parse("GET,POST *.github.com/repos/org/**").expect("parse rule");
        assert!(rule.matches("get", "api.github.com", "/repos/org/project/issues"));
        assert!(!rule.matches("DELETE", "api.github.com", "/repos/org/project/issues"));
        assert!(!rule.matches("GET", "evil.com%2e.github.com", "/repos/org/x"));
        assert!(!rule.matches("GET", "evil.com\0.github.com", "/repos/org/x"));
        assert!(!is_dns_safe_host("bad host"));
    }
}
