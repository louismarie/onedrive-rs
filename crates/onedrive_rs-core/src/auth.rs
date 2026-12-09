use crate::CoreError;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// Placeholder string substituted whenever an OAuth2 secret or credential is redacted.
pub const REDACTED_MARKER: &str = "[REDACTED]";

/// Default Microsoft identity platform v2.0 OAuth2 token endpoint.
pub const DEFAULT_OAUTH2_TOKEN_ENDPOINT: &str =
    "https://login.microsoftonline.com/common/oauth2/v2.0/token";

/// Persisted OAuth2 token bundle with strict redaction in `Debug` output.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OAuth2Token {
    pub access_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(default = "default_token_type")]
    pub token_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
}

fn default_token_type() -> String {
    "Bearer".to_string()
}

impl OAuth2Token {
    /// Constructs a new Bearer token bundle.
    #[must_use]
    pub fn new(access_token: impl Into<String>, refresh_token: Option<String>) -> Self {
        Self {
            access_token: access_token.into(),
            refresh_token,
            token_type: default_token_type(),
            expires_at_unix_secs: None,
            scope: None,
        }
    }
}

impl fmt::Debug for OAuth2Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuth2Token")
            .field("access_token", &REDACTED_MARKER)
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| REDACTED_MARKER),
            )
            .field("token_type", &self.token_type)
            .field("expires_at_unix_secs", &self.expires_at_unix_secs)
            .field("scope", &self.scope)
            .finish()
    }
}

/// Configuration for automatic OAuth2 `refresh_token` exchange on HTTP `401 Unauthorized`.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OAuth2RefreshConfig {
    pub token_endpoint: String,
    pub client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credentials_path: Option<PathBuf>,
}

impl fmt::Debug for OAuth2RefreshConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuth2RefreshConfig")
            .field("token_endpoint", &self.token_endpoint)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| REDACTED_MARKER),
            )
            .field("scope", &self.scope)
            .field("credentials_path", &self.credentials_path)
            .finish()
    }
}

/// Wire JSON payload returned by an OAuth2 `/token` endpoint.
#[derive(Deserialize)]
struct OAuth2TokenResponse {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default = "default_token_type")]
    token_type: String,
    #[serde(default)]
    expires_in: Option<u64>,
    #[serde(default)]
    scope: Option<String>,
}

/// Atomic credential file persistence enforcing strict Unix `0600` (owner-only) permissions.
pub struct CredentialStore;

impl CredentialStore {
    /// Atomically writes `token` as JSON to `path` with strict `0600` file permissions on Unix.
    pub fn save_token(path: &Path, token: &OAuth2Token) -> Result<(), CoreError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
                set_dir_owner_only_if_possible(parent);
            }
        }

        let file_name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "credentials.json".to_string());
        let tmp_path = path.with_file_name(format!(".onedrive-rs-cred-tmp-{file_name}"));
        let payload = serde_json::to_vec_pretty(token)?;

        let write_res: Result<(), CoreError> = (|| {
            let mut opts = OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = opts.open(&tmp_path)?;
            enforce_file_mode_0600(&tmp_path)?;
            file.write_all(&payload)?;
            file.sync_all()?;
            Ok(())
        })();

        match write_res {
            Ok(()) => {
                fs::rename(&tmp_path, path)?;
                enforce_file_mode_0600(path)?;
                Ok(())
            }
            Err(err) => {
                let _ = fs::remove_file(&tmp_path);
                Err(err)
            }
        }
    }

    /// Loads an `OAuth2Token` from `path`.
    ///
    /// When `strict_permissions` is `true`, rejects Unix files readable/writable by group or other.
    pub fn load_token(path: &Path, strict_permissions: bool) -> Result<OAuth2Token, CoreError> {
        if strict_permissions {
            Self::verify_permissions_0600(path)?;
        }
        let raw = fs::read_to_string(path)?;
        let token: OAuth2Token = serde_json::from_str(&raw).map_err(|_| CoreError::Auth {
            reason: format!(
                "corrupt OAuth2 credential file at '{}' (contents redacted)",
                path.display()
            ),
        })?;
        Ok(token)
    }

    /// Verifies that `path` has strict owner-only (`0600`) permissions on Unix.
    pub fn verify_permissions_0600(path: &Path) -> Result<(), CoreError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = fs::symlink_metadata(path)?;
            if meta.file_type().is_symlink() {
                return Err(CoreError::SecurityViolation {
                    path: path.display().to_string(),
                    reason: "refusing to read OAuth2 credentials through a symlink".into(),
                });
            }
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                return Err(CoreError::Auth {
                    reason: format!(
                        "credential file '{}' has insecure permissions {:04o}; expected 0600",
                        path.display(),
                        mode
                    ),
                });
            }
        }
        #[cfg(not(unix))]
        {
            let _ = path;
        }
        Ok(())
    }
}

fn enforce_file_mode_0600(path: &Path) -> Result<(), CoreError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn set_dir_owner_only_if_possible(_path: &Path) {
    // Only tighten freshly created credential directories if caller owns them;
    // leave existing shared parent dirs (e.g. /tmp) untouched.
}

/// Snapshot of OAuth2 token lifecycle counters (contains zero secrets).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct TokenManagerStats {
    pub generation: u64,
    pub refresh_count: u64,
    pub coalesced_waiters: u64,
    pub has_access_token: bool,
    pub has_refresh_token: bool,
}

struct TokenState {
    token: Option<OAuth2Token>,
    generation: u64,
    refreshing: bool,
    refresh_count: u64,
    coalesced_waiters: u64,
    known_secrets: Vec<String>,
}

/// Thread-safe, single-flight OAuth2 token manager supporting concurrent `401 Unauthorized` recovery
/// and strict secret redaction.
pub struct TokenManager {
    state: Mutex<TokenState>,
    refresh_done: Condvar,
    refresh_config: Option<OAuth2RefreshConfig>,
}

impl fmt::Debug for TokenManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let stats = self.stats();
        f.debug_struct("TokenManager")
            .field("stats", &stats)
            .field("refresh_config", &self.refresh_config)
            .finish()
    }
}

impl TokenManager {
    /// Creates a `TokenManager` initialized with an optional token and optional refresh config.
    #[must_use]
    pub fn new(
        initial_token: Option<OAuth2Token>,
        refresh_config: Option<OAuth2RefreshConfig>,
    ) -> Self {
        let mut known_secrets = Vec::new();
        if let Some(ref tok) = initial_token {
            push_secret(&mut known_secrets, &tok.access_token);
            if let Some(ref rt) = tok.refresh_token {
                push_secret(&mut known_secrets, rt);
            }
        }
        if let Some(ref cfg) = refresh_config {
            if let Some(ref secret) = cfg.client_secret {
                push_secret(&mut known_secrets, secret);
            }
        }

        Self {
            state: Mutex::new(TokenState {
                token: initial_token,
                generation: 0,
                refreshing: false,
                refresh_count: 0,
                coalesced_waiters: 0,
                known_secrets,
            }),
            refresh_done: Condvar::new(),
            refresh_config,
        }
    }

    /// Creates a `TokenManager` holding a static Bearer access token (no refresh config).
    #[must_use]
    pub fn from_static_token(access_token: impl Into<String>) -> Self {
        Self::new(Some(OAuth2Token::new(access_token, None)), None)
    }

    /// Returns `true` if automatic `401` refresh is configured.
    #[must_use]
    pub fn can_refresh(&self) -> bool {
        self.refresh_config.is_some()
    }

    /// Returns the active `(access_token, generation)` snapshot, if a token is set.
    #[must_use]
    pub fn current_access_token(&self) -> Option<(String, u64)> {
        let guard = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard
            .token
            .as_ref()
            .map(|t| (t.access_token.clone(), guard.generation))
    }

    /// Returns non-secret lifecycle statistics.
    #[must_use]
    pub fn stats(&self) -> TokenManagerStats {
        let guard = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        TokenManagerStats {
            generation: guard.generation,
            refresh_count: guard.refresh_count,
            coalesced_waiters: guard.coalesced_waiters,
            has_access_token: guard.token.is_some(),
            has_refresh_token: guard
                .token
                .as_ref()
                .and_then(|t| t.refresh_token.as_ref())
                .is_some(),
        }
    }

    /// Redacts all known tokens/secrets tracked by this manager plus standard OAuth2 patterns.
    #[must_use]
    pub fn redact(&self, input: &str) -> String {
        let secrets = {
            let guard = match self.state.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            guard.known_secrets.clone()
        };
        redact_with_known(input, &secrets)
    }

    /// Performs single-flight OAuth2 token refresh when a request using `failed_generation`
    /// received HTTP `401 Unauthorized`.
    ///
    /// Concurrent callers observing `401` on the same `failed_generation` coalesce behind a single
    /// HTTP `POST` to `token_endpoint`, preventing thundering-herd refresh races and token revocation.
    pub fn refresh_if_stale(
        &self,
        failed_generation: u64,
        agent: &ureq::Agent,
    ) -> Result<String, CoreError> {
        let Some(cfg) = &self.refresh_config else {
            return Err(CoreError::Auth {
                reason: "HTTP 401 Unauthorized and no OAuth2 refresh configuration is available"
                    .into(),
            });
        };

        let refresh_token_to_use: String;
        {
            let mut guard = self.state.lock().map_err(|_| CoreError::Auth {
                reason: "OAuth2 token manager lock poisoned".into(),
            })?;

            // Wait if another thread is currently performing the single-flight refresh.
            while guard.refreshing {
                guard.coalesced_waiters = guard.coalesced_waiters.saturating_add(1);
                guard = self.refresh_done.wait(guard).map_err(|_| CoreError::Auth {
                    reason: "OAuth2 token manager condvar wait poisoned".into(),
                })?;
            }

            // If another thread already advanced the generation, reuse the freshly minted token!
            if guard.generation > failed_generation {
                if let Some(ref tok) = guard.token {
                    return Ok(tok.access_token.clone());
                }
            }

            let Some(rt) = guard
                .token
                .as_ref()
                .and_then(|t| t.refresh_token.as_ref())
                .cloned()
            else {
                return Err(CoreError::Auth {
                    reason: "cannot refresh OAuth2 access token: no refresh_token present".into(),
                });
            };

            guard.refreshing = true;
            refresh_token_to_use = rt;
        }

        // Perform the network refresh outside the mutex so concurrent threads can wait cleanly.
        let exchange_result = execute_refresh_request(agent, cfg, &refresh_token_to_use);

        let mut guard = self.state.lock().map_err(|_| CoreError::Auth {
            reason: "OAuth2 token manager lock poisoned after refresh".into(),
        })?;
        guard.refreshing = false;

        let final_result = match exchange_result {
            Ok(mut new_token) => {
                // Preserve existing refresh_token if the identity provider didn't rotate it.
                if new_token.refresh_token.is_none() {
                    new_token.refresh_token = Some(refresh_token_to_use);
                }
                push_secret(&mut guard.known_secrets, &new_token.access_token);
                if let Some(ref rt) = new_token.refresh_token {
                    push_secret(&mut guard.known_secrets, rt);
                }
                let access = new_token.access_token.clone();
                if let Some(ref cred_path) = cfg.credentials_path {
                    if let Err(err) = CredentialStore::save_token(cred_path, &new_token) {
                        let safe_msg = redact_with_known(&err.to_string(), &guard.known_secrets);
                        self.refresh_done.notify_all();
                        return Err(CoreError::Auth {
                            reason: format!("failed to persist refreshed credentials: {safe_msg}"),
                        });
                    }
                }
                guard.token = Some(new_token);
                guard.generation = guard.generation.saturating_add(1);
                guard.refresh_count = guard.refresh_count.saturating_add(1);
                Ok(access)
            }
            Err(err) => {
                let safe_msg = redact_with_known(&err.to_string(), &guard.known_secrets);
                Err(CoreError::Auth { reason: safe_msg })
            }
        };

        self.refresh_done.notify_all();
        final_result
    }
}

fn execute_refresh_request(
    agent: &ureq::Agent,
    cfg: &OAuth2RefreshConfig,
    refresh_token: &str,
) -> Result<OAuth2Token, CoreError> {
    let mut form_fields: Vec<(&str, &str)> = vec![
        ("grant_type", "refresh_token"),
        ("client_id", cfg.client_id.as_str()),
        ("refresh_token", refresh_token),
    ];
    if let Some(ref secret) = cfg.client_secret {
        form_fields.push(("client_secret", secret.as_str()));
    }
    if let Some(ref scope) = cfg.scope {
        form_fields.push(("scope", scope.as_str()));
    }

    let resp = agent
        .post(&cfg.token_endpoint)
        .send_form(&form_fields)
        .map_err(|err| match err {
            ureq::Error::Status(status, r) => {
                let raw = r.into_string().unwrap_or_default();
                CoreError::Auth {
                    reason: format!(
                        "OAuth2 token refresh failed (HTTP {status}): {}",
                        redact_secrets(&raw)
                    ),
                }
            }
            ureq::Error::Transport(t) => CoreError::Auth {
                reason: format!(
                    "OAuth2 token refresh transport error: {}",
                    redact_secrets(&t.to_string())
                ),
            },
        })?;

    let body = resp.into_string()?;
    let parsed: OAuth2TokenResponse = serde_json::from_str(&body).map_err(|_| CoreError::Auth {
        reason: "OAuth2 token endpoint returned malformed JSON (body redacted)".into(),
    })?;

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs());
    let expires_at_unix_secs = parsed
        .expires_in
        .and_then(|ttl| now_secs.map(|n| n.saturating_add(ttl)));

    Ok(OAuth2Token {
        access_token: parsed.access_token,
        refresh_token: parsed.refresh_token,
        token_type: parsed.token_type,
        expires_at_unix_secs,
        scope: parsed.scope,
    })
}

fn push_secret(secrets: &mut Vec<String>, candidate: &str) {
    if !candidate.is_empty() && !secrets.iter().any(|s| s == candidate) {
        secrets.push(candidate.to_string());
    }
}

/// Redacts standard OAuth2 bearer tokens, JSON secret fields, vault keys, and form-encoded secret values.
#[must_use]
pub fn redact_secrets(input: &str) -> String {
    let mut s = input.to_string();
    s = redact_bearer_tokens(&s);
    s = redact_cli_flag_secret(&s, "--vault-key");
    for key in [
        "access_token",
        "refresh_token",
        "client_secret",
        "id_token",
        "authorization",
        "vault_key",
        "vault-key",
        "passphrase",
    ] {
        s = redact_json_field(&s, key);
        s = redact_kv_field(&s, key);
    }
    s
}

fn redact_cli_flag_secret(input: &str, flag: &str) -> String {
    let needle = format!("{flag} ");
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = find_ascii_case_insensitive(rest, &needle) {
        let end = pos + needle.len();
        if let Some(prefix) = rest.get(..end) {
            out.push_str(prefix);
        }
        let after = rest.get(end..).unwrap_or("");
        let val_len = after
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | ')' | ']' | '}')
            })
            .unwrap_or(after.len());
        if val_len > 0 {
            out.push_str(REDACTED_MARKER);
        }
        rest = after.get(val_len..).unwrap_or("");
    }
    out.push_str(rest);
    out
}

/// Redacts all exact strings in `secrets` as well as standard OAuth2 patterns.
#[must_use]
pub fn redact_with_known(input: &str, secrets: &[String]) -> String {
    let mut s = input.to_string();
    for secret in secrets {
        if !secret.is_empty() {
            s = s.replace(secret.as_str(), REDACTED_MARKER);
        }
    }
    redact_secrets(&s)
}

fn redact_bearer_tokens(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = find_ascii_case_insensitive(rest, "bearer ") {
        if let Some(prefix) = rest.get(..pos + 7) {
            out.push_str(prefix);
        }
        let after = rest.get(pos + 7..).unwrap_or("");
        let token_len = after
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | ')' | ']' | '}')
            })
            .unwrap_or(after.len());
        if token_len > 0 {
            out.push_str(REDACTED_MARKER);
        }
        rest = after.get(token_len..).unwrap_or("");
    }
    out.push_str(rest);
    out
}

fn redact_json_field(input: &str, key: &str) -> String {
    let needle = format!("\"{key}\"");
    let mut out = String::with_capacity(input.len());
    let mut rest = input;

    while let Some(pos) = find_ascii_case_insensitive(rest, &needle) {
        let key_end = pos + needle.len();
        if let Some(prefix) = rest.get(..key_end) {
            out.push_str(prefix);
        }
        let after_key = rest.get(key_end..).unwrap_or("");
        let mut idx = 0usize;
        for ch in after_key.chars() {
            if ch.is_whitespace() || ch == ':' {
                idx += ch.len_utf8();
            } else {
                break;
            }
        }
        let sep = after_key.get(..idx).unwrap_or("");
        let val_part = after_key.get(idx..).unwrap_or("");
        if sep.contains(':') && val_part.starts_with('"') {
            out.push_str(sep);
            out.push('"');
            let inner = val_part.get(1..).unwrap_or("");
            let mut end_quote = inner.len();
            let mut escaped = false;
            for (byte_i, ch) in inner.char_indices() {
                if escaped {
                    escaped = false;
                    continue;
                }
                if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    end_quote = byte_i;
                    break;
                }
            }
            out.push_str(REDACTED_MARKER);
            if end_quote < inner.len() {
                out.push('"');
                rest = inner.get(end_quote + 1..).unwrap_or("");
            } else {
                rest = "";
            }
        } else {
            rest = after_key;
        }
    }
    out.push_str(rest);
    out
}

fn redact_kv_field(input: &str, key: &str) -> String {
    let needle_eq = format!("{key}=");
    let mut out = String::with_capacity(input.len());
    let mut rest = input;

    while let Some(pos) = find_ascii_case_insensitive(rest, &needle_eq) {
        let key_end = pos + needle_eq.len();
        if let Some(prefix) = rest.get(..key_end) {
            out.push_str(prefix);
        }
        let after = rest.get(key_end..).unwrap_or("");
        if let Some(quote) = after.chars().next().filter(|&c| c == '"' || c == '\'') {
            out.push(quote);
            let inner = after.get(quote.len_utf8()..).unwrap_or("");
            let mut end_quote = inner.len();
            let mut escaped = false;
            for (byte_i, ch) in inner.char_indices() {
                if escaped {
                    escaped = false;
                    continue;
                }
                if ch == '\\' {
                    escaped = true;
                } else if ch == quote {
                    end_quote = byte_i;
                    break;
                }
            }
            out.push_str(REDACTED_MARKER);
            if end_quote < inner.len() {
                out.push(quote);
                rest = inner.get(end_quote + quote.len_utf8()..).unwrap_or("");
            } else {
                rest = "";
            }
        } else {
            let val_len = after
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, '&' | ',' | ';' | '"' | '\'' | ')' | ']' | '}')
                })
                .unwrap_or(after.len());
            if val_len > 0 {
                out.push_str(REDACTED_MARKER);
            }
            rest = after.get(val_len..).unwrap_or("");
        }
    }
    out.push_str(rest);
    out
}

fn find_ascii_case_insensitive(haystack: &str, needle: &str) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    let hay_bytes = haystack.as_bytes();
    let needle_bytes = needle.as_bytes();
    let limit = hay_bytes.len().saturating_sub(needle_bytes.len());
    for i in 0..=limit {
        if let Some(window) = hay_bytes.get(i..i + needle_bytes.len()) {
            if window.eq_ignore_ascii_case(needle_bytes) {
                return Some(i);
            }
        }
    }
    None
}
