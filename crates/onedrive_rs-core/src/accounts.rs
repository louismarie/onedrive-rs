//! Multi-Account Concurrent Daemon Orchestrator (`accounts.toml`, `sync-all`, `status --all`).
//!
//! Manages multiple independent OneDrive Personal, OneDrive for Business, and SharePoint
//! accounts from a single declarative TOML configuration with:
//! - Strictly isolated SQLite WAL databases per account
//! - Strictly isolated `0600` OAuth2 credential files per account
//! - Strictly isolated non-overlapping local sync roots
//! - Selective per-account bandwidth limits / quiet-hours schedules & conflict resolution policies
//! - Bounded concurrent execution with per-account fault isolation & deterministic sorted reporting

use crate::auth::{redact_secrets, redact_with_known, CredentialStore, REDACTED_MARKER};
use crate::db::{SyncDb, STATE_DB_FILENAME};
use crate::disk_sync::{
    ConflictResolutionStrategy, DiskSyncClient, DiskSyncConfig, DiskSyncReport, SyncRunOptions,
};
use crate::http_graph::{DriveTarget, DEFAULT_GRAPH_BASE_URL};
use crate::local_sync::load_sync_list;
use crate::observability::{collect_status_report, SyncStatusReport};
use crate::policy::SyncList;
use crate::safety::{MassDeletePolicy, DEFAULT_MASS_DELETE_MIN_FILES};
use crate::transfer::{
    BandwidthSchedule, DEFAULT_MAX_CONCURRENT_TRANSFERS, MAX_CONCURRENT_TRANSFERS_LIMIT,
};
use crate::CoreError;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::thread;
use std::time::Instant;

/// Default maximum number of accounts synced concurrently by `MultiAccountOrchestrator`.
pub const DEFAULT_MAX_CONCURRENT_ACCOUNTS: usize = 4;

/// Hard upper bound on concurrent account workers to prevent resource exhaustion.
pub const MAX_CONCURRENT_ACCOUNTS_LIMIT: usize = 16;

/// Account classification inside `accounts.toml`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Default)]
#[serde(rename_all = "snake_case")]
pub enum AccountType {
    #[default]
    Personal,
    Business,
    #[serde(alias = "share_point")]
    SharePoint,
}

impl AccountType {
    /// Canonical TOML/JSON string identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Personal => "personal",
            Self::Business => "business",
            Self::SharePoint => "sharepoint",
        }
    }

    /// Parses an account type from TOML/CLI text.
    pub fn parse(raw: &str) -> Result<Self, CoreError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "personal" => Ok(Self::Personal),
            "business" | "onedrive_business" | "onedrive-business" => Ok(Self::Business),
            "sharepoint" | "share_point" | "share-point" => Ok(Self::SharePoint),
            other => Err(CoreError::AccountConfig(format!(
                "invalid account_type '{other}' (expected personal, business, or sharepoint)"
            ))),
        }
    }
}

/// Selective per-account conflict resolution policy.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Default)]
#[serde(rename_all = "kebab-case")]
pub enum AccountConflictPolicy {
    /// Preserve both versions and leave active conflicts queued for explicit `onedrive-rs resolve`.
    #[default]
    Manual,
    /// Preserve both versions and automatically clear the conflict record keeping both files.
    KeepBoth,
    /// Automatically promote the local version as winner when a conflict occurs.
    KeepLocal,
    /// Automatically keep the remote version and discard the local conflict copy.
    KeepRemote,
}

impl AccountConflictPolicy {
    /// Canonical TOML/CLI label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::KeepBoth => "keep-both",
            Self::KeepLocal => "keep-local",
            Self::KeepRemote => "keep-remote",
        }
    }

    /// Parses a conflict policy string from `accounts.toml`.
    pub fn parse(raw: &str) -> Result<Self, CoreError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "manual" => Ok(Self::Manual),
            "keep-both" | "keep_both" => Ok(Self::KeepBoth),
            "keep-local" | "keep_local" => Ok(Self::KeepLocal),
            "keep-remote" | "keep_remote" => Ok(Self::KeepRemote),
            other => Err(CoreError::AccountConfig(format!(
                "invalid conflict_policy '{other}' (expected manual, keep-both, keep-local, or keep-remote)"
            ))),
        }
    }

    /// Returns the `ConflictResolutionStrategy` to auto-apply after sync, or `None` for `Manual`.
    #[must_use]
    pub const fn auto_strategy(self) -> Option<ConflictResolutionStrategy> {
        match self {
            Self::Manual => None,
            Self::KeepBoth => Some(ConflictResolutionStrategy::KeepBoth),
            Self::KeepLocal => Some(ConflictResolutionStrategy::KeepLocal),
            Self::KeepRemote => Some(ConflictResolutionStrategy::KeepRemote),
        }
    }
}

/// Configuration for a single isolated account inside `accounts.toml`.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountConfig {
    pub name: String,
    #[serde(default)]
    pub account_type: AccountType,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub local_root: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub db_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credentials_path: Option<PathBuf>,
    /// Optional inline access token (never serialized to JSON/TOML or printed in Debug).
    #[serde(default, skip_serializing)]
    pub token: Option<String>,
    #[serde(default = "default_graph_url")]
    pub graph_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drive_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_name: Option<String>,
    #[serde(default)]
    pub files_on_demand: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_upload_bps: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_download_bps: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bandwidth_schedule: Option<String>,
    #[serde(default)]
    pub conflict_policy: AccountConflictPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_delete_percent: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mass_delete_min_files: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrent_transfers: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_list_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cas_dir: Option<PathBuf>,
}

fn default_true() -> bool {
    true
}

fn default_graph_url() -> String {
    DEFAULT_GRAPH_BASE_URL.to_string()
}

impl fmt::Debug for AccountConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountConfig")
            .field("name", &self.name)
            .field("account_type", &self.account_type)
            .field("enabled", &self.enabled)
            .field("local_root", &self.local_root)
            .field("db_path", &self.db_path)
            .field("credentials_path", &self.credentials_path)
            .field("token", &self.token.as_ref().map(|_| REDACTED_MARKER))
            .field("graph_url", &self.graph_url)
            .field("drive_id", &self.drive_id)
            .field("site_id", &self.site_id)
            .field("host_name", &self.host_name)
            .field("files_on_demand", &self.files_on_demand)
            .field("max_upload_bps", &self.max_upload_bps)
            .field("max_download_bps", &self.max_download_bps)
            .field("bandwidth_schedule", &self.bandwidth_schedule)
            .field("conflict_policy", &self.conflict_policy)
            .field("max_delete_percent", &self.max_delete_percent)
            .field("mass_delete_min_files", &self.mass_delete_min_files)
            .field("max_concurrent_transfers", &self.max_concurrent_transfers)
            .field("sync_list_path", &self.sync_list_path)
            .field("cas_dir", &self.cas_dir)
            .finish()
    }
}

impl AccountConfig {
    /// Creates a minimal `AccountConfig` with sensible defaults.
    #[must_use]
    pub fn new(
        name: impl Into<String>,
        account_type: AccountType,
        local_root: impl Into<PathBuf>,
        graph_url: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            account_type,
            enabled: true,
            local_root: local_root.into(),
            db_path: None,
            credentials_path: None,
            token: None,
            graph_url: graph_url.into(),
            drive_id: None,
            site_id: None,
            host_name: None,
            files_on_demand: false,
            max_upload_bps: None,
            max_download_bps: None,
            bandwidth_schedule: None,
            conflict_policy: AccountConflictPolicy::Manual,
            max_delete_percent: None,
            mass_delete_min_files: None,
            max_concurrent_transfers: None,
            sync_list_path: None,
            cas_dir: None,
        }
    }

    /// Returns the effective isolated SQLite WAL database path for this account.
    #[must_use]
    pub fn effective_db_path(&self) -> PathBuf {
        self.db_path
            .clone()
            .unwrap_or_else(|| self.local_root.join(STATE_DB_FILENAME))
    }

    /// Resolves the `DriveTarget` for this account.
    pub fn drive_target(&self) -> Result<DriveTarget, CoreError> {
        let drive = self
            .drive_id
            .as_deref()
            .filter(|s| !s.trim().is_empty() && !s.eq_ignore_ascii_case("me"));
        let site = self.site_id.as_deref().filter(|s| !s.trim().is_empty());
        match (site, drive) {
            (Some(site_id), Some(drive_id)) => Ok(DriveTarget::SharePointDrive {
                site_id: site_id.to_string(),
                drive_id: drive_id.to_string(),
            }),
            (Some(_), None) => Err(CoreError::AccountConfig(format!(
                "account '{}' specifies site_id without drive_id",
                self.name
            ))),
            (None, Some(drive_id)) => Ok(DriveTarget::Drive {
                drive_id: drive_id.to_string(),
            }),
            (None, None) => Ok(DriveTarget::Me),
        }
    }
}

/// Top-level multi-account configuration loaded from `accounts.toml`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountsConfig {
    #[serde(default = "default_max_concurrent_accounts")]
    pub max_concurrent_accounts: usize,
    #[serde(default = "default_host_name")]
    pub default_host: String,
    #[serde(default)]
    pub accounts: Vec<AccountConfig>,
}

const fn default_max_concurrent_accounts() -> usize {
    DEFAULT_MAX_CONCURRENT_ACCOUNTS
}

fn default_host_name() -> String {
    "local".to_string()
}

impl Default for AccountsConfig {
    fn default() -> Self {
        Self {
            max_concurrent_accounts: DEFAULT_MAX_CONCURRENT_ACCOUNTS,
            default_host: default_host_name(),
            accounts: Vec::new(),
        }
    }
}

impl AccountsConfig {
    /// Loads and validates an `accounts.toml` configuration file from disk.
    pub fn from_file(path: &Path) -> Result<Self, CoreError> {
        let raw = fs::read_to_string(path)?;
        let cfg = Self::parse_toml(&raw)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Parses a pure-Rust TOML multi-account configuration (`accounts.toml`).
    ///
    /// Supports `#` comments, global top-level keys (`max_concurrent_accounts`, `default_host`),
    /// and `[[accounts]]` array-of-tables blocks with quoted strings (double-quoted with standard
    /// escapes or single-quoted literals), integers (with optional `_`), and booleans.
    pub fn parse_toml(content: &str) -> Result<Self, CoreError> {
        let mut cfg = Self::default();
        let mut in_account = false;
        let mut current: Option<BTreeMap<String, TomlScalar>> = None;

        for (line_idx, raw_line) in content.lines().enumerate() {
            let line_no = line_idx + 1;
            let trimmed = strip_toml_comment(raw_line).trim();
            if trimmed.is_empty() {
                continue;
            }

            if trimmed.starts_with("[[") && trimmed.ends_with("]]") {
                let header = trimmed
                    .strip_prefix("[[")
                    .and_then(|s| s.strip_suffix("]]"))
                    .map(str::trim)
                    .unwrap_or("");
                if header != "accounts" {
                    return Err(CoreError::AccountConfig(format!(
                        "line {line_no}: unsupported array-of-tables header '[[{header}]]' (expected '[[accounts]]')"
                    )));
                }
                if let Some(fields) = current.take() {
                    cfg.accounts
                        .push(build_account_from_fields(fields, line_no)?);
                }
                in_account = true;
                current = Some(BTreeMap::new());
                continue;
            }

            if trimmed.starts_with('[') && trimmed.ends_with(']') {
                let header = trimmed
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .map(str::trim)
                    .unwrap_or("");
                if header == "global" || header == "orchestrator" {
                    if let Some(fields) = current.take() {
                        cfg.accounts
                            .push(build_account_from_fields(fields, line_no)?);
                    }
                    in_account = false;
                    continue;
                }
                return Err(CoreError::AccountConfig(format!(
                    "line {line_no}: unsupported table header '[{header}]' (use '[[accounts]]' or top-level keys)"
                )));
            }

            let Some((raw_key, raw_val)) = trimmed.split_once('=') else {
                return Err(CoreError::AccountConfig(format!(
                    "line {line_no}: expected 'key = value', got '{trimmed}'"
                )));
            };
            let key = raw_key.trim();
            if key.is_empty()
                || !key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            {
                return Err(CoreError::AccountConfig(format!(
                    "line {line_no}: invalid TOML key '{key}'"
                )));
            }
            let val = parse_toml_scalar(raw_val.trim(), line_no)?;

            if in_account {
                if let Some(ref mut map) = current {
                    if map.contains_key(key) {
                        return Err(CoreError::AccountConfig(format!(
                            "line {line_no}: duplicate key '{key}' in [[accounts]] block"
                        )));
                    }
                    map.insert(key.to_string(), val);
                }
            } else {
                match key {
                    "max_concurrent_accounts" => {
                        let n = val.as_usize(key, line_no)?;
                        cfg.max_concurrent_accounts = n;
                    }
                    "default_host" => {
                        cfg.default_host = val.as_string(key, line_no)?;
                    }
                    other => {
                        return Err(CoreError::AccountConfig(format!(
                            "line {line_no}: unknown top-level key '{other}'"
                        )));
                    }
                }
            }
        }

        if let Some(fields) = current.take() {
            cfg.accounts
                .push(build_account_from_fields(fields, content.lines().count())?);
        }

        Ok(cfg)
    }

    /// Serializes this configuration deterministically to valid `accounts.toml` text (redacting
    /// inline tokens, never writing raw secrets into TOML output).
    #[must_use]
    pub fn to_toml(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "max_concurrent_accounts = {}\n",
            self.max_concurrent_accounts
        ));
        out.push_str(&format!(
            "default_host = {}\n",
            quote_toml_string(&self.default_host)
        ));

        for acc in &self.accounts {
            out.push_str("\n[[accounts]]\n");
            out.push_str(&format!("name = {}\n", quote_toml_string(&acc.name)));
            out.push_str(&format!(
                "account_type = {}\n",
                quote_toml_string(acc.account_type.as_str())
            ));
            out.push_str(&format!("enabled = {}\n", acc.enabled));
            out.push_str(&format!(
                "local_root = {}\n",
                quote_toml_string(&acc.local_root.display().to_string())
            ));
            if let Some(ref db) = acc.db_path {
                out.push_str(&format!(
                    "db_path = {}\n",
                    quote_toml_string(&db.display().to_string())
                ));
            }
            if let Some(ref creds) = acc.credentials_path {
                out.push_str(&format!(
                    "credentials_path = {}\n",
                    quote_toml_string(&creds.display().to_string())
                ));
            }
            out.push_str(&format!(
                "graph_url = {}\n",
                quote_toml_string(&acc.graph_url)
            ));
            if let Some(ref did) = acc.drive_id {
                out.push_str(&format!("drive_id = {}\n", quote_toml_string(did)));
            }
            if let Some(ref sid) = acc.site_id {
                out.push_str(&format!("site_id = {}\n", quote_toml_string(sid)));
            }
            if let Some(ref host) = acc.host_name {
                out.push_str(&format!("host_name = {}\n", quote_toml_string(host)));
            }
            out.push_str(&format!("files_on_demand = {}\n", acc.files_on_demand));
            if let Some(bps) = acc.max_upload_bps {
                out.push_str(&format!("max_upload_bps = {bps}\n"));
            }
            if let Some(bps) = acc.max_download_bps {
                out.push_str(&format!("max_download_bps = {bps}\n"));
            }
            if let Some(ref sched) = acc.bandwidth_schedule {
                out.push_str(&format!(
                    "bandwidth_schedule = {}\n",
                    quote_toml_string(sched)
                ));
            }
            out.push_str(&format!(
                "conflict_policy = {}\n",
                quote_toml_string(acc.conflict_policy.as_str())
            ));
            if let Some(pct) = acc.max_delete_percent {
                out.push_str(&format!("max_delete_percent = {pct}\n"));
            }
            if let Some(min_f) = acc.mass_delete_min_files {
                out.push_str(&format!("mass_delete_min_files = {min_f}\n"));
            }
            if let Some(mc) = acc.max_concurrent_transfers {
                out.push_str(&format!("max_concurrent_transfers = {mc}\n"));
            }
            if let Some(ref sl) = acc.sync_list_path {
                out.push_str(&format!(
                    "sync_list_path = {}\n",
                    quote_toml_string(&sl.display().to_string())
                ));
            }
            if let Some(ref cas) = acc.cas_dir {
                out.push_str(&format!(
                    "cas_dir = {}\n",
                    quote_toml_string(&cas.display().to_string())
                ));
            }
        }
        out
    }

    /// Validates strict isolation and policy invariants across all configured accounts:
    /// - Unique non-empty account names
    /// - Non-overlapping local sync roots (neither equal nor nested)
    /// - Strictly isolated SQLite WAL database paths (zero DB sharing across accounts)
    /// - Strictly isolated OAuth2 credential store paths (zero token-file sharing across accounts)
    /// - Valid per-account drive target, bandwidth schedules, and mass-delete thresholds
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.max_concurrent_accounts == 0
            || self.max_concurrent_accounts > MAX_CONCURRENT_ACCOUNTS_LIMIT
        {
            return Err(CoreError::AccountConfig(format!(
                "max_concurrent_accounts ({}) must be between 1 and {}",
                self.max_concurrent_accounts, MAX_CONCURRENT_ACCOUNTS_LIMIT
            )));
        }
        if self.accounts.is_empty() {
            return Err(CoreError::AccountConfig(
                "accounts.toml must define at least one [[accounts]] entry".into(),
            ));
        }

        let mut names: BTreeSet<String> = BTreeSet::new();
        let mut norm_roots: Vec<(String, PathBuf)> = Vec::new();
        let mut db_paths: BTreeMap<PathBuf, String> = BTreeMap::new();
        let mut cred_paths: BTreeMap<PathBuf, String> = BTreeMap::new();

        for acc in &self.accounts {
            let trimmed_name = acc.name.trim();
            if trimmed_name.is_empty() || trimmed_name.chars().any(|c| c.is_control()) {
                return Err(CoreError::AccountConfig(format!(
                    "invalid account name '{}'",
                    acc.name
                )));
            }
            let name_key = trimmed_name.to_ascii_lowercase();
            if !names.insert(name_key) {
                return Err(CoreError::AccountConfig(format!(
                    "duplicate account name '{}'",
                    acc.name
                )));
            }
            if acc.local_root.as_os_str().is_empty() {
                return Err(CoreError::AccountConfig(format!(
                    "account '{}' must specify a non-empty local_root",
                    acc.name
                )));
            }
            if acc.graph_url.trim().is_empty() {
                return Err(CoreError::AccountConfig(format!(
                    "account '{}' must specify a non-empty graph_url",
                    acc.name
                )));
            }

            // Validate drive target (e.g., site_id requires drive_id).
            let _ = acc.drive_target()?;

            // Validate optional bandwidth schedule syntax.
            if let Some(ref sched) = acc.bandwidth_schedule {
                let _ = BandwidthSchedule::parse(sched)?;
            }

            // Validate optional mass-delete percent.
            if let Some(pct) = acc.max_delete_percent {
                if pct > 100 {
                    return Err(CoreError::AccountConfig(format!(
                        "account '{}' has max_delete_percent={pct} (> 100)",
                        acc.name
                    )));
                }
            }

            if let Some(mc) = acc.max_concurrent_transfers {
                if mc == 0 || mc > MAX_CONCURRENT_TRANSFERS_LIMIT {
                    return Err(CoreError::AccountConfig(format!(
                        "account '{}' max_concurrent_transfers ({mc}) must be between 1 and {}",
                        acc.name, MAX_CONCURRENT_TRANSFERS_LIMIT
                    )));
                }
            }

            // Check strict local root isolation (no identical or nested roots).
            let norm_root = lexical_normalize_path(&acc.local_root);
            for (other_name, other_root) in &norm_roots {
                if norm_root == *other_root
                    || norm_root.starts_with(other_root)
                    || other_root.starts_with(&norm_root)
                {
                    return Err(CoreError::AccountConfig(format!(
                        "accounts '{}' and '{}' have overlapping local_root paths ('{}' vs '{}')",
                        other_name,
                        acc.name,
                        other_root.display(),
                        norm_root.display()
                    )));
                }
            }
            norm_roots.push((acc.name.clone(), norm_root));

            // Check strict SQLite WAL DB isolation.
            let norm_db = lexical_normalize_path(&acc.effective_db_path());
            if let Some(prev_name) = db_paths.insert(norm_db.clone(), acc.name.clone()) {
                return Err(CoreError::AccountConfig(format!(
                    "accounts '{prev_name}' and '{}' share the same SQLite db_path '{}'; each account must use an isolated DB",
                    acc.name,
                    norm_db.display()
                )));
            }

            // Check strict OAuth2 credential store isolation.
            if let Some(ref creds) = acc.credentials_path {
                let norm_cred = lexical_normalize_path(creds);
                if let Some(prev_name) = cred_paths.insert(norm_cred.clone(), acc.name.clone()) {
                    return Err(CoreError::AccountConfig(format!(
                        "accounts '{prev_name}' and '{}' share the same credentials_path '{}'; each account must use an isolated 0600 OAuth2 token store",
                        acc.name,
                        norm_cred.display()
                    )));
                }
            }
        }

        Ok(())
    }
}

/// Execution options for `MultiAccountOrchestrator::sync_all`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncAllOptions {
    pub dry_run: bool,
    pub allow_mass_delete: bool,
    pub account_filter: Option<BTreeSet<String>>,
    pub max_concurrent_override: Option<usize>,
    pub strict_credential_permissions: bool,
}

impl Default for SyncAllOptions {
    fn default() -> Self {
        Self {
            dry_run: false,
            allow_mass_delete: false,
            account_filter: None,
            max_concurrent_override: None,
            strict_credential_permissions: true,
        }
    }
}

/// Deterministic per-account outcome recorded by `MultiAccountOrchestrator::sync_all`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountSyncOutcome {
    pub name: String,
    pub account_type: AccountType,
    pub local_root: String,
    pub db_path: String,
    pub conflict_policy: AccountConflictPolicy,
    pub ok: bool,
    pub skipped_disabled: bool,
    pub elapsed_ms: u64,
    pub auto_resolved_conflicts: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<DiskSyncReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Top-level JSON report returned by `onedrive-rs sync-all --json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncAllReport {
    pub total_accounts: usize,
    pub attempted_accounts: usize,
    pub succeeded_accounts: usize,
    pub failed_accounts: usize,
    pub skipped_accounts: usize,
    pub max_concurrent_accounts: usize,
    pub all_succeeded: bool,
    pub total_elapsed_ms: u64,
    pub outcomes: Vec<AccountSyncOutcome>,
}

/// Concurrent bounded orchestrator running isolated OneDrive Personal + Business + SharePoint
/// accounts from a single validated `AccountsConfig`.
#[derive(Debug, Clone)]
pub struct MultiAccountOrchestrator {
    config: AccountsConfig,
}

impl MultiAccountOrchestrator {
    /// Constructs a validated `MultiAccountOrchestrator`.
    pub fn new(config: AccountsConfig) -> Result<Self, CoreError> {
        config.validate()?;
        Ok(Self { config })
    }

    /// Loads and validates `accounts.toml` from `path`.
    pub fn from_file(path: &Path) -> Result<Self, CoreError> {
        let cfg = AccountsConfig::from_file(path)?;
        Ok(Self { config: cfg })
    }

    /// Returns the validated `AccountsConfig`.
    #[must_use]
    pub fn config(&self) -> &AccountsConfig {
        &self.config
    }

    /// Runs a bounded-concurrency sync cycle across all enabled (and filter-matching) accounts.
    ///
    /// Guarantees:
    /// - Concurrency never exceeds `max_concurrent_accounts`
    /// - Faults in one account (bad `0644` credentials, `401`, mass-delete trip, network error)
    ///   NEVER abort sibling accounts
    /// - Output `outcomes` are deterministically sorted by account `name`
    /// - Secrets are strictly redacted from every error string
    pub fn sync_all(&self, options: SyncAllOptions) -> Result<SyncAllReport, CoreError> {
        let t_start = Instant::now();
        let mut selected: Vec<AccountConfig> = Vec::new();
        let mut skipped_outcomes: Vec<AccountSyncOutcome> = Vec::new();

        for acc in &self.config.accounts {
            if let Some(ref filter) = options.account_filter {
                if !filter.contains(&acc.name) {
                    continue;
                }
            }
            if !acc.enabled {
                skipped_outcomes.push(AccountSyncOutcome {
                    name: acc.name.clone(),
                    account_type: acc.account_type,
                    local_root: acc.local_root.display().to_string(),
                    db_path: acc.effective_db_path().display().to_string(),
                    conflict_policy: acc.conflict_policy,
                    ok: true,
                    skipped_disabled: true,
                    elapsed_ms: 0,
                    auto_resolved_conflicts: 0,
                    report: None,
                    error: None,
                });
                continue;
            }
            selected.push(acc.clone());
        }

        // Validate that any explicitly requested account filter actually matched something.
        if let Some(ref filter) = options.account_filter {
            let known: BTreeSet<&str> = self
                .config
                .accounts
                .iter()
                .map(|a| a.name.as_str())
                .collect();
            for req in filter {
                if !known.contains(req.as_str()) {
                    return Err(CoreError::AccountConfig(format!(
                        "unknown account '{req}' requested via --account filter"
                    )));
                }
            }
        }

        let max_conc = options
            .max_concurrent_override
            .unwrap_or(self.config.max_concurrent_accounts)
            .clamp(1, MAX_CONCURRENT_ACCOUNTS_LIMIT);
        let worker_count = max_conc.min(selected.len().max(1));

        let queue = Mutex::new(VecDeque::from(selected));
        let results: Mutex<Vec<AccountSyncOutcome>> = Mutex::new(skipped_outcomes);
        let default_host = self.config.default_host.as_str();

        thread::scope(|scope| {
            for _ in 0..worker_count {
                scope.spawn(|| loop {
                    let next_acc = {
                        let Ok(mut q) = queue.lock() else {
                            break;
                        };
                        q.pop_front()
                    };
                    let Some(acc) = next_acc else {
                        break;
                    };
                    let outcome = run_single_account_sync(&acc, default_host, &options);
                    if let Ok(mut res) = results.lock() {
                        res.push(outcome);
                    }
                });
            }
        });

        let mut outcomes = results
            .into_inner()
            .map_err(|_| CoreError::AccountConfig("orchestrator result mutex poisoned".into()))?;
        outcomes.sort_by(|a, b| a.name.cmp(&b.name));

        let skipped_accounts = outcomes.iter().filter(|o| o.skipped_disabled).count();
        let attempted_accounts = outcomes.len().saturating_sub(skipped_accounts);
        let succeeded_accounts = outcomes
            .iter()
            .filter(|o| !o.skipped_disabled && o.ok)
            .count();
        let failed_accounts = outcomes
            .iter()
            .filter(|o| !o.skipped_disabled && !o.ok)
            .count();

        Ok(SyncAllReport {
            total_accounts: outcomes.len(),
            attempted_accounts,
            succeeded_accounts,
            failed_accounts,
            skipped_accounts,
            max_concurrent_accounts: max_conc,
            all_succeeded: failed_accounts == 0,
            total_elapsed_ms: u64::try_from(t_start.elapsed().as_millis()).unwrap_or(u64::MAX),
            outcomes,
        })
    }
}

fn run_single_account_sync(
    acc: &AccountConfig,
    default_host: &str,
    options: &SyncAllOptions,
) -> AccountSyncOutcome {
    let t0 = Instant::now();
    let db_path = acc.effective_db_path();
    let mut known_secrets: Vec<String> = Vec::new();
    if let Some(ref t) = acc.token {
        known_secrets.push(t.clone());
    }

    let exec_res: Result<(DiskSyncReport, usize), CoreError> = (|| {
        fs::create_dir_all(&acc.local_root)?;
        if let Some(parent) = db_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let drive_target = acc.drive_target()?;
        let host = acc
            .host_name
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(default_host);

        let mut cfg = DiskSyncConfig::for_drive(
            acc.local_root.clone(),
            db_path.clone(),
            host,
            acc.graph_url.clone(),
            drive_target,
        );
        cfg.files_on_demand = acc.files_on_demand;
        cfg.graph_config.max_upload_bps = acc.max_upload_bps;
        cfg.graph_config.max_download_bps = acc.max_download_bps;
        cfg.graph_config.max_concurrent_transfers = acc
            .max_concurrent_transfers
            .unwrap_or(DEFAULT_MAX_CONCURRENT_TRANSFERS);

        if let Some(ref sched_str) = acc.bandwidth_schedule {
            let sched = BandwidthSchedule::parse(sched_str)?;
            cfg.graph_config.bandwidth_schedule = Some(sched);
        }

        if let Some(pct) = acc.max_delete_percent {
            let min_files = acc
                .mass_delete_min_files
                .unwrap_or(DEFAULT_MASS_DELETE_MIN_FILES);
            cfg.mass_delete_policy = MassDeletePolicy::enabled(pct, min_files);
        }

        if let Some(ref cas) = acc.cas_dir {
            cfg.cas_dir = Some(cas.clone());
        }

        if let Some(ref sl_path) = acc.sync_list_path {
            let content = fs::read_to_string(sl_path)?;
            cfg.sync_config.sync_list = SyncList::parse(&content);
        } else {
            cfg.sync_config.sync_list = load_sync_list(&acc.local_root, &SyncList::default())?;
        }

        // Load isolated OAuth2 credential store with strict 0600 enforcement.
        if let Some(ref cred_path) = acc.credentials_path {
            let tok =
                CredentialStore::load_token(cred_path, options.strict_credential_permissions)?;
            known_secrets.push(tok.access_token.clone());
            if let Some(ref rt) = tok.refresh_token {
                known_secrets.push(rt.clone());
            }
            cfg.graph_config.access_token = Some(tok.access_token);
            cfg.graph_config.refresh_token = tok.refresh_token;
        } else if let Some(ref inline_tok) = acc.token {
            cfg.graph_config.access_token = Some(inline_tok.clone());
        }

        let mut client = DiskSyncClient::open(cfg)?;
        let report = client.sync_once_with_options(SyncRunOptions {
            dry_run: options.dry_run,
            allow_mass_delete: options.allow_mass_delete,
            ..SyncRunOptions::default()
        })?;

        let mut auto_resolved = 0usize;
        if !options.dry_run {
            if let Some(strategy) = acc.conflict_policy.auto_strategy() {
                let active_conflicts = client.list_conflicts()?;
                for conflict in active_conflicts {
                    let _ = client.resolve_conflict(&conflict.original_path, strategy)?;
                    auto_resolved += 1;
                }
            }
        }

        Ok((report, auto_resolved))
    })();

    let elapsed_ms = u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX);
    match exec_res {
        Ok((report, auto_resolved_conflicts)) => AccountSyncOutcome {
            name: acc.name.clone(),
            account_type: acc.account_type,
            local_root: acc.local_root.display().to_string(),
            db_path: db_path.display().to_string(),
            conflict_policy: acc.conflict_policy,
            ok: true,
            skipped_disabled: false,
            elapsed_ms,
            auto_resolved_conflicts,
            report: Some(report),
            error: None,
        },
        Err(err) => {
            let raw_msg = err.to_string();
            let redacted = redact_secrets(&redact_with_known(&raw_msg, &known_secrets));
            AccountSyncOutcome {
                name: acc.name.clone(),
                account_type: acc.account_type,
                local_root: acc.local_root.display().to_string(),
                db_path: db_path.display().to_string(),
                conflict_policy: acc.conflict_policy,
                ok: false,
                skipped_disabled: false,
                elapsed_ms,
                auto_resolved_conflicts: 0,
                report: None,
                error: Some(redacted),
            }
        }
    }
}

/// Per-account entry inside `MultiAccountStatusReport` (`onedrive-rs status --all --json`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountStatusEntry {
    pub name: String,
    pub account_type: AccountType,
    pub enabled: bool,
    pub local_root: String,
    pub db_path: String,
    pub db_exists: bool,
    pub conflict_policy: AccountConflictPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bandwidth_schedule: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credentials_0600_ok: Option<bool>,
    pub healthy: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<SyncStatusReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Unified multi-account status report returned by `onedrive-rs status --all --json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MultiAccountStatusReport {
    pub version: String,
    pub total_accounts: usize,
    pub enabled_accounts: usize,
    pub healthy_accounts: usize,
    pub unhealthy_accounts: usize,
    pub total_tracked_files: usize,
    pub total_hydrated_bytes: u64,
    pub total_pinned_bytes: u64,
    pub total_cloud_only_bytes: u64,
    pub total_active_conflicts: usize,
    pub all_healthy: bool,
    pub accounts: Vec<AccountStatusEntry>,
}

/// Collects a unified, deterministic read-only status report across every account in `config`.
pub fn collect_all_accounts_status(
    config: &AccountsConfig,
) -> Result<MultiAccountStatusReport, CoreError> {
    config.validate()?;

    let mut sorted_accounts = config.accounts.clone();
    sorted_accounts.sort_by(|a, b| a.name.cmp(&b.name));

    let mut entries = Vec::with_capacity(sorted_accounts.len());
    let mut enabled_accounts = 0usize;
    let mut healthy_accounts = 0usize;
    let mut unhealthy_accounts = 0usize;
    let mut total_tracked_files = 0usize;
    let mut total_hydrated_bytes = 0u64;
    let mut total_pinned_bytes = 0u64;
    let mut total_cloud_only_bytes = 0u64;
    let mut total_active_conflicts = 0usize;

    for acc in sorted_accounts {
        if acc.enabled {
            enabled_accounts += 1;
        }
        let db_path = acc.effective_db_path();
        let db_exists = db_path.is_file();

        let (credentials_0600_ok, cred_err) = match acc.credentials_path {
            Some(ref cp) => match CredentialStore::verify_permissions_0600(cp) {
                Ok(()) => (Some(true), None),
                Err(e) => (Some(false), Some(redact_secrets(&e.to_string()))),
            },
            None => (None, None),
        };

        let (status, db_err) = if db_exists {
            match SyncDb::open(&db_path).and_then(|db| collect_status_report(&db)) {
                Ok(rep) => {
                    for drv in &rep.drives {
                        total_tracked_files = total_tracked_files.saturating_add(drv.tracked_files);
                        total_hydrated_bytes =
                            total_hydrated_bytes.saturating_add(drv.hydrated_bytes);
                        total_pinned_bytes = total_pinned_bytes.saturating_add(drv.pinned_bytes);
                        total_cloud_only_bytes =
                            total_cloud_only_bytes.saturating_add(drv.cloud_only_bytes);
                    }
                    total_active_conflicts =
                        total_active_conflicts.saturating_add(rep.total_active_conflicts);
                    (Some(rep), None)
                }
                Err(e) => (None, Some(redact_secrets(&e.to_string()))),
            }
        } else {
            (None, None)
        };

        let combined_error = match (cred_err, db_err) {
            (Some(c), Some(d)) => Some(format!("{c}; {d}")),
            (Some(c), None) => Some(c),
            (None, Some(d)) => Some(d),
            (None, None) => None,
        };

        let healthy = combined_error.is_none()
            && credentials_0600_ok != Some(false)
            && status.as_ref().is_none_or(|s| s.healthy);

        if healthy {
            healthy_accounts += 1;
        } else {
            unhealthy_accounts += 1;
        }

        entries.push(AccountStatusEntry {
            name: acc.name,
            account_type: acc.account_type,
            enabled: acc.enabled,
            local_root: acc.local_root.display().to_string(),
            db_path: db_path.display().to_string(),
            db_exists,
            conflict_policy: acc.conflict_policy,
            bandwidth_schedule: acc.bandwidth_schedule,
            credentials_0600_ok,
            healthy,
            status,
            error: combined_error,
        });
    }

    Ok(MultiAccountStatusReport {
        version: env!("CARGO_PKG_VERSION").to_string(),
        total_accounts: entries.len(),
        enabled_accounts,
        healthy_accounts,
        unhealthy_accounts,
        total_tracked_files,
        total_hydrated_bytes,
        total_pinned_bytes,
        total_cloud_only_bytes,
        total_active_conflicts,
        all_healthy: unhealthy_accounts == 0,
        accounts: entries,
    })
}

// ---------------------------------------------------------------------------
// Pure-Rust TOML scalar parser & path normalizer
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum TomlScalar {
    Str(String),
    Int(u64),
    Bool(bool),
}

impl TomlScalar {
    fn as_string(&self, key: &str, line_no: usize) -> Result<String, CoreError> {
        match self {
            Self::Str(s) => Ok(s.clone()),
            _ => Err(CoreError::AccountConfig(format!(
                "line {line_no}: expected string value for '{key}'"
            ))),
        }
    }

    fn as_bool(&self, key: &str, line_no: usize) -> Result<bool, CoreError> {
        match self {
            Self::Bool(b) => Ok(*b),
            _ => Err(CoreError::AccountConfig(format!(
                "line {line_no}: expected boolean value for '{key}'"
            ))),
        }
    }

    fn as_u64(&self, key: &str, line_no: usize) -> Result<u64, CoreError> {
        match self {
            Self::Int(v) => Ok(*v),
            _ => Err(CoreError::AccountConfig(format!(
                "line {line_no}: expected non-negative integer value for '{key}'"
            ))),
        }
    }

    fn as_usize(&self, key: &str, line_no: usize) -> Result<usize, CoreError> {
        let v = self.as_u64(key, line_no)?;
        usize::try_from(v).map_err(|_| {
            CoreError::AccountConfig(format!("line {line_no}: integer overflow for '{key}'"))
        })
    }

    fn as_u8(&self, key: &str, line_no: usize) -> Result<u8, CoreError> {
        let v = self.as_u64(key, line_no)?;
        u8::try_from(v).map_err(|_| {
            CoreError::AccountConfig(format!(
                "line {line_no}: value {v} out of range (0..=255) for '{key}'"
            ))
        })
    }
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;

    for (idx, ch) in line.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '#' => return line.get(..idx).unwrap_or(line),
                _ => {}
            }
        }
    }
    line
}

fn parse_toml_scalar(raw: &str, line_no: usize) -> Result<TomlScalar, CoreError> {
    if raw.starts_with('"') {
        if !raw.ends_with('"') || raw.len() < 2 {
            return Err(CoreError::AccountConfig(format!(
                "line {line_no}: unterminated double-quoted string"
            )));
        }
        let inner = raw
            .get(1..raw.len().saturating_sub(1))
            .ok_or_else(|| CoreError::AccountConfig(format!("line {line_no}: invalid string")))?;
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                let esc = chars.next().ok_or_else(|| {
                    CoreError::AccountConfig(format!("line {line_no}: trailing backslash escape"))
                })?;
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    other => {
                        return Err(CoreError::AccountConfig(format!(
                            "line {line_no}: unsupported TOML escape '\\{other}'"
                        )));
                    }
                }
            } else {
                out.push(ch);
            }
        }
        return Ok(TomlScalar::Str(out));
    }

    if raw.starts_with('\'') {
        if !raw.ends_with('\'') || raw.len() < 2 {
            return Err(CoreError::AccountConfig(format!(
                "line {line_no}: unterminated single-quoted literal string"
            )));
        }
        let inner = raw
            .get(1..raw.len().saturating_sub(1))
            .ok_or_else(|| CoreError::AccountConfig(format!("line {line_no}: invalid string")))?;
        return Ok(TomlScalar::Str(inner.to_string()));
    }

    if raw == "true" {
        return Ok(TomlScalar::Bool(true));
    }
    if raw == "false" {
        return Ok(TomlScalar::Bool(false));
    }

    let cleaned = raw.replace('_', "");
    if let Ok(v) = cleaned.parse::<u64>() {
        return Ok(TomlScalar::Int(v));
    }

    Err(CoreError::AccountConfig(format!(
        "line {line_no}: invalid TOML value '{raw}'"
    )))
}

fn quote_toml_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

fn build_account_from_fields(
    fields: BTreeMap<String, TomlScalar>,
    line_no: usize,
) -> Result<AccountConfig, CoreError> {
    let name = fields
        .get("name")
        .ok_or_else(|| {
            CoreError::AccountConfig(format!(
                "line {line_no}: [[accounts]] entry missing required 'name'"
            ))
        })?
        .as_string("name", line_no)?;

    let local_root_str = fields
        .get("local_root")
        .ok_or_else(|| {
            CoreError::AccountConfig(format!(
                "line {line_no}: account '{name}' missing required 'local_root'"
            ))
        })?
        .as_string("local_root", line_no)?;

    let mut acc = AccountConfig::new(
        name,
        AccountType::Personal,
        PathBuf::from(local_root_str),
        DEFAULT_GRAPH_BASE_URL,
    );

    for (k, v) in fields {
        match k.as_str() {
            "name" | "local_root" => {}
            "account_type" => {
                acc.account_type = AccountType::parse(&v.as_string(&k, line_no)?)?;
            }
            "enabled" => {
                acc.enabled = v.as_bool(&k, line_no)?;
            }
            "db_path" => {
                let s = v.as_string(&k, line_no)?;
                if !s.trim().is_empty() {
                    acc.db_path = Some(PathBuf::from(s));
                }
            }
            "credentials_path" => {
                let s = v.as_string(&k, line_no)?;
                if !s.trim().is_empty() {
                    acc.credentials_path = Some(PathBuf::from(s));
                }
            }
            "token" => {
                let s = v.as_string(&k, line_no)?;
                if !s.trim().is_empty() {
                    acc.token = Some(s);
                }
            }
            "graph_url" => {
                acc.graph_url = v.as_string(&k, line_no)?;
            }
            "drive_id" => {
                let s = v.as_string(&k, line_no)?;
                if !s.trim().is_empty() {
                    acc.drive_id = Some(s);
                }
            }
            "site_id" => {
                let s = v.as_string(&k, line_no)?;
                if !s.trim().is_empty() {
                    acc.site_id = Some(s);
                }
            }
            "host_name" => {
                let s = v.as_string(&k, line_no)?;
                if !s.trim().is_empty() {
                    acc.host_name = Some(s);
                }
            }
            "files_on_demand" => {
                acc.files_on_demand = v.as_bool(&k, line_no)?;
            }
            "max_upload_bps" => {
                acc.max_upload_bps = Some(v.as_u64(&k, line_no)?);
            }
            "max_download_bps" => {
                acc.max_download_bps = Some(v.as_u64(&k, line_no)?);
            }
            "bandwidth_schedule" => {
                let s = v.as_string(&k, line_no)?;
                if !s.trim().is_empty() {
                    acc.bandwidth_schedule = Some(s);
                }
            }
            "conflict_policy" => {
                acc.conflict_policy = AccountConflictPolicy::parse(&v.as_string(&k, line_no)?)?;
            }
            "max_delete_percent" => {
                acc.max_delete_percent = Some(v.as_u8(&k, line_no)?);
            }
            "mass_delete_min_files" => {
                acc.mass_delete_min_files = Some(v.as_usize(&k, line_no)?);
            }
            "max_concurrent_transfers" => {
                acc.max_concurrent_transfers = Some(v.as_usize(&k, line_no)?);
            }
            "sync_list_path" => {
                let s = v.as_string(&k, line_no)?;
                if !s.trim().is_empty() {
                    acc.sync_list_path = Some(PathBuf::from(s));
                }
            }
            "cas_dir" => {
                let s = v.as_string(&k, line_no)?;
                if !s.trim().is_empty() {
                    acc.cas_dir = Some(PathBuf::from(s));
                }
            }
            other => {
                return Err(CoreError::AccountConfig(format!(
                    "line {line_no}: unknown key '{other}' inside [[accounts]]"
                )));
            }
        }
    }

    Ok(acc)
}

fn lexical_normalize_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}
