use crate::quickxorhash::hex_encode;
use crate::sync_engine::{EntryKind, SyncAction, SyncPlan, TreeSnapshot};
use crate::vault::Sha256;
use crate::CoreError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::File;
use std::io::Read;
use std::path::Path;

/// Default minimum tracked baseline file count required before percentage-based mass-delete
/// protection can trip (avoids false positives on tiny directories with 1-4 files).
pub const DEFAULT_MASS_DELETE_MIN_FILES: usize = 5;

/// Direction in which a mass-delete event was detected.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum MassDeleteDirection {
    /// Local deletions would propagate as mass remote `DELETE` calls (e.g. unmounted volume or rogue local script).
    RemoteDeletes,
    /// Remote deletions would wipe local files en masse.
    LocalDeletes,
    /// Both local and remote mass deletions exceeded the configured threshold simultaneously.
    Both,
}

impl MassDeleteDirection {
    /// Canonical human-readable string label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RemoteDeletes => "remote_deletes",
            Self::LocalDeletes => "local_deletes",
            Self::Both => "both",
        }
    }
}

/// Configuration for the Mass-Delete Safety Circuit Breaker.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct MassDeletePolicy {
    /// Maximum allowed percentage (`0..=100`) of tracked baseline files that may be deleted in a
    /// single sync cycle before the circuit breaker trips. `None` disables the guard.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_delete_percent: Option<u8>,
    /// Minimum tracked baseline file count before the percentage threshold applies.
    #[serde(default = "default_min_files_threshold")]
    pub min_files_threshold: usize,
}

fn default_min_files_threshold() -> usize {
    DEFAULT_MASS_DELETE_MIN_FILES
}

impl Default for MassDeletePolicy {
    fn default() -> Self {
        Self {
            max_delete_percent: None,
            min_files_threshold: DEFAULT_MASS_DELETE_MIN_FILES,
        }
    }
}

impl MassDeletePolicy {
    /// Constructs an enabled mass-delete policy clamping `max_delete_percent` to `0..=100`.
    #[must_use]
    pub fn enabled(max_delete_percent: u8, min_files_threshold: usize) -> Self {
        Self {
            max_delete_percent: Some(max_delete_percent.min(100)),
            min_files_threshold: min_files_threshold.max(1),
        }
    }
}

/// Structured audit alert emitted when planned deletions exceed `MassDeletePolicy`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MassDeleteAlert {
    pub direction: MassDeleteDirection,
    pub baseline_files: usize,
    pub planned_remote_deletes: usize,
    pub planned_local_deletes: usize,
    pub max_delete_percent: u8,
    pub min_files_threshold: usize,
    /// Remote delete percentage in basis points (`2500` == `25.00%`).
    pub remote_delete_bps: u32,
    /// Local delete percentage in basis points (`2500` == `25.00%`).
    pub local_delete_bps: u32,
    /// Deterministic sorted sample of up to 16 affected file paths.
    pub sample_paths: Vec<String>,
}

impl MassDeleteAlert {
    /// Returns the dominant planned delete count that tripped the circuit breaker.
    #[must_use]
    pub fn dominant_deletes(&self) -> usize {
        match self.direction {
            MassDeleteDirection::RemoteDeletes => self.planned_remote_deletes,
            MassDeleteDirection::LocalDeletes => self.planned_local_deletes,
            MassDeleteDirection::Both => {
                self.planned_remote_deletes.max(self.planned_local_deletes)
            }
        }
    }

    /// Formats the dominant deletion percentage deterministically (e.g. `"30.00"`).
    #[must_use]
    pub fn dominant_percent_display(&self) -> String {
        let bps = match self.direction {
            MassDeleteDirection::RemoteDeletes => self.remote_delete_bps,
            MassDeleteDirection::LocalDeletes => self.local_delete_bps,
            MassDeleteDirection::Both => self.remote_delete_bps.max(self.local_delete_bps),
        };
        format!("{}.{:02}", bps / 100, bps % 100)
    }

    /// Converts this alert into a typed `CoreError::MassDeleteTripped`.
    #[must_use]
    pub fn into_error(self) -> CoreError {
        let delete_percent_display = self.dominant_percent_display();
        let planned_deletes = self.dominant_deletes();
        CoreError::MassDeleteTripped {
            direction: self.direction.as_str().to_string(),
            planned_deletes,
            planned_remote_deletes: self.planned_remote_deletes,
            planned_local_deletes: self.planned_local_deletes,
            baseline_files: self.baseline_files,
            max_delete_percent: self.max_delete_percent,
            delete_percent_display,
            sample_paths: self.sample_paths,
        }
    }
}

/// Pure, deterministic evaluation of the Mass-Delete Safety Circuit Breaker against a `SyncPlan`.
///
/// Uses exact `u128` integer arithmetic (`deletes * 100 > baseline_files * max_delete_percent`) so
/// boundary ratios (e.g. `2 / 10 == 20%` with `max_delete_percent = 20`) never suffer floating-point drift.
#[must_use]
pub fn evaluate_mass_delete_guard(
    plan: &SyncPlan,
    baseline: &TreeSnapshot,
    policy: &MassDeletePolicy,
) -> Option<MassDeleteAlert> {
    let max_pct = policy.max_delete_percent?.min(100);
    let baseline_files = baseline
        .values()
        .filter(|e| e.kind == EntryKind::File)
        .count();
    let min_threshold = policy.min_files_threshold.max(1);
    if baseline_files < min_threshold {
        return None;
    }

    let mut remote_delete_paths: Vec<String> = Vec::new();
    let mut local_delete_paths: Vec<String> = Vec::new();
    for action in &plan.actions {
        match action {
            SyncAction::DeleteRemote {
                path,
                kind: EntryKind::File,
                ..
            } => remote_delete_paths.push(path.clone()),
            SyncAction::DeleteLocal {
                path,
                kind: EntryKind::File,
            } => local_delete_paths.push(path.clone()),
            _ => {}
        }
    }

    let planned_remote_deletes = remote_delete_paths.len();
    let planned_local_deletes = local_delete_paths.len();
    let base_u128 = baseline_files as u128;
    let max_u128 = u128::from(max_pct);

    let remote_exceeds =
        planned_remote_deletes > 0 && (planned_remote_deletes as u128) * 100 > base_u128 * max_u128;
    let local_exceeds =
        planned_local_deletes > 0 && (planned_local_deletes as u128) * 100 > base_u128 * max_u128;

    let direction = match (remote_exceeds, local_exceeds) {
        (false, false) => return None,
        (true, false) => MassDeleteDirection::RemoteDeletes,
        (false, true) => MassDeleteDirection::LocalDeletes,
        (true, true) => MassDeleteDirection::Both,
    };

    let remote_delete_bps =
        u32::try_from(((planned_remote_deletes as u128) * 10_000) / base_u128).unwrap_or(u32::MAX);
    let local_delete_bps =
        u32::try_from(((planned_local_deletes as u128) * 10_000) / base_u128).unwrap_or(u32::MAX);

    let mut sample_set: BTreeSet<String> = BTreeSet::new();
    if remote_exceeds {
        for p in remote_delete_paths {
            sample_set.insert(p);
        }
    }
    if local_exceeds {
        for p in local_delete_paths {
            sample_set.insert(p);
        }
    }
    let sample_paths: Vec<String> = sample_set.into_iter().take(16).collect();

    Some(MassDeleteAlert {
        direction,
        baseline_files,
        planned_remote_deletes,
        planned_local_deletes,
        max_delete_percent: max_pct,
        min_files_threshold: min_threshold,
        remote_delete_bps,
        local_delete_bps,
        sample_paths,
    })
}

/// Computes a deterministic OneDrive-safe disambiguated path `<stem>-restored.<ext>` (or
/// `-restored-2`, `-restored-3`, ...) avoiding case-insensitive collisions with `existing_paths`.
#[must_use]
pub fn make_restored_copy_path(original_path: &str, existing_paths: &BTreeSet<String>) -> String {
    make_suffixed_unique_path(original_path, "restored", existing_paths)
}

/// Computes a deterministic OneDrive-safe pre-restore local backup path
/// `<stem>-<host>-pre-restore.<ext>` (deduplicated `-2`, `-3`, ...) so dirty local modifications
/// are NEVER silently destroyed when restoring an older OneDrive version.
#[must_use]
pub fn make_version_backup_path(
    original_path: &str,
    host_name: &str,
    existing_paths: &BTreeSet<String>,
) -> String {
    let clean_host: String = host_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let label = if clean_host.is_empty() {
        "pre-restore".to_string()
    } else {
        format!("{clean_host}-pre-restore")
    };
    make_suffixed_unique_path(original_path, &label, existing_paths)
}

fn make_suffixed_unique_path(
    original_path: &str,
    suffix: &str,
    existing_paths: &BTreeSet<String>,
) -> String {
    let folded_existing: BTreeSet<String> =
        existing_paths.iter().map(|p| p.to_lowercase()).collect();
    let (parent, file_name) = match original_path.rsplit_once('/') {
        Some((p, n)) => (Some(p), n),
        None => (None, original_path),
    };
    let (stem, ext) = match file_name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() => (s, Some(e)),
        _ => (file_name, None),
    };

    for idx in 1u64.. {
        let candidate_name = match (idx, ext) {
            (1, Some(e)) => format!("{stem}-{suffix}.{e}"),
            (1, None) => format!("{stem}-{suffix}"),
            (n, Some(e)) => format!("{stem}-{suffix}-{n}.{e}"),
            (n, None) => format!("{stem}-{suffix}-{n}"),
        };
        let candidate = match parent {
            Some(p) => format!("{p}/{candidate_name}"),
            None => candidate_name,
        };
        if !folded_existing.contains(&candidate.to_lowercase()) {
            return candidate;
        }
    }
    format!("{original_path}-{suffix}")
}

/// Computes the lowercase hex SHA-256 digest of a file on disk using streaming 64 KiB reads.
pub fn sha256_file(path: &Path) -> Result<String, CoreError> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if let Some(chunk) = buf.get(..n) {
            hasher.update(chunk);
        }
    }
    Ok(hex_encode(&hasher.finalize()))
}

/// Persisted dual-hash integrity digest stored per tracked item in SQLite WAL v6.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ItemDigestRecord {
    pub drive_id: String,
    pub item_id: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quickxorhash: Option<String>,
    pub sha256_hex: String,
    pub size: u64,
    pub verified_at_ns: i64,
}

/// Persisted scrub repair queue entry ensuring corrupted local files are cleanly re-downloaded
/// instead of being uploaded as bogus local edits on the next sync.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScrubRepairQueueRecord {
    pub drive_id: String,
    pub path: String,
    pub item_id: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_qxh: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actual_qxh: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actual_sha256: Option<String>,
    pub detected_at_ns: i64,
}

/// Options controlling `DiskSyncClient::scrub`.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScrubOptions {
    /// Also query live Microsoft Graph metadata (`GET /items/{id}`) to verify remote size/hashes.
    pub verify_remote: bool,
    /// Immediately re-download and repair every corrupted/truncated/missing hydrated file.
    /// When `false`, corrupted files are queued in SQLite WAL `scrub_repair_queue` for safe re-download.
    pub repair: bool,
}

/// Classification of an integrity anomaly discovered by `onedrive-rs scrub`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ScrubIssueKind {
    /// Silent bit-rot: file exists with expected size (or modified bytes) whose QuickXorHash or SHA-256 mismatches SQLite WAL.
    BitRot,
    /// File on disk is shorter than expected (truncated) or has mismatched byte size.
    Truncated,
    /// Hydrated/AlwaysKeep file is missing from local disk.
    MissingOnDisk,
    /// Local disk hash disagrees with live Microsoft Graph remote metadata (`--verify-remote`).
    RemoteMetadataMismatch,
}

/// Single integrity finding reported by `onedrive-rs scrub`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScrubFinding {
    pub path: String,
    pub item_id: String,
    pub issue: ScrubIssueKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_quickxorhash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actual_quickxorhash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actual_sha256: Option<String>,
    pub expected_size: u64,
    pub actual_size: u64,
    pub queued_for_redownload: bool,
    pub repaired: bool,
    pub detail: String,
}

/// Structured report returned by `onedrive-rs scrub [--verify-remote] [--repair]`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScrubReport {
    pub drive_id: String,
    pub verify_remote: bool,
    pub repair_requested: bool,
    pub files_scanned: usize,
    pub files_verified_ok: usize,
    pub cloud_only_skipped: usize,
    pub remote_checked: usize,
    pub corrupted_count: usize,
    pub queued_redownloads: usize,
    pub repaired_count: usize,
    pub findings: Vec<ScrubFinding>,
}

impl ScrubReport {
    /// Returns `true` when zero integrity anomalies remain unrepaired.
    #[must_use]
    pub fn is_healthy(&self) -> bool {
        self.corrupted_count == self.repaired_count
    }
}

/// Structured report returned by `DiskSyncClient::restore_trash_item`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrashRestoreReport {
    pub drive_id: String,
    pub item_id: String,
    pub original_path: String,
    pub restored_path: String,
    pub disambiguated: bool,
    pub is_dir: bool,
    pub bytes_restored: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quickxorhash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
}

/// Structured report returned by `DiskSyncClient::download_version`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VersionDownloadReport {
    pub drive_id: String,
    pub item_id: String,
    pub path: String,
    pub version_id: String,
    pub output_path: String,
    pub bytes_written: u64,
    pub quickxorhash: String,
    pub sha256_hex: String,
}

/// Structured report returned by `DiskSyncClient::restore_version`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VersionRestoreReport {
    pub drive_id: String,
    pub item_id: String,
    pub path: String,
    pub restored_version_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_etag: Option<String>,
    pub bytes_restored: u64,
    pub quickxorhash: String,
    pub sha256_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dirty_local_backup_path: Option<String>,
}
