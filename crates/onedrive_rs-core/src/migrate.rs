//! Crash-Safe Mirror <-> Files-On-Demand Placeholder Migration (`migrate-mode`).
//!
//! Transactionally converts a local OneDrive mirror into dehydrated `CloudOnly` placeholders
//! backed by the FastCDC Content-Addressed Store (respecting `--pin <path>` always-available
//! folders/files and `--max-cache-mb N` LRU cache budgets) or hydrates back to a full local
//! mirror with exact QuickXorHash + SHA-256 verification and SQLite WAL crash-recovery replay.

use crate::cas::ContentAddressedStore;
use crate::cdc::{load_chunked_manifest, reconstruct_to_file, store_chunked_file, FastCdcConfig};
use crate::db::{
    current_time_ns, ModeMigrationItemRecord, ModeMigrationRecord, PlaceholderState, SyncDb,
    TrackedItem,
};
use crate::http_graph::HttpGraphClient;
use crate::policy::normalize_rel_path;
use crate::quickxorhash::quickxorhash_file;
use crate::safety::sha256_file;
use crate::security::{apply_executable_bit, is_file_executable, resolve_confined_path};
use crate::CoreError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

/// Target local storage mode for `migrate-mode`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
pub enum SyncStorageMode {
    /// Full local mirror: all tracked files hydrated on disk.
    Mirror,
    /// Files On-Demand: clean unpinned files dehydrated to cloud placeholders backed by FastCDC CAS.
    OnDemand,
}

impl SyncStorageMode {
    /// Parses `"mirror"`, `"on-demand"`, or `"on_demand"`.
    pub fn parse(raw: &str) -> Result<Self, CoreError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "mirror" | "full" => Ok(Self::Mirror),
            "on-demand" | "on_demand" | "ondemand" | "fod" => Ok(Self::OnDemand),
            other => Err(CoreError::MigrationError {
                reason: format!(
                    "invalid migration mode '{other}' (expected 'on-demand' or 'mirror')"
                ),
            }),
        }
    }

    /// Canonical string representation stored in SQLite WAL.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mirror => "mirror",
            Self::OnDemand => "on-demand",
        }
    }
}

/// Options governing a transactional `migrate-mode` execution.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MigrationOptions {
    pub target_mode: SyncStorageMode,
    /// Relative file or folder paths to pin as `AlwaysKeep` (never dehydrated).
    #[serde(default)]
    pub pin_paths: Vec<String>,
    /// Optional local hydrated cache budget in MiB for `--to on-demand` LRU eviction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_cache_mb: Option<u64>,
    /// Optional exact byte-level cache budget override (takes precedence over `max_cache_mb`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_cache_bytes: Option<u64>,
    /// FastCDC chunking configuration used when staging clean files into CAS.
    #[serde(default)]
    pub cdc_config: FastCdcConfig,
    /// Verify exact QuickXorHash + SHA-256 on every migrated/reconstructed file (`true` by default).
    #[serde(default = "default_true")]
    pub verify_hashes: bool,
    /// When `true` and a FastCDC CAS chunk is corrupted during `--to mirror`, reject with `HashMismatch`
    /// instead of silently falling back to HTTP Graph (default `false`: reject tampering when no remote fallback or when strict).
    #[serde(default)]
    pub strict_cas_verification: bool,
    /// Optional deterministic fault-injection hook: abort with `CoreError::MigrationInterrupted`
    /// after checkpointing `N` files so crash-recovery replay can be tested deterministically.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fail_after_files: Option<usize>,
}

fn default_true() -> bool {
    true
}

impl MigrationOptions {
    /// Creates default options targeting `target_mode`.
    #[must_use]
    pub fn new(target_mode: SyncStorageMode) -> Self {
        Self {
            target_mode,
            pin_paths: Vec::new(),
            max_cache_mb: None,
            max_cache_bytes: None,
            cdc_config: FastCdcConfig::default(),
            verify_hashes: true,
            strict_cas_verification: false,
            fail_after_files: None,
        }
    }

    /// Computes effective local cache budget in bytes if either `max_cache_bytes` or `max_cache_mb` is set.
    #[must_use]
    pub fn effective_max_cache_bytes(&self) -> Option<u64> {
        self.max_cache_bytes
            .or_else(|| self.max_cache_mb.map(|mb| mb.saturating_mul(1024 * 1024)))
    }
}

/// Structured audit report returned by `migrate-mode`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MigrationReport {
    pub migration_id: String,
    pub resumed_from_crash: bool,
    pub from_mode: SyncStorageMode,
    pub to_mode: SyncStorageMode,
    pub files_migrated: usize,
    pub files_dehydrated: usize,
    pub files_hydrated: usize,
    pub files_hydrated_from_cas: usize,
    pub files_hydrated_from_remote: usize,
    pub files_pinned: usize,
    pub files_skipped_dirty: usize,
    pub files_evicted_lru: usize,
    pub files_replayed_on_recovery: usize,
    pub cas_chunks_stored: usize,
    pub cas_chunks_reused: usize,
    pub bytes_reclaimed_on_disk: u64,
    pub bytes_restored_to_disk: u64,
    pub hashes_verified: usize,
    pub pinned_paths: Vec<String>,
    pub dehydrated_paths: Vec<String>,
    pub hydrated_paths: Vec<String>,
    pub skipped_dirty_paths: Vec<String>,
}

/// Returns `true` if `rel_path` matches a `--pin` path (either exact file or nested inside a pinned folder).
#[must_use]
pub fn path_matches_pin_rule(rel_path: &str, pin_rule: &str) -> bool {
    let norm_path = normalize_rel_path(rel_path);
    let norm_pin = normalize_rel_path(pin_rule);
    if norm_path.is_empty() || norm_pin.is_empty() {
        return false;
    }
    if norm_path == norm_pin {
        return true;
    }
    norm_path
        .strip_prefix(&norm_pin)
        .is_some_and(|rest| rest.starts_with('/'))
}

fn matches_any_pin(rel_path: &str, pin_paths: &[String]) -> bool {
    pin_paths
        .iter()
        .any(|rule| path_matches_pin_rule(rel_path, rule))
}

/// Executes a crash-safe, transactional Mirror <-> Files-On-Demand storage mode migration.
///
/// If a previous migration for the active drive was interrupted mid-flight (recorded as
/// `state = 'in_progress'` in SQLite WAL `mode_migrations`), this function automatically
/// resumes from the exact SQLite checkpoint and replays only unfinished items.
#[allow(clippy::too_many_lines)]
pub fn run_mode_migration(
    root_dir: &Path,
    db: &mut SyncDb,
    cas: &ContentAddressedStore,
    graph: Option<&HttpGraphClient>,
    opts: &MigrationOptions,
) -> Result<MigrationReport, CoreError> {
    let drive_id = db.active_drive_id().to_string();
    let current_fod = db.get_drive(&drive_id)?.is_some_and(|d| d.files_on_demand);
    let current_mode = if current_fod {
        SyncStorageMode::OnDemand
    } else {
        SyncStorageMode::Mirror
    };

    // Check for an incomplete migration in SQLite WAL to replay safely after crash.
    let (migration_id, resumed_from_crash, from_mode, effective_pins, effective_budget, items) =
        if let Some(in_prog) = db.get_in_progress_migration()? {
            let planned_to = SyncStorageMode::parse(&in_prog.to_mode)?;
            if planned_to != opts.target_mode {
                return Err(CoreError::MigrationError {
                    reason: format!(
                        "incomplete migration '{}' targeting '{}' is still in progress; resume with `--to {}` before switching modes",
                        in_prog.migration_id,
                        planned_to.as_str(),
                        planned_to.as_str()
                    ),
                });
            }
            let saved_pins: Vec<String> =
                serde_json::from_str(&in_prog.pin_paths_json).unwrap_or_default();
            let mut merged_pins: BTreeSet<String> = BTreeSet::new();
            for p in saved_pins {
                merged_pins.insert(normalize_rel_path(&p));
            }
            for p in &opts.pin_paths {
                let norm = normalize_rel_path(p);
                if !norm.is_empty() {
                    merged_pins.insert(norm);
                }
            }
            let budget = opts.effective_max_cache_bytes().or(in_prog.max_cache_bytes);
            let saved_from = SyncStorageMode::parse(&in_prog.from_mode)?;
            let existing_items = db.list_migration_items(&in_prog.migration_id)?;
            db.append_audit(
                "migrate_mode_resume",
                None,
                None,
                &format!(
                    "resuming crash-interrupted migration '{}' ({} -> {}, {} checkpointed items)",
                    in_prog.migration_id,
                    saved_from.as_str(),
                    planned_to.as_str(),
                    existing_items.len()
                ),
            )?;
            (
                in_prog.migration_id,
                true,
                saved_from,
                merged_pins.into_iter().collect::<Vec<_>>(),
                budget,
                existing_items,
            )
        } else {
            let now = current_time_ns();
            let mig_id = format!("mig-{drive_id}-{}-{now}", opts.target_mode.as_str());
            let mut norm_pins: Vec<String> = opts
                .pin_paths
                .iter()
                .map(|p| normalize_rel_path(p))
                .filter(|p| !p.is_empty())
                .collect();
            norm_pins.sort();
            norm_pins.dedup();
            let pin_json = serde_json::to_string(&norm_pins)?;
            let budget = opts.effective_max_cache_bytes();

            let tracked = db.list_items()?;
            let mut initial_items = Vec::new();
            for item in tracked {
                if item.is_dir {
                    continue;
                }
                let saved_digest = db.get_item_digest_by_id(&item.item_id)?;
                initial_items.push(ModeMigrationItemRecord {
                    migration_id: mig_id.clone(),
                    drive_id: drive_id.clone(),
                    path: item.path.clone(),
                    item_id: item.item_id.clone(),
                    status: "pending".to_string(),
                    expected_qxh: item.quickxorhash.clone(),
                    expected_sha256: saved_digest.map(|d| d.sha256_hex),
                    original_size: item.size,
                    updated_at_ns: now,
                });
            }
            // Deterministic sorted path order.
            initial_items.sort_by(|a, b| a.path.cmp(&b.path));

            let mig_record = ModeMigrationRecord {
                migration_id: mig_id.clone(),
                drive_id: drive_id.clone(),
                from_mode: current_mode.as_str().to_string(),
                to_mode: opts.target_mode.as_str().to_string(),
                state: "in_progress".to_string(),
                pin_paths_json: pin_json,
                max_cache_bytes: budget,
                started_at_ns: now,
                updated_at_ns: now,
                completed_at_ns: None,
            };
            db.begin_mode_migration(&mig_record, &initial_items)?;
            db.append_audit(
                "migrate_mode_start",
                None,
                None,
                &format!(
                    "started migration '{}' ({} -> {}, {} files, pins={}, budget={:?})",
                    mig_id,
                    current_mode.as_str(),
                    opts.target_mode.as_str(),
                    initial_items.len(),
                    norm_pins.len(),
                    budget
                ),
            )?;
            (
                mig_id,
                false,
                current_mode,
                norm_pins,
                budget,
                initial_items,
            )
        };

    match opts.target_mode {
        SyncStorageMode::OnDemand => execute_mirror_to_ondemand(
            root_dir,
            db,
            cas,
            &migration_id,
            resumed_from_crash,
            from_mode,
            &effective_pins,
            effective_budget,
            &items,
            opts,
        ),
        SyncStorageMode::Mirror => execute_ondemand_to_mirror(
            root_dir,
            db,
            cas,
            graph,
            &migration_id,
            resumed_from_crash,
            from_mode,
            &items,
            opts,
        ),
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn execute_mirror_to_ondemand(
    root_dir: &Path,
    db: &mut SyncDb,
    cas: &ContentAddressedStore,
    migration_id: &str,
    resumed_from_crash: bool,
    from_mode: SyncStorageMode,
    pin_paths: &[String],
    max_cache_bytes: Option<u64>,
    items: &[ModeMigrationItemRecord],
    opts: &MigrationOptions,
) -> Result<MigrationReport, CoreError> {
    let drive_id = db.active_drive_id().to_string();
    let total_files = items.len();
    let mut processed_this_run = 0usize;
    let mut files_migrated = 0usize;
    let mut files_dehydrated = 0usize;
    let mut files_pinned = 0usize;
    let mut files_skipped_dirty = 0usize;
    let mut files_evicted_lru = 0usize;
    let mut files_replayed_on_recovery = 0usize;
    let mut cas_chunks_stored = 0usize;
    let mut cas_chunks_reused = 0usize;
    let mut bytes_reclaimed_on_disk = 0u64;
    let mut hashes_verified = 0usize;

    let mut pinned_paths = Vec::new();
    let mut dehydrated_paths = Vec::new();
    let mut skipped_dirty_paths = Vec::new();

    // Candidates retained temporarily on disk when `max_cache_bytes` is configured,
    // later sorted by deterministic LRU (`last_accessed_ns ASC`, `path ASC`).
    let mut lru_candidates: Vec<(i64, String, u64, TrackedItem)> = Vec::new();
    let mut total_hydrated_bytes = 0u64;

    for mig_item in items {
        let Some(tracked) = db.get_item_by_path(&mig_item.path)? else {
            db.update_migration_item_status(migration_id, &mig_item.path, "completed", None, None)?;
            continue;
        };
        if tracked.is_dir {
            db.update_migration_item_status(migration_id, &mig_item.path, "completed", None, None)?;
            continue;
        }

        // Skip items already finished before a crash; preserve report totals accurately.
        match mig_item.status.as_str() {
            "completed" => {
                files_migrated = files_migrated.saturating_add(1);
                if tracked.placeholder_state.is_cloud_only() {
                    files_dehydrated = files_dehydrated.saturating_add(1);
                    dehydrated_paths.push(tracked.path.clone());
                } else {
                    let local_path = resolve_confined_path(root_dir, &tracked.path)?;
                    if let Ok(meta) = fs::symlink_metadata(&local_path) {
                        if meta.is_file() {
                            total_hydrated_bytes = total_hydrated_bytes.saturating_add(meta.len());
                            if !tracked.placeholder_state.is_always_keep() {
                                let lru =
                                    tracked.last_accessed_ns.or(tracked.mtime_ns).unwrap_or(0);
                                lru_candidates.push((
                                    lru,
                                    tracked.path.clone(),
                                    meta.len(),
                                    tracked,
                                ));
                            }
                        }
                    }
                }
                continue;
            }
            "skipped_pinned" => {
                files_pinned = files_pinned.saturating_add(1);
                pinned_paths.push(tracked.path.clone());
                let local_path = resolve_confined_path(root_dir, &tracked.path)?;
                if let Ok(meta) = fs::symlink_metadata(&local_path) {
                    if meta.is_file() {
                        total_hydrated_bytes = total_hydrated_bytes.saturating_add(meta.len());
                    }
                }
                continue;
            }
            "skipped_dirty" => {
                files_skipped_dirty = files_skipped_dirty.saturating_add(1);
                skipped_dirty_paths.push(tracked.path.clone());
                continue;
            }
            _ => {}
        }

        if resumed_from_crash {
            files_replayed_on_recovery = files_replayed_on_recovery.saturating_add(1);
        }

        // Deterministic fault-injection hook for crash-recovery verification.
        if let Some(limit) = opts.fail_after_files {
            if processed_this_run >= limit {
                return Err(CoreError::MigrationInterrupted {
                    completed_files: processed_this_run,
                    total_files,
                    reason: format!(
                        "simulated crash during mirror->on-demand migration after {processed_this_run} files"
                    ),
                });
            }
        }

        let local_path = resolve_confined_path(root_dir, &tracked.path)?;
        let is_pin_target =
            tracked.placeholder_state.is_always_keep() || matches_any_pin(&tracked.path, pin_paths);

        // Zero-Data-Loss check: verify local cleanliness before ever dehydrating.
        let has_pending_upload = db.get_pending_upload(&tracked.path)?.is_some();
        if local_path.is_file() {
            let disk_qxh = quickxorhash_file(&local_path)?;
            let is_dirty =
                has_pending_upload || tracked.quickxorhash.as_deref() != Some(disk_qxh.as_str());
            if is_dirty {
                files_skipped_dirty = files_skipped_dirty.saturating_add(1);
                skipped_dirty_paths.push(tracked.path.clone());
                db.update_migration_item_status(
                    migration_id,
                    &tracked.path,
                    "skipped_dirty",
                    tracked.quickxorhash.as_deref(),
                    None,
                )?;
                db.append_audit(
                    "migrate_skip_dirty",
                    Some(&tracked.path),
                    Some(&tracked.item_id),
                    "protected dirty/unsynced local file during mirror->on-demand migration",
                )?;
                processed_this_run = processed_this_run.saturating_add(1);
                continue;
            }

            let disk_sha = sha256_file(&local_path)?;
            let disk_meta = fs::symlink_metadata(&local_path)?;
            let disk_len = disk_meta.len();
            let was_exec = is_file_executable(&disk_meta);
            hashes_verified = hashes_verified.saturating_add(1);

            if was_exec && !tracked.is_executable {
                let mut updated = tracked.clone();
                updated.is_executable = true;
                db.upsert_item(&updated)?;
            }

            // Stage clean content into FastCDC CAS + record dual digest before any local unlink!
            let cdc_report =
                store_chunked_file(cas, &drive_id, &tracked.path, &local_path, &opts.cdc_config)?;
            cas_chunks_stored = cas_chunks_stored.saturating_add(cdc_report.new_chunks);
            cas_chunks_reused = cas_chunks_reused.saturating_add(cdc_report.deduplicated_chunks);

            db.upsert_item_digest(
                &tracked.item_id,
                &tracked.path,
                Some(&disk_qxh),
                &disk_sha,
                disk_len,
            )?;
            db.update_migration_item_status(
                migration_id,
                &tracked.path,
                "cas_staged",
                Some(&disk_qxh),
                Some(&disk_sha),
            )?;

            if is_pin_target {
                db.set_placeholder_state(&tracked.path, PlaceholderState::ALWAYS_KEEP)?;
                db.update_migration_item_status(
                    migration_id,
                    &tracked.path,
                    "skipped_pinned",
                    Some(&disk_qxh),
                    Some(&disk_sha),
                )?;
                files_pinned = files_pinned.saturating_add(1);
                pinned_paths.push(tracked.path.clone());
                total_hydrated_bytes = total_hydrated_bytes.saturating_add(disk_len);
                processed_this_run = processed_this_run.saturating_add(1);
                continue;
            }

            if max_cache_bytes.is_some() {
                // Keep hydrated for now; Phase 2 runs deterministic LRU eviction down to budget.
                total_hydrated_bytes = total_hydrated_bytes.saturating_add(disk_len);
                let lru = tracked.last_accessed_ns.or(tracked.mtime_ns).unwrap_or(0);
                lru_candidates.push((lru, tracked.path.clone(), disk_len, tracked.clone()));
                db.update_migration_item_status(
                    migration_id,
                    &tracked.path,
                    "completed",
                    Some(&disk_qxh),
                    Some(&disk_sha),
                )?;
                files_migrated = files_migrated.saturating_add(1);
            } else {
                // Dehydrate immediately into CloudOnly stub backed by FastCDC CAS.
                fs::remove_file(&local_path)?;
                db.set_placeholder_state(&tracked.path, PlaceholderState::CLOUD_ONLY)?;
                db.update_migration_item_status(
                    migration_id,
                    &tracked.path,
                    "completed",
                    Some(&disk_qxh),
                    Some(&disk_sha),
                )?;
                files_migrated = files_migrated.saturating_add(1);
                files_dehydrated = files_dehydrated.saturating_add(1);
                bytes_reclaimed_on_disk = bytes_reclaimed_on_disk.saturating_add(disk_len);
                dehydrated_paths.push(tracked.path.clone());
            }
        } else if tracked.placeholder_state.is_cloud_only() {
            // Already dehydrated.
            db.update_migration_item_status(migration_id, &tracked.path, "completed", None, None)?;
            files_migrated = files_migrated.saturating_add(1);
            files_dehydrated = files_dehydrated.saturating_add(1);
            dehydrated_paths.push(tracked.path.clone());
        } else {
            // Missing on disk while expected hydrated: mark completed without deleting remote.
            db.set_placeholder_state(&tracked.path, PlaceholderState::CLOUD_ONLY)?;
            db.update_migration_item_status(migration_id, &tracked.path, "completed", None, None)?;
            files_migrated = files_migrated.saturating_add(1);
            files_dehydrated = files_dehydrated.saturating_add(1);
            dehydrated_paths.push(tracked.path.clone());
        }

        processed_this_run = processed_this_run.saturating_add(1);
    }

    // Phase 2: If `--max-cache-mb` / `max_cache_bytes` is set, evict oldest clean unpinned files in LRU order.
    if let Some(budget) = max_cache_bytes {
        lru_candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let mut current_bytes = total_hydrated_bytes;
        for (_lru, path, disk_len, item) in lru_candidates {
            if current_bytes <= budget {
                break;
            }
            let local_path = resolve_confined_path(root_dir, &path)?;
            if local_path.is_file() {
                let disk_qxh = quickxorhash_file(&local_path)?;
                if item.quickxorhash.as_deref() != Some(disk_qxh.as_str()) {
                    skipped_dirty_paths.push(path);
                    files_skipped_dirty = files_skipped_dirty.saturating_add(1);
                    continue;
                }
                fs::remove_file(&local_path)?;
                db.set_placeholder_state(&path, PlaceholderState::CLOUD_ONLY)?;
                current_bytes = current_bytes.saturating_sub(disk_len);
                bytes_reclaimed_on_disk = bytes_reclaimed_on_disk.saturating_add(disk_len);
                files_dehydrated = files_dehydrated.saturating_add(1);
                files_evicted_lru = files_evicted_lru.saturating_add(1);
                dehydrated_paths.push(path);
            }
        }
    }

    pinned_paths.sort();
    pinned_paths.dedup();
    dehydrated_paths.sort();
    dehydrated_paths.dedup();
    skipped_dirty_paths.sort();
    skipped_dirty_paths.dedup();

    db.finish_mode_migration(migration_id, "completed", Some(true))?;
    db.append_audit(
        "migrate_mode_complete",
        None,
        None,
        &format!(
            "completed migration '{}' ({} -> on-demand): dehydrated={} pinned={} dirty_skipped={} lru_evicted={} reclaimed={}B",
            migration_id,
            from_mode.as_str(),
            files_dehydrated,
            files_pinned,
            files_skipped_dirty,
            files_evicted_lru,
            bytes_reclaimed_on_disk
        ),
    )?;

    Ok(MigrationReport {
        migration_id: migration_id.to_string(),
        resumed_from_crash,
        from_mode,
        to_mode: SyncStorageMode::OnDemand,
        files_migrated,
        files_dehydrated,
        files_hydrated: 0,
        files_hydrated_from_cas: 0,
        files_hydrated_from_remote: 0,
        files_pinned,
        files_skipped_dirty,
        files_evicted_lru,
        files_replayed_on_recovery,
        cas_chunks_stored,
        cas_chunks_reused,
        bytes_reclaimed_on_disk,
        bytes_restored_to_disk: 0,
        hashes_verified,
        pinned_paths,
        dehydrated_paths,
        hydrated_paths: Vec::new(),
        skipped_dirty_paths,
    })
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn execute_ondemand_to_mirror(
    root_dir: &Path,
    db: &mut SyncDb,
    cas: &ContentAddressedStore,
    graph: Option<&HttpGraphClient>,
    migration_id: &str,
    resumed_from_crash: bool,
    from_mode: SyncStorageMode,
    items: &[ModeMigrationItemRecord],
    opts: &MigrationOptions,
) -> Result<MigrationReport, CoreError> {
    let drive_id = db.active_drive_id().to_string();
    let total_files = items.len();
    let mut processed_this_run = 0usize;
    let mut files_migrated = 0usize;
    let mut files_hydrated = 0usize;
    let mut files_hydrated_from_cas = 0usize;
    let mut files_hydrated_from_remote = 0usize;
    let mut files_replayed_on_recovery = 0usize;
    let mut files_skipped_dirty = 0usize;
    let mut bytes_restored_to_disk = 0u64;
    let mut hashes_verified = 0usize;
    let mut hydrated_paths = Vec::new();
    let mut pinned_paths = Vec::new();
    let mut skipped_dirty_paths = Vec::new();

    for mig_item in items {
        let Some(mut tracked) = db.get_item_by_path(&mig_item.path)? else {
            db.update_migration_item_status(migration_id, &mig_item.path, "completed", None, None)?;
            continue;
        };
        if tracked.is_dir {
            db.update_migration_item_status(migration_id, &mig_item.path, "completed", None, None)?;
            continue;
        }

        if mig_item.status == "skipped_dirty" {
            files_skipped_dirty = files_skipped_dirty.saturating_add(1);
            skipped_dirty_paths.push(tracked.path.clone());
            continue;
        }
        if mig_item.status == "completed" {
            files_migrated = files_migrated.saturating_add(1);
            hydrated_paths.push(tracked.path.clone());
            if tracked.placeholder_state.is_always_keep() {
                pinned_paths.push(tracked.path.clone());
            }
            continue;
        }

        if resumed_from_crash {
            files_replayed_on_recovery = files_replayed_on_recovery.saturating_add(1);
        }

        if let Some(limit) = opts.fail_after_files {
            if processed_this_run >= limit {
                return Err(CoreError::MigrationInterrupted {
                    completed_files: processed_this_run,
                    total_files,
                    reason: format!(
                        "simulated crash during on-demand->mirror migration after {processed_this_run} files"
                    ),
                });
            }
        }

        let local_path = resolve_confined_path(root_dir, &tracked.path)?;
        if let Some(parent) = local_path.parent() {
            fs::create_dir_all(parent)?;
        }

        let expected_qxh = tracked
            .quickxorhash
            .clone()
            .or_else(|| mig_item.expected_qxh.clone());
        let saved_digest = db.get_item_digest_by_id(&tracked.item_id)?;
        let expected_sha = saved_digest
            .as_ref()
            .map(|d| d.sha256_hex.clone())
            .or_else(|| mig_item.expected_sha256.clone());

        // Check if already present on disk (Hydrated or AlwaysKeep).
        // Zero-Data-Loss Invariant: NEVER overwrite a locally modified (dirty) hydrated file!
        let mut already_valid = false;
        if local_path.is_file() && !tracked.placeholder_state.is_cloud_only() {
            if opts.verify_hashes {
                let disk_qxh = quickxorhash_file(&local_path)?;
                let disk_sha = sha256_file(&local_path)?;
                let qxh_ok = expected_qxh
                    .as_deref()
                    .is_none_or(|exp| exp == disk_qxh.as_str());
                let sha_ok = expected_sha
                    .as_deref()
                    .is_none_or(|exp| exp == disk_sha.as_str());
                if qxh_ok && sha_ok {
                    already_valid = true;
                    hashes_verified = hashes_verified.saturating_add(1);
                } else {
                    files_skipped_dirty = files_skipped_dirty.saturating_add(1);
                    skipped_dirty_paths.push(tracked.path.clone());
                    db.update_migration_item_status(
                        migration_id,
                        &tracked.path,
                        "skipped_dirty",
                        expected_qxh.as_deref(),
                        expected_sha.as_deref(),
                    )?;
                    db.append_audit(
                        "migrate_preserve_dirty",
                        Some(&tracked.path),
                        Some(&tracked.item_id),
                        "preserved unsynced dirty local file untouched during on-demand->mirror migration",
                    )?;
                    processed_this_run = processed_this_run.saturating_add(1);
                    continue;
                }
            } else {
                already_valid = true;
            }
        }

        if !already_valid {
            // Hydrate into a confined sibling temp file, verify QuickXorHash + SHA-256, then atomic rename!
            let tmp_name = format!(
                ".onedrive-rs-tmp-mig-{}-{}",
                std::process::id(),
                current_time_ns()
            );
            let tmp_path = local_path.parent().unwrap_or(root_dir).join(tmp_name);

            let mut restored_from_cas = false;
            if let Some(manifest) = load_chunked_manifest(cas, &drive_id, &tracked.path)? {
                match reconstruct_to_file(cas, &manifest, &tmp_path) {
                    Ok(_) => {
                        restored_from_cas = true;
                    }
                    Err(e) => {
                        let _ = fs::remove_file(&tmp_path);
                        if opts.strict_cas_verification || graph.is_none() {
                            return Err(e);
                        }
                    }
                }
            }

            if !restored_from_cas {
                if let Some(client) = graph {
                    let dl = client.download_item_to_file(
                        &tracked.item_id,
                        &tmp_path,
                        expected_qxh.as_deref(),
                    );
                    if let Err(e) = dl {
                        let _ = fs::remove_file(&tmp_path);
                        return Err(e);
                    }
                    files_hydrated_from_remote = files_hydrated_from_remote.saturating_add(1);
                } else {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(CoreError::MigrationError {
                        reason: format!(
                            "cannot hydrate '{}' to mirror: missing from FastCDC CAS and no Graph client configured",
                            tracked.path
                        ),
                    });
                }
            } else {
                files_hydrated_from_cas = files_hydrated_from_cas.saturating_add(1);
            }

            // Dual-hash verification (QuickXorHash + SHA-256) BEFORE atomic commit to target path.
            let actual_qxh = quickxorhash_file(&tmp_path)?;
            let actual_sha = sha256_file(&tmp_path)?;
            if opts.verify_hashes {
                if let Some(ref exp_qxh) = expected_qxh {
                    if exp_qxh != &actual_qxh {
                        let _ = fs::remove_file(&tmp_path);
                        return Err(CoreError::HashMismatch {
                            path: tracked.path.clone(),
                            expected: exp_qxh.clone(),
                            actual: actual_qxh,
                        });
                    }
                }
                if let Some(ref exp_sha) = expected_sha {
                    if exp_sha != &actual_sha {
                        let _ = fs::remove_file(&tmp_path);
                        return Err(CoreError::HashMismatch {
                            path: tracked.path.clone(),
                            expected: exp_sha.clone(),
                            actual: actual_sha,
                        });
                    }
                }
                hashes_verified = hashes_verified.saturating_add(1);
            }

            if tracked.is_executable {
                apply_executable_bit(&tmp_path, true)?;
            }

            let written_len = fs::symlink_metadata(&tmp_path)?.len();
            fs::rename(&tmp_path, &local_path)?;

            tracked.size = written_len;
            tracked.quickxorhash = Some(actual_qxh.clone());
            if tracked.placeholder_state.is_cloud_only() {
                tracked.placeholder_state = PlaceholderState::Hydrated;
            }
            tracked.last_accessed_ns = Some(current_time_ns());
            db.upsert_item(&tracked)?;
            db.upsert_item_digest(
                &tracked.item_id,
                &tracked.path,
                Some(&actual_qxh),
                &actual_sha,
                written_len,
            )?;

            bytes_restored_to_disk = bytes_restored_to_disk.saturating_add(written_len);
            files_hydrated = files_hydrated.saturating_add(1);
            db.update_migration_item_status(
                migration_id,
                &tracked.path,
                "completed",
                Some(&actual_qxh),
                Some(&actual_sha),
            )?;
        } else {
            db.update_migration_item_status(migration_id, &tracked.path, "completed", None, None)?;
        }

        if tracked.placeholder_state.is_always_keep() {
            pinned_paths.push(tracked.path.clone());
        }
        hydrated_paths.push(tracked.path.clone());
        files_migrated = files_migrated.saturating_add(1);
        processed_this_run = processed_this_run.saturating_add(1);
    }

    hydrated_paths.sort();
    hydrated_paths.dedup();
    pinned_paths.sort();
    pinned_paths.dedup();
    skipped_dirty_paths.sort();
    skipped_dirty_paths.dedup();

    db.finish_mode_migration(migration_id, "completed", Some(false))?;
    db.append_audit(
        "migrate_mode_complete",
        None,
        None,
        &format!(
            "completed migration '{}' ({} -> mirror): hydrated={} (cas={}, remote={}) verified={} restored={}B",
            migration_id,
            from_mode.as_str(),
            files_hydrated,
            files_hydrated_from_cas,
            files_hydrated_from_remote,
            hashes_verified,
            bytes_restored_to_disk
        ),
    )?;

    Ok(MigrationReport {
        migration_id: migration_id.to_string(),
        resumed_from_crash,
        from_mode,
        to_mode: SyncStorageMode::Mirror,
        files_migrated,
        files_dehydrated: 0,
        files_hydrated,
        files_hydrated_from_cas,
        files_hydrated_from_remote,
        files_pinned: pinned_paths.len(),
        files_skipped_dirty,
        files_evicted_lru: 0,
        files_replayed_on_recovery,
        cas_chunks_stored: 0,
        cas_chunks_reused: 0,
        bytes_reclaimed_on_disk: 0,
        bytes_restored_to_disk,
        hashes_verified,
        pinned_paths,
        dehydrated_paths: Vec::new(),
        hydrated_paths,
        skipped_dirty_paths,
    })
}
