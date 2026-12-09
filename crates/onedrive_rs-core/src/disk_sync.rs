use crate::auth::TokenManager;
use crate::db::{
    current_time_ns, DriveRecord, PendingDownload, PendingUpload, PlaceholderState, SyncDb,
    TrackedItem, STATE_DB_FILENAME,
};
use crate::graph::{
    DeltaAccumulator, DriveItem, FileFacet, FolderFacet, HashesFacet, ItemReference,
    UploadChunkResponse, UploadSessionState,
};
use crate::http_graph::{
    download_part_path, DownloadResult, DriveTarget, HttpGraphClient, HttpGraphConfig,
    ResumableDownloadResult,
};
use crate::local_sync::{load_ignore_rules, load_sync_list, scan_directory_tree_with_report};
use crate::policy::SyncList;
use crate::quickxorhash::quickxorhash_file;
use crate::security::{
    apply_executable_bit, is_file_executable, preserve_permissions_before_rename,
    resolve_confined_path, SkippedLocalEntry,
};
use crate::sync_engine::{
    make_conflict_copy_path, plan_three_way_sync, ConflictSide, EntryKind, SyncAction, SyncConfig,
    SyncPlan,
};
use crate::transfer::{RateLimiter, TransferPool};
use crate::CoreError;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::UNIX_EPOCH;

/// Configuration for `DiskSyncClient`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiskSyncConfig {
    /// Local directory on disk being synchronized.
    pub root_dir: PathBuf,
    /// Path to the SQLite WAL sync state database.
    pub db_path: PathBuf,
    /// Three-way sync & conflict configuration.
    pub sync_config: SyncConfig,
    /// Microsoft Graph HTTP transport configuration.
    pub graph_config: HttpGraphConfig,
    /// When `true`, newly synced remote files are materialized as cloud-only (`CloudOnly`)
    /// metadata placeholders until explicitly hydrated via `hydrate_file`.
    #[serde(default)]
    pub files_on_demand: bool,
}

impl DiskSyncConfig {
    /// Constructs a default `DiskSyncConfig` storing `.onedrive-rs-state.db` inside `root_dir`.
    #[must_use]
    pub fn new(
        root_dir: impl Into<PathBuf>,
        host_name: impl Into<String>,
        graph_base_url: impl Into<String>,
    ) -> Self {
        let root = root_dir.into();
        let db_path = root.join(STATE_DB_FILENAME);
        Self {
            root_dir: root,
            db_path,
            sync_config: SyncConfig {
                host_name: host_name.into(),
                ..SyncConfig::default()
            },
            graph_config: HttpGraphConfig::with_base_url(graph_base_url),
            files_on_demand: false,
        }
    }

    /// Constructs a `DiskSyncConfig` targeting a specific OneDrive or SharePoint document library
    /// backed by a shared SQLite WAL database at `db_path`.
    #[must_use]
    pub fn for_drive(
        root_dir: impl Into<PathBuf>,
        db_path: impl Into<PathBuf>,
        host_name: impl Into<String>,
        graph_base_url: impl Into<String>,
        drive_target: DriveTarget,
    ) -> Self {
        let mut graph_config = HttpGraphConfig::with_base_url(graph_base_url);
        graph_config.drive_target = drive_target;
        Self {
            root_dir: root_dir.into(),
            db_path: db_path.into(),
            sync_config: SyncConfig {
                host_name: host_name.into(),
                ..SyncConfig::default()
            },
            graph_config,
            files_on_demand: false,
        }
    }
}

/// Optional execution controls for `DiskSyncClient::sync_once_with_options`.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncRunOptions {
    /// Plan only; do not mutate disk, SQLite state, or remote server.
    pub dry_run: bool,
    /// Fault-injection hook: abort mid-sync after committing this many actions.
    pub crash_after_actions: Option<usize>,
    /// Fault-injection hook: abort mid-chunked-upload after uploading this many chunks.
    pub crash_after_chunks: Option<usize>,
    /// Fault-injection hook: interrupt streaming downloads after writing this many bytes (keeping `.part`).
    pub crash_after_download_bytes: Option<u64>,
}

/// Structured report returned by a live disk-to-Graph sync cycle.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiskSyncReport {
    pub root_dir: String,
    #[serde(default)]
    pub drive_id: String,
    pub dry_run: bool,
    pub delta_pages_fetched: usize,
    pub delta_link: String,
    pub plan: SyncPlan,
    pub applied_actions: usize,
    pub chunks_uploaded: usize,
    pub uploads_resumed: usize,
    #[serde(default)]
    pub downloads_resumed: usize,
    #[serde(default)]
    pub downloads_etag_restarted: usize,
    #[serde(default)]
    pub concurrent_transfers: usize,
    #[serde(default)]
    pub cloud_only_placeholders_created: usize,
    pub conflicts_412_resolved: usize,
    #[serde(default)]
    pub resync_410_recovered: bool,
    #[serde(default)]
    pub selective_sync_evicted: usize,
    #[serde(default)]
    pub skipped_special_entries: Vec<SkippedLocalEntry>,
    pub crashed: bool,
}

/// Structured report returned by `DiskSyncClient::dehydrate_lru`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DehydrationReport {
    pub max_cache_bytes: u64,
    pub bytes_before: u64,
    pub bytes_after: u64,
    pub bytes_freed: u64,
    pub evicted_paths: Vec<String>,
    pub skipped_dirty_paths: Vec<String>,
    pub skipped_pinned_paths: Vec<String>,
}

/// Real on-disk + persistent SQLite WAL + live HTTP Microsoft Graph sync client.
pub struct DiskSyncClient {
    config: DiskSyncConfig,
    db: SyncDb,
    graph: HttpGraphClient,
}

impl DiskSyncClient {
    /// Opens (or initializes) a `DiskSyncClient` backed by a real directory and SQLite WAL DB.
    pub fn open(config: DiskSyncConfig) -> Result<Self, CoreError> {
        fs::create_dir_all(&config.root_dir)?;
        let drive_id = config.graph_config.drive_target.db_drive_id();
        let mut db = SyncDb::open_for_drive(&config.db_path, &drive_id)?;
        register_config_drive(&mut db, &config, &drive_id)?;
        let graph = HttpGraphClient::new(config.graph_config.clone())?;
        Ok(Self { config, db, graph })
    }

    /// Opens a `DiskSyncClient` sharing a `TokenManager` and optional upload/download rate limiters.
    pub fn open_with_shared(
        config: DiskSyncConfig,
        token_manager: Arc<TokenManager>,
        upload_limiter: Option<Arc<RateLimiter>>,
        download_limiter: Option<Arc<RateLimiter>>,
    ) -> Result<Self, CoreError> {
        fs::create_dir_all(&config.root_dir)?;
        let drive_id = config.graph_config.drive_target.db_drive_id();
        let mut db = SyncDb::open_for_drive(&config.db_path, &drive_id)?;
        register_config_drive(&mut db, &config, &drive_id)?;
        let graph = HttpGraphClient::with_shared_state(
            config.graph_config.clone(),
            token_manager,
            upload_limiter,
            download_limiter,
        )?;
        Ok(Self { config, db, graph })
    }

    /// Returns the local sync root directory.
    #[must_use]
    pub fn root_dir(&self) -> &Path {
        &self.config.root_dir
    }

    /// Returns the canonical SQLite `drive_id` for this client.
    #[must_use]
    pub fn drive_id(&self) -> &str {
        self.db.active_drive_id()
    }

    /// Immutable reference to the SQLite sync database.
    #[must_use]
    pub fn db(&self) -> &SyncDb {
        &self.db
    }

    /// Mutable reference to the SQLite sync database.
    pub fn db_mut(&mut self) -> &mut SyncDb {
        &mut self.db
    }

    /// Immutable reference to the HTTP Microsoft Graph client.
    #[must_use]
    pub fn graph(&self) -> &HttpGraphClient {
        &self.graph
    }

    /// Immutable reference to the client's configuration.
    #[must_use]
    pub fn config(&self) -> &DiskSyncConfig {
        &self.config
    }

    /// Updates the in-memory selective-sync `SyncList` rules for subsequent sync cycles.
    pub fn set_sync_list(&mut self, sync_list: SyncList) {
        self.config.sync_config.sync_list = sync_list;
    }

    /// Enables or disables Files On-Demand cloud-only mode for newly synced remote files.
    pub fn set_files_on_demand(&mut self, enabled: bool) {
        self.config.files_on_demand = enabled;
    }

    /// Records a deterministic access timestamp (`last_accessed_ns`) for LRU dehydration ordering.
    pub fn touch_file_access(
        &mut self,
        rel_path: &str,
        accessed_ns: i64,
    ) -> Result<bool, CoreError> {
        self.db.touch_item_access(rel_path, accessed_ns)
    }

    /// Runs a clean full sync cycle against the configured Microsoft Graph server.
    pub fn sync_once(&mut self) -> Result<DiskSyncReport, CoreError> {
        self.sync_once_with_options(SyncRunOptions::default())
    }

    /// Runs a sync cycle with optional dry-run or crash-injection controls.
    pub fn sync_once_with_options(
        &mut self,
        opts: SyncRunOptions,
    ) -> Result<DiskSyncReport, CoreError> {
        let drive_id = self.db.active_drive_id().to_string();
        let effective_ignore =
            load_ignore_rules(&self.config.root_dir, &self.config.sync_config.ignore_rules)?;
        let effective_sync_list =
            load_sync_list(&self.config.root_dir, &self.config.sync_config.sync_list)?;
        let sync_list_fp = effective_sync_list.fingerprint();
        let prev_sync_list_fp = self.db.get_sync_list_fingerprint()?;
        let sync_list_changed = prev_sync_list_fp.as_deref() != Some(sync_list_fp.as_str());

        let effective_config = SyncConfig {
            host_name: self.config.sync_config.host_name.clone(),
            ignore_rules: effective_ignore,
            sync_list: effective_sync_list,
            validate_paths: self.config.sync_config.validate_paths,
        };

        // 0. Selective-sync deselection: if previously tracked items are now excluded by `sync_list`,
        //    remove their local copies and untrack them cleanly WITHOUT sending remote DELETEs!
        let mut selective_sync_evicted = 0usize;
        if !opts.dry_run && !effective_config.sync_list.is_empty() {
            selective_sync_evicted =
                self.evict_deselected_local_items(&effective_config.sync_list)?;
        }

        // 1. Load persisted baseline & delta cursor from SQLite WAL DB (isolated per drive_id).
        let tracked_items = self.db.list_items()?;
        let saved_delta_link = self.db.get_delta_link()?;
        let baseline = self.db.to_tree_snapshot()?;

        // If `sync_list` changed (e.g. a folder was re-enabled), perform a full remote delta
        // enumeration so newly included items are discovered immediately.
        let effective_delta_cursor = if sync_list_changed {
            None
        } else {
            saved_delta_link.as_deref()
        };

        // 2. Seed DeltaAccumulator from tracked items when resuming an incremental delta token,
        //    then fetch all delta pages over live HTTP. Recover seamlessly on HTTP 410 Gone / resyncRequired!
        let mut remote_acc = DeltaAccumulator::new();
        if effective_delta_cursor.is_some() {
            for item in &tracked_items {
                remote_acc
                    .items_by_id
                    .insert(item.item_id.clone(), tracked_to_drive_item(item));
            }
        }
        let mut resync_410_recovered = false;
        let delta_summary = match self
            .graph
            .fetch_delta_into(&mut remote_acc, effective_delta_cursor)
        {
            Ok(summary) => summary,
            Err(CoreError::ResyncRequired { status, message }) => {
                resync_410_recovered = true;
                if !opts.dry_run {
                    self.db.append_audit(
                        "delta_410_resync_required",
                        None,
                        None,
                        &format!(
                            "HTTP {status} resyncRequired; performing full delta re-enumeration ({message})"
                        ),
                    )?;
                }
                remote_acc = DeltaAccumulator::new();
                self.graph.fetch_delta_into(&mut remote_acc, None)?
            }
            Err(e) => return Err(e),
        };
        let remote_snap = remote_acc.to_tree_snapshot_checked()?;

        // 3. Scan local directory tree on disk (skipping escaping symlinks, FIFOs, sockets, devices)
        //    and project CloudOnly / Dehydrated placeholders so they are never misclassified as local deletions.
        let (mut local_snap, skipped_special_entries) = scan_directory_tree_with_report(
            &self.config.root_dir,
            &effective_config.ignore_rules,
            &effective_config.sync_list,
        )?;
        for item in &tracked_items {
            if !item.is_dir
                && item.placeholder_state.is_cloud_only()
                && effective_config.sync_list.is_included(&item.path, false)
                && !local_snap.contains_key(&item.path)
            {
                local_snap.insert(item.path.clone(), item.to_sync_entry());
            }
        }

        // 4. Plan deterministic three-way sync actions.
        let plan = plan_three_way_sync(&baseline, &local_snap, &remote_snap, &effective_config);

        if opts.dry_run {
            return Ok(DiskSyncReport {
                root_dir: self.config.root_dir.display().to_string(),
                drive_id,
                dry_run: true,
                delta_pages_fetched: delta_summary.pages_fetched,
                delta_link: delta_summary.delta_link,
                plan,
                applied_actions: 0,
                chunks_uploaded: 0,
                uploads_resumed: 0,
                downloads_resumed: 0,
                downloads_etag_restarted: 0,
                concurrent_transfers: 0,
                cloud_only_placeholders_created: 0,
                conflicts_412_resolved: 0,
                resync_410_recovered,
                selective_sync_evicted,
                skipped_special_entries,
                crashed: false,
            });
        }

        for skipped in &skipped_special_entries {
            self.db.append_audit(
                "skip_special_entry",
                Some(&skipped.rel_path),
                None,
                &skipped.detail,
            )?;
        }

        self.db.append_audit(
            "sync_start",
            None,
            None,
            &format!(
                "drive={drive_id} planned {} action(s), {} ignored, delta_pages={}, resync_410={resync_410_recovered}, evicted={selective_sync_evicted}",
                plan.actions.len(),
                plan.ignored.len(),
                delta_summary.pages_fetched
            ),
        )?;

        let mut applied_actions = 0usize;
        let mut chunks_uploaded = 0usize;
        let mut uploads_resumed = 0usize;
        let mut downloads_resumed = 0usize;
        let mut downloads_etag_restarted = 0usize;
        let mut concurrent_transfers = 0usize;
        let mut cloud_only_placeholders_created = 0usize;
        let mut conflicts_412_resolved = 0usize;
        let mut crashed = false;

        let mut known_paths: BTreeSet<String> = BTreeSet::new();
        known_paths.extend(baseline.keys().cloned());
        known_paths.extend(local_snap.keys().cloned());
        known_paths.extend(remote_snap.keys().cloned());

        let allow_concurrent = self.graph.config().max_concurrent_transfers > 1
            && opts.crash_after_actions.is_none()
            && opts.crash_after_chunks.is_none()
            && opts.crash_after_download_bytes.is_none()
            && !self.config.files_on_demand;

        let mut idx = 0usize;
        while idx < plan.actions.len() {
            if let Some(limit) = opts.crash_after_actions {
                if applied_actions >= limit {
                    crashed = true;
                    self.db.append_audit(
                        "crash_injected",
                        None,
                        None,
                        &format!("simulated crash after {applied_actions} action(s)"),
                    )?;
                    break;
                }
            }

            // Execute consecutive eligible Download actions concurrently via bounded TransferPool!
            if allow_concurrent {
                if let Some(consumed) = self.try_execute_concurrent_downloads(
                    &plan.actions,
                    idx,
                    &remote_acc,
                    &mut downloads_resumed,
                    &mut downloads_etag_restarted,
                    &mut concurrent_transfers,
                )? {
                    applied_actions += consumed;
                    idx += consumed;
                    continue;
                }

                if let Some(consumed) = self.try_execute_concurrent_simple_uploads(
                    &plan.actions,
                    idx,
                    &mut known_paths,
                    &effective_config.host_name,
                    &mut chunks_uploaded,
                    &mut uploads_resumed,
                    &mut conflicts_412_resolved,
                    &mut concurrent_transfers,
                )? {
                    applied_actions += consumed;
                    idx += consumed;
                    continue;
                }
            }

            let Some(action) = plan.actions.get(idx) else {
                break;
            };
            let step_outcome = self.execute_action(
                action,
                &remote_acc,
                &mut known_paths,
                &effective_config.host_name,
                opts.crash_after_chunks,
                opts.crash_after_download_bytes,
                &mut chunks_uploaded,
                &mut uploads_resumed,
                &mut downloads_resumed,
                &mut downloads_etag_restarted,
                &mut cloud_only_placeholders_created,
                &mut conflicts_412_resolved,
            )?;

            if step_outcome == ActionOutcome::Crashed {
                crashed = true;
                break;
            }
            applied_actions += 1;
            idx += 1;
        }

        if !crashed {
            // Reconcile any converged items that existed identically on both sides without an action.
            for (path, remote_entry) in &remote_snap {
                if let Some(local_entry) = local_snap.get(path) {
                    if local_entry.kind == remote_entry.kind
                        && (local_entry.kind == EntryKind::Folder
                            || local_entry.hash == remote_entry.hash)
                    {
                        let existing_row = self.db.get_item_by_path(path)?;
                        let needs_upsert = match &existing_row {
                            None => true,
                            Some(row) => {
                                row.is_executable != local_entry.is_executable
                                    || row.etag != remote_entry.etag
                            }
                        };
                        if needs_upsert {
                            if let Some(id) = &remote_entry.item_id {
                                if let Some(di) = remote_acc.items_by_id.get(id) {
                                    let placeholder = existing_row
                                        .as_ref()
                                        .map(|r| r.placeholder_state)
                                        .unwrap_or(PlaceholderState::Hydrated);
                                    let tracked = self.drive_item_to_tracked(
                                        di,
                                        path,
                                        placeholder,
                                        local_entry.is_executable,
                                        existing_row.as_ref().and_then(|r| r.last_accessed_ns),
                                    );
                                    self.db.upsert_item(&tracked)?;
                                }
                            }
                        }
                    }
                }
            }

            // Persist the pre-mutation delta_link & sync_list fingerprint atomically ONLY after clean completion!
            self.db.set_delta_link(Some(&delta_summary.delta_link))?;
            self.db.set_sync_list_fingerprint(Some(&sync_list_fp))?;
            self.db.append_audit(
                "sync_complete",
                None,
                None,
                &format!(
                    "drive={drive_id} applied={applied_actions} chunks={chunks_uploaded} uploads_resumed={uploads_resumed} downloads_resumed={downloads_resumed} etag_restarted={downloads_etag_restarted} concurrent={concurrent_transfers} cloud_only={cloud_only_placeholders_created} conflicts_412={conflicts_412_resolved} resync_410={resync_410_recovered} evicted={selective_sync_evicted}"
                ),
            )?;
        }

        Ok(DiskSyncReport {
            root_dir: self.config.root_dir.display().to_string(),
            drive_id,
            dry_run: false,
            delta_pages_fetched: delta_summary.pages_fetched,
            delta_link: delta_summary.delta_link,
            plan,
            applied_actions,
            chunks_uploaded,
            uploads_resumed,
            downloads_resumed,
            downloads_etag_restarted,
            concurrent_transfers,
            cloud_only_placeholders_created,
            conflicts_412_resolved,
            resync_410_recovered,
            selective_sync_evicted,
            skipped_special_entries,
            crashed,
        })
    }

    fn try_execute_concurrent_downloads(
        &mut self,
        actions: &[SyncAction],
        start_idx: usize,
        remote_acc: &DeltaAccumulator,
        downloads_resumed: &mut usize,
        downloads_etag_restarted: &mut usize,
        concurrent_transfers: &mut usize,
    ) -> Result<Option<usize>, CoreError> {
        struct DownloadJob {
            path: String,
            resolved_id: String,
            local_path: PathBuf,
            expected_qxh: Option<String>,
            resume_etag: Option<String>,
            prev_exec: bool,
            placeholder: PlaceholderState,
        }

        let mut jobs: Vec<DownloadJob> = Vec::new();
        let mut cursor = start_idx;
        while let Some(SyncAction::Download {
            path,
            item_id,
            hash,
            ..
        }) = actions.get(cursor)
        {
            let existing = self.db.get_item_by_path(path)?;
            if existing
                .as_ref()
                .is_some_and(|t| t.placeholder_state.is_cloud_only())
            {
                break;
            }
            let remote_di = item_id
                .as_deref()
                .and_then(|id| remote_acc.items_by_id.get(id))
                .or_else(|| find_remote_item_by_path(remote_acc, path));
            let Some(resolved_id) = item_id.clone().or_else(|| remote_di.map(|d| d.id.clone()))
            else {
                break;
            };
            let local_path = resolve_confined_path(&self.config.root_dir, path)?;
            let pending_dl = self.db.get_pending_download(path)?;
            let resume_etag = pending_dl
                .as_ref()
                .and_then(|p| p.etag.clone())
                .or_else(|| remote_di.and_then(|d| d.etag.clone()));
            let expected_qxh = if hash.is_empty() {
                remote_di.and_then(|d| d.quick_xor_hash()).map(String::from)
            } else {
                Some(hash.clone())
            };
            jobs.push(DownloadJob {
                path: path.clone(),
                resolved_id,
                local_path,
                expected_qxh,
                resume_etag,
                prev_exec: existing.as_ref().is_some_and(|t| t.is_executable),
                placeholder: existing
                    .as_ref()
                    .map(|t| t.placeholder_state)
                    .unwrap_or(PlaceholderState::Hydrated),
            });
            cursor += 1;
        }

        if jobs.len() < 2 {
            return Ok(None);
        }

        let batch_len = jobs.len();
        let pool = TransferPool::new(self.graph.config().max_concurrent_transfers);
        let graph_ref = &self.graph;

        let outcomes = pool.execute(jobs, |job| {
            let res = graph_ref.download_item_resumable(
                &job.resolved_id,
                &job.local_path,
                job.expected_qxh.as_deref(),
                job.resume_etag.as_deref(),
                None,
            );
            (job, res)
        });

        let now_ns = current_time_ns();
        let mut upserts = Vec::with_capacity(batch_len);
        let mut audit_details: Vec<(String, String, String)> = Vec::with_capacity(batch_len);

        for (job, res) in outcomes {
            let dl = res?;
            if job.prev_exec {
                apply_executable_bit(&job.local_path, true)?;
            }
            if dl.resumed_from_offset > 0 {
                *downloads_resumed += 1;
            }
            if dl.restarted_due_to_etag_change {
                *downloads_etag_restarted += 1;
            }
            let _ = self.db.remove_pending_download(&job.path)?;

            let remote_di = remote_acc
                .items_by_id
                .get(&job.resolved_id)
                .or_else(|| find_remote_item_by_path(remote_acc, &job.path));
            let tracked = if let Some(di) = remote_di {
                let mut t = self.drive_item_to_tracked(
                    di,
                    &job.path,
                    job.placeholder,
                    job.prev_exec,
                    Some(now_ns),
                );
                if dl.restarted_due_to_etag_change {
                    if let Some(fresh_etag) = dl.etag.clone() {
                        t.etag = Some(fresh_etag);
                    }
                    t.quickxorhash = Some(dl.quickxorhash.clone());
                    t.size = dl.bytes_written;
                }
                t
            } else {
                let (mtime_ns, inode, is_exec) = read_disk_meta(&job.local_path);
                TrackedItem {
                    item_id: job.resolved_id.clone(),
                    path: job.path.clone(),
                    parent_id: None,
                    etag: dl.etag.clone(),
                    ctag: None,
                    quickxorhash: Some(dl.quickxorhash.clone()),
                    size: dl.bytes_written,
                    mtime_ns,
                    is_dir: false,
                    placeholder_state: job.placeholder,
                    local_inode: inode,
                    is_executable: job.prev_exec || is_exec,
                    last_accessed_ns: Some(now_ns),
                }
            };
            upserts.push(tracked);
            audit_details.push((
                job.path,
                job.resolved_id,
                format!(
                    "downloaded {} bytes (resumed_offset={}, etag_restart={})",
                    dl.bytes_written, dl.resumed_from_offset, dl.restarted_due_to_etag_change
                ),
            ));
        }

        let audit_refs: Vec<(&str, Option<&str>, Option<&str>, &str)> = audit_details
            .iter()
            .map(|(p, id, det)| {
                (
                    "download_concurrent",
                    Some(p.as_str()),
                    Some(id.as_str()),
                    det.as_str(),
                )
            })
            .collect();
        self.db
            .commit_sync_batch(&upserts, &[], None, &audit_refs)?;

        *concurrent_transfers += batch_len;
        Ok(Some(batch_len))
    }

    #[allow(clippy::too_many_arguments)]
    fn try_execute_concurrent_simple_uploads(
        &mut self,
        actions: &[SyncAction],
        start_idx: usize,
        known_paths: &mut BTreeSet<String>,
        host_name: &str,
        chunks_uploaded: &mut usize,
        uploads_resumed: &mut usize,
        conflicts_412_resolved: &mut usize,
        concurrent_transfers: &mut usize,
    ) -> Result<Option<usize>, CoreError> {
        struct SimpleUploadJob {
            path: String,
            local_path: PathBuf,
            if_match: Option<String>,
            placeholder: PlaceholderState,
        }

        let max_simple = self.graph.config().simple_upload_max_bytes;
        let mut jobs: Vec<SimpleUploadJob> = Vec::new();
        let mut cursor = start_idx;

        while let Some(SyncAction::Upload { path, .. }) = actions.get(cursor) {
            let local_path = resolve_confined_path(&self.config.root_dir, path)?;
            let Ok(meta) = fs::symlink_metadata(&local_path) else {
                break;
            };
            if !meta.is_file() || meta.len() > max_simple {
                break;
            }
            if self.db.get_pending_upload(path)?.is_some() {
                break;
            }
            let existing = self.db.get_item_by_path(path)?;
            let placeholder = existing
                .as_ref()
                .map(|t| {
                    if t.placeholder_state.is_always_keep() {
                        PlaceholderState::ALWAYS_KEEP
                    } else {
                        PlaceholderState::Hydrated
                    }
                })
                .unwrap_or(PlaceholderState::Hydrated);
            jobs.push(SimpleUploadJob {
                path: path.clone(),
                local_path,
                if_match: existing.and_then(|t| t.etag),
                placeholder,
            });
            cursor += 1;
        }

        if jobs.len() < 2 {
            return Ok(None);
        }

        let batch_len = jobs.len();
        let pool = TransferPool::new(self.graph.config().max_concurrent_transfers);
        let graph_ref = &self.graph;

        let outcomes = pool.execute(jobs, |job| {
            let result: Result<(DriveItem, u64), CoreError> = (|| {
                let bytes = fs::read(&job.local_path)?;
                let local_hash = crate::quickxorhash::quickxorhash_base64(&bytes);
                let item =
                    graph_ref.simple_upload_bytes(&job.path, &bytes, job.if_match.as_deref())?;
                if let Some(remote_hash) = item.quick_xor_hash() {
                    if remote_hash != local_hash {
                        return Err(CoreError::HashMismatch {
                            path: job.path.clone(),
                            expected: local_hash,
                            actual: remote_hash.to_string(),
                        });
                    }
                }
                Ok((item, bytes.len() as u64))
            })();
            (job, result)
        });

        let now_ns = current_time_ns();
        let mut upserts = Vec::with_capacity(batch_len);
        let mut audit_details: Vec<(String, String, String)> = Vec::with_capacity(batch_len);
        let mut conflict_paths: Vec<String> = Vec::new();

        for (job, res) in outcomes {
            match res {
                Ok((di, size)) => {
                    let tracked = self.drive_item_to_tracked(
                        &di,
                        &job.path,
                        job.placeholder,
                        false,
                        Some(now_ns),
                    );
                    audit_details.push((
                        job.path,
                        di.id,
                        format!("uploaded {size} bytes via concurrent simple PUT"),
                    ));
                    upserts.push(tracked);
                }
                Err(CoreError::PreconditionFailed { .. }) => {
                    conflict_paths.push(job.path);
                }
                Err(e) => return Err(e),
            }
        }

        if !upserts.is_empty() {
            let audit_refs: Vec<(&str, Option<&str>, Option<&str>, &str)> = audit_details
                .iter()
                .map(|(p, id, det)| {
                    (
                        "upload_simple_concurrent",
                        Some(p.as_str()),
                        Some(id.as_str()),
                        det.as_str(),
                    )
                })
                .collect();
            self.db
                .commit_sync_batch(&upserts, &[], None, &audit_refs)?;
        }

        for path in conflict_paths {
            self.resolve_412_conflict(
                &path,
                known_paths,
                host_name,
                chunks_uploaded,
                uploads_resumed,
            )?;
            *conflicts_412_resolved += 1;
        }

        *concurrent_transfers += batch_len;
        Ok(Some(batch_len))
    }

    fn evict_deselected_local_items(&mut self, sync_list: &SyncList) -> Result<usize, CoreError> {
        let tracked = self.db.list_items()?;
        let mut deselected_files: Vec<TrackedItem> = Vec::new();
        let mut deselected_dirs: Vec<TrackedItem> = Vec::new();

        for item in tracked {
            if !sync_list.is_included(&item.path, item.is_dir) {
                if item.is_dir {
                    deselected_dirs.push(item);
                } else {
                    deselected_files.push(item);
                }
            }
        }

        let mut evicted = 0usize;
        for file_item in deselected_files {
            if let Ok(local_path) = resolve_confined_path(&self.config.root_dir, &file_item.path) {
                if local_path.is_file() {
                    fs::remove_file(&local_path)?;
                }
            }
            let _ = self.db.delete_item_by_path(&file_item.path)?;
            self.db.append_audit(
                "selective_sync_evict",
                Some(&file_item.path),
                Some(&file_item.item_id),
                "removed local copy after folder/file excluded from sync_list (remote preserved)",
            )?;
            evicted += 1;
        }

        deselected_dirs.sort_by(|a, b| {
            b.path
                .matches('/')
                .count()
                .cmp(&a.path.matches('/').count())
                .then_with(|| b.path.cmp(&a.path))
        });
        for dir_item in deselected_dirs {
            if let Ok(local_path) = resolve_confined_path(&self.config.root_dir, &dir_item.path) {
                if local_path.is_dir() && fs::read_dir(&local_path)?.next().is_none() {
                    let _ = fs::remove_dir(&local_path);
                }
            }
            let _ = self.db.delete_item_by_path(&dir_item.path)?;
            self.db.append_audit(
                "selective_sync_evict",
                Some(&dir_item.path),
                Some(&dir_item.item_id),
                "removed local directory after exclusion from sync_list (remote preserved)",
            )?;
            evicted += 1;
        }

        self.prune_empty_deselected_dirs(&self.config.root_dir.clone(), sync_list)?;

        Ok(evicted)
    }

    fn prune_empty_deselected_dirs(
        &self,
        current: &Path,
        sync_list: &SyncList,
    ) -> Result<(), CoreError> {
        let mut children = Vec::new();
        for entry_res in fs::read_dir(current)? {
            let entry = entry_res?;
            children.push(entry.path());
        }
        children.sort();
        for path in children {
            let meta = fs::symlink_metadata(&path)?;
            if !meta.is_dir() {
                continue;
            }
            self.prune_empty_deselected_dirs(&path, sync_list)?;
            if let Ok(rel) = path.strip_prefix(&self.config.root_dir) {
                let rel_str = rel
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/");
                if !rel_str.is_empty()
                    && !sync_list.is_included(&rel_str, true)
                    && fs::read_dir(&path)?.next().is_none()
                {
                    let _ = fs::remove_dir(&path);
                }
            }
        }
        Ok(())
    }

    /// Transitions a cleanly synced `Hydrated` file to `CloudOnly` (`Dehydrated`) placeholder.
    ///
    /// **Zero Data Loss Invariant:** Refuses if the file is `AlwaysKeep` (`Pinned`), has a pending
    /// upload session, or has unsynced local modifications (QuickXorHash mismatch vs synced state).
    pub fn dehydrate_file(&mut self, rel_path: &str) -> Result<(), CoreError> {
        let Some(item) = self.db.get_item_by_path(rel_path)? else {
            return Err(CoreError::PlaceholderState {
                path: rel_path.to_string(),
                reason: "item is not tracked in SQLite sync database".into(),
            });
        };
        if item.is_dir {
            return Err(CoreError::PlaceholderState {
                path: rel_path.to_string(),
                reason: "cannot dehydrate a directory".into(),
            });
        }
        if item.placeholder_state.is_always_keep() {
            return Err(CoreError::PlaceholderState {
                path: rel_path.to_string(),
                reason: "cannot dehydrate a pinned (AlwaysKeep) file; unpin first".into(),
            });
        }
        if item.placeholder_state.is_cloud_only() {
            return Ok(());
        }
        if self.db.get_pending_upload(rel_path)?.is_some() {
            return Err(CoreError::PlaceholderState {
                path: rel_path.to_string(),
                reason: "cannot dehydrate file with an active pending upload".into(),
            });
        }

        let local_path = resolve_confined_path(&self.config.root_dir, rel_path)?;
        if local_path.is_file() {
            let disk_hash = quickxorhash_file(&local_path)?;
            if item.quickxorhash.as_deref() != Some(disk_hash.as_str()) {
                return Err(CoreError::PlaceholderState {
                    path: rel_path.to_string(),
                    reason: "cannot dehydrate file with unsynced local modifications".into(),
                });
            }
            // Capture executable bit before evicting local bytes so hydrate restores it!
            let was_exec = fs::symlink_metadata(&local_path)
                .ok()
                .is_some_and(|m| is_file_executable(&m));
            if was_exec && !item.is_executable {
                let mut updated = item.clone();
                updated.is_executable = true;
                self.db.upsert_item(&updated)?;
            }
            fs::remove_file(&local_path)?;
        }

        self.db
            .set_placeholder_state(rel_path, PlaceholderState::CLOUD_ONLY)?;
        self.db.append_audit(
            "dehydrate",
            Some(rel_path),
            Some(&item.item_id),
            "evicted local bytes; preserved cloud placeholder metadata",
        )?;
        Ok(())
    }

    /// Safe LRU dehydration reducing local hydrated cache footprint to at most `max_cache_bytes`.
    ///
    /// Evicts clean `Hydrated` files in strict deterministic LRU order (`last_accessed_ns ASC`,
    /// tie-broken by `path ASC`), while **GUARANTEEING**:
    /// - Locally dirty/unsynced files (hash mismatch or pending upload) are NEVER dehydrated.
    /// - `AlwaysKeep` (`Pinned`) files are NEVER dehydrated.
    pub fn dehydrate_lru(&mut self, max_cache_bytes: u64) -> Result<DehydrationReport, CoreError> {
        let tracked = self.db.list_items()?;
        let mut bytes_before = 0u64;
        let mut skipped_pinned_paths = Vec::new();
        let mut skipped_dirty_paths = Vec::new();
        let mut candidates: Vec<(i64, String, u64, TrackedItem)> = Vec::new();

        for item in tracked {
            if item.is_dir || item.placeholder_state.is_cloud_only() {
                continue;
            }
            let Ok(local_path) = resolve_confined_path(&self.config.root_dir, &item.path) else {
                continue;
            };
            let Ok(meta) = fs::symlink_metadata(&local_path) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let disk_len = meta.len();
            bytes_before = bytes_before.saturating_add(disk_len);

            if item.placeholder_state.is_always_keep() {
                skipped_pinned_paths.push(item.path.clone());
                continue;
            }

            let lru_key = item.last_accessed_ns.or(item.mtime_ns).unwrap_or(0);
            candidates.push((lru_key, item.path.clone(), disk_len, item));
        }

        skipped_pinned_paths.sort();

        // Deterministic LRU ordering: oldest access timestamp first, tie-broken lexicographically by path.
        candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        let mut current_bytes = bytes_before;
        let mut bytes_freed = 0u64;
        let mut evicted_paths = Vec::new();

        for (_lru_ns, path, disk_len, item) in candidates {
            if current_bytes <= max_cache_bytes {
                break;
            }
            let local_path = resolve_confined_path(&self.config.root_dir, &path)?;
            let has_pending_upload = self.db.get_pending_upload(&path)?.is_some();
            let disk_hash = quickxorhash_file(&local_path)?;
            let is_dirty =
                has_pending_upload || item.quickxorhash.as_deref() != Some(disk_hash.as_str());

            if is_dirty {
                skipped_dirty_paths.push(path.clone());
                self.db.append_audit(
                    "dehydrate_skip_dirty",
                    Some(&path),
                    Some(&item.item_id),
                    "protected unsynced local file from LRU dehydration",
                )?;
                continue;
            }

            self.dehydrate_file(&path)?;
            current_bytes = current_bytes.saturating_sub(disk_len);
            bytes_freed = bytes_freed.saturating_add(disk_len);
            evicted_paths.push(path);
        }

        skipped_dirty_paths.sort();

        self.db.append_audit(
            "dehydrate_lru_complete",
            None,
            None,
            &format!(
                "max_cache_bytes={max_cache_bytes} before={bytes_before} after={current_bytes} freed={bytes_freed} evicted={} skipped_dirty={} skipped_pinned={}",
                evicted_paths.len(),
                skipped_dirty_paths.len(),
                skipped_pinned_paths.len()
            ),
        )?;

        Ok(DehydrationReport {
            max_cache_bytes,
            bytes_before,
            bytes_after: current_bytes,
            bytes_freed,
            evicted_paths,
            skipped_dirty_paths,
            skipped_pinned_paths,
        })
    }

    /// Hydrates a tracked file from Microsoft Graph onto disk with streaming QuickXorHash verification
    /// and atomic temp-file swap.
    pub fn hydrate_file(&mut self, rel_path: &str) -> Result<DownloadResult, CoreError> {
        let res = self.hydrate_file_resumable(rel_path, None)?;
        Ok(DownloadResult {
            bytes_written: res.bytes_written,
            quickxorhash: res.quickxorhash,
        })
    }

    /// Hydrates a tracked file with HTTP `Range` + `If-Match` resumable download support.
    pub fn hydrate_file_resumable(
        &mut self,
        rel_path: &str,
        crash_after_bytes: Option<u64>,
    ) -> Result<ResumableDownloadResult, CoreError> {
        let Some(mut item) = self.db.get_item_by_path(rel_path)? else {
            return Err(CoreError::PlaceholderState {
                path: rel_path.to_string(),
                reason: "item is not tracked in SQLite sync database".into(),
            });
        };
        if item.is_dir {
            return Err(CoreError::PlaceholderState {
                path: rel_path.to_string(),
                reason: "cannot hydrate a directory".into(),
            });
        }

        let local_path = resolve_confined_path(&self.config.root_dir, rel_path)?;
        let pending_dl = self.db.get_pending_download(rel_path)?;
        let resume_etag = pending_dl
            .as_ref()
            .and_then(|p| p.etag.clone())
            .or_else(|| item.etag.clone());

        let dl = match self.graph.download_item_resumable(
            &item.item_id,
            &local_path,
            item.quickxorhash.as_deref(),
            resume_etag.as_deref(),
            crash_after_bytes,
        ) {
            Ok(d) => d,
            Err(CoreError::DownloadInterrupted {
                path,
                offset,
                reason,
            }) => {
                let part = download_part_path(&local_path);
                self.db.upsert_pending_download(&PendingDownload {
                    local_path: rel_path.to_string(),
                    item_id: item.item_id.clone(),
                    etag: resume_etag,
                    total_size: Some(item.size),
                    bytes_downloaded: offset,
                    expected_quickxorhash: item.quickxorhash.clone(),
                    part_path: part.display().to_string(),
                    updated_at_ns: current_time_ns(),
                })?;
                return Err(CoreError::DownloadInterrupted {
                    path,
                    offset,
                    reason,
                });
            }
            Err(e) => return Err(e),
        };

        let _ = self.db.remove_pending_download(rel_path)?;
        if item.is_executable {
            apply_executable_bit(&local_path, true)?;
        }

        if item.placeholder_state.is_cloud_only() {
            item.placeholder_state = PlaceholderState::Hydrated;
        }
        item.size = dl.bytes_written;
        item.quickxorhash = Some(dl.quickxorhash.clone());
        if let Some(ref etag) = dl.etag {
            item.etag = Some(etag.clone());
        }
        let (mtime_ns, inode, is_exec) = read_disk_meta(&local_path);
        item.mtime_ns = mtime_ns;
        item.local_inode = inode;
        item.is_executable = item.is_executable || is_exec;
        item.last_accessed_ns = Some(current_time_ns());
        self.db.upsert_item(&item)?;
        self.db.append_audit(
            "hydrate",
            Some(rel_path),
            Some(&item.item_id),
            &format!(
                "hydrated {} bytes (qxh={}, resumed_offset={}, etag_restart={})",
                dl.bytes_written,
                dl.quickxorhash,
                dl.resumed_from_offset,
                dl.restarted_due_to_etag_change
            ),
        )?;
        Ok(dl)
    }

    /// Marks a tracked file as `AlwaysKeep` (`Pinned`), hydrating first if needed.
    pub fn pin_file(&mut self, rel_path: &str) -> Result<(), CoreError> {
        let Some(item) = self.db.get_item_by_path(rel_path)? else {
            return Err(CoreError::PlaceholderState {
                path: rel_path.to_string(),
                reason: "item is not tracked in SQLite sync database".into(),
            });
        };
        if item.is_dir {
            return Err(CoreError::PlaceholderState {
                path: rel_path.to_string(),
                reason: "cannot pin a directory".into(),
            });
        }
        let local_path = resolve_confined_path(&self.config.root_dir, rel_path)?;
        if item.placeholder_state.is_cloud_only() || !local_path.is_file() {
            let _ = self.hydrate_file(rel_path)?;
        }
        self.db
            .set_placeholder_state(rel_path, PlaceholderState::ALWAYS_KEEP)?;
        self.db.append_audit(
            "pin",
            Some(rel_path),
            Some(&item.item_id),
            "pinned item on device (AlwaysKeep)",
        )?;
        Ok(())
    }

    /// Unpins an `AlwaysKeep` (`Pinned`) file back to `Hydrated` (allowing future dehydration).
    pub fn unpin_file(&mut self, rel_path: &str) -> Result<(), CoreError> {
        let Some(item) = self.db.get_item_by_path(rel_path)? else {
            return Err(CoreError::PlaceholderState {
                path: rel_path.to_string(),
                reason: "item is not tracked in SQLite sync database".into(),
            });
        };
        if item.placeholder_state.is_always_keep() {
            self.db
                .set_placeholder_state(rel_path, PlaceholderState::Hydrated)?;
            self.db.append_audit(
                "unpin",
                Some(rel_path),
                Some(&item.item_id),
                "unpinned item back to hydrated",
            )?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_action(
        &mut self,
        action: &SyncAction,
        remote_acc: &DeltaAccumulator,
        known_paths: &mut BTreeSet<String>,
        host_name: &str,
        crash_after_chunks: Option<usize>,
        crash_after_download_bytes: Option<u64>,
        chunks_uploaded: &mut usize,
        uploads_resumed: &mut usize,
        downloads_resumed: &mut usize,
        downloads_etag_restarted: &mut usize,
        cloud_only_placeholders_created: &mut usize,
        conflicts_412_resolved: &mut usize,
    ) -> Result<ActionOutcome, CoreError> {
        match action {
            SyncAction::CreateLocalDir { path } => {
                fs::create_dir_all(resolve_confined_path(&self.config.root_dir, path)?)?;
                if let Some(di) = find_remote_item_by_path(remote_acc, path) {
                    let tracked = self.drive_item_to_tracked(
                        di,
                        path,
                        PlaceholderState::Hydrated,
                        false,
                        Some(current_time_ns()),
                    );
                    self.db.upsert_item(&tracked)?;
                    self.db.append_audit(
                        "create_local_dir",
                        Some(path),
                        Some(&tracked.item_id),
                        "created local directory",
                    )?;
                }
            }
            SyncAction::CreateRemoteDir { path } => {
                let di = self.graph.create_folder(path)?;
                let tracked = self.drive_item_to_tracked(
                    &di,
                    path,
                    PlaceholderState::Hydrated,
                    false,
                    Some(current_time_ns()),
                );
                self.db.upsert_item(&tracked)?;
                self.db.append_audit(
                    "create_remote_dir",
                    Some(path),
                    Some(&tracked.item_id),
                    "created remote directory",
                )?;
            }
            SyncAction::Upload { path, .. } => {
                let existing_tracked = self.db.get_item_by_path(path)?;
                let if_match = existing_tracked.as_ref().and_then(|t| t.etag.as_deref());
                match self.upload_file_with_resume(
                    path,
                    if_match,
                    crash_after_chunks,
                    chunks_uploaded,
                    uploads_resumed,
                ) {
                    Ok(UploadOutcome::Completed(di)) => {
                        let state = existing_tracked
                            .as_ref()
                            .map(|t| {
                                if t.placeholder_state.is_always_keep() {
                                    PlaceholderState::ALWAYS_KEEP
                                } else {
                                    PlaceholderState::Hydrated
                                }
                            })
                            .unwrap_or(PlaceholderState::Hydrated);
                        let tracked = self.drive_item_to_tracked(
                            &di,
                            path,
                            state,
                            false,
                            Some(current_time_ns()),
                        );
                        self.db.upsert_item(&tracked)?;
                    }
                    Ok(UploadOutcome::CrashedMidUpload) => {
                        return Ok(ActionOutcome::Crashed);
                    }
                    Err(CoreError::PreconditionFailed { .. }) => {
                        self.resolve_412_conflict(
                            path,
                            known_paths,
                            host_name,
                            chunks_uploaded,
                            uploads_resumed,
                        )?;
                        *conflicts_412_resolved += 1;
                    }
                    Err(e) => return Err(e),
                }
            }
            SyncAction::Download {
                path,
                item_id,
                hash,
                ..
            } => {
                let remote_di = item_id
                    .as_deref()
                    .and_then(|id| remote_acc.items_by_id.get(id))
                    .or_else(|| find_remote_item_by_path(remote_acc, path));
                let resolved_id = item_id
                    .clone()
                    .or_else(|| remote_di.map(|d| d.id.clone()))
                    .ok_or_else(|| {
                        CoreError::DeltaProtocol(format!("missing remote item_id for '{path}'"))
                    })?;

                let existing = self.db.get_item_by_path(path)?;
                let prev_exec = existing.as_ref().is_some_and(|t| t.is_executable);
                if existing
                    .as_ref()
                    .is_some_and(|t| t.placeholder_state.is_cloud_only())
                {
                    if let Some(di) = remote_di {
                        let tracked = self.drive_item_to_tracked(
                            di,
                            path,
                            PlaceholderState::CLOUD_ONLY,
                            prev_exec,
                            existing.as_ref().and_then(|r| r.last_accessed_ns),
                        );
                        self.db.upsert_item(&tracked)?;
                        self.db.append_audit(
                            "placeholder_meta_refresh",
                            Some(path),
                            Some(&resolved_id),
                            "updated dehydrated placeholder metadata from remote",
                        )?;
                    }
                } else if existing.is_none() && self.config.files_on_demand {
                    // Files On-Demand cloud-only mode: materialize metadata placeholder in SQLite
                    // without downloading bytes until `hydrate_file` is requested!
                    if let Some(di) = remote_di {
                        let tracked = self.drive_item_to_tracked(
                            di,
                            path,
                            PlaceholderState::CLOUD_ONLY,
                            false,
                            None,
                        );
                        self.db.upsert_item(&tracked)?;
                        self.db.append_audit(
                            "placeholder_cloud_only_create",
                            Some(path),
                            Some(&resolved_id),
                            "created Files On-Demand CloudOnly placeholder (0 bytes on disk)",
                        )?;
                        *cloud_only_placeholders_created += 1;
                    }
                } else {
                    let local_path = resolve_confined_path(&self.config.root_dir, path)?;
                    let pending_dl = self.db.get_pending_download(path)?;
                    let resume_etag = pending_dl
                        .as_ref()
                        .and_then(|p| p.etag.clone())
                        .or_else(|| remote_di.and_then(|d| d.etag.clone()));
                    let expected_qxh = if hash.is_empty() {
                        remote_di.and_then(|d| d.quick_xor_hash())
                    } else {
                        Some(hash.as_str())
                    };
                    let dl = match self.graph.download_item_resumable(
                        &resolved_id,
                        &local_path,
                        expected_qxh,
                        resume_etag.as_deref(),
                        crash_after_download_bytes,
                    ) {
                        Ok(d) => d,
                        Err(CoreError::DownloadInterrupted { offset, .. }) => {
                            let part = download_part_path(&local_path);
                            self.db.upsert_pending_download(&PendingDownload {
                                local_path: path.clone(),
                                item_id: resolved_id.clone(),
                                etag: resume_etag,
                                total_size: remote_di.and_then(|d| d.size),
                                bytes_downloaded: offset,
                                expected_quickxorhash: expected_qxh.map(String::from),
                                part_path: part.display().to_string(),
                                updated_at_ns: current_time_ns(),
                            })?;
                            self.db.append_audit(
                                "download_interrupted",
                                Some(path),
                                Some(&resolved_id),
                                &format!("download interrupted at offset {offset}; .part kept for Range resume"),
                            )?;
                            return Ok(ActionOutcome::Crashed);
                        }
                        Err(e) => return Err(e),
                    };

                    let _ = self.db.remove_pending_download(path)?;
                    if dl.resumed_from_offset > 0 {
                        *downloads_resumed += 1;
                    }
                    if dl.restarted_due_to_etag_change {
                        *downloads_etag_restarted += 1;
                    }
                    if prev_exec {
                        apply_executable_bit(&local_path, true)?;
                    }
                    let placeholder = existing
                        .as_ref()
                        .map(|t| t.placeholder_state)
                        .unwrap_or(PlaceholderState::Hydrated);
                    let now_ns = current_time_ns();
                    let tracked = if let Some(di) = remote_di {
                        let mut t = self.drive_item_to_tracked(
                            di,
                            path,
                            placeholder,
                            prev_exec,
                            Some(now_ns),
                        );
                        if dl.restarted_due_to_etag_change {
                            if let Some(fresh_etag) = dl.etag.clone() {
                                t.etag = Some(fresh_etag);
                            }
                            t.quickxorhash = Some(dl.quickxorhash.clone());
                            t.size = dl.bytes_written;
                        }
                        t
                    } else {
                        let (mtime_ns, inode, is_exec) = read_disk_meta(&local_path);
                        TrackedItem {
                            item_id: resolved_id.clone(),
                            path: path.clone(),
                            parent_id: None,
                            etag: dl.etag.clone(),
                            ctag: None,
                            quickxorhash: Some(dl.quickxorhash.clone()),
                            size: dl.bytes_written,
                            mtime_ns,
                            is_dir: false,
                            placeholder_state: placeholder,
                            local_inode: inode,
                            is_executable: prev_exec || is_exec,
                            last_accessed_ns: Some(now_ns),
                        }
                    };
                    self.db.upsert_item(&tracked)?;
                    self.db.append_audit(
                        "download",
                        Some(path),
                        Some(&resolved_id),
                        &format!(
                            "downloaded {} bytes (resumed_offset={}, etag_restart={})",
                            dl.bytes_written,
                            dl.resumed_from_offset,
                            dl.restarted_due_to_etag_change
                        ),
                    )?;
                }
            }
            SyncAction::RenameLocal {
                from,
                to,
                case_only,
            } => {
                let existing = self.db.get_item_by_path(from)?;
                let prev_exec = existing.as_ref().is_some_and(|t| t.is_executable);
                let prev_accessed = existing.as_ref().and_then(|t| t.last_accessed_ns);
                let from_disk = resolve_confined_path(&self.config.root_dir, from)?;
                let to_disk = resolve_confined_path(&self.config.root_dir, to)?;
                if from_disk.exists() {
                    rename_path_safe(&from_disk, &to_disk, *case_only)?;
                }
                if let Some(di) = find_remote_item_by_path(remote_acc, to) {
                    let placeholder = existing
                        .as_ref()
                        .map(|t| t.placeholder_state)
                        .unwrap_or(PlaceholderState::Hydrated);
                    let tracked =
                        self.drive_item_to_tracked(di, to, placeholder, prev_exec, prev_accessed);
                    self.db.upsert_item(&tracked)?;
                } else if let Some(mut old) = existing {
                    old.path = to.clone();
                    self.db.upsert_item(&old)?;
                }
                self.db.append_audit(
                    "rename_local",
                    Some(to),
                    None,
                    &format!("{from} -> {to} (case_only={case_only})"),
                )?;
            }
            SyncAction::MoveLocal { from, to } => {
                let existing = self.db.get_item_by_path(from)?;
                let prev_exec = existing.as_ref().is_some_and(|t| t.is_executable);
                let prev_accessed = existing.as_ref().and_then(|t| t.last_accessed_ns);
                let from_disk = resolve_confined_path(&self.config.root_dir, from)?;
                let to_disk = resolve_confined_path(&self.config.root_dir, to)?;
                if from_disk.exists() {
                    rename_path_safe(&from_disk, &to_disk, false)?;
                }
                if let Some(di) = find_remote_item_by_path(remote_acc, to) {
                    let placeholder = existing
                        .as_ref()
                        .map(|t| t.placeholder_state)
                        .unwrap_or(PlaceholderState::Hydrated);
                    let tracked =
                        self.drive_item_to_tracked(di, to, placeholder, prev_exec, prev_accessed);
                    self.db.upsert_item(&tracked)?;
                } else if let Some(mut old) = existing {
                    old.path = to.clone();
                    self.db.upsert_item(&old)?;
                }
                self.db
                    .append_audit("move_local", Some(to), None, &format!("{from} -> {to}"))?;
            }
            SyncAction::RenameRemote {
                from,
                to,
                item_id,
                case_only,
            } => {
                let existing = self.db.get_item_by_path(from)?;
                let prev_exec = existing.as_ref().is_some_and(|t| t.is_executable);
                let prev_accessed = existing.as_ref().and_then(|t| t.last_accessed_ns);
                let id = item_id
                    .clone()
                    .or_else(|| existing.as_ref().map(|t| t.item_id.clone()))
                    .or_else(|| find_remote_item_by_path(remote_acc, from).map(|d| d.id.clone()))
                    .ok_or_else(|| {
                        CoreError::DeltaProtocol(format!("missing item_id to rename '{from}'"))
                    })?;
                let (_, new_name) = split_parent_name(to);
                let etag = existing.as_ref().and_then(|t| t.etag.as_deref());
                let updated =
                    self.graph
                        .rename_or_move_item(&id, Some(new_name), None, None, etag)?;
                let placeholder = existing
                    .as_ref()
                    .map(|t| t.placeholder_state)
                    .unwrap_or(PlaceholderState::Hydrated);
                let tracked =
                    self.drive_item_to_tracked(&updated, to, placeholder, prev_exec, prev_accessed);
                self.db.upsert_item(&tracked)?;
                self.db.append_audit(
                    "rename_remote",
                    Some(to),
                    Some(&id),
                    &format!("{from} -> {to} (case_only={case_only})"),
                )?;
            }
            SyncAction::MoveRemote { from, to, item_id } => {
                let existing = self.db.get_item_by_path(from)?;
                let prev_exec = existing.as_ref().is_some_and(|t| t.is_executable);
                let prev_accessed = existing.as_ref().and_then(|t| t.last_accessed_ns);
                let id = item_id
                    .clone()
                    .or_else(|| existing.as_ref().map(|t| t.item_id.clone()))
                    .or_else(|| find_remote_item_by_path(remote_acc, from).map(|d| d.id.clone()))
                    .ok_or_else(|| {
                        CoreError::DeltaProtocol(format!("missing item_id to move '{from}'"))
                    })?;
                let (new_parent, new_name) = split_parent_name(to);
                let etag = existing.as_ref().and_then(|t| t.etag.as_deref());
                let updated = self.graph.rename_or_move_item(
                    &id,
                    Some(new_name),
                    None,
                    Some(new_parent),
                    etag,
                )?;
                let placeholder = existing
                    .as_ref()
                    .map(|t| t.placeholder_state)
                    .unwrap_or(PlaceholderState::Hydrated);
                let tracked =
                    self.drive_item_to_tracked(&updated, to, placeholder, prev_exec, prev_accessed);
                self.db.upsert_item(&tracked)?;
                self.db.append_audit(
                    "move_remote",
                    Some(to),
                    Some(&id),
                    &format!("{from} -> {to}"),
                )?;
            }
            SyncAction::DeleteLocal { path, kind } => {
                remove_entry(&resolve_confined_path(&self.config.root_dir, path)?, *kind)?;
                let _ = self.db.delete_item_by_path(path)?;
                self.db
                    .append_audit("delete_local", Some(path), None, "deleted local item")?;
            }
            SyncAction::DeleteRemote { path, item_id, .. } => {
                let existing = self.db.get_item_by_path(path)?;
                let id = item_id
                    .clone()
                    .or_else(|| existing.as_ref().map(|t| t.item_id.clone()))
                    .or_else(|| find_remote_item_by_path(remote_acc, path).map(|d| d.id.clone()));
                if let Some(id_str) = id {
                    let etag = existing.as_ref().and_then(|t| t.etag.as_deref());
                    self.graph.delete_item(&id_str, etag)?;
                    self.db.append_audit(
                        "delete_remote",
                        Some(path),
                        Some(&id_str),
                        "deleted remote item",
                    )?;
                }
                let _ = self.db.delete_item_by_path(path)?;
            }
            SyncAction::ResolveEditEditConflict {
                path,
                local_source_path,
                conflict_copy_path,
                remote_hash,
                ..
            } => {
                let src_rel = local_source_path.as_deref().unwrap_or(path);
                let src_disk = resolve_confined_path(&self.config.root_dir, src_rel)?;
                let conflict_disk =
                    resolve_confined_path(&self.config.root_dir, conflict_copy_path)?;

                copy_file_atomic(&src_disk, &conflict_disk)?;
                known_paths.insert(conflict_copy_path.clone());

                let uploaded_conflict = match self.upload_file_with_resume(
                    conflict_copy_path,
                    None,
                    None,
                    chunks_uploaded,
                    uploads_resumed,
                )? {
                    UploadOutcome::Completed(di) => di,
                    UploadOutcome::CrashedMidUpload => return Ok(ActionOutcome::Crashed),
                };
                let now_ns = current_time_ns();
                let tracked_conflict = self.drive_item_to_tracked(
                    &uploaded_conflict,
                    conflict_copy_path,
                    PlaceholderState::Hydrated,
                    false,
                    Some(now_ns),
                );
                self.db.upsert_item(&tracked_conflict)?;

                if let Some(old_src) = local_source_path {
                    if old_src != path && src_disk.exists() {
                        fs::remove_file(&src_disk)?;
                    }
                }

                let remote_di = find_remote_item_by_path(remote_acc, path)
                    .cloned()
                    .map_or_else(|| self.graph.get_item_by_path(path), Ok)?;
                let expected = if remote_hash.is_empty() {
                    remote_di.quick_xor_hash()
                } else {
                    Some(remote_hash.as_str())
                };
                let dst_disk = resolve_confined_path(&self.config.root_dir, path)?;
                let _ = self
                    .graph
                    .download_item_to_file(&remote_di.id, &dst_disk, expected)?;
                let tracked_remote = self.drive_item_to_tracked(
                    &remote_di,
                    path,
                    PlaceholderState::Hydrated,
                    false,
                    Some(now_ns),
                );
                self.db.upsert_item(&tracked_remote)?;
                self.db.append_audit(
                    "conflict_edit_edit",
                    Some(path),
                    Some(&remote_di.id),
                    &format!("preserved local edit as '{conflict_copy_path}'"),
                )?;
            }
            SyncAction::ResolveEditDeleteConflict {
                path,
                surviving_side,
                hash,
            } => match surviving_side {
                ConflictSide::Local => {
                    let uploaded = match self.upload_file_with_resume(
                        path,
                        None,
                        crash_after_chunks,
                        chunks_uploaded,
                        uploads_resumed,
                    )? {
                        UploadOutcome::Completed(di) => di,
                        UploadOutcome::CrashedMidUpload => return Ok(ActionOutcome::Crashed),
                    };
                    let tracked = self.drive_item_to_tracked(
                        &uploaded,
                        path,
                        PlaceholderState::Hydrated,
                        false,
                        Some(current_time_ns()),
                    );
                    self.db.upsert_item(&tracked)?;
                    self.db.append_audit(
                        "conflict_edit_delete",
                        Some(path),
                        Some(&tracked.item_id),
                        "re-uploaded surviving local edit",
                    )?;
                }
                ConflictSide::Remote => {
                    let remote_di = find_remote_item_by_path(remote_acc, path)
                        .cloned()
                        .map_or_else(|| self.graph.get_item_by_path(path), Ok)?;
                    let expected = if hash.is_empty() {
                        remote_di.quick_xor_hash()
                    } else {
                        Some(hash.as_str())
                    };
                    let dst_disk = resolve_confined_path(&self.config.root_dir, path)?;
                    let _ = self
                        .graph
                        .download_item_to_file(&remote_di.id, &dst_disk, expected)?;
                    let tracked = self.drive_item_to_tracked(
                        &remote_di,
                        path,
                        PlaceholderState::Hydrated,
                        false,
                        Some(current_time_ns()),
                    );
                    self.db.upsert_item(&tracked)?;
                    self.db.append_audit(
                        "conflict_edit_delete",
                        Some(path),
                        Some(&tracked.item_id),
                        "restored surviving remote edit",
                    )?;
                }
            },
            SyncAction::RejectInvalidPath { path, reason } => {
                self.db
                    .append_audit("reject_invalid_path", Some(path), None, reason)?;
            }
        }
        Ok(ActionOutcome::Completed)
    }

    fn resolve_412_conflict(
        &mut self,
        path: &str,
        known_paths: &mut BTreeSet<String>,
        host_name: &str,
        chunks_uploaded: &mut usize,
        uploads_resumed: &mut usize,
    ) -> Result<(), CoreError> {
        let conflict_copy = make_conflict_copy_path(path, host_name, known_paths);
        known_paths.insert(conflict_copy.clone());

        let src_disk = resolve_confined_path(&self.config.root_dir, path)?;
        let conflict_disk = resolve_confined_path(&self.config.root_dir, &conflict_copy)?;
        copy_file_atomic(&src_disk, &conflict_disk)?;
        let now_ns = current_time_ns();

        if let UploadOutcome::Completed(conflict_di) = self.upload_file_with_resume(
            &conflict_copy,
            None,
            None,
            chunks_uploaded,
            uploads_resumed,
        )? {
            let tracked_conflict = self.drive_item_to_tracked(
                &conflict_di,
                &conflict_copy,
                PlaceholderState::Hydrated,
                false,
                Some(now_ns),
            );
            self.db.upsert_item(&tracked_conflict)?;
        }

        let remote_di = self.graph.get_item_by_path(path)?;
        let _ = self.graph.download_item_to_file(
            &remote_di.id,
            &src_disk,
            remote_di.quick_xor_hash(),
        )?;
        let tracked_remote = self.drive_item_to_tracked(
            &remote_di,
            path,
            PlaceholderState::Hydrated,
            false,
            Some(now_ns),
        );
        self.db.upsert_item(&tracked_remote)?;
        self.db.append_audit(
            "conflict_412",
            Some(path),
            Some(&remote_di.id),
            &format!("HTTP 412 eTag conflict resolved; local saved as '{conflict_copy}'"),
        )?;
        Ok(())
    }

    fn upload_file_with_resume(
        &mut self,
        rel_path: &str,
        if_match_etag: Option<&str>,
        crash_after_chunks: Option<usize>,
        chunks_uploaded: &mut usize,
        uploads_resumed: &mut usize,
    ) -> Result<UploadOutcome, CoreError> {
        let local_path = resolve_confined_path(&self.config.root_dir, rel_path)?;
        let meta = fs::symlink_metadata(&local_path)?;
        if !meta.is_file() {
            return Err(CoreError::SecurityViolation {
                path: rel_path.to_string(),
                reason: "refusing to upload non-regular file or symlink".into(),
            });
        }
        let total_size = meta.len();
        let local_hash = quickxorhash_file(&local_path)?;

        let existing_pending = self.db.get_pending_upload(rel_path)?;
        let use_chunked =
            total_size > self.graph.config().simple_upload_max_bytes || existing_pending.is_some();

        if !use_chunked {
            let bytes = fs::read(&local_path)?;
            let item = self
                .graph
                .simple_upload_bytes(rel_path, &bytes, if_match_etag)?;
            if let Some(remote_hash) = item.quick_xor_hash() {
                if remote_hash != local_hash {
                    return Err(CoreError::HashMismatch {
                        path: rel_path.to_string(),
                        expected: local_hash,
                        actual: remote_hash.to_string(),
                    });
                }
            }
            self.db.append_audit(
                "upload_simple",
                Some(rel_path),
                Some(&item.id),
                &format!("uploaded {total_size} bytes via simple PUT"),
            )?;
            return Ok(UploadOutcome::Completed(Box::new(item)));
        }

        let chunk_size = self.graph.config().upload_chunk_size;
        let mut state: Option<UploadSessionState> = None;

        if let Some(pending) = existing_pending {
            if pending.total_size == total_size && pending.quickxorhash == local_hash {
                match self.graph.get_upload_session_status(&pending.upload_url) {
                    Ok(server_status) => {
                        let mut resumed = UploadSessionState::start(
                            rel_path.to_string(),
                            &server_status,
                            total_size,
                            pending.chunk_size,
                            local_hash.clone(),
                        )?;
                        resumed.resume_from_status(&server_status)?;
                        self.db
                            .update_pending_upload_offset(rel_path, resumed.bytes_acknowledged)?;
                        self.db.append_audit(
                            "upload_resume",
                            Some(rel_path),
                            None,
                            &format!(
                                "resuming upload session at offset {}/{total_size}",
                                resumed.bytes_acknowledged
                            ),
                        )?;
                        *uploads_resumed += 1;
                        state = Some(resumed);
                    }
                    Err(CoreError::GraphApi { status: 404, .. }) => {
                        let _ = self.db.remove_pending_upload(rel_path)?;
                    }
                    Err(e) => return Err(e),
                }
            } else {
                let _ = self.graph.cancel_upload_session(&pending.upload_url);
                let _ = self.db.remove_pending_upload(rel_path)?;
            }
        }

        let mut session_state = match state {
            Some(s) => s,
            None => {
                let session = self.graph.create_upload_session(rel_path, if_match_etag)?;
                let now_ns = current_time_ns();
                let pending_row = PendingUpload {
                    upload_url: session.upload_url.clone(),
                    local_path: rel_path.to_string(),
                    total_size,
                    next_offset: 0,
                    chunk_size,
                    quickxorhash: local_hash.clone(),
                    expiration_date_time: session.expiration_date_time.clone(),
                    created_at_ns: now_ns,
                    updated_at_ns: now_ns,
                };
                self.db.upsert_pending_upload(&pending_row)?;
                UploadSessionState::start(
                    rel_path.to_string(),
                    &session,
                    total_size,
                    chunk_size,
                    local_hash.clone(),
                )?
            }
        };

        let mut file = File::open(&local_path)?;
        let mut chunks_this_upload = 0usize;
        let mut final_item: Option<DriveItem> = None;

        while let Some(range) = session_state.next_chunk() {
            if let Some(limit) = crash_after_chunks {
                if chunks_this_upload >= limit {
                    self.db.append_audit(
                        "upload_crash_injected",
                        Some(rel_path),
                        None,
                        &format!(
                            "simulated crash mid-upload at offset {}/{total_size}",
                            session_state.bytes_acknowledged
                        ),
                    )?;
                    return Ok(UploadOutcome::CrashedMidUpload);
                }
            }

            let chunk_len = usize::try_from(range.len()).map_err(|_| {
                CoreError::InvalidRange("chunk size exceeds addressable usize".into())
            })?;
            let mut buf = vec![0u8; chunk_len];
            file.seek(SeekFrom::Start(range.start))?;
            file.read_exact(&mut buf)?;

            let resp =
                self.graph
                    .upload_chunk(&session_state.upload_url, range, total_size, &buf)?;

            match resp {
                UploadChunkResponse::Accepted {
                    next_expected_ranges,
                } => {
                    session_state.apply_response(UploadChunkResponse::Accepted {
                        next_expected_ranges,
                    })?;
                    self.db
                        .update_pending_upload_offset(rel_path, session_state.bytes_acknowledged)?;
                    self.db.append_audit(
                        "upload_chunk",
                        Some(rel_path),
                        None,
                        &format!(
                            "uploaded chunk {}-{}/{total_size} (acked={})",
                            range.start, range.end_inclusive, session_state.bytes_acknowledged
                        ),
                    )?;
                }
                UploadChunkResponse::Completed { item } => {
                    let completed_clone = (*item).clone();
                    session_state.apply_response(UploadChunkResponse::Completed { item })?;
                    final_item = Some(completed_clone);
                }
            }

            chunks_this_upload += 1;
            *chunks_uploaded += 1;
        }

        let item = match final_item {
            Some(it) => it,
            None => self.graph.get_item_by_path(rel_path)?,
        };

        let _ = self.db.remove_pending_upload(rel_path)?;
        self.db.append_audit(
            "upload_chunked_complete",
            Some(rel_path),
            Some(&item.id),
            &format!("completed chunked upload ({total_size} bytes, qxh={local_hash})"),
        )?;
        Ok(UploadOutcome::Completed(Box::new(item)))
    }

    fn drive_item_to_tracked(
        &self,
        di: &DriveItem,
        rel_path: &str,
        placeholder_state: PlaceholderState,
        preserve_exec: bool,
        last_accessed_ns: Option<i64>,
    ) -> TrackedItem {
        let (mtime_ns, local_inode, disk_exec) =
            match resolve_confined_path(&self.config.root_dir, rel_path) {
                Ok(local_path) => read_disk_meta(&local_path),
                Err(_) => (None, None, false),
            };
        let is_dir = di.folder.is_some() && di.file.is_none();
        TrackedItem {
            item_id: di.id.clone(),
            path: rel_path.to_string(),
            parent_id: di.parent_reference.as_ref().and_then(|p| p.id.clone()),
            etag: di.etag.clone(),
            ctag: di.ctag.clone(),
            quickxorhash: di.quick_xor_hash().map(String::from),
            size: di.size.unwrap_or(0),
            mtime_ns,
            is_dir,
            placeholder_state,
            local_inode,
            is_executable: !is_dir && (disk_exec || preserve_exec),
            last_accessed_ns: last_accessed_ns.or(mtime_ns),
        }
    }
}

/// Manages multiple isolated OneDrive and SharePoint document libraries sharing a single
/// SQLite WAL database, a single OAuth2 `TokenManager`, and optional shared bandwidth caps.
pub struct MultiDriveManager {
    db_path: PathBuf,
    token_manager: Arc<TokenManager>,
    upload_limiter: Option<Arc<RateLimiter>>,
    download_limiter: Option<Arc<RateLimiter>>,
    drives: BTreeMap<String, DiskSyncClient>,
}

impl MultiDriveManager {
    /// Creates a new `MultiDriveManager` backed by a single SQLite WAL file at `db_path`.
    #[must_use]
    pub fn new(
        db_path: impl Into<PathBuf>,
        token_manager: Arc<TokenManager>,
        max_upload_bps: Option<u64>,
        max_download_bps: Option<u64>,
    ) -> Self {
        let upload_limiter = max_upload_bps
            .filter(|&bps| bps > 0)
            .map(|bps| Arc::new(RateLimiter::new(bps, None)));
        let download_limiter = max_download_bps
            .filter(|&bps| bps > 0)
            .map(|bps| Arc::new(RateLimiter::new(bps, None)));
        Self {
            db_path: db_path.into(),
            token_manager,
            upload_limiter,
            download_limiter,
            drives: BTreeMap::new(),
        }
    }

    /// Registers a drive (personal OneDrive or SharePoint document library) and opens its
    /// isolated `DiskSyncClient` inside the shared SQLite WAL database.
    pub fn add_drive(&mut self, mut config: DiskSyncConfig) -> Result<String, CoreError> {
        config.db_path = self.db_path.clone();
        let client = DiskSyncClient::open_with_shared(
            config,
            Arc::clone(&self.token_manager),
            self.upload_limiter.clone(),
            self.download_limiter.clone(),
        )?;
        let drive_id = client.drive_id().to_string();
        self.drives.insert(drive_id.clone(), client);
        Ok(drive_id)
    }

    /// Returns the deterministic sorted list of registered drive IDs.
    #[must_use]
    pub fn drive_ids(&self) -> Vec<String> {
        self.drives.keys().cloned().collect()
    }

    /// Returns an immutable handle to a managed drive client.
    #[must_use]
    pub fn drive(&self, drive_id: &str) -> Option<&DiskSyncClient> {
        self.drives.get(drive_id)
    }

    /// Returns a mutable handle to a managed drive client.
    pub fn drive_mut(&mut self, drive_id: &str) -> Option<&mut DiskSyncClient> {
        self.drives.get_mut(drive_id)
    }

    /// Runs `sync_once` for a single managed drive.
    pub fn sync_drive(&mut self, drive_id: &str) -> Result<DiskSyncReport, CoreError> {
        let Some(client) = self.drives.get_mut(drive_id) else {
            return Err(CoreError::DriveNotFound {
                drive_id: drive_id.to_string(),
            });
        };
        client.sync_once()
    }

    /// Deterministically syncs every registered drive in `drive_id ASC` order.
    pub fn sync_all(&mut self) -> Result<BTreeMap<String, DiskSyncReport>, CoreError> {
        let mut reports = BTreeMap::new();
        for (drive_id, client) in &mut self.drives {
            let report = client.sync_once()?;
            reports.insert(drive_id.clone(), report);
        }
        Ok(reports)
    }

    /// Returns the shared OAuth2 `TokenManager`.
    #[must_use]
    pub fn token_manager(&self) -> &Arc<TokenManager> {
        &self.token_manager
    }
}

fn register_config_drive(
    db: &mut SyncDb,
    config: &DiskSyncConfig,
    drive_id: &str,
) -> Result<(), CoreError> {
    db.register_drive(&DriveRecord {
        drive_id: drive_id.to_string(),
        site_id: config.graph_config.drive_target.site_id().map(String::from),
        display_name: drive_id.to_string(),
        local_root: config.root_dir.display().to_string(),
        delta_link: None,
        sync_list_fingerprint: None,
        files_on_demand: config.files_on_demand,
        created_at_ns: current_time_ns(),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActionOutcome {
    Completed,
    Crashed,
}

enum UploadOutcome {
    Completed(Box<DriveItem>),
    CrashedMidUpload,
}

fn tracked_to_drive_item(item: &TrackedItem) -> DriveItem {
    let (parent, name) = split_parent_name(&item.path);
    let parent_path = if parent.is_empty() {
        "/drive/root:".to_string()
    } else {
        format!("/drive/root:/{parent}")
    };
    DriveItem {
        id: item.item_id.clone(),
        name: name.to_string(),
        etag: item.etag.clone(),
        ctag: item.ctag.clone(),
        size: Some(item.size),
        file: if item.is_dir {
            None
        } else {
            Some(FileFacet {
                mime_type: None,
                hashes: Some(HashesFacet {
                    quick_xor_hash: item.quickxorhash.clone(),
                    sha1_hash: None,
                    sha256_hash: None,
                }),
            })
        },
        folder: if item.is_dir {
            Some(FolderFacet { child_count: None })
        } else {
            None
        },
        deleted: None,
        parent_reference: Some(ItemReference {
            drive_id: None,
            id: item.parent_id.clone(),
            path: Some(parent_path),
        }),
        last_modified_date_time: None,
    }
}

fn find_remote_item_by_path<'a>(acc: &'a DeltaAccumulator, path: &str) -> Option<&'a DriveItem> {
    acc.items_by_id
        .values()
        .find(|it| !it.is_deleted() && it.relative_path().as_deref() == Some(path))
}

fn split_parent_name(path: &str) -> (&str, &str) {
    match path.rsplit_once('/') {
        Some((p, n)) => (p, n),
        None => ("", path),
    }
}

fn read_disk_meta(path: &Path) -> (Option<i64>, Option<u64>, bool) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return (None, None, false);
    };
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .and_then(|d| i64::try_from(d.as_nanos()).ok());
    let inode = extract_inode(&meta);
    let is_exec = is_file_executable(&meta);
    (mtime_ns, inode, is_exec)
}

#[cfg(unix)]
fn extract_inode(meta: &fs::Metadata) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    Some(meta.ino())
}

#[cfg(not(unix))]
fn extract_inode(_meta: &fs::Metadata) -> Option<u64> {
    None
}

fn copy_file_atomic(src: &Path, dst: &Path) -> Result<(), CoreError> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    let src_exec = fs::symlink_metadata(src)
        .ok()
        .is_some_and(|m| is_file_executable(&m));
    let bytes = fs::read(src)?;
    let file_name = dst
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let tmp_path = dst.with_file_name(format!(".onedrive-rs-tmp-{file_name}"));
    {
        let mut f = File::create(&tmp_path)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
    }
    preserve_permissions_before_rename(dst, &tmp_path, src_exec)?;
    fs::rename(&tmp_path, dst)?;
    Ok(())
}

fn rename_path_safe(from: &Path, to: &Path, case_only: bool) -> Result<(), CoreError> {
    if let Some(parent) = to.parent() {
        fs::create_dir_all(parent)?;
    }
    if case_only {
        let tmp_name = format!(
            ".onedrive-rs-tmp-case-{}",
            from.file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "item".to_string())
        );
        let tmp_path = from.with_file_name(tmp_name);
        fs::rename(from, &tmp_path)?;
        fs::rename(&tmp_path, to)?;
    } else {
        fs::rename(from, to)?;
    }
    Ok(())
}

fn remove_entry(path: &Path, kind: EntryKind) -> Result<(), CoreError> {
    if !path.exists() {
        return Ok(());
    }
    match kind {
        EntryKind::File => fs::remove_file(path)?,
        EntryKind::Folder => {
            if fs::read_dir(path)?.next().is_none() {
                fs::remove_dir(path)?;
            }
        }
    }
    Ok(())
}
