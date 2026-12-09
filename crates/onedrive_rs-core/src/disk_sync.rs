use crate::db::{
    current_time_ns, PendingUpload, PlaceholderState, SyncDb, TrackedItem, STATE_DB_FILENAME,
};
use crate::graph::{
    DeltaAccumulator, DriveItem, FileFacet, FolderFacet, HashesFacet, ItemReference,
    UploadChunkResponse, UploadSessionState,
};
use crate::http_graph::{DownloadResult, HttpGraphClient, HttpGraphConfig};
use crate::local_sync::{load_ignore_rules, scan_directory_tree};
use crate::quickxorhash::quickxorhash_file;
use crate::sync_engine::{
    make_conflict_copy_path, plan_three_way_sync, ConflictSide, EntryKind, SyncAction, SyncConfig,
    SyncPlan,
};
use crate::CoreError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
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
}

/// Structured report returned by a live disk-to-Graph sync cycle.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiskSyncReport {
    pub root_dir: String,
    pub dry_run: bool,
    pub delta_pages_fetched: usize,
    pub delta_link: String,
    pub plan: SyncPlan,
    pub applied_actions: usize,
    pub chunks_uploaded: usize,
    pub uploads_resumed: usize,
    pub conflicts_412_resolved: usize,
    pub crashed: bool,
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
        let db = SyncDb::open(&config.db_path)?;
        let graph = HttpGraphClient::new(config.graph_config.clone())?;
        Ok(Self { config, db, graph })
    }

    /// Returns the local sync root directory.
    #[must_use]
    pub fn root_dir(&self) -> &Path {
        &self.config.root_dir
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

    /// Runs a clean full sync cycle against the configured Microsoft Graph server.
    pub fn sync_once(&mut self) -> Result<DiskSyncReport, CoreError> {
        self.sync_once_with_options(SyncRunOptions::default())
    }

    /// Runs a sync cycle with optional dry-run or crash-injection controls.
    pub fn sync_once_with_options(
        &mut self,
        opts: SyncRunOptions,
    ) -> Result<DiskSyncReport, CoreError> {
        let effective_ignore =
            load_ignore_rules(&self.config.root_dir, &self.config.sync_config.ignore_rules)?;
        let effective_config = SyncConfig {
            host_name: self.config.sync_config.host_name.clone(),
            ignore_rules: effective_ignore,
            validate_paths: self.config.sync_config.validate_paths,
        };

        // 1. Load persisted baseline & delta cursor from SQLite WAL DB.
        let tracked_items = self.db.list_items()?;
        let saved_delta_link = self.db.get_delta_link()?;
        let baseline = self.db.to_tree_snapshot()?;

        // 2. Seed DeltaAccumulator from tracked items when resuming an incremental delta token,
        //    then fetch all delta pages over live HTTP.
        let mut remote_acc = DeltaAccumulator::new();
        if saved_delta_link.is_some() {
            for item in &tracked_items {
                remote_acc
                    .items_by_id
                    .insert(item.item_id.clone(), tracked_to_drive_item(item));
            }
        }
        let delta_summary = self
            .graph
            .fetch_delta_into(&mut remote_acc, saved_delta_link.as_deref())?;
        let remote_snap = remote_acc.to_tree_snapshot();

        // 3. Scan local directory tree on disk and project Dehydrated placeholders so they
        //    are never misclassified as local deletions.
        let mut local_snap =
            scan_directory_tree(&self.config.root_dir, &effective_config.ignore_rules)?;
        for item in &tracked_items {
            if !item.is_dir
                && item.placeholder_state == PlaceholderState::Dehydrated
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
                dry_run: true,
                delta_pages_fetched: delta_summary.pages_fetched,
                delta_link: delta_summary.delta_link,
                plan,
                applied_actions: 0,
                chunks_uploaded: 0,
                uploads_resumed: 0,
                conflicts_412_resolved: 0,
                crashed: false,
            });
        }

        self.db.append_audit(
            "sync_start",
            None,
            None,
            &format!(
                "planned {} action(s), {} ignored, delta_pages={}",
                plan.actions.len(),
                plan.ignored.len(),
                delta_summary.pages_fetched
            ),
        )?;

        // Also update tracked metadata for any unchanged items that didn't require transfer
        // (e.g., identical file created independently on both sides, or fresh remote item_id).
        let mut applied_actions = 0usize;
        let mut chunks_uploaded = 0usize;
        let mut uploads_resumed = 0usize;
        let mut conflicts_412_resolved = 0usize;
        let mut crashed = false;

        let mut known_paths: BTreeSet<String> = BTreeSet::new();
        known_paths.extend(baseline.keys().cloned());
        known_paths.extend(local_snap.keys().cloned());
        known_paths.extend(remote_snap.keys().cloned());

        for action in &plan.actions {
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

            let step_outcome = self.execute_action(
                action,
                &remote_acc,
                &mut known_paths,
                &effective_config.host_name,
                opts.crash_after_chunks,
                &mut chunks_uploaded,
                &mut uploads_resumed,
                &mut conflicts_412_resolved,
            )?;

            if step_outcome == ActionOutcome::Crashed {
                crashed = true;
                break;
            }
            applied_actions += 1;
        }

        if !crashed {
            // Reconcile any converged items that existed identically on both sides without an action
            // (so their remote item_id / eTag / QuickXorHash are persisted in SQLite).
            for (path, remote_entry) in &remote_snap {
                if let Some(local_entry) = local_snap.get(path) {
                    if local_entry.kind == remote_entry.kind
                        && (local_entry.kind == EntryKind::Folder
                            || local_entry.hash == remote_entry.hash)
                        && self.db.get_item_by_path(path)?.is_none()
                    {
                        if let Some(id) = &remote_entry.item_id {
                            if let Some(di) = remote_acc.items_by_id.get(id) {
                                let tracked = self.drive_item_to_tracked(
                                    di,
                                    path,
                                    PlaceholderState::Hydrated,
                                );
                                self.db.upsert_item(&tracked)?;
                            }
                        }
                    }
                }
            }

            // Persist the pre-mutation delta_link atomically ONLY after clean completion!
            // Keeping the delta cursor from before our own uploads guarantees we never miss
            // concurrent writes made by other clients during our sync cycle.
            self.db.set_delta_link(Some(&delta_summary.delta_link))?;
            self.db.append_audit(
                "sync_complete",
                None,
                None,
                &format!(
                    "applied={applied_actions} chunks={chunks_uploaded} resumed={uploads_resumed} conflicts_412={conflicts_412_resolved}"
                ),
            )?;
        }

        Ok(DiskSyncReport {
            root_dir: self.config.root_dir.display().to_string(),
            dry_run: false,
            delta_pages_fetched: delta_summary.pages_fetched,
            delta_link: delta_summary.delta_link,
            plan,
            applied_actions,
            chunks_uploaded,
            uploads_resumed,
            conflicts_412_resolved,
            crashed,
        })
    }

    /// Transitions a cleanly synced `Hydrated` file to `Dehydrated` (Files On-Demand cloud-only placeholder).
    ///
    /// Refuses if the file is `Pinned` or has unsynced local edits.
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
        if item.placeholder_state == PlaceholderState::Pinned {
            return Err(CoreError::PlaceholderState {
                path: rel_path.to_string(),
                reason: "cannot dehydrate a pinned file; unpin first".into(),
            });
        }
        if item.placeholder_state == PlaceholderState::Dehydrated {
            return Ok(());
        }

        let local_path = join_rel(&self.config.root_dir, rel_path);
        if local_path.is_file() {
            let disk_hash = quickxorhash_file(&local_path)?;
            if item.quickxorhash.as_deref() != Some(disk_hash.as_str()) {
                return Err(CoreError::PlaceholderState {
                    path: rel_path.to_string(),
                    reason: "cannot dehydrate file with unsynced local modifications".into(),
                });
            }
            fs::remove_file(&local_path)?;
        }

        self.db
            .set_placeholder_state(rel_path, PlaceholderState::Dehydrated)?;
        self.db.append_audit(
            "dehydrate",
            Some(rel_path),
            Some(&item.item_id),
            "evicted local bytes; preserved cloud placeholder metadata",
        )?;
        Ok(())
    }

    /// Hydrates a tracked file from Microsoft Graph onto disk with streaming QuickXorHash verification.
    pub fn hydrate_file(&mut self, rel_path: &str) -> Result<DownloadResult, CoreError> {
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

        let local_path = join_rel(&self.config.root_dir, rel_path);
        let dl = self.graph.download_item_to_file(
            &item.item_id,
            &local_path,
            item.quickxorhash.as_deref(),
        )?;

        if item.placeholder_state == PlaceholderState::Dehydrated {
            item.placeholder_state = PlaceholderState::Hydrated;
        }
        item.size = dl.bytes_written;
        item.quickxorhash = Some(dl.quickxorhash.clone());
        let (mtime_ns, inode) = read_disk_meta(&local_path);
        item.mtime_ns = mtime_ns;
        item.local_inode = inode;
        self.db.upsert_item(&item)?;
        self.db.append_audit(
            "hydrate",
            Some(rel_path),
            Some(&item.item_id),
            &format!(
                "hydrated {} bytes (qxh={})",
                dl.bytes_written, dl.quickxorhash
            ),
        )?;
        Ok(dl)
    }

    /// Marks a tracked file as `Pinned` ("Always keep on this device"), hydrating first if needed.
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
        let local_path = join_rel(&self.config.root_dir, rel_path);
        if item.placeholder_state == PlaceholderState::Dehydrated || !local_path.is_file() {
            let _ = self.hydrate_file(rel_path)?;
        }
        self.db
            .set_placeholder_state(rel_path, PlaceholderState::Pinned)?;
        self.db.append_audit(
            "pin",
            Some(rel_path),
            Some(&item.item_id),
            "pinned item on device",
        )?;
        Ok(())
    }

    /// Unpins a `Pinned` file back to `Hydrated` (allowing future dehydration).
    pub fn unpin_file(&mut self, rel_path: &str) -> Result<(), CoreError> {
        let Some(item) = self.db.get_item_by_path(rel_path)? else {
            return Err(CoreError::PlaceholderState {
                path: rel_path.to_string(),
                reason: "item is not tracked in SQLite sync database".into(),
            });
        };
        if item.placeholder_state == PlaceholderState::Pinned {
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
        chunks_uploaded: &mut usize,
        uploads_resumed: &mut usize,
        conflicts_412_resolved: &mut usize,
    ) -> Result<ActionOutcome, CoreError> {
        match action {
            SyncAction::CreateLocalDir { path } => {
                fs::create_dir_all(join_rel(&self.config.root_dir, path))?;
                if let Some(di) = find_remote_item_by_path(remote_acc, path) {
                    let tracked = self.drive_item_to_tracked(di, path, PlaceholderState::Hydrated);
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
                let tracked = self.drive_item_to_tracked(&di, path, PlaceholderState::Hydrated);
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
                                if t.placeholder_state == PlaceholderState::Pinned {
                                    PlaceholderState::Pinned
                                } else {
                                    PlaceholderState::Hydrated
                                }
                            })
                            .unwrap_or(PlaceholderState::Hydrated);
                        let tracked = self.drive_item_to_tracked(&di, path, state);
                        self.db.upsert_item(&tracked)?;
                    }
                    Ok(UploadOutcome::CrashedMidUpload) => {
                        return Ok(ActionOutcome::Crashed);
                    }
                    Err(CoreError::PreconditionFailed { .. }) => {
                        // HTTP 412 optimistic concurrency conflict: preserve BOTH local & remote versions!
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
                if existing
                    .as_ref()
                    .is_some_and(|t| t.placeholder_state == PlaceholderState::Dehydrated)
                {
                    // Keep cloud-only placeholder dehydrated; refresh metadata in SQLite only.
                    if let Some(di) = remote_di {
                        let tracked =
                            self.drive_item_to_tracked(di, path, PlaceholderState::Dehydrated);
                        self.db.upsert_item(&tracked)?;
                        self.db.append_audit(
                            "placeholder_meta_refresh",
                            Some(path),
                            Some(&resolved_id),
                            "updated dehydrated placeholder metadata from remote",
                        )?;
                    }
                } else {
                    let local_path = join_rel(&self.config.root_dir, path);
                    let expected_qxh = if hash.is_empty() {
                        None
                    } else {
                        Some(hash.as_str())
                    };
                    let dl = self.graph.download_item_to_file(
                        &resolved_id,
                        &local_path,
                        expected_qxh,
                    )?;
                    let placeholder = existing
                        .as_ref()
                        .map(|t| t.placeholder_state)
                        .unwrap_or(PlaceholderState::Hydrated);
                    let tracked = if let Some(di) = remote_di {
                        self.drive_item_to_tracked(di, path, placeholder)
                    } else {
                        let (mtime_ns, inode) = read_disk_meta(&local_path);
                        TrackedItem {
                            item_id: resolved_id.clone(),
                            path: path.clone(),
                            parent_id: None,
                            etag: None,
                            ctag: None,
                            quickxorhash: Some(dl.quickxorhash.clone()),
                            size: dl.bytes_written,
                            mtime_ns,
                            is_dir: false,
                            placeholder_state: placeholder,
                            local_inode: inode,
                        }
                    };
                    self.db.upsert_item(&tracked)?;
                    self.db.append_audit(
                        "download",
                        Some(path),
                        Some(&resolved_id),
                        &format!("downloaded {} bytes", dl.bytes_written),
                    )?;
                }
            }
            SyncAction::RenameLocal {
                from,
                to,
                case_only,
            } => {
                let existing = self.db.get_item_by_path(from)?;
                let from_disk = join_rel(&self.config.root_dir, from);
                let to_disk = join_rel(&self.config.root_dir, to);
                if from_disk.exists() {
                    rename_path_safe(&from_disk, &to_disk, *case_only)?;
                }
                if let Some(di) = find_remote_item_by_path(remote_acc, to) {
                    let placeholder = existing
                        .as_ref()
                        .map(|t| t.placeholder_state)
                        .unwrap_or(PlaceholderState::Hydrated);
                    let tracked = self.drive_item_to_tracked(di, to, placeholder);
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
                let from_disk = join_rel(&self.config.root_dir, from);
                let to_disk = join_rel(&self.config.root_dir, to);
                if from_disk.exists() {
                    rename_path_safe(&from_disk, &to_disk, false)?;
                }
                if let Some(di) = find_remote_item_by_path(remote_acc, to) {
                    let placeholder = existing
                        .as_ref()
                        .map(|t| t.placeholder_state)
                        .unwrap_or(PlaceholderState::Hydrated);
                    let tracked = self.drive_item_to_tracked(di, to, placeholder);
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
                let tracked = self.drive_item_to_tracked(&updated, to, placeholder);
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
                let tracked = self.drive_item_to_tracked(&updated, to, placeholder);
                self.db.upsert_item(&tracked)?;
                self.db.append_audit(
                    "move_remote",
                    Some(to),
                    Some(&id),
                    &format!("{from} -> {to}"),
                )?;
            }
            SyncAction::DeleteLocal { path, kind } => {
                remove_entry(&join_rel(&self.config.root_dir, path), *kind)?;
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
                let src_disk = join_rel(&self.config.root_dir, src_rel);
                let conflict_disk = join_rel(&self.config.root_dir, conflict_copy_path);

                copy_file_atomic(&src_disk, &conflict_disk)?;
                known_paths.insert(conflict_copy_path.clone());

                // Upload local conflict copy to Graph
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
                let tracked_conflict = self.drive_item_to_tracked(
                    &uploaded_conflict,
                    conflict_copy_path,
                    PlaceholderState::Hydrated,
                );
                self.db.upsert_item(&tracked_conflict)?;

                if let Some(old_src) = local_source_path {
                    if old_src != path && src_disk.exists() {
                        fs::remove_file(&src_disk)?;
                    }
                }

                // Download authoritative remote version to `path`
                let remote_di = find_remote_item_by_path(remote_acc, path)
                    .cloned()
                    .map_or_else(|| self.graph.get_item_by_path(path), Ok)?;
                let expected = if remote_hash.is_empty() {
                    remote_di.quick_xor_hash()
                } else {
                    Some(remote_hash.as_str())
                };
                let dst_disk = join_rel(&self.config.root_dir, path);
                let _ = self
                    .graph
                    .download_item_to_file(&remote_di.id, &dst_disk, expected)?;
                let tracked_remote =
                    self.drive_item_to_tracked(&remote_di, path, PlaceholderState::Hydrated);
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
                    let tracked =
                        self.drive_item_to_tracked(&uploaded, path, PlaceholderState::Hydrated);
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
                    let dst_disk = join_rel(&self.config.root_dir, path);
                    let _ = self
                        .graph
                        .download_item_to_file(&remote_di.id, &dst_disk, expected)?;
                    let tracked =
                        self.drive_item_to_tracked(&remote_di, path, PlaceholderState::Hydrated);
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

        let src_disk = join_rel(&self.config.root_dir, path);
        let conflict_disk = join_rel(&self.config.root_dir, &conflict_copy);
        copy_file_atomic(&src_disk, &conflict_disk)?;

        // Upload preserved local copy to conflict path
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
            );
            self.db.upsert_item(&tracked_conflict)?;
        }

        // Download latest authoritative remote version
        let remote_di = self.graph.get_item_by_path(path)?;
        let _ = self.graph.download_item_to_file(
            &remote_di.id,
            &src_disk,
            remote_di.quick_xor_hash(),
        )?;
        let tracked_remote =
            self.drive_item_to_tracked(&remote_di, path, PlaceholderState::Hydrated);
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
        let local_path = join_rel(&self.config.root_dir, rel_path);
        let meta = fs::metadata(&local_path)?;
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

        // Chunked resumable upload session backed by SQLite `pending_uploads`.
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
                // Local file changed since previous incomplete upload; discard old session.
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
    ) -> TrackedItem {
        let local_path = join_rel(&self.config.root_dir, rel_path);
        let (mtime_ns, local_inode) = read_disk_meta(&local_path);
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
        }
    }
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

fn join_rel(root: &Path, rel: &str) -> PathBuf {
    let mut p = root.to_path_buf();
    for seg in rel.split('/') {
        if !seg.is_empty() {
            p.push(seg);
        }
    }
    p
}

fn read_disk_meta(path: &Path) -> (Option<i64>, Option<u64>) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return (None, None);
    };
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .and_then(|d| i64::try_from(d.as_nanos()).ok());
    let inode = extract_inode(&meta);
    (mtime_ns, inode)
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
