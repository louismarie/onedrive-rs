use crate::graph::{
    ByteRange, DeletedFacet, DeltaAccumulator, DeltaPage, DriveItem, FileFacet, FolderFacet,
    HashesFacet, ItemReference, UploadChunkResponse, UploadSession, UPLOAD_CHUNK_ALIGNMENT,
};
use crate::journal::{RecoveryReport, SyncJournal};
use crate::policy::normalize_rel_path;
use crate::quickxorhash::quickxorhash_base64;
use crate::sync_engine::{
    plan_three_way_sync, ConflictSide, EntryKind, SyncAction, SyncConfig, SyncEntry, SyncPlan,
    TreeSnapshot,
};
use crate::CoreError;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone)]
struct ServerItem {
    id: String,
    path: String,
    kind: EntryKind,
    content: Vec<u8>,
    quick_xor_hash: Option<String>,
    etag: String,
    ctag: String,
    deleted: bool,
    revision: u64,
}

#[derive(Debug, Clone)]
struct ServerUploadSession {
    upload_url: String,
    target_path: String,
    total_size: u64,
    expiration_date_time: String,
    buffer: Vec<u8>,
    received: Vec<bool>,
}

/// Deterministic in-memory mock Microsoft Graph OneDrive server supporting
/// `/me/drive/root/delta` pagination, QuickXorHash computation, eTag/cTag versioning,
/// item-id-preserving renames/moves, and 320 KiB-aligned resumable chunked upload sessions.
#[derive(Debug, Clone, Default)]
pub struct MockGraphServer {
    next_item_num: u64,
    revision: u64,
    min_valid_delta_revision: u64,
    items: BTreeMap<String, ServerItem>,
    upload_sessions: BTreeMap<String, ServerUploadSession>,
    next_session_num: u64,
}

impl MockGraphServer {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Expires all delta tokens issued at or before the current server revision,
    /// forcing subsequent incremental delta requests to return `CoreError::ResyncRequired` (HTTP 410).
    pub fn expire_delta_tokens(&mut self) {
        self.min_valid_delta_revision = self.revision.saturating_add(1);
    }

    /// Returns the current server revision number.
    #[must_use]
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Returns active (non-deleted) file contents keyed by relative path.
    #[must_use]
    pub fn active_files(&self) -> BTreeMap<String, Vec<u8>> {
        let mut out = BTreeMap::new();
        for item in self.items.values() {
            if !item.deleted && item.kind == EntryKind::File {
                out.insert(item.path.clone(), item.content.clone());
            }
        }
        out
    }

    /// Returns active (non-deleted) folder paths.
    #[must_use]
    pub fn active_folders(&self) -> BTreeSet<String> {
        self.items
            .values()
            .filter(|i| !i.deleted && i.kind == EntryKind::Folder)
            .map(|i| i.path.clone())
            .collect()
    }

    /// Finds an active item's ID by case-insensitive path lookup (matching OneDrive semantics).
    #[must_use]
    pub fn find_active_id_by_path(&self, path: &str) -> Option<String> {
        let norm = normalize_rel_path(path).to_lowercase();
        self.items
            .values()
            .find(|i| !i.deleted && i.path.to_lowercase() == norm)
            .map(|i| i.id.clone())
    }

    /// Reads raw file content from the server by exact or case-folded path.
    pub fn download_file(&self, path: &str) -> Result<Vec<u8>, CoreError> {
        let id = self.find_active_id_by_path(path).ok_or_else(|| {
            CoreError::Simulation(format!("remote file not found for download: '{path}'"))
        })?;
        let item = self
            .items
            .get(&id)
            .ok_or_else(|| CoreError::Simulation(format!("missing server item '{id}'")))?;
        if item.kind != EntryKind::File {
            return Err(CoreError::Simulation(format!(
                "cannot download folder '{path}' as file"
            )));
        }
        Ok(item.content.clone())
    }

    /// Creates or updates a file on the mock Graph server, computing its QuickXorHash.
    pub fn put_file(&mut self, path: &str, content: Vec<u8>) -> DriveItem {
        let norm = normalize_rel_path(path);
        self.revision += 1;
        let rev = self.revision;
        let qxh = quickxorhash_base64(&content);

        let id = if let Some(existing_id) = self.find_active_id_by_path(&norm) {
            existing_id
        } else {
            self.next_item_num += 1;
            format!("item-{:06}", self.next_item_num)
        };

        let item = ServerItem {
            id: id.clone(),
            path: norm,
            kind: EntryKind::File,
            content,
            quick_xor_hash: Some(qxh),
            etag: format!("\"etag-{id}-r{rev}\""),
            ctag: format!("\"ctag-{id}-r{rev}\""),
            deleted: false,
            revision: rev,
        };
        let drive_item = server_item_to_drive_item(&item);
        self.items.insert(id, item);
        drive_item
    }

    /// Creates a folder on the mock Graph server (idempotent if already present).
    pub fn create_folder(&mut self, path: &str) -> DriveItem {
        let norm = normalize_rel_path(path);
        if let Some(existing_id) = self.find_active_id_by_path(&norm) {
            if let Some(item) = self.items.get(&existing_id) {
                return server_item_to_drive_item(item);
            }
        }
        self.revision += 1;
        let rev = self.revision;
        self.next_item_num += 1;
        let id = format!("item-{:06}", self.next_item_num);
        let item = ServerItem {
            id: id.clone(),
            path: norm,
            kind: EntryKind::Folder,
            content: Vec::new(),
            quick_xor_hash: None,
            etag: format!("\"etag-{id}-r{rev}\""),
            ctag: format!("\"ctag-{id}-r{rev}\""),
            deleted: false,
            revision: rev,
        };
        let drive_item = server_item_to_drive_item(&item);
        self.items.insert(id, item);
        drive_item
    }

    /// Deletes an active item by path, leaving a delta tombstone.
    pub fn delete_path(&mut self, path: &str) -> bool {
        let Some(id) = self.find_active_id_by_path(path) else {
            return false;
        };
        self.revision += 1;
        let rev = self.revision;
        if let Some(item) = self.items.get_mut(&id) {
            item.deleted = true;
            item.revision = rev;
            item.etag = format!("\"etag-{id}-r{rev}\"");
            return true;
        }
        false
    }

    /// Renames or moves an item while preserving its Graph `item_id`.
    pub fn rename_or_move(&mut self, from: &str, to: &str) -> Result<DriveItem, CoreError> {
        let from_norm = normalize_rel_path(from);
        let to_norm = normalize_rel_path(to);
        let id = self.find_active_id_by_path(&from_norm).ok_or_else(|| {
            CoreError::Simulation(format!("cannot rename missing remote item '{from_norm}'"))
        })?;

        // Ensure target does not collide with a DIFFERENT active item.
        if let Some(target_id) = self.find_active_id_by_path(&to_norm) {
            if target_id != id {
                return Err(CoreError::Simulation(format!(
                    "rename target '{to_norm}' already exists as '{target_id}'"
                )));
            }
        }

        self.revision += 1;
        let rev = self.revision;
        let item = self
            .items
            .get_mut(&id)
            .ok_or_else(|| CoreError::Simulation(format!("missing server item '{id}'")))?;
        item.path = to_norm;
        item.revision = rev;
        item.etag = format!("\"etag-{id}-r{rev}\"");
        Ok(server_item_to_drive_item(item))
    }

    /// Generates paginated `/me/drive/root/delta` responses since `delta_token` (or full snapshot if `None`).
    pub fn fetch_delta_pages(
        &self,
        delta_token: Option<&str>,
        page_size: usize,
    ) -> Result<Vec<DeltaPage>, CoreError> {
        let effective_page_size = page_size.max(1);
        let since_rev = parse_delta_token(delta_token)?;
        if let Some(rev) = since_rev {
            if rev < self.min_valid_delta_revision {
                return Err(CoreError::ResyncRequired {
                    status: 410,
                    message: format!(
                        "delta token rev_{rev} expired (min valid rev_{})",
                        self.min_valid_delta_revision
                    ),
                });
            }
        }

        let mut changed: Vec<DriveItem> = self
            .items
            .values()
            .filter(|item| match since_rev {
                None => !item.deleted,
                Some(r) => item.revision > r,
            })
            .map(server_item_to_drive_item)
            .collect();

        // Deterministic ordering by item ID.
        changed.sort_by(|a, b| a.id.cmp(&b.id));

        let final_delta_link = format!(
            "https://graph.microsoft.com/v1.0/me/drive/root/delta?token=rev_{}",
            self.revision
        );

        if changed.is_empty() {
            return Ok(vec![DeltaPage {
                odata_context: Some(
                    "https://graph.microsoft.com/v1.0/$metadata#Collection(driveItem)".into(),
                ),
                odata_next_link: None,
                odata_delta_link: Some(final_delta_link),
                value: Vec::new(),
            }]);
        }

        let chunks: Vec<&[DriveItem]> = changed.chunks(effective_page_size).collect();
        let total_pages = chunks.len();
        let mut pages = Vec::with_capacity(total_pages);

        for (idx, chunk) in chunks.into_iter().enumerate() {
            let is_last = idx + 1 == total_pages;
            pages.push(DeltaPage {
                odata_context: Some(
                    "https://graph.microsoft.com/v1.0/$metadata#Collection(driveItem)".into(),
                ),
                odata_next_link: if is_last {
                    None
                } else {
                    Some(format!(
                        "https://graph.microsoft.com/v1.0/me/drive/root/delta?$skiptoken=page_{}",
                        idx + 2
                    ))
                },
                odata_delta_link: if is_last {
                    Some(final_delta_link.clone())
                } else {
                    None
                },
                value: chunk.to_vec(),
            });
        }

        Ok(pages)
    }

    /// Starts a resumable chunked upload session for a file of `total_size` bytes.
    pub fn create_upload_session(&mut self, path: &str, total_size: u64) -> UploadSession {
        self.next_session_num += 1;
        let upload_url = format!(
            "https://sn3302.up.1drv.com/up/session-{:06}",
            self.next_session_num
        );
        let expiration = "2099-12-31T23:59:59Z".to_string();
        let next_expected_ranges = if total_size == 0 {
            Vec::new()
        } else {
            vec!["0-".to_string()]
        };

        let size_usize = usize::try_from(total_size).unwrap_or(0);
        self.upload_sessions.insert(
            upload_url.clone(),
            ServerUploadSession {
                upload_url: upload_url.clone(),
                target_path: normalize_rel_path(path),
                total_size,
                expiration_date_time: expiration.clone(),
                buffer: vec![0u8; size_usize],
                received: vec![false; size_usize],
            },
        );

        UploadSession {
            upload_url,
            expiration_date_time: expiration,
            next_expected_ranges,
        }
    }

    /// Queries an active upload session (`GET uploadUrl`) to obtain `nextExpectedRanges` after a crash.
    pub fn get_upload_session_status(&self, upload_url: &str) -> Result<UploadSession, CoreError> {
        let sess = self.upload_sessions.get(upload_url).ok_or_else(|| {
            CoreError::UploadSession(format!("upload session not found: '{upload_url}'"))
        })?;
        Ok(UploadSession {
            upload_url: sess.upload_url.clone(),
            expiration_date_time: sess.expiration_date_time.clone(),
            next_expected_ranges: compute_missing_ranges(&sess.received),
        })
    }

    /// Uploads one fragment to an active upload session, enforcing Microsoft Graph's 320 KiB alignment rule.
    pub fn upload_chunk(
        &mut self,
        upload_url: &str,
        range: ByteRange,
        fragment: &[u8],
    ) -> Result<UploadChunkResponse, CoreError> {
        let total_size = self
            .upload_sessions
            .get(upload_url)
            .ok_or_else(|| {
                CoreError::UploadSession(format!("upload session not found: '{upload_url}'"))
            })?
            .total_size;

        if range.len() != fragment.len() as u64 {
            return Err(CoreError::UploadSession(format!(
                "fragment length {} does not match range length {}",
                fragment.len(),
                range.len()
            )));
        }
        if range.end_inclusive >= total_size {
            return Err(CoreError::UploadSession(format!(
                "range end {} exceeds total size {total_size}",
                range.end_inclusive
            )));
        }
        let is_final_boundary = range.end_inclusive + 1 == total_size;
        if !is_final_boundary && !range.len().is_multiple_of(UPLOAD_CHUNK_ALIGNMENT) {
            return Err(CoreError::UploadSession(format!(
                "non-final fragment size {} is not a multiple of 320 KiB ({UPLOAD_CHUNK_ALIGNMENT})",
                range.len()
            )));
        }

        let start = usize::try_from(range.start)
            .map_err(|_| CoreError::InvalidRange("start offset overflow".into()))?;
        let end_excl = usize::try_from(range.end_inclusive + 1)
            .map_err(|_| CoreError::InvalidRange("end offset overflow".into()))?;

        let (all_received, target_path, completed_bytes) = {
            let sess = self.upload_sessions.get_mut(upload_url).ok_or_else(|| {
                CoreError::UploadSession(format!("upload session not found: '{upload_url}'"))
            })?;
            let dest = sess.buffer.get_mut(start..end_excl).ok_or_else(|| {
                CoreError::InvalidRange("fragment out of session buffer bounds".into())
            })?;
            dest.copy_from_slice(fragment);
            if let Some(flags) = sess.received.get_mut(start..end_excl) {
                flags.fill(true);
            }
            let missing = compute_missing_ranges(&sess.received);
            if missing.is_empty() {
                (true, sess.target_path.clone(), sess.buffer.clone())
            } else {
                return Ok(UploadChunkResponse::Accepted {
                    next_expected_ranges: missing,
                });
            }
        };

        if all_received {
            self.upload_sessions.remove(upload_url);
            let item = self.put_file(&target_path, completed_bytes);
            return Ok(UploadChunkResponse::Completed {
                item: Box::new(item),
            });
        }

        Err(CoreError::UploadSession(
            "unexpected upload session state".into(),
        ))
    }
}

fn compute_missing_ranges(received: &[bool]) -> Vec<String> {
    let mut ranges = Vec::new();
    let len = received.len();
    let mut idx = 0usize;
    while idx < len {
        while idx < len && received.get(idx).copied() == Some(true) {
            idx += 1;
        }
        if idx >= len {
            break;
        }
        let start = idx;
        while idx < len && received.get(idx).copied() == Some(false) {
            idx += 1;
        }
        let end_incl = idx - 1;
        if idx == len {
            ranges.push(format!("{start}-"));
        } else {
            ranges.push(format!("{start}-{end_incl}"));
        }
    }
    ranges
}

fn parse_delta_token(token: Option<&str>) -> Result<Option<u64>, CoreError> {
    let Some(tok) = token else {
        return Ok(None);
    };
    let Some((_, rev_str)) = tok.rsplit_once("rev_") else {
        return Err(CoreError::DeltaProtocol(format!(
            "unrecognized mock delta token '{tok}'"
        )));
    };
    let rev = rev_str.parse::<u64>().map_err(|_| {
        CoreError::DeltaProtocol(format!("invalid revision in delta token '{tok}'"))
    })?;
    Ok(Some(rev))
}

fn server_item_to_drive_item(item: &ServerItem) -> DriveItem {
    let (parent_path, name) = match item.path.rsplit_once('/') {
        Some((p, n)) => (format!("/drive/root:/{p}"), n.to_string()),
        None => ("/drive/root:".to_string(), item.path.clone()),
    };

    DriveItem {
        id: item.id.clone(),
        name,
        etag: Some(item.etag.clone()),
        ctag: Some(item.ctag.clone()),
        size: Some(item.content.len() as u64),
        file: if item.kind == EntryKind::File && !item.deleted {
            Some(FileFacet {
                mime_type: Some("application/octet-stream".into()),
                hashes: Some(HashesFacet {
                    quick_xor_hash: item.quick_xor_hash.clone(),
                    sha1_hash: None,
                    sha256_hash: None,
                }),
            })
        } else {
            None
        },
        folder: if item.kind == EntryKind::Folder && !item.deleted {
            Some(FolderFacet { child_count: None })
        } else {
            None
        },
        deleted: if item.deleted {
            Some(DeletedFacet {
                state: Some("deleted".into()),
            })
        } else {
            None
        },
        parent_reference: Some(ItemReference {
            drive_id: Some("mock-drive-001".into()),
            id: Some("root".into()),
            path: Some(parent_path),
        }),
        last_modified_date_time: Some("2026-01-01T00:00:00Z".into()),
        publication: None,
        retention_label: None,
    }
}

/// Local entry inside a simulated client filesystem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MockLocalEntry {
    pub kind: EntryKind,
    pub content: Vec<u8>,
    pub inode: u64,
}

/// Summary of one simulated sync run (including whether a mid-sync crash or 410 resync occurred).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncRunOutcome {
    pub recovery: RecoveryReport,
    pub plan: SyncPlan,
    pub steps_executed: usize,
    pub crashed: bool,
    pub delta_pages_fetched: usize,
    #[serde(default)]
    pub resync_410_recovered: bool,
}

/// Simulated independent OneDrive client with its own local filesystem, inode table,
/// crash-safe sync journal, and Graph delta cache.
#[derive(Debug, Clone)]
pub struct MockClient {
    pub config: SyncConfig,
    pub journal: SyncJournal,
    pub delta_cache: DeltaAccumulator,
    entries: BTreeMap<String, MockLocalEntry>,
    next_inode: u64,
}

impl MockClient {
    #[must_use]
    pub fn new(host_name: impl Into<String>) -> Self {
        let host = host_name.into();
        let config = SyncConfig {
            host_name: host.clone(),
            ..SyncConfig::default()
        };
        Self {
            config,
            journal: SyncJournal::new(host),
            delta_cache: DeltaAccumulator::new(),
            entries: BTreeMap::new(),
            next_inode: 1,
        }
    }

    /// Returns all active local file bytes keyed by relative path (excluding ignored files).
    #[must_use]
    pub fn synced_files(&self) -> BTreeMap<String, Vec<u8>> {
        self.entries
            .iter()
            .filter(|(p, e)| {
                e.kind == EntryKind::File && !self.config.ignore_rules.is_ignored(p, false)
            })
            .map(|(p, e)| (p.clone(), e.content.clone()))
            .collect()
    }

    /// Returns all local files including ignored ones.
    #[must_use]
    pub fn all_files(&self) -> BTreeMap<String, Vec<u8>> {
        self.entries
            .iter()
            .filter(|(_, e)| e.kind == EntryKind::File)
            .map(|(p, e)| (p.clone(), e.content.clone()))
            .collect()
    }

    /// Writes or overwrites a local file (preserving its inode if overwriting in place).
    pub fn write_file(&mut self, path: &str, content: Vec<u8>) {
        let norm = normalize_rel_path(path);
        let inode = if let Some(existing) = self.entries.get(&norm) {
            existing.inode
        } else {
            self.next_inode += 1;
            self.next_inode
        };
        self.entries.insert(
            norm,
            MockLocalEntry {
                kind: EntryKind::File,
                content,
                inode,
            },
        );
    }

    /// Creates a local folder.
    pub fn create_folder(&mut self, path: &str) {
        let norm = normalize_rel_path(path);
        if !self.entries.contains_key(&norm) {
            self.next_inode += 1;
            self.entries.insert(
                norm,
                MockLocalEntry {
                    kind: EntryKind::Folder,
                    content: Vec::new(),
                    inode: self.next_inode,
                },
            );
        }
    }

    /// Deletes a local path.
    pub fn delete_path(&mut self, path: &str) -> bool {
        let norm = normalize_rel_path(path);
        self.entries.remove(&norm).is_some()
    }

    /// Renames or moves a local entry while preserving its local filesystem inode!
    pub fn rename_or_move(&mut self, from: &str, to: &str) -> bool {
        let from_norm = normalize_rel_path(from);
        let to_norm = normalize_rel_path(to);
        if from_norm == to_norm {
            return false;
        }
        if let Some(entry) = self.entries.remove(&from_norm) {
            self.entries.insert(to_norm, entry);
            true
        } else {
            false
        }
    }

    /// Produces a deterministic `TreeSnapshot` of the local simulated filesystem.
    #[must_use]
    pub fn local_snapshot(&self) -> TreeSnapshot {
        let mut snap = TreeSnapshot::new();
        for (path, entry) in &self.entries {
            let sync_entry = match entry.kind {
                EntryKind::File => SyncEntry {
                    path: path.clone(),
                    kind: EntryKind::File,
                    hash: Some(quickxorhash_base64(&entry.content)),
                    size: entry.content.len() as u64,
                    item_id: self
                        .journal
                        .baseline
                        .get(path)
                        .and_then(|b| b.item_id.clone()),
                    inode: Some(entry.inode),
                    etag: None,
                    ctag: None,
                    mtime_secs: None,
                    is_executable: false,
                    checked_out_by: None,
                    retention_label: None,
                    retention_locked: false,
                    record_locked: false,
                },
                EntryKind::Folder => SyncEntry {
                    path: path.clone(),
                    kind: EntryKind::Folder,
                    hash: None,
                    size: 0,
                    item_id: self
                        .journal
                        .baseline
                        .get(path)
                        .and_then(|b| b.item_id.clone()),
                    inode: Some(entry.inode),
                    etag: None,
                    ctag: None,
                    mtime_secs: None,
                    is_executable: false,
                    checked_out_by: None,
                    retention_label: None,
                    retention_locked: false,
                    record_locked: false,
                },
            };
            snap.insert(path.clone(), sync_entry);
        }
        snap
    }

    /// Executes one full sync cycle against `server`, optionally injecting a simulated abrupt crash
    /// after `crash_after_steps` actions.
    pub fn sync_once(
        &mut self,
        server: &mut MockGraphServer,
        page_size: usize,
        crash_after_steps: Option<usize>,
    ) -> Result<SyncRunOutcome, CoreError> {
        let recovery = self.journal.recover();

        // Pull paginated delta pages from the server.
        // When `delta_token` is None (initial sync or recovery from a crashed initial sync),
        // Graph returns only active items without tombstones, so clear any stale cached items first.
        if self.journal.delta_token.is_none() {
            self.delta_cache = DeltaAccumulator::new();
        }
        let mut resync_410_recovered = false;
        let pages = match server.fetch_delta_pages(self.journal.delta_token.as_deref(), page_size) {
            Ok(p) => p,
            Err(CoreError::ResyncRequired { .. }) => {
                // Full delta re-enumeration while keeping `self.journal.baseline` intact so
                // three-way diffing detects silent remote deletions vs local dirty edits!
                resync_410_recovered = true;
                self.delta_cache = DeltaAccumulator::new();
                server.fetch_delta_pages(None, page_size)?
            }
            Err(e) => return Err(e),
        };
        let delta_pages_fetched = pages.len();
        let new_delta_token = self.delta_cache.apply_all_pages(pages)?;

        let local_snap = self.local_snapshot();
        let remote_snap = self.delta_cache.to_tree_snapshot();

        let plan = plan_three_way_sync(
            &self.journal.baseline,
            &local_snap,
            &remote_snap,
            &self.config,
        );
        self.journal.begin_plan(&plan.actions);

        let mut steps_executed = 0usize;
        let mut crashed = false;

        for (seq, action) in plan.actions.iter().enumerate() {
            if let Some(limit) = crash_after_steps {
                if steps_executed >= limit {
                    crashed = true;
                    break;
                }
            }
            self.execute_action(seq as u64, action, server)?;
            steps_executed += 1;
        }

        if !crashed {
            // Reconcile baseline for any converged or mutually deleted entries.
            self.reconcile_converged_baseline();
            self.journal.finish_sync(Some(new_delta_token));
        }

        Ok(SyncRunOutcome {
            recovery,
            plan,
            steps_executed,
            crashed,
            delta_pages_fetched,
            resync_410_recovered,
        })
    }

    fn execute_action(
        &mut self,
        seq: u64,
        action: &SyncAction,
        server: &mut MockGraphServer,
    ) -> Result<(), CoreError> {
        match action {
            SyncAction::CreateLocalDir { path } => {
                self.create_folder(path);
                let entry = self.make_baseline_entry(path);
                self.journal.commit_step(seq, vec![(path.clone(), entry)]);
            }
            SyncAction::CreateRemoteDir { path } => {
                let item = server.create_folder(path);
                self.delta_cache.items_by_id.insert(item.id.clone(), item);
                let entry = self.make_baseline_entry(path);
                self.journal.commit_step(seq, vec![(path.clone(), entry)]);
            }
            SyncAction::Upload { path, .. } => {
                let content = self
                    .entries
                    .get(path)
                    .map(|e| e.content.clone())
                    .ok_or_else(|| {
                        CoreError::Simulation(format!("local file missing for upload: '{path}'"))
                    })?;
                let item = server.put_file(path, content);
                self.delta_cache.items_by_id.insert(item.id.clone(), item);
                let entry = self.make_baseline_entry(path);
                self.journal.commit_step(seq, vec![(path.clone(), entry)]);
            }
            SyncAction::Download { path, .. } => {
                let bytes = server.download_file(path)?;
                self.write_file(path, bytes);
                let entry = self.make_baseline_entry(path);
                self.journal.commit_step(seq, vec![(path.clone(), entry)]);
            }
            SyncAction::RenameLocal { from, to, .. } | SyncAction::MoveLocal { from, to } => {
                self.rename_or_move(from, to);
                let new_entry = self.make_renamed_baseline_entry(from, to);
                self.journal
                    .commit_step(seq, vec![(from.clone(), None), (to.clone(), new_entry)]);
            }
            SyncAction::RenameRemote { from, to, .. } | SyncAction::MoveRemote { from, to, .. } => {
                let item = server.rename_or_move(from, to)?;
                self.delta_cache.items_by_id.insert(item.id.clone(), item);
                let new_entry = self.make_renamed_baseline_entry(from, to);
                self.journal
                    .commit_step(seq, vec![(from.clone(), None), (to.clone(), new_entry)]);
            }
            SyncAction::DeleteLocal { path, .. } => {
                self.delete_path(path);
                self.journal.commit_step(seq, vec![(path.clone(), None)]);
            }
            SyncAction::DeleteRemote { path, item_id, .. } => {
                server.delete_path(path);
                if let Some(id) = item_id {
                    self.delta_cache.items_by_id.remove(id);
                } else {
                    let norm = path.to_lowercase();
                    self.delta_cache.items_by_id.retain(|_, v| {
                        v.relative_path().is_none_or(|rp| rp.to_lowercase() != norm)
                    });
                }
                self.journal.commit_step(seq, vec![(path.clone(), None)]);
            }
            SyncAction::ResolveEditEditConflict {
                path,
                local_source_path,
                conflict_copy_path,
                ..
            } => {
                let src_path = local_source_path.as_deref().unwrap_or(path.as_str());
                let local_bytes = self
                    .entries
                    .get(src_path)
                    .map(|e| e.content.clone())
                    .ok_or_else(|| {
                        CoreError::Simulation(format!(
                            "local file missing for conflict resolution: '{src_path}'"
                        ))
                    })?;

                // 1. Preserve local version at conflict_copy_path on both local & server.
                self.write_file(conflict_copy_path, local_bytes.clone());
                let conflict_item = server.put_file(conflict_copy_path, local_bytes);
                self.delta_cache
                    .items_by_id
                    .insert(conflict_item.id.clone(), conflict_item);

                // 2. If cross-side case collision, remove old case-colliding source path.
                if let Some(old_src) = local_source_path {
                    if old_src != path {
                        self.delete_path(old_src);
                    }
                }

                // 3. Download remote version into canonical path.
                let remote_bytes = server.download_file(path)?;
                self.write_file(path, remote_bytes);

                let canonical_entry = self.make_baseline_entry(path);
                let conflict_entry = self.make_baseline_entry(conflict_copy_path);
                let mut mutations = vec![
                    (path.clone(), canonical_entry),
                    (conflict_copy_path.clone(), conflict_entry),
                ];
                if let Some(old_src) = local_source_path {
                    if old_src != path {
                        mutations.push((old_src.clone(), None));
                    }
                }
                self.journal.commit_step(seq, mutations);
            }
            SyncAction::ResolveEditDeleteConflict {
                path,
                surviving_side,
                ..
            } => match surviving_side {
                ConflictSide::Local => {
                    let content = self
                        .entries
                        .get(path)
                        .map(|e| e.content.clone())
                        .ok_or_else(|| {
                            CoreError::Simulation(format!(
                                "local file missing in edit-delete conflict: '{path}'"
                            ))
                        })?;
                    let item = server.put_file(path, content);
                    self.delta_cache.items_by_id.insert(item.id.clone(), item);
                    let entry = self.make_baseline_entry(path);
                    self.journal.commit_step(seq, vec![(path.clone(), entry)]);
                }
                ConflictSide::Remote => {
                    let bytes = server.download_file(path)?;
                    self.write_file(path, bytes);
                    let entry = self.make_baseline_entry(path);
                    self.journal.commit_step(seq, vec![(path.clone(), entry)]);
                }
            },
            SyncAction::ResolveUnicodeCollision {
                source_path,
                preserved_copy_path,
                ..
            } => {
                let content = self
                    .entries
                    .remove(source_path)
                    .map(|e| e.content)
                    .unwrap_or_default();
                self.write_file(preserved_copy_path, content.clone());
                let item = server.put_file(preserved_copy_path, content);
                self.delta_cache.items_by_id.insert(item.id.clone(), item);
                let entry = self.make_baseline_entry(preserved_copy_path);
                self.journal
                    .commit_step(seq, vec![(preserved_copy_path.clone(), entry)]);
            }
            SyncAction::DeferOfficeLocked { .. }
            | SyncAction::CheckedOutByOther { .. }
            | SyncAction::RetentionLocked { .. }
            | SyncAction::RejectInvalidPath { .. } => {
                // Intentionally never uploads or deletes deferred/governed/invalid local paths.
                self.journal.commit_step(seq, Vec::new());
            }
        }
        Ok(())
    }

    fn make_baseline_entry(&self, path: &str) -> Option<SyncEntry> {
        let local = self.entries.get(path)?;
        let remote_snap = self.delta_cache.to_tree_snapshot();
        let remote = remote_snap.get(path);
        Some(SyncEntry {
            path: path.to_string(),
            kind: local.kind,
            hash: if local.kind == EntryKind::File {
                Some(quickxorhash_base64(&local.content))
            } else {
                None
            },
            size: local.content.len() as u64,
            item_id: remote.and_then(|r| r.item_id.clone()),
            inode: Some(local.inode),
            etag: remote.and_then(|r| r.etag.clone()),
            ctag: remote.and_then(|r| r.ctag.clone()),
            mtime_secs: None,
            is_executable: false,
            checked_out_by: None,
            retention_label: None,
            retention_locked: false,
            record_locked: false,
        })
    }

    /// Builds the baseline entry for `to` after a rename/move from `from`.
    ///
    /// A rename/move aligns paths without transferring file bytes:
    /// - If local and remote already hold identical content at `to`, record the converged entry.
    /// - If their contents differ (meaning a follow-up `Upload` or `Download` is pending in the
    ///   same plan), carry over the previous baseline's synchronized `hash` and `size` from `from`
    ///   so that a crash before the follow-up transfer never corrupts the common-ancestor hash.
    fn make_renamed_baseline_entry(&self, from: &str, to: &str) -> Option<SyncEntry> {
        let local = self.entries.get(to)?;
        let remote_snap = self.delta_cache.to_tree_snapshot();
        let remote = remote_snap.get(to);

        let local_hash = if local.kind == EntryKind::File {
            Some(quickxorhash_base64(&local.content))
        } else {
            None
        };
        let content_converged = remote.is_some_and(|r| {
            r.kind == local.kind && (local.kind == EntryKind::Folder || local_hash == r.hash)
        });

        if content_converged {
            return self.make_baseline_entry(to);
        }

        let prev = self.journal.baseline.get(from)?;
        Some(SyncEntry {
            path: to.to_string(),
            kind: prev.kind,
            hash: prev.hash.clone(),
            size: prev.size,
            item_id: remote
                .and_then(|r| r.item_id.clone())
                .or_else(|| prev.item_id.clone()),
            inode: Some(local.inode),
            etag: remote
                .and_then(|r| r.etag.clone())
                .or_else(|| prev.etag.clone()),
            ctag: remote
                .and_then(|r| r.ctag.clone())
                .or_else(|| prev.ctag.clone()),
            mtime_secs: prev.mtime_secs,
            is_executable: prev.is_executable,
            checked_out_by: None,
            retention_label: None,
            retention_locked: false,
            record_locked: false,
        })
    }

    fn reconcile_converged_baseline(&mut self) {
        let local_snap = self.local_snapshot();
        let remote_snap = self.delta_cache.to_tree_snapshot();
        let mut new_baseline = TreeSnapshot::new();

        for (path, le) in &local_snap {
            if self
                .config
                .ignore_rules
                .is_ignored(path, le.kind == EntryKind::Folder)
            {
                continue;
            }
            if let Some(re) = remote_snap.get(path) {
                if le.kind == re.kind && (le.kind == EntryKind::Folder || le.hash == re.hash) {
                    new_baseline.insert(
                        path.clone(),
                        SyncEntry {
                            path: path.clone(),
                            kind: le.kind,
                            hash: le.hash.clone(),
                            size: le.size,
                            item_id: re.item_id.clone(),
                            inode: le.inode,
                            etag: re.etag.clone(),
                            ctag: re.ctag.clone(),
                            mtime_secs: None,
                            is_executable: le.is_executable,
                            checked_out_by: None,
                            retention_label: None,
                            retention_locked: false,
                            record_locked: false,
                        },
                    );
                }
            }
        }

        self.journal.baseline = new_baseline;
    }
}
