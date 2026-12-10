use crate::audit_log::{
    record_compliance_event, record_compliance_events_batch, ComplianceAction, ComplianceEventInput,
};
use crate::auth::TokenManager;
use crate::cas::ContentAddressedStore;
use crate::cdc::{store_chunked_bytes, store_chunked_file, FastCdcConfig};
use crate::conflict_merge::{
    is_office_lock_or_temp_file, three_way_semantic_merge, SemanticMergeOptions,
    SemanticMergeOutcome,
};
use crate::crypt::{
    build_crypt_fastcdc_config, PersonalVaultOverlay, VaultInitOptions, VaultStatusSnapshot,
    VaultVerifyReport,
};
use crate::db::{
    current_time_ns, ConflictRecord, DriveRecord, LockedItemRecord, PendingDownload, PendingUpload,
    PlaceholderState, SharedMountRecord, SyncDb, TrackedItem, VaultItemMeta, STATE_DB_FILENAME,
};
use crate::graph::{
    DeltaAccumulator, DriveItem, DriveItemVersion, FileFacet, FolderFacet, HashesFacet,
    IdentityFacet, IdentitySetFacet, ItemReference, PublicationFacet, RetentionLabelFacet,
    RetentionLabelSettings, SharedWithMeItem, TrashItem, UploadChunkResponse, UploadSessionState,
};
use crate::http_graph::{
    download_part_path, DownloadResult, DriveTarget, HttpGraphClient, HttpGraphConfig,
    ResumableDownloadResult,
};
use crate::lan_sync::{LanPeerClient, LanPeerEndpoint};
use crate::local_sync::{load_ignore_rules, load_sync_list, scan_directory_tree_with_report};
use crate::metrics::{
    collect_metrics_snapshot, render_combined_prometheus, MetricsSnapshot, METRIC_BYTES_DOWNLOADED,
    METRIC_BYTES_UPLOADED, METRIC_CONFLICTS_AUTO_MERGED, METRIC_SHAREPOINT_RETENTION_BLOCKED,
    METRIC_SYNC_ERRORS,
};
use crate::migrate::{run_mode_migration, MigrationOptions, MigrationReport, SyncStorageMode};
use crate::observability::{collect_status_report, run_doctor, DoctorReport, SyncStatusReport};
use crate::policy::{normalize_rel_path, SyncList};
use crate::quickxorhash::{quickxorhash_base64, quickxorhash_file};
use crate::safety::{
    evaluate_mass_delete_guard, make_restored_copy_path, make_version_backup_path, sha256_file,
    MassDeleteAlert, MassDeletePolicy, ScrubFinding, ScrubIssueKind, ScrubOptions,
    ScrubRepairQueueRecord, ScrubReport, TrashRestoreReport, VersionDownloadReport,
    VersionRestoreReport,
};
use crate::security::{
    apply_executable_bit, is_file_executable, preserve_permissions_before_rename,
    resolve_confined_path, SkippedLocalEntry,
};
use crate::sharepoint::governance_from_drive_item;
use crate::sync_engine::{
    make_conflict_copy_path, plan_three_way_sync, ConflictSide, EntryKind, SyncAction, SyncConfig,
    SyncEntry, SyncPlan,
};
use crate::throttle::{PauseStatus, ScheduledBandwidthThrottler, ThrottleConfig};
use crate::transfer::{EffectiveBandwidthLimit, RateLimiter, TransferPool, Weekday};
use crate::unicode_norm::{to_nfc_cow, unicode_canonical_eq};
use crate::vault::{VaultKey, VaultKeyRing};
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
    /// Optional client-side zero-knowledge AES-256-GCM + HMAC encrypted vault keyring.
    /// Skipped during JSON serialization to uphold zero-key-leak invariants.
    #[serde(skip)]
    pub vault_keyring: Option<VaultKeyRing>,
    /// Optional shared Content-Addressed Block Deduplication Store directory.
    /// When set, hydrated/downloaded/uploaded files are deduplicated by `(QuickXorHash, SHA-256)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cas_dir: Option<PathBuf>,
    /// Mass-Delete Safety Circuit Breaker policy (trips when planned deletions exceed threshold).
    #[serde(default)]
    pub mass_delete_policy: MassDeletePolicy,
    /// When `true`, automatically runs 3-way semantic conflict merging (JSON, CSV, Markdown/text)
    /// on concurrent edit-edit conflicts before falling back to `-<host>-conflict` copies.
    #[serde(default)]
    pub semantic_merge: bool,
    /// Options controlling semantic 3-way conflict auto-merging.
    #[serde(default)]
    pub semantic_merge_options: SemanticMergeOptions,
    /// When `true`, detects Microsoft Office / LibreOffice temporary lock files (`~$*.docx`,
    /// `~$*.xlsx`, `~$*.pptx`, `.~lock.*#`, `*.tmp`) and defers syncing/conflicting paired documents.
    #[serde(default)]
    pub defer_office_locks: bool,
    /// Optional authenticated user ID / email used for SharePoint Check-Out lock ownership checks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_user_id: Option<String>,
    /// Enforce SharePoint Check-Out lock protection (never overwrite files checked out by another user).
    #[serde(default = "default_true_flag")]
    pub enforce_checkout_locks: bool,
    /// Enforce SharePoint Retention / Hold Label protection (never delete/purge retention-locked items).
    #[serde(default = "default_true_flag")]
    pub enforce_retention_labels: bool,
    /// Optional authenticated LAN peer endpoint for FastCDC delta block offload before WAN Graph download.
    /// Skipped during JSON serialization to uphold zero-key-leak invariants.
    #[serde(skip)]
    pub lan_peer: Option<LanPeerEndpoint>,
    /// When `true`, synced files recorded into `cas_dir` are also chunked via FastCDC so a local
    /// `LanPeerServer` can serve their manifests & delta chunks to authenticated LAN peers.
    #[serde(default)]
    pub enable_lan_fastcdc_publish: bool,
}

fn default_true_flag() -> bool {
    true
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
            vault_keyring: None,
            cas_dir: None,
            mass_delete_policy: MassDeletePolicy::default(),
            semantic_merge: false,
            semantic_merge_options: SemanticMergeOptions::default(),
            defer_office_locks: false,
            current_user_id: None,
            enforce_checkout_locks: true,
            enforce_retention_labels: true,
            lan_peer: None,
            enable_lan_fastcdc_publish: false,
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
            vault_keyring: None,
            cas_dir: None,
            mass_delete_policy: MassDeletePolicy::default(),
            semantic_merge: false,
            semantic_merge_options: SemanticMergeOptions::default(),
            defer_office_locks: false,
            current_user_id: None,
            enforce_checkout_locks: true,
            enforce_retention_labels: true,
            lan_peer: None,
            enable_lan_fastcdc_publish: false,
        }
    }

    /// Attaches an optional client-side zero-knowledge encrypted vault keyring.
    #[must_use]
    pub fn with_vault(mut self, keyring: VaultKeyRing) -> Self {
        self.vault_keyring = Some(keyring);
        self
    }

    /// Attaches a shared Content-Addressed Block Deduplication Store directory.
    #[must_use]
    pub fn with_cas_dir(mut self, cas_dir: impl Into<PathBuf>) -> Self {
        self.cas_dir = Some(cas_dir.into());
        self
    }

    /// Configures the Mass-Delete Safety Circuit Breaker (`max_delete_percent` and minimum baseline files).
    #[must_use]
    pub fn with_mass_delete_policy(
        mut self,
        max_delete_percent: u8,
        min_files_threshold: usize,
    ) -> Self {
        self.mass_delete_policy =
            MassDeletePolicy::enabled(max_delete_percent, min_files_threshold);
        self
    }
}

/// Strategy for explicit conflict resolution via `onedrive-rs resolve <path> --strategy ...`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ConflictResolutionStrategy {
    /// Promote the preserved local conflict copy to replace the original path locally & remotely.
    KeepLocal,
    /// Keep the remote version at the original path and discard the conflict copy locally & remotely.
    KeepRemote,
    /// Keep both the original file and the conflict copy as independent synced files.
    KeepBoth,
}

impl ConflictResolutionStrategy {
    /// Canonical CLI string label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::KeepLocal => "keep-local",
            Self::KeepRemote => "keep-remote",
            Self::KeepBoth => "keep-both",
        }
    }

    /// Parses a CLI strategy flag (`keep-local`, `keep-remote`, `keep-both`).
    pub fn parse(raw: &str) -> Result<Self, CoreError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "keep-local" | "keep_local" => Ok(Self::KeepLocal),
            "keep-remote" | "keep_remote" => Ok(Self::KeepRemote),
            "keep-both" | "keep_both" => Ok(Self::KeepBoth),
            other => Err(CoreError::ConflictResolution {
                path: String::new(),
                reason: format!(
                    "invalid strategy '{other}' (expected keep-local, keep-remote, or keep-both)"
                ),
            }),
        }
    }
}

/// Structured report returned by `DiskSyncClient::resolve_conflict`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConflictResolutionReport {
    pub drive_id: String,
    pub original_path: String,
    pub conflict_copy_path: String,
    pub strategy: ConflictResolutionStrategy,
    pub kept_paths: Vec<String>,
    pub removed_paths: Vec<String>,
    pub remote_updated: bool,
}

/// Structured report returned by `DiskSyncClient::rotate_vault_key`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultRotationReport {
    pub drive_id: String,
    pub old_key_id: String,
    pub new_key_id: String,
    pub files_reencrypted: usize,
    pub old_remote_objects_deleted: usize,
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
    /// When `true`, retry deferred `HTTP 423 Locked` items immediately regardless of `next_retry_at_ns`.
    #[serde(default)]
    pub force_retry_locked: bool,
    /// Explicit confirmation overriding a tripped Mass-Delete Safety Circuit Breaker (`--allow-mass-delete`).
    #[serde(default)]
    pub allow_mass_delete: bool,
}

/// Report returned by `DiskSyncClient::sync_shared_mounts`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct SharedMountSyncReport {
    pub mounts_synced: usize,
    pub files_downloaded: usize,
    pub files_uploaded: usize,
    pub read_only_writes_blocked: usize,
    pub cas_dedup_hits: usize,
}

/// Report returned by `DiskSyncClient::retry_locked_items`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct LockedRetryReport {
    pub attempted: usize,
    pub recovered: usize,
    pub still_locked: usize,
    pub conflicts_412: usize,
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
    pub deferred_423_locked: usize,
    #[serde(default)]
    pub locked_items_recovered: usize,
    #[serde(default)]
    pub resync_410_recovered: bool,
    #[serde(default)]
    pub selective_sync_evicted: usize,
    #[serde(default)]
    pub skipped_special_entries: Vec<SkippedLocalEntry>,
    /// Populated when a mass-delete threshold was exceeded (either in `--dry-run` preview or when
    /// explicitly overridden via `--allow-mass-delete`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mass_delete_alert: Option<MassDeleteAlert>,
    /// `true` if the user explicitly overrode a tripped Mass-Delete Safety Circuit Breaker.
    #[serde(default)]
    pub mass_delete_override_used: bool,
    /// Number of queued integrity-scrub clean re-downloads applied prior to planning this cycle.
    #[serde(default)]
    pub scrub_repairs_applied: usize,
    /// Number of edit-edit conflicts automatically resolved via 3-way semantic merge (JSON/CSV/Markdown).
    #[serde(default)]
    pub semantic_merges: usize,
    /// Number of target documents gracefully deferred due to active Office/LibreOffice lock files.
    #[serde(default)]
    pub office_lock_deferrals: usize,
    /// Relative paths deferred during this cycle because of an active Office lock file.
    #[serde(default)]
    pub office_deferred_paths: Vec<String>,
    /// Relative paths whose overwrite/delete/rename was blocked by another user's SharePoint Check-Out lock.
    #[serde(default)]
    pub checked_out_deferred_paths: Vec<String>,
    /// Relative paths whose delete/purge/overwrite was blocked by a SharePoint Retention / Hold Label.
    #[serde(default)]
    pub retention_locked_paths: Vec<String>,
    /// Number of downloads satisfied 100% over authenticated LAN FastCDC peer sync (zero WAN bytes).
    #[serde(default)]
    pub lan_peer_pulls: usize,
    /// Total file bytes offloaded from WAN Microsoft Graph downloads via authenticated LAN peer sync.
    #[serde(default)]
    pub lan_peer_bytes_offloaded: u64,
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
    cas_store: Option<Arc<ContentAddressedStore>>,
    personal_vault: Option<PersonalVaultOverlay>,
}

impl DiskSyncClient {
    /// Opens (or initializes) a `DiskSyncClient` backed by a real directory and SQLite WAL DB.
    pub fn open(mut config: DiskSyncConfig) -> Result<Self, CoreError> {
        fs::create_dir_all(&config.root_dir)?;
        if config.graph_config.current_user_id.is_none() {
            config.graph_config.current_user_id = config.current_user_id.clone();
        }
        let drive_id = config.graph_config.drive_target.db_drive_id();
        let mut db = SyncDb::open_for_drive(&config.db_path, &drive_id)?;
        register_config_drive(&mut db, &config, &drive_id)?;
        let graph = HttpGraphClient::new(config.graph_config.clone())?;
        let cas_store = match &config.cas_dir {
            Some(dir) => Some(Arc::new(ContentAddressedStore::open(dir, &config.db_path)?)),
            None if config.semantic_merge
                || config.lan_peer.is_some()
                || config.enable_lan_fastcdc_publish =>
            {
                Some(Arc::new(ContentAddressedStore::open(
                    config.root_dir.join(".onedrive-rs-cas"),
                    &config.db_path,
                )?))
            }
            None => None,
        };
        let personal_vault = load_personal_vault_best_effort(&mut db, current_time_ns());
        Ok(Self {
            config,
            db,
            graph,
            cas_store,
            personal_vault,
        })
    }

    /// Opens a `DiskSyncClient` sharing a `TokenManager`, optional upload/download rate limiters,
    /// and optional shared `ContentAddressedStore`.
    pub fn open_with_shared(
        config: DiskSyncConfig,
        token_manager: Arc<TokenManager>,
        upload_limiter: Option<Arc<RateLimiter>>,
        download_limiter: Option<Arc<RateLimiter>>,
    ) -> Result<Self, CoreError> {
        let cas_store = match &config.cas_dir {
            Some(dir) => Some(Arc::new(ContentAddressedStore::open(dir, &config.db_path)?)),
            None => None,
        };
        Self::open_with_shared_cas(
            config,
            token_manager,
            upload_limiter,
            download_limiter,
            cas_store,
        )
    }

    /// Opens a `DiskSyncClient` sharing credentials, bandwidth limiters, and an explicit shared `ContentAddressedStore`.
    pub fn open_with_shared_cas(
        mut config: DiskSyncConfig,
        token_manager: Arc<TokenManager>,
        upload_limiter: Option<Arc<RateLimiter>>,
        download_limiter: Option<Arc<RateLimiter>>,
        mut cas_store: Option<Arc<ContentAddressedStore>>,
    ) -> Result<Self, CoreError> {
        fs::create_dir_all(&config.root_dir)?;
        if config.graph_config.current_user_id.is_none() {
            config.graph_config.current_user_id = config.current_user_id.clone();
        }
        if cas_store.is_none()
            && (config.semantic_merge
                || config.lan_peer.is_some()
                || config.enable_lan_fastcdc_publish)
        {
            let cas_root = config
                .cas_dir
                .clone()
                .unwrap_or_else(|| config.root_dir.join(".onedrive-rs-cas"));
            cas_store = Some(Arc::new(ContentAddressedStore::open(
                cas_root,
                config.db_path.clone(),
            )?));
        }
        let drive_id = config.graph_config.drive_target.db_drive_id();
        let mut db = SyncDb::open_for_drive(&config.db_path, &drive_id)?;
        register_config_drive(&mut db, &config, &drive_id)?;
        let graph = HttpGraphClient::with_shared_state(
            config.graph_config.clone(),
            token_manager,
            upload_limiter,
            download_limiter,
        )?;
        let personal_vault = load_personal_vault_best_effort(&mut db, current_time_ns());
        Ok(Self {
            config,
            db,
            graph,
            cas_store,
            personal_vault,
        })
    }

    /// Transactionally migrates this sync root between full local `Mirror` mode and
    /// FastCDC CAS-backed `Files On-Demand` placeholder mode with crash-recovery replay.
    pub fn migrate_mode(&mut self, opts: &MigrationOptions) -> Result<MigrationReport, CoreError> {
        let cas = if let Some(ref existing) = self.cas_store {
            Arc::clone(existing)
        } else {
            let cas_root = self
                .config
                .cas_dir
                .clone()
                .unwrap_or_else(|| self.config.root_dir.join(".onedrive-rs-cas"));
            let opened = Arc::new(ContentAddressedStore::open(
                cas_root,
                self.config.db_path.clone(),
            )?);
            self.cas_store = Some(Arc::clone(&opened));
            opened
        };
        let report = run_mode_migration(
            &self.config.root_dir,
            &mut self.db,
            &cas,
            Some(&self.graph),
            opts,
        )?;
        self.config.files_on_demand = opts.target_mode == SyncStorageMode::OnDemand;
        Ok(report)
    }

    /// Returns a reference to the attached Content-Addressed Block Deduplication Store, if configured.
    #[must_use]
    pub fn cas_store(&self) -> Option<&Arc<ContentAddressedStore>> {
        self.cas_store.as_ref()
    }

    /// Lists all active `HTTP 423 Locked` deferred items in SQLite for this drive.
    pub fn list_locked_items(&self) -> Result<Vec<LockedItemRecord>, CoreError> {
        self.db.list_locked_items()
    }

    /// Discovers items shared with the current user via `GET /me/drive/sharedWithMe`.
    pub fn discover_shared_with_me(&self) -> Result<Vec<SharedWithMeItem>, CoreError> {
        self.graph.list_shared_with_me()
    }

    /// Persists a `/me/drive/sharedWithMe` remote mount point in SQLite WAL (preserving read-only vs read-write permissions).
    pub fn mount_shared_item(
        &mut self,
        item: &SharedWithMeItem,
        mount_rel_path: Option<&str>,
    ) -> Result<SharedMountRecord, CoreError> {
        let mount_path = mount_rel_path
            .map(normalize_rel_path)
            .filter(|p| !p.is_empty())
            .unwrap_or_else(|| format!("SharedWithMe/{}", item.name));
        let rec = SharedMountRecord {
            mount_path,
            remote_drive_id: item.remote_drive_id.clone(),
            remote_item_id: item.remote_item_id.clone(),
            name: item.name.clone(),
            is_dir: item.is_dir,
            read_only: item.permission.is_read_only(),
            owner_display_name: item.owner_display_name.clone(),
            etag: item.etag.clone(),
            quickxorhash: item.quickxorhash.clone(),
            size: item.size,
            mounted_at_ns: current_time_ns(),
        };
        self.db.upsert_shared_mount(&rec)?;
        self.db.append_audit(
            "shared_mount_added",
            Some(&rec.mount_path),
            Some(&rec.remote_item_id),
            &format!(
                "mounted sharedWithMe item from drive={} (is_dir={}, read_only={})",
                rec.remote_drive_id, rec.is_dir, rec.read_only
            ),
        )?;
        Ok(rec)
    }

    /// Lists all persisted `sharedWithMe` remote mount points in deterministic order.
    pub fn list_shared_mounts(&self) -> Result<Vec<SharedMountRecord>, CoreError> {
        self.db.list_shared_mounts()
    }

    /// Synchronizes all mounted `/me/drive/sharedWithMe` remote items (files and folders).
    ///
    /// - **Read-only mounts:** pulls remote updates locally; if local disk bytes diverge from
    ///   remote, NEVER uploads or deletes remote (increments `read_only_writes_blocked` and logs audit).
    /// - **Read-write mounts:** downloads new/updated remote files and uploads local edits back
    ///   to the owner's remote drive (`/drives/{remote_drive_id}/items/{remote_item_id}`).
    /// - Deduplicates content through the shared `ContentAddressedStore` when configured.
    pub fn sync_shared_mounts(&mut self) -> Result<SharedMountSyncReport, CoreError> {
        let mounts = self.db.list_shared_mounts()?;
        let mut report = SharedMountSyncReport::default();

        for mut mount in mounts {
            let remote_client = self.graph.for_drive_target(DriveTarget::Drive {
                drive_id: mount.remote_drive_id.clone(),
            })?;
            let mount_drive_key = format!("shared:{}", mount.remote_drive_id);

            if mount.is_dir {
                let local_dir = resolve_confined_path(&self.config.root_dir, &mount.mount_path)?;
                fs::create_dir_all(&local_dir)?;
                let children = remote_client.list_children_by_id(&mount.remote_item_id)?;
                let mut remote_by_name: BTreeMap<String, DriveItem> = BTreeMap::new();
                for child in children {
                    if child.file.is_some() {
                        remote_by_name.insert(child.name.clone(), child);
                    }
                }
                for (child_name, remote_child) in &remote_by_name {
                    let rel = format!("{}/{}", mount.mount_path, child_name);
                    let disk_path = resolve_confined_path(&self.config.root_dir, &rel)?;
                    let remote_qxh = remote_child.quick_xor_hash().map(String::from);
                    let local_exists = disk_path.is_file();
                    let local_qxh = if local_exists {
                        Some(quickxorhash_file(&disk_path)?)
                    } else {
                        None
                    };
                    if !local_exists {
                        let _ = remote_client.download_item_to_file(
                            &remote_child.id,
                            &disk_path,
                            remote_qxh.as_deref(),
                        )?;
                        if let Some(cas) = &self.cas_store {
                            let info =
                                cas.put_file_and_attach(&mount_drive_key, &rel, &disk_path)?;
                            if info.deduplicated {
                                report.cas_dedup_hits += 1;
                            }
                        }
                        report.files_downloaded += 1;
                    } else if local_qxh != remote_qxh {
                        if mount.read_only {
                            report.read_only_writes_blocked += 1;
                            self.db.append_audit(
                                "shared_readonly_write_blocked",
                                Some(&rel),
                                Some(&remote_child.id),
                                "blocked local write on read-only sharedWithMe folder item",
                            )?;
                        } else {
                            let bytes = fs::read(&disk_path)?;
                            let _ = remote_client.upload_item_by_id_bytes(
                                &remote_child.id,
                                &bytes,
                                remote_child.etag.as_deref(),
                            )?;
                            if let Some(cas) = &self.cas_store {
                                let info = cas.put_and_attach(&mount_drive_key, &rel, &bytes)?;
                                if info.deduplicated {
                                    report.cas_dedup_hits += 1;
                                }
                            }
                            report.files_uploaded += 1;
                        }
                    }
                }

                // Check for locally created files inside the shared folder mount.
                let mut local_entries = Vec::new();
                for entry in fs::read_dir(&local_dir)? {
                    local_entries.push(entry?.path());
                }
                local_entries.sort();
                for lp in local_entries {
                    if !lp.is_file() {
                        continue;
                    }
                    let Some(fname) = lp.file_name().and_then(|n| n.to_str()) else {
                        continue;
                    };
                    if fname.starts_with('.') || remote_by_name.contains_key(fname) {
                        continue;
                    }
                    let rel = format!("{}/{}", mount.mount_path, fname);
                    if mount.read_only {
                        report.read_only_writes_blocked += 1;
                        self.db.append_audit(
                            "shared_readonly_write_blocked",
                            Some(&rel),
                            Some(&mount.remote_item_id),
                            "blocked local file creation inside read-only sharedWithMe folder",
                        )?;
                    } else {
                        let bytes = fs::read(&lp)?;
                        let _ = remote_client.upload_child_by_parent_id(
                            &mount.remote_item_id,
                            fname,
                            &bytes,
                            None,
                        )?;
                        if let Some(cas) = &self.cas_store {
                            let info = cas.put_and_attach(&mount_drive_key, &rel, &bytes)?;
                            if info.deduplicated {
                                report.cas_dedup_hits += 1;
                            }
                        }
                        report.files_uploaded += 1;
                    }
                }
            } else {
                let disk_path = resolve_confined_path(&self.config.root_dir, &mount.mount_path)?;
                let remote_di = remote_client.get_item_by_id(&mount.remote_item_id)?;
                let remote_qxh = remote_di.quick_xor_hash().map(String::from);
                let local_exists = disk_path.is_file();
                let local_qxh = if local_exists {
                    Some(quickxorhash_file(&disk_path)?)
                } else {
                    None
                };

                if !local_exists
                    || (mount.read_only
                        && local_qxh == mount.quickxorhash
                        && remote_qxh != mount.quickxorhash)
                {
                    let dl = remote_client.download_item_to_file(
                        &mount.remote_item_id,
                        &disk_path,
                        remote_qxh.as_deref(),
                    )?;
                    if let Some(cas) = &self.cas_store {
                        let info = cas.put_file_and_attach(
                            &mount_drive_key,
                            &mount.mount_path,
                            &disk_path,
                        )?;
                        if info.deduplicated {
                            report.cas_dedup_hits += 1;
                        }
                    }
                    mount.etag = remote_di.etag.clone();
                    mount.quickxorhash = Some(dl.quickxorhash);
                    mount.size = dl.bytes_written;
                    self.db.upsert_shared_mount(&mount)?;
                    report.files_downloaded += 1;
                } else if local_qxh != remote_qxh {
                    let remote_changed =
                        mount.quickxorhash.is_some() && remote_qxh != mount.quickxorhash;
                    let local_changed =
                        mount.quickxorhash.is_some() && local_qxh != mount.quickxorhash;
                    if mount.read_only {
                        if local_changed {
                            report.read_only_writes_blocked += 1;
                            self.db.append_audit(
                                "shared_readonly_write_blocked",
                                Some(&mount.mount_path),
                                Some(&mount.remote_item_id),
                                "blocked local write on read-only sharedWithMe file",
                            )?;
                        } else if remote_changed {
                            let dl = remote_client.download_item_to_file(
                                &mount.remote_item_id,
                                &disk_path,
                                remote_qxh.as_deref(),
                            )?;
                            if let Some(cas) = &self.cas_store {
                                let info = cas.put_file_and_attach(
                                    &mount_drive_key,
                                    &mount.mount_path,
                                    &disk_path,
                                )?;
                                if info.deduplicated {
                                    report.cas_dedup_hits += 1;
                                }
                            }
                            mount.etag = remote_di.etag.clone();
                            mount.quickxorhash = Some(dl.quickxorhash);
                            mount.size = dl.bytes_written;
                            self.db.upsert_shared_mount(&mount)?;
                            report.files_downloaded += 1;
                        }
                    } else if local_changed {
                        let bytes = fs::read(&disk_path)?;
                        let updated = remote_client.upload_item_by_id_bytes(
                            &mount.remote_item_id,
                            &bytes,
                            mount.etag.as_deref(),
                        )?;
                        if let Some(cas) = &self.cas_store {
                            let info =
                                cas.put_and_attach(&mount_drive_key, &mount.mount_path, &bytes)?;
                            if info.deduplicated {
                                report.cas_dedup_hits += 1;
                            }
                        }
                        mount.etag = updated.etag.clone();
                        mount.quickxorhash = Some(quickxorhash_base64(&bytes));
                        mount.size = bytes.len() as u64;
                        self.db.upsert_shared_mount(&mount)?;
                        report.files_uploaded += 1;
                    } else if remote_changed {
                        let dl = remote_client.download_item_to_file(
                            &mount.remote_item_id,
                            &disk_path,
                            remote_qxh.as_deref(),
                        )?;
                        if let Some(cas) = &self.cas_store {
                            let info = cas.put_file_and_attach(
                                &mount_drive_key,
                                &mount.mount_path,
                                &disk_path,
                            )?;
                            if info.deduplicated {
                                report.cas_dedup_hits += 1;
                            }
                        }
                        mount.etag = remote_di.etag.clone();
                        mount.quickxorhash = Some(dl.quickxorhash);
                        mount.size = dl.bytes_written;
                        self.db.upsert_shared_mount(&mount)?;
                        report.files_downloaded += 1;
                    }
                }
            }
            report.mounts_synced += 1;
        }
        Ok(report)
    }

    /// Retries all deferred `HTTP 423 Locked` items for this drive immediately.
    pub fn retry_locked_items(&mut self) -> Result<LockedRetryReport, CoreError> {
        let locked = self.db.list_locked_items()?;
        let mut rep = LockedRetryReport::default();
        if locked.is_empty() {
            return Ok(rep);
        }
        let sync_rep = self.sync_once_with_options(SyncRunOptions {
            force_retry_locked: true,
            ..SyncRunOptions::default()
        })?;
        let remaining = self.db.list_locked_items()?;
        rep.attempted = locked.len();
        rep.still_locked = remaining.len();
        rep.recovered = sync_rep.locked_items_recovered;
        rep.conflicts_412 = sync_rep.conflicts_412_resolved;
        Ok(rep)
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

    /// Updates the Mass-Delete Safety Circuit Breaker policy for subsequent sync cycles.
    pub fn set_mass_delete_policy(&mut self, policy: MassDeletePolicy) {
        self.config.mass_delete_policy = policy;
    }

    /// Evaluates the configured quiet-hours bandwidth schedule at `(day, minute_of_day)` and
    /// dynamically updates the live upload/download token-bucket rate limiters.
    #[must_use]
    pub fn apply_bandwidth_schedule_at(
        &self,
        day: Weekday,
        minute_of_day: u16,
    ) -> Option<EffectiveBandwidthLimit> {
        self.graph.apply_bandwidth_schedule_at(day, minute_of_day)
    }

    /// Evaluates the configured quiet-hours bandwidth schedule at the current UTC wall-clock time.
    #[must_use]
    pub fn apply_bandwidth_schedule_now(&self) -> Option<EffectiveBandwidthLimit> {
        self.graph.apply_bandwidth_schedule_now()
    }

    /// Lists deleted items in the OneDrive Recycle Bin (`GET {drive}/recycleBin/items`),
    /// transparently decrypting vault paths when a `VaultKeyRing` is configured.
    pub fn list_trash(&self) -> Result<Vec<TrashItem>, CoreError> {
        let mut items = self.graph.list_trash_items()?;
        if let Some(ref ring) = self.config.vault_keyring {
            for item in &mut items {
                if ring.is_path_in_vault(&item.original_path) {
                    if let Ok(plain) = ring.decrypt_rel_path(&item.original_path) {
                        item.original_path = plain.clone();
                        if let Some((_, name)) = plain.rsplit_once('/') {
                            item.name = name.to_string();
                        } else {
                            item.name = plain;
                        }
                    }
                }
            }
        }
        items.sort_by(|a, b| {
            a.original_path
                .cmp(&b.original_path)
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(items)
    }

    /// Restores a deleted item from the OneDrive Recycle Bin (`POST {drive}/items/{id}/restore`),
    /// preserving its original path or cleanly disambiguating (`<stem>-restored.<ext>`) if another
    /// file now occupies that path locally or remotely.
    pub fn restore_trash_item(
        &mut self,
        item_id: &str,
        custom_name: Option<&str>,
    ) -> Result<TrashRestoreReport, CoreError> {
        let drive_id = self.db.active_drive_id().to_string();
        let trash_items = self.graph.list_trash_items()?;
        let Some(trash_item) = trash_items.into_iter().find(|t| t.id == item_id) else {
            return Err(CoreError::TrashRestore {
                item_id: item_id.to_string(),
                reason: "item not found in recycle bin".to_string(),
            });
        };

        let raw_original = normalize_rel_path(&trash_item.original_path);
        let in_vault = self
            .config
            .vault_keyring
            .as_ref()
            .is_some_and(|ring| ring.is_path_in_vault(&raw_original));
        let plain_original = if let Some(ref ring) = self.config.vault_keyring {
            if in_vault {
                ring.decrypt_rel_path(&raw_original)?
            } else {
                raw_original.clone()
            }
        } else {
            raw_original.clone()
        };

        let desired_plain = match custom_name {
            Some(name) if !name.trim().is_empty() => {
                let clean_name = name.trim().trim_matches('/');
                match plain_original.rsplit_once('/') {
                    Some((parent, _)) => format!("{parent}/{clean_name}"),
                    None => clean_name.to_string(),
                }
            }
            _ => plain_original.clone(),
        };

        // Gather all locally tracked paths to avoid any local or case-insensitive collision.
        let mut occupied: BTreeSet<String> =
            self.db.list_items()?.into_iter().map(|t| t.path).collect();

        let mut candidate_plain = desired_plain.clone();
        let mut disambiguated = false;

        // Loop until we find a path that is free both locally on disk and remotely on Graph.
        for _attempt in 0..64usize {
            let local_candidate = resolve_confined_path(&self.config.root_dir, &candidate_plain)?;
            let local_occupied = local_candidate.exists()
                || occupied
                    .iter()
                    .any(|p| p.eq_ignore_ascii_case(&candidate_plain));
            let remote_candidate = self.to_remote_path(&candidate_plain)?;
            let remote_occupied = self.graph.get_item_by_path(&remote_candidate).is_ok();

            if !local_occupied && !remote_occupied {
                break;
            }
            occupied.insert(candidate_plain.clone());
            candidate_plain = make_restored_copy_path(&desired_plain, &occupied);
            disambiguated = true;
        }

        let restored_di = loop {
            let override_remote_name = if candidate_plain != plain_original || custom_name.is_some()
            {
                let remote_target = self.to_remote_path(&candidate_plain)?;
                let (_, fname) = split_parent_name(&remote_target);
                Some(fname.to_string())
            } else {
                None
            };
            match self.graph.restore_trash_item(
                item_id,
                override_remote_name.as_deref(),
                Some("fail"),
            ) {
                Ok(di) => break di,
                Err(CoreError::GraphApi { status: 409, .. }) => {
                    occupied.insert(candidate_plain.clone());
                    candidate_plain = make_restored_copy_path(&desired_plain, &occupied);
                    disambiguated = true;
                }
                Err(e) => return Err(e),
            }
        };

        let local_disk = resolve_confined_path(&self.config.root_dir, &candidate_plain)?;
        let now_ns = current_time_ns();

        if trash_item.is_dir {
            fs::create_dir_all(&local_disk)?;
            let tracked = self.drive_item_to_tracked(
                &restored_di,
                &candidate_plain,
                PlaceholderState::Hydrated,
                false,
                Some(now_ns),
            );
            self.db.upsert_item(&tracked)?;
            self.db.append_audit(
                "trash_item_restored",
                Some(&candidate_plain),
                Some(&restored_di.id),
                &format!(
                    "restored folder from recycle bin (original='{plain_original}', disambiguated={disambiguated})"
                ),
            )?;
            return Ok(TrashRestoreReport {
                drive_id,
                item_id: restored_di.id,
                original_path: plain_original,
                restored_path: candidate_plain,
                disambiguated,
                is_dir: true,
                bytes_restored: 0,
                quickxorhash: None,
                etag: restored_di.etag,
            });
        }

        let (plain_override, bytes_restored, restored_qxh) = if self.is_vault_path(&candidate_plain)
        {
            let remote_enc_path = restored_di
                .relative_path()
                .unwrap_or(self.to_remote_path(&candidate_plain)?);
            let dl = self.download_and_decrypt_vault_file(
                &candidate_plain,
                &restored_di.id,
                &remote_enc_path,
                &local_disk,
                restored_di.quick_xor_hash(),
                restored_di.etag.as_deref(),
                None,
            )?;
            (
                Some((dl.quickxorhash.clone(), dl.bytes_written)),
                dl.bytes_written,
                Some(dl.quickxorhash),
            )
        } else {
            let dl = self.graph.download_item_to_file(
                &restored_di.id,
                &local_disk,
                restored_di.quick_xor_hash(),
            )?;
            (None, dl.bytes_written, Some(dl.quickxorhash))
        };

        let tracked = self.drive_item_to_tracked_with_plain(
            &restored_di,
            &candidate_plain,
            PlaceholderState::Hydrated,
            false,
            Some(now_ns),
            plain_override,
        );
        self.db.upsert_item(&tracked)?;
        self.record_cas_file(&candidate_plain, &local_disk)?;
        let sha256_hex = sha256_file(&local_disk)?;
        self.db.upsert_item_digest(
            &tracked.item_id,
            &candidate_plain,
            tracked.quickxorhash.as_deref(),
            &sha256_hex,
            bytes_restored,
        )?;
        self.db.append_audit(
            "trash_item_restored",
            Some(&candidate_plain),
            Some(&restored_di.id),
            &format!(
                "restored {bytes_restored} bytes from recycle bin (original='{plain_original}', disambiguated={disambiguated})"
            ),
        )?;

        Ok(TrashRestoreReport {
            drive_id,
            item_id: restored_di.id,
            original_path: plain_original,
            restored_path: candidate_plain,
            disambiguated,
            is_dir: false,
            bytes_restored,
            quickxorhash: restored_qxh,
            etag: restored_di.etag,
        })
    }

    /// Lists historical versions of a file identified by drive-relative path or `item_id`
    /// (`GET {drive}/items/{id}/versions`).
    pub fn list_versions(&self, path_or_id: &str) -> Result<Vec<DriveItemVersion>, CoreError> {
        let (item_id, _) = self.resolve_item_id_and_path(path_or_id)?;
        self.graph.list_item_versions(&item_id)
    }

    /// Downloads a specific historical version (`GET {drive}/items/{id}/versions/{vid}/content`)
    /// to `dest_path`, transparently decrypting vault files when configured.
    pub fn download_version(
        &self,
        path_or_id: &str,
        version_id: &str,
        dest_path: &Path,
    ) -> Result<VersionDownloadReport, CoreError> {
        let drive_id = self.db.active_drive_id().to_string();
        let (item_id, plain_rel_path) = self.resolve_item_id_and_path(path_or_id)?;
        let raw_bytes = self
            .graph
            .download_item_version_bytes(&item_id, version_id)?;

        let final_bytes = if self.is_vault_path(&plain_rel_path) {
            let ring = self
                .config
                .vault_keyring
                .as_ref()
                .ok_or_else(|| CoreError::VaultCrypto("vault keyring missing".into()))?;
            let remote_enc_path = self.to_remote_path(&plain_rel_path)?;
            ring.decrypt_bytes(&raw_bytes, &remote_enc_path)?
        } else {
            raw_bytes
        };

        if let Some(parent) = dest_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let part_path = download_part_path(dest_path);
        {
            let mut f = File::create(&part_path)?;
            f.write_all(&final_bytes)?;
            f.sync_all()?;
        }
        preserve_permissions_before_rename(dest_path, &part_path, false)?;
        fs::rename(&part_path, dest_path)?;

        let qxh = quickxorhash_file(dest_path)?;
        let sha256_hex = sha256_file(dest_path)?;

        Ok(VersionDownloadReport {
            drive_id,
            item_id,
            path: plain_rel_path,
            version_id: version_id.to_string(),
            output_path: dest_path.display().to_string(),
            bytes_written: final_bytes.len() as u64,
            quickxorhash: qxh,
            sha256_hex,
        })
    }

    /// Restores a previous file version (`POST {drive}/items/{id}/versions/{vid}/restoreVersion`)
    /// and updates the local working copy, **safely backing up any unsynced dirty local edits**
    /// to `<stem>-<host>-pre-restore.<ext>` before overwriting the local file!
    pub fn restore_version(
        &mut self,
        path_or_id: &str,
        version_id: &str,
    ) -> Result<VersionRestoreReport, CoreError> {
        let drive_id = self.db.active_drive_id().to_string();
        let (item_id, plain_rel_path) = self.resolve_item_id_and_path(path_or_id)?;
        let local_disk = resolve_confined_path(&self.config.root_dir, &plain_rel_path)?;
        let tracked_before = self.db.get_item_by_id(&item_id)?;

        // Detect whether the local working copy has unsynced dirty modifications BEFORE mutating anything.
        let is_local_dirty = if local_disk.is_file() {
            let current_qxh = quickxorhash_file(&local_disk)?;
            match tracked_before
                .as_ref()
                .and_then(|t| t.quickxorhash.as_deref())
            {
                Some(tracked_qxh) => current_qxh != tracked_qxh,
                None => true,
            }
        } else {
            false
        };

        // Execute remote point-in-time version restore first: if remote returns 423 Locked or 404,
        // local disk and dirty edits remain completely untouched!
        self.graph.restore_item_version(&item_id, version_id)?;

        // Before overwriting local disk with the restored older version, atomically back up any
        // dirty local modifications so user work is NEVER silently lost!
        let mut dirty_local_backup_path = None;
        if is_local_dirty && local_disk.is_file() {
            let mut occupied: BTreeSet<String> =
                self.db.list_items()?.into_iter().map(|t| t.path).collect();
            occupied.insert(plain_rel_path.clone());
            if let Some(parent_dir) = local_disk.parent() {
                let rel_parent = plain_rel_path
                    .rsplit_once('/')
                    .map(|(p, _)| p)
                    .unwrap_or("");
                if let Ok(entries) = fs::read_dir(parent_dir) {
                    for ent in entries.flatten() {
                        if let Some(name) = ent.file_name().to_str() {
                            let full_rel = if rel_parent.is_empty() {
                                name.to_string()
                            } else {
                                format!("{rel_parent}/{name}")
                            };
                            occupied.insert(full_rel);
                        }
                    }
                }
            }
            let backup_rel = make_version_backup_path(
                &plain_rel_path,
                &self.config.sync_config.host_name,
                &occupied,
            );
            let backup_disk = resolve_confined_path(&self.config.root_dir, &backup_rel)?;
            copy_file_atomic(&local_disk, &backup_disk)?;
            self.db.append_audit(
                "version_restore_dirty_backup",
                Some(&plain_rel_path),
                Some(&item_id),
                &format!(
                    "backed up dirty local modifications to '{backup_rel}' before restoring version '{version_id}'"
                ),
            )?;
            dirty_local_backup_path = Some(backup_rel);
        }

        // Fetch updated DriveItem metadata and cleanly download the restored revision.
        let updated_di = self.graph.get_item_by_id(&item_id)?;
        let now_ns = current_time_ns();
        let (plain_override, bytes_restored, restored_qxh) = if self.is_vault_path(&plain_rel_path)
        {
            let remote_enc_path = updated_di
                .relative_path()
                .unwrap_or(self.to_remote_path(&plain_rel_path)?);
            let dl = self.download_and_decrypt_vault_file(
                &plain_rel_path,
                &updated_di.id,
                &remote_enc_path,
                &local_disk,
                updated_di.quick_xor_hash(),
                updated_di.etag.as_deref(),
                None,
            )?;
            (
                Some((dl.quickxorhash.clone(), dl.bytes_written)),
                dl.bytes_written,
                dl.quickxorhash,
            )
        } else {
            let dl = self.graph.download_item_to_file(
                &updated_di.id,
                &local_disk,
                updated_di.quick_xor_hash(),
            )?;
            (None, dl.bytes_written, dl.quickxorhash)
        };

        let preserve_exec = tracked_before.as_ref().is_some_and(|t| t.is_executable);
        let tracked = self.drive_item_to_tracked_with_plain(
            &updated_di,
            &plain_rel_path,
            PlaceholderState::Hydrated,
            preserve_exec,
            Some(now_ns),
            plain_override,
        );
        self.db.upsert_item(&tracked)?;
        self.record_cas_file(&plain_rel_path, &local_disk)?;
        let sha256_hex = sha256_file(&local_disk)?;
        self.db.upsert_item_digest(
            &tracked.item_id,
            &plain_rel_path,
            Some(&restored_qxh),
            &sha256_hex,
            bytes_restored,
        )?;
        let _ = self.db.remove_scrub_repair(&plain_rel_path)?;
        self.db.append_audit(
            "version_restored",
            Some(&plain_rel_path),
            Some(&item_id),
            &format!(
                "restored version '{version_id}' ({bytes_restored} bytes, backup={:?})",
                dirty_local_backup_path
            ),
        )?;

        Ok(VersionRestoreReport {
            drive_id,
            item_id,
            path: plain_rel_path,
            restored_version_id: version_id.to_string(),
            new_etag: updated_di.etag,
            bytes_restored,
            quickxorhash: restored_qxh,
            sha256_hex,
            dirty_local_backup_path,
        })
    }

    /// Runs an End-to-End Integrity Scrub (`onedrive-rs scrub [--verify-remote] [--repair]`),
    /// verifying every local hydrated file's QuickXorHash + SHA-256 against SQLite WAL (and live
    /// Microsoft Graph metadata when `opts.verify_remote` is true), detecting silent bit-rot,
    /// truncated files, or missing files and queueing clean re-downloads (or immediately repairing
    /// when `opts.repair` is true).
    pub fn scrub(&mut self, opts: ScrubOptions) -> Result<ScrubReport, CoreError> {
        let drive_id = self.db.active_drive_id().to_string();
        let tracked_items = self.db.list_items()?;

        let mut files_scanned = 0usize;
        let mut files_verified_ok = 0usize;
        let mut cloud_only_skipped = 0usize;
        let mut remote_checked = 0usize;
        let mut corrupted_count = 0usize;
        let mut queued_redownloads = 0usize;
        let mut repaired_count = 0usize;
        let mut findings = Vec::new();

        for item in tracked_items {
            if item.is_dir {
                continue;
            }
            if item.placeholder_state.is_cloud_only() {
                cloud_only_skipped += 1;
                continue;
            }
            files_scanned += 1;

            let local_disk = resolve_confined_path(&self.config.root_dir, &item.path)?;
            let digest_rec = self.db.get_item_digest_by_id(&item.item_id)?;
            let expected_qxh = item.quickxorhash.clone();
            let expected_sha256 = digest_rec.as_ref().map(|d| d.sha256_hex.clone());
            let expected_size = item.size;
            let in_vault = self.is_vault_path(&item.path);

            let remote_di = if opts.verify_remote {
                remote_checked += 1;
                match self.graph.get_item_by_id(&item.item_id) {
                    Ok(di) => Some(di),
                    Err(CoreError::GraphApi { status: 404, .. }) => None,
                    Err(e) => return Err(e),
                }
            } else {
                None
            };

            let mut issue: Option<(ScrubIssueKind, String)> = None;
            let mut actual_size = 0u64;
            let mut actual_qxh: Option<String> = None;
            let mut actual_sha256: Option<String> = None;

            if !local_disk.is_file() {
                issue = Some((
                    ScrubIssueKind::MissingOnDisk,
                    format!(
                        "hydrated file '{}' is missing on local disk (expected {} bytes)",
                        item.path, expected_size
                    ),
                ));
            } else {
                actual_size = fs::metadata(&local_disk)?.len();
                let qxh = quickxorhash_file(&local_disk)?;
                let sha = sha256_file(&local_disk)?;
                actual_qxh = Some(qxh.clone());
                actual_sha256 = Some(sha.clone());

                let qxh_mismatch = expected_qxh.as_deref().is_some_and(|e| e != qxh);
                let sha_mismatch = expected_sha256
                    .as_deref()
                    .is_some_and(|e| !e.eq_ignore_ascii_case(&sha));

                if actual_size < expected_size {
                    issue = Some((
                        ScrubIssueKind::Truncated,
                        format!(
                            "truncated local file '{}': on-disk {} bytes < expected {} bytes",
                            item.path, actual_size, expected_size
                        ),
                    ));
                } else if qxh_mismatch || sha_mismatch || actual_size != expected_size {
                    let kind = if actual_size == expected_size {
                        ScrubIssueKind::BitRot
                    } else {
                        ScrubIssueKind::Truncated
                    };
                    issue = Some((
                        kind,
                        format!(
                            "integrity mismatch for '{}': size={actual_size}/{expected_size}, qxh_mismatch={qxh_mismatch}, sha256_mismatch={sha_mismatch}",
                            item.path
                        ),
                    ));
                } else if let Some(ref rdi) = remote_di {
                    if in_vault {
                        let stored_ct_qxh = self
                            .db
                            .get_vault_item_meta(&item.item_id)?
                            .map(|vm| vm.remote_ciphertext_qxh);
                        if stored_ct_qxh
                            .as_deref()
                            .is_some_and(|c| rdi.quick_xor_hash() != Some(c))
                        {
                            issue = Some((
                                ScrubIssueKind::RemoteMetadataMismatch,
                                format!(
                                    "remote encrypted vault ciphertext hash drifted for '{}'",
                                    item.path
                                ),
                            ));
                        }
                    } else {
                        let remote_qxh_diff =
                            rdi.quick_xor_hash().is_some_and(|rq| rq != qxh.as_str());
                        let remote_sha_diff = rdi
                            .sha256_hash()
                            .is_some_and(|rs| !rs.eq_ignore_ascii_case(&sha));
                        let remote_size_diff = rdi.size.is_some_and(|rsz| rsz != actual_size);
                        if remote_qxh_diff || remote_sha_diff || remote_size_diff {
                            issue = Some((
                                ScrubIssueKind::RemoteMetadataMismatch,
                                format!(
                                    "remote Graph metadata mismatch for '{}': remote_qxh_diff={remote_qxh_diff}, remote_sha256_diff={remote_sha_diff}, remote_size_diff={remote_size_diff}",
                                    item.path
                                ),
                            ));
                        }
                    }
                }
            }

            if let Some((issue_kind, detail)) = issue {
                corrupted_count += 1;
                self.db.append_audit(
                    "scrub_corruption_detected",
                    Some(&item.path),
                    Some(&item.item_id),
                    &detail,
                )?;

                let mut queued = false;
                let mut repaired = false;

                if opts.repair {
                    self.repair_single_item(&item, remote_di.as_ref())?;
                    repaired = true;
                    repaired_count += 1;
                } else {
                    self.db.enqueue_scrub_repair(&ScrubRepairQueueRecord {
                        drive_id: drive_id.clone(),
                        path: item.path.clone(),
                        item_id: item.item_id.clone(),
                        reason: detail.clone(),
                        expected_qxh: expected_qxh.clone(),
                        actual_qxh: actual_qxh.clone(),
                        expected_sha256: expected_sha256.clone(),
                        actual_sha256: actual_sha256.clone(),
                        detected_at_ns: current_time_ns(),
                    })?;
                    queued = true;
                    queued_redownloads += 1;
                }

                findings.push(ScrubFinding {
                    path: item.path,
                    item_id: item.item_id,
                    issue: issue_kind,
                    expected_quickxorhash: expected_qxh,
                    actual_quickxorhash: actual_qxh,
                    expected_sha256,
                    actual_sha256,
                    expected_size,
                    actual_size,
                    queued_for_redownload: queued,
                    repaired,
                    detail,
                });
            } else {
                files_verified_ok += 1;
                if let Some(ref sha) = actual_sha256 {
                    self.db.upsert_item_digest(
                        &item.item_id,
                        &item.path,
                        actual_qxh.as_deref(),
                        sha,
                        actual_size,
                    )?;
                }
            }
        }

        Ok(ScrubReport {
            drive_id,
            verify_remote: opts.verify_remote,
            repair_requested: opts.repair,
            files_scanned,
            files_verified_ok,
            cloud_only_skipped,
            remote_checked,
            corrupted_count,
            queued_redownloads,
            repaired_count,
            findings,
        })
    }

    fn apply_pending_scrub_repairs(&mut self) -> Result<usize, CoreError> {
        let queued = self.db.list_scrub_repairs()?;
        let mut applied = 0usize;
        for rec in queued {
            if let Some(tracked) = self.db.get_item_by_id(&rec.item_id)? {
                self.repair_single_item(&tracked, None)?;
                applied += 1;
            } else {
                let _ = self.db.remove_scrub_repair(&rec.path)?;
            }
        }
        Ok(applied)
    }

    fn repair_single_item(
        &mut self,
        tracked: &TrackedItem,
        known_remote_di: Option<&DriveItem>,
    ) -> Result<(), CoreError> {
        let local_disk = resolve_confined_path(&self.config.root_dir, &tracked.path)?;
        let remote_di = match known_remote_di {
            Some(di) => di.clone(),
            None => self.graph.get_item_by_id(&tracked.item_id)?,
        };
        let now_ns = current_time_ns();
        let (plain_override, bytes_written, restored_qxh) = if self.is_vault_path(&tracked.path) {
            let remote_enc_path = remote_di
                .relative_path()
                .unwrap_or(self.to_remote_path(&tracked.path)?);
            let dl = self.download_and_decrypt_vault_file(
                &tracked.path,
                &remote_di.id,
                &remote_enc_path,
                &local_disk,
                remote_di.quick_xor_hash(),
                remote_di.etag.as_deref(),
                None,
            )?;
            (
                Some((dl.quickxorhash.clone(), dl.bytes_written)),
                dl.bytes_written,
                dl.quickxorhash,
            )
        } else {
            let dl = self.graph.download_item_to_file(
                &remote_di.id,
                &local_disk,
                remote_di.quick_xor_hash(),
            )?;
            (None, dl.bytes_written, dl.quickxorhash)
        };
        apply_executable_bit(&local_disk, tracked.is_executable)?;
        let updated = self.drive_item_to_tracked_with_plain(
            &remote_di,
            &tracked.path,
            tracked.placeholder_state,
            tracked.is_executable,
            Some(now_ns),
            plain_override,
        );
        self.db.upsert_item(&updated)?;
        self.record_cas_file(&tracked.path, &local_disk)?;
        let sha256_hex = sha256_file(&local_disk)?;
        self.db.upsert_item_digest(
            &updated.item_id,
            &tracked.path,
            Some(&restored_qxh),
            &sha256_hex,
            bytes_written,
        )?;
        let _ = self.db.remove_scrub_repair(&tracked.path)?;
        self.db.append_audit(
            "scrub_item_repaired",
            Some(&tracked.path),
            Some(&updated.item_id),
            &format!("cleanly re-downloaded {bytes_written} bytes (qxh={restored_qxh})"),
        )?;
        Ok(())
    }

    fn refresh_hydrated_item_digests(&mut self) -> Result<(), CoreError> {
        let items = self.db.list_items()?;
        for item in items {
            if item.is_dir || item.placeholder_state.is_cloud_only() {
                continue;
            }
            let existing = self.db.get_item_digest_by_id(&item.item_id)?;
            let already_fresh = existing.as_ref().is_some_and(|d| {
                d.path == item.path && d.quickxorhash == item.quickxorhash && d.size == item.size
            });
            if already_fresh {
                continue;
            }
            if let Ok(local_disk) = resolve_confined_path(&self.config.root_dir, &item.path) {
                if local_disk.is_file() {
                    if let Ok(sha) = sha256_file(&local_disk) {
                        let _ = self.db.upsert_item_digest(
                            &item.item_id,
                            &item.path,
                            item.quickxorhash.as_deref(),
                            &sha,
                            item.size,
                        );
                    }
                }
            }
        }
        Ok(())
    }

    fn resolve_item_id_and_path(&self, path_or_id: &str) -> Result<(String, String), CoreError> {
        let norm = normalize_rel_path(path_or_id);
        if !norm.is_empty() {
            if let Some(tracked) = self.db.get_item_by_path(&norm)? {
                return Ok((tracked.item_id, tracked.path));
            }
        }
        if let Some(tracked) = self.db.get_item_by_id(path_or_id)? {
            return Ok((tracked.item_id, tracked.path));
        }
        if !norm.is_empty() {
            let remote_path = self.to_remote_path(&norm)?;
            if let Ok(di) = self.graph.get_item_by_path(&remote_path) {
                return Ok((di.id, norm));
            }
        }
        let di = self.graph.get_item_by_id(path_or_id)?;
        let raw_rel = di.relative_path().unwrap_or_else(|| di.name.clone());
        let plain_rel = if let Some(ref ring) = self.config.vault_keyring {
            if ring.is_path_in_vault(&raw_rel) {
                ring.decrypt_rel_path(&raw_rel)?
            } else {
                raw_rel
            }
        } else {
            raw_rel
        };
        Ok((di.id, plain_rel))
    }

    /// Updates the in-memory selective-sync `SyncList` rules for subsequent sync cycles.
    pub fn set_sync_list(&mut self, sync_list: SyncList) {
        self.config.sync_config.sync_list = sync_list;
    }

    /// Enables or disables Files On-Demand cloud-only mode for newly synced remote files.
    pub fn set_files_on_demand(&mut self, enabled: bool) {
        self.config.files_on_demand = enabled;
    }

    /// Configures or clears the optional client-side encrypted vault keyring.
    pub fn set_vault_keyring(&mut self, keyring: Option<VaultKeyRing>) {
        self.config.vault_keyring = keyring;
    }

    /// Returns a reference to the configured encrypted vault keyring, if any.
    #[must_use]
    pub fn vault_keyring(&self) -> Option<&VaultKeyRing> {
        self.config.vault_keyring.as_ref()
    }

    /// Lists all active unresolved conflicts tracked in SQLite for this drive.
    pub fn list_conflicts(&self) -> Result<Vec<ConflictRecord>, CoreError> {
        self.db.list_active_conflicts()
    }

    /// Returns a structured `SyncStatusReport` across all drives registered in this client's DB.
    pub fn status_report(&self) -> Result<SyncStatusReport, CoreError> {
        collect_status_report(&self.db)
    }

    /// Runs `doctor` health diagnostics (SQLite integrity, orphan `.part` cleanup, symlink & policy scan).
    pub fn doctor(&mut self, repair: bool) -> Result<DoctorReport, CoreError> {
        let root = self.config.root_dir.clone();
        run_doctor(&mut self.db, &root, repair)
    }

    /// Explicitly resolves an active sync conflict using `keep-local`, `keep-remote`, or `keep-both`,
    /// cleanly updating local disk, SQLite WAL state, and remote Microsoft Graph.
    pub fn resolve_conflict(
        &mut self,
        target_path: &str,
        strategy: ConflictResolutionStrategy,
    ) -> Result<ConflictResolutionReport, CoreError> {
        let norm_target = normalize_rel_path(target_path);
        let conflicts = self.db.list_active_conflicts()?;
        let Some(conflict) = conflicts
            .into_iter()
            .find(|c| c.original_path == norm_target || c.conflict_copy_path == norm_target)
        else {
            return Err(CoreError::ConflictNotFound { path: norm_target });
        };

        let drive_id = self.db.active_drive_id().to_string();
        let orig = conflict.original_path.clone();
        let copy = conflict.conflict_copy_path.clone();
        let mut kept_paths = Vec::new();
        let mut removed_paths = Vec::new();
        let mut remote_updated = false;
        let mut chunks_uploaded = 0usize;
        let mut uploads_resumed = 0usize;

        match strategy {
            ConflictResolutionStrategy::KeepLocal => {
                let copy_disk = resolve_confined_path(&self.config.root_dir, &copy)?;
                if !copy_disk.is_file() {
                    if self.db.get_item_by_path(&copy)?.is_some() {
                        let _ = self.hydrate_file(&copy)?;
                    } else {
                        return Err(CoreError::ConflictResolution {
                            path: orig,
                            reason: format!("conflict copy '{copy}' is missing on disk"),
                        });
                    }
                }
                let orig_disk = resolve_confined_path(&self.config.root_dir, &orig)?;
                copy_file_atomic(&copy_disk, &orig_disk)?;

                // Upload promoted local version to original path on remote Graph.
                let upload_res = self.upload_file_with_resume(
                    &orig,
                    None,
                    None,
                    &mut chunks_uploaded,
                    &mut uploads_resumed,
                )?;
                match upload_res {
                    UploadOutcome::Completed {
                        item,
                        plain_override,
                    } => {
                        let tracked = self.drive_item_to_tracked_with_plain(
                            &item,
                            &orig,
                            PlaceholderState::Hydrated,
                            false,
                            Some(current_time_ns()),
                            plain_override,
                        );
                        self.db.upsert_item(&tracked)?;
                        remote_updated = true;
                    }
                    UploadOutcome::CrashedMidUpload => {
                        return Err(CoreError::ConflictResolution {
                            path: orig,
                            reason: "upload interrupted while resolving conflict".into(),
                        });
                    }
                }

                // Remove conflict copy remotely and locally.
                if let Some(copy_tracked) = self.db.get_item_by_path(&copy)? {
                    let _ = self.graph.delete_item(&copy_tracked.item_id, None);
                    let _ = self.db.delete_vault_item_meta(&copy_tracked.item_id);
                    remote_updated = true;
                }
                if copy_disk.is_file() {
                    fs::remove_file(&copy_disk)?;
                }
                let _ = self.db.delete_item_by_path(&copy)?;

                kept_paths.push(orig.clone());
                removed_paths.push(copy.clone());
            }
            ConflictResolutionStrategy::KeepRemote => {
                let orig_disk = resolve_confined_path(&self.config.root_dir, &orig)?;
                if !orig_disk.is_file() && self.db.get_item_by_path(&orig)?.is_some() {
                    let _ = self.hydrate_file(&orig)?;
                }
                let copy_disk = resolve_confined_path(&self.config.root_dir, &copy)?;
                if let Some(copy_tracked) = self.db.get_item_by_path(&copy)? {
                    let _ = self.graph.delete_item(&copy_tracked.item_id, None);
                    let _ = self.db.delete_vault_item_meta(&copy_tracked.item_id);
                    remote_updated = true;
                }
                if copy_disk.is_file() {
                    fs::remove_file(&copy_disk)?;
                }
                let _ = self.db.delete_item_by_path(&copy)?;

                kept_paths.push(orig.clone());
                removed_paths.push(copy.clone());
            }
            ConflictResolutionStrategy::KeepBoth => {
                kept_paths.push(orig.clone());
                kept_paths.push(copy.clone());
                kept_paths.sort();
            }
        }

        let _ = self
            .db
            .mark_conflict_resolved(&orig, &copy, strategy.as_str())?;
        self.db.append_audit(
            "conflict_resolved",
            Some(&orig),
            None,
            &format!(
                "resolved conflict '{orig}' / '{copy}' with strategy={}",
                strategy.as_str()
            ),
        )?;

        Ok(ConflictResolutionReport {
            drive_id,
            original_path: orig,
            conflict_copy_path: copy,
            strategy,
            kept_paths,
            removed_paths,
            remote_updated,
        })
    }

    /// Rotates the active client-side vault key to `new_key`, re-encrypting all tracked vault
    /// files under the new key & HMAC path mapping and deleting old remote ciphertext objects.
    pub fn rotate_vault_key(
        &mut self,
        new_key: VaultKey,
    ) -> Result<VaultRotationReport, CoreError> {
        let old_key_id = {
            let Some(ring) = self.config.vault_keyring.as_mut() else {
                return Err(CoreError::VaultCrypto(
                    "vault encryption is not enabled on this client".into(),
                ));
            };
            let old_id = ring.active_key().key_id_hex();
            ring.rotate_to(new_key);
            old_id
        };
        let new_key_id = self
            .config
            .vault_keyring
            .as_ref()
            .map(|r| r.active_key().key_id_hex())
            .unwrap_or_default();

        let drive_id = self.db.active_drive_id().to_string();
        let tracked_items = self.db.list_items()?;
        let mut files_reencrypted = 0usize;
        let mut old_remote_objects_deleted = 0usize;
        let mut chunks_uploaded = 0usize;
        let mut uploads_resumed = 0usize;

        for item in &tracked_items {
            if item.is_dir || !self.is_vault_path(&item.path) {
                continue;
            }
            let local_path = resolve_confined_path(&self.config.root_dir, &item.path)?;
            if item.placeholder_state.is_cloud_only() || !local_path.is_file() {
                let _ = self.hydrate_file(&item.path)?;
            }

            let old_item_id = item.item_id.clone();
            let outcome = self.upload_file_with_resume(
                &item.path,
                None,
                None,
                &mut chunks_uploaded,
                &mut uploads_resumed,
            )?;
            if let UploadOutcome::Completed {
                item: new_di,
                plain_override,
            } = outcome
            {
                let new_tracked = self.drive_item_to_tracked_with_plain(
                    &new_di,
                    &item.path,
                    item.placeholder_state,
                    item.is_executable,
                    Some(current_time_ns()),
                    plain_override,
                );
                let new_item_id = new_tracked.item_id.clone();
                self.db.upsert_item(&new_tracked)?;
                files_reencrypted += 1;

                if old_item_id != new_item_id {
                    let _ = self.graph.delete_item(&old_item_id, None);
                    let _ = self.db.delete_vault_item_meta(&old_item_id);
                    old_remote_objects_deleted += 1;
                }
            }
        }

        // Remove old encrypted directory placeholders that are now superseded by rotated paths.
        for item in &tracked_items {
            if item.is_dir && self.is_vault_path(&item.path) {
                let _ = self.graph.delete_item(&item.item_id, None);
                let _ = self.db.delete_vault_item_meta(&item.item_id);
                let _ = self.db.delete_item_by_id(&item.item_id);
            }
        }

        // Force full delta re-enumeration next cycle to align cursor cleanly with rotated remote items.
        self.db.set_delta_link(None)?;
        self.db.append_audit(
            "vault_key_rotated",
            None,
            None,
            &format!(
                "rotated vault key {old_key_id} -> {new_key_id} (reencrypted={files_reencrypted}, old_deleted={old_remote_objects_deleted})"
            ),
        )?;

        Ok(VaultRotationReport {
            drive_id,
            old_key_id,
            new_key_id,
            files_reencrypted,
            old_remote_objects_deleted,
        })
    }

    /// Attaches or replaces an in-memory `PersonalVaultOverlay` controller on this client.
    pub fn attach_personal_vault(&mut self, overlay: Option<PersonalVaultOverlay>) {
        self.personal_vault = overlay;
    }

    /// Returns a reference to the configured `PersonalVaultOverlay`, if any.
    #[must_use]
    pub fn personal_vault(&self) -> Option<&PersonalVaultOverlay> {
        self.personal_vault.as_ref()
    }

    /// Returns a mutable reference to the configured `PersonalVaultOverlay`, if any.
    pub fn personal_vault_mut(&mut self) -> Option<&mut PersonalVaultOverlay> {
        self.personal_vault.as_mut()
    }

    /// Initializes a zero-knowledge encrypted folder overlay & Personal Vault backed by this client's SQLite WAL DB.
    pub fn init_personal_vault(
        &mut self,
        opts: VaultInitOptions,
        passphrase: &str,
        now_ns: i64,
    ) -> Result<VaultStatusSnapshot, CoreError> {
        let overlay = PersonalVaultOverlay::init(&mut self.db, opts, passphrase, now_ns)?;
        let snap = overlay.status_at(now_ns);
        self.personal_vault = Some(overlay);
        Ok(snap)
    }

    /// Explicitly locks the active Personal Vault, wiping in-memory & ephemeral session keys.
    pub fn lock_personal_vault(
        &mut self,
        reason: &str,
        now_ns: i64,
    ) -> Result<VaultStatusSnapshot, CoreError> {
        if self.personal_vault.is_none() {
            self.personal_vault = load_personal_vault_best_effort(&mut self.db, now_ns);
        }
        let Some(ref mut pv) = self.personal_vault else {
            return Err(CoreError::VaultNotInitialized {
                reason: "no encrypted vault overlay initialized on this drive".into(),
            });
        };
        pv.lock(&mut self.db, reason, now_ns)
    }

    /// Unlocks the active Personal Vault with `passphrase`, rejecting wrong passphrases cleanly.
    pub fn unlock_personal_vault(
        &mut self,
        passphrase: &str,
        now_ns: i64,
    ) -> Result<VaultStatusSnapshot, CoreError> {
        if self.personal_vault.is_none() {
            self.personal_vault = load_personal_vault_best_effort(&mut self.db, now_ns);
        }
        let Some(ref mut pv) = self.personal_vault else {
            return Err(CoreError::VaultNotInitialized {
                reason: "no encrypted vault overlay initialized on this drive".into(),
            });
        };
        pv.unlock(&mut self.db, passphrase, now_ns)
    }

    /// Audits the active Personal Vault (`vault-verify`), refusing if locked.
    pub fn verify_personal_vault(&mut self, now_ns: i64) -> Result<VaultVerifyReport, CoreError> {
        if self.personal_vault.is_none() {
            self.personal_vault = load_personal_vault_best_effort(&mut self.db, now_ns);
        }
        let Some(ref mut pv) = self.personal_vault else {
            return Err(CoreError::VaultNotInitialized {
                reason: "no encrypted vault overlay initialized on this drive".into(),
            });
        };
        let cas_ref = self.cas_store.as_deref();
        pv.verify_vault(&mut self.db, &self.config.root_dir, cas_ref, now_ns)
    }

    /// Persistently pauses sync for this drive across daemon restarts (indefinitely or for `duration_secs`).
    pub fn pause_sync(
        &mut self,
        reason: Option<String>,
        duration_secs: Option<u64>,
        now_ns: i64,
    ) -> Result<PauseStatus, CoreError> {
        let mut th = ScheduledBandwidthThrottler::load_persistent(&self.db, None)?;
        th.pause(Some(&mut self.db), reason, duration_secs, now_ns)
    }

    /// Persistently resumes sync for this drive across daemon restarts.
    pub fn resume_sync(&mut self, now_ns: i64) -> Result<PauseStatus, CoreError> {
        let mut th = ScheduledBandwidthThrottler::load_persistent(&self.db, None)?;
        th.resume(Some(&mut self.db), now_ns)
    }

    /// Persistently updates the scheduled bandwidth throttler configuration in SQLite WAL v8.
    pub fn configure_throttle(
        &mut self,
        config: ThrottleConfig,
        now_ns: i64,
    ) -> Result<(), CoreError> {
        let mut th = ScheduledBandwidthThrottler::load_persistent(&self.db, None)?;
        th.update_config(Some(&mut self.db), config, now_ns)?;
        let unix_secs = u64::try_from(now_ns.max(0)).unwrap_or(0) / 1_000_000_000;
        let dec = th.evaluate_at(Some(&mut self.db), now_ns, unix_secs)?;
        self.graph
            .set_live_bandwidth_limits(dec.upload_bps, dec.download_bps);
        Ok(())
    }

    /// Collects a deterministic Pass 10 Prometheus telemetry snapshot for this sync DB & optional CAS.
    pub fn metrics_snapshot(
        &self,
        now_ns: i64,
        unix_secs: u64,
    ) -> Result<MetricsSnapshot, CoreError> {
        collect_metrics_snapshot(&self.db, self.config.cas_dir.as_deref(), now_ns, unix_secs)
    }

    /// Renders full Prometheus 0.0.4 text exposition combining `onedrive_rs_*` and Pass 10 metrics.
    pub fn render_prometheus_metrics(&self) -> Result<String, CoreError> {
        render_combined_prometheus(&self.db, self.config.cas_dir.as_deref())
    }

    fn is_personal_vault_path(&self, rel_path: &str) -> bool {
        self.personal_vault
            .as_ref()
            .is_some_and(|pv| pv.is_encrypted_path(rel_path))
    }

    fn is_vault_path(&self, rel_path: &str) -> bool {
        self.config
            .vault_keyring
            .as_ref()
            .is_some_and(|ring| ring.is_path_in_vault(rel_path))
            || self.is_personal_vault_path(rel_path)
    }

    fn to_remote_path(&self, rel_path: &str) -> Result<String, CoreError> {
        if let Some(ref pv) = self.personal_vault {
            if pv.is_encrypted_path(rel_path) {
                return pv.encrypt_rel_path_unlocked(rel_path);
            }
        }
        match &self.config.vault_keyring {
            Some(ring) if ring.is_path_in_vault(rel_path) => ring.encrypt_rel_path(rel_path),
            _ => Ok(rel_path.to_string()),
        }
    }

    fn active_vault_key_id_hex(&self) -> String {
        if let Some(ref pv) = self.personal_vault {
            return pv.key_id_hex().to_string();
        }
        self.config
            .vault_keyring
            .as_ref()
            .map(|r| r.active_key().key_id_hex())
            .unwrap_or_default()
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
        self.sync_once_at(opts, current_time_ns())
    }

    /// Deterministic clock-injected variant of `sync_once_with_options` enforcing Personal Vault
    /// inactivity auto-lock and persistent bandwidth throttler pause/resume & schedules.
    pub fn sync_once_at(
        &mut self,
        opts: SyncRunOptions,
        now_ns: i64,
    ) -> Result<DiskSyncReport, CoreError> {
        // 1. Check persisted pause/resume & scheduled bandwidth throttler state across restarts.
        if let Some(ts) = self.db.get_throttle_state()? {
            let mut throttler = ScheduledBandwidthThrottler::load_persistent(&self.db, None)?;
            throttler.ensure_not_paused_at(Some(&mut self.db), now_ns)?;
            if ts.schedule_spec.is_some()
                || ts.default_upload_bps.is_some()
                || ts.default_download_bps.is_some()
            {
                let unix_secs = u64::try_from(now_ns.max(0)).unwrap_or(0) / 1_000_000_000;
                let dec = throttler.evaluate_at(Some(&mut self.db), now_ns, unix_secs)?;
                self.graph
                    .set_live_bandwidth_limits(dec.upload_bps, dec.download_bps);
            }
        }

        // 2. Enforce Personal Vault lock & inactivity auto-lock BEFORE touching remote/local files.
        if self.personal_vault.is_none() && self.db.get_default_vault_overlay()?.is_some() {
            self.personal_vault = load_personal_vault_best_effort(&mut self.db, now_ns);
        }
        if let Some(ref mut pv) = self.personal_vault {
            if let Err(e) = pv.ensure_unlocked(&mut self.db, "", now_ns) {
                if !opts.dry_run {
                    let _ = self.db.increment_metric_counter(METRIC_SYNC_ERRORS, 1);
                }
                return Err(e);
            }
        } else if let Some(ov_rec) = self.db.get_default_vault_overlay()? {
            if !opts.dry_run {
                let _ = self.db.increment_metric_counter(METRIC_SYNC_ERRORS, 1);
            }
            return Err(CoreError::VaultLocked {
                folder: ov_rec.vault_id,
                reason: ov_rec
                    .lock_reason
                    .unwrap_or_else(|| "vault_locked".to_string()),
            });
        }

        let res = self.sync_once_inner(opts);
        if let Err(ref e) = res {
            if !opts.dry_run && !matches!(e, CoreError::SyncPaused { .. }) {
                let _ = self.db.increment_metric_counter(METRIC_SYNC_ERRORS, 1);
            }
        }
        res
    }

    fn sync_once_inner(&mut self, opts: SyncRunOptions) -> Result<DiskSyncReport, CoreError> {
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
            defer_office_locks: self.config.defer_office_locks
                || self.config.sync_config.defer_office_locks,
            current_user: self
                .config
                .current_user_id
                .clone()
                .or_else(|| self.config.sync_config.current_user.clone()),
        };

        // 0. Selective-sync deselection: if previously tracked items are now excluded by `sync_list`,
        //    remove their local copies and untrack them cleanly WITHOUT sending remote DELETEs!
        let mut selective_sync_evicted = 0usize;
        if !opts.dry_run && !effective_config.sync_list.is_empty() {
            selective_sync_evicted =
                self.evict_deselected_local_items(&effective_config.sync_list)?;
        }

        // 0b. Honor any pending integrity-scrub clean re-downloads BEFORE scanning local disk so
        //     corrupted/truncated bit-rot files are cleanly restored instead of uploaded to OneDrive!
        let mut scrub_repairs_applied = 0usize;
        if !opts.dry_run {
            scrub_repairs_applied = self.apply_pending_scrub_repairs()?;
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
        let vault_meta_list = self.db.list_vault_item_meta()?;
        let vault_meta_by_id: BTreeMap<String, VaultItemMeta> = vault_meta_list
            .into_iter()
            .map(|vm| (vm.item_id.clone(), vm))
            .collect();
        let tracked_by_id: BTreeMap<String, TrackedItem> = tracked_items
            .iter()
            .map(|t| (t.item_id.clone(), t.clone()))
            .collect();

        let mut remote_acc = DeltaAccumulator::new();
        if effective_delta_cursor.is_some() {
            let gov_by_id: BTreeMap<String, crate::db::SharePointGovernanceRecord> = self
                .db
                .list_sharepoint_governance()?
                .into_iter()
                .map(|g| (g.item_id.clone(), g))
                .collect();
            for item in &tracked_items {
                let mut di = tracked_to_drive_item(item);
                if let Some(gov) = gov_by_id.get(&item.item_id) {
                    if gov.checked_out_by_id.is_some() || gov.checked_out_by_name.is_some() {
                        di.publication = Some(PublicationFacet {
                            level: Some("checkout".to_string()),
                            version_id: None,
                            checked_out_by: Some(IdentitySetFacet {
                                user: Some(IdentityFacet {
                                    id: gov.checked_out_by_id.clone(),
                                    display_name: gov.checked_out_by_name.clone(),
                                }),
                            }),
                        });
                    }
                    if gov.retention_label_name.is_some()
                        || gov.retention_delete_blocked
                        || gov.is_record_locked
                    {
                        di.retention_label = Some(RetentionLabelFacet {
                            name: gov.retention_label_name.clone(),
                            label_applied_date_time: None,
                            retention_settings: Some(RetentionLabelSettings {
                                is_record_locked: gov.is_record_locked,
                                is_delete_allowed: Some(!gov.retention_delete_blocked),
                                is_content_update_allowed: Some(
                                    !gov.retention_content_update_blocked,
                                ),
                                behavior_during_retention_period: gov.hold_reason.clone(),
                            }),
                        });
                    }
                }
                let vault_remote_path = vault_meta_by_id
                    .get(&item.item_id)
                    .map(|vm| {
                        (
                            vm.remote_path.clone(),
                            Some(vm.remote_ciphertext_qxh.clone()),
                        )
                    })
                    .or_else(|| {
                        self.personal_vault
                            .as_ref()
                            .filter(|pv| pv.is_encrypted_path(&item.path))
                            .and_then(|pv| pv.encrypt_rel_path_unlocked(&item.path).ok())
                            .map(|rp| (rp, None))
                    })
                    .or_else(|| {
                        self.config
                            .vault_keyring
                            .as_ref()
                            .filter(|ring| ring.is_path_in_vault(&item.path))
                            .and_then(|ring| ring.encrypt_rel_path(&item.path).ok())
                            .map(|rp| (rp, None))
                    });
                if let Some((remote_p, ct_qxh)) = vault_remote_path {
                    let (parent, name) = split_parent_name(&remote_p);
                    let parent_path = if parent.is_empty() {
                        "/drive/root:".to_string()
                    } else {
                        format!("/drive/root:/{parent}")
                    };
                    di.name = name.to_string();
                    if let Some(pref) = di.parent_reference.as_mut() {
                        pref.path = Some(parent_path);
                    }
                    if let Some(qxh) = ct_qxh {
                        if let Some(file_facet) = di.file.as_mut() {
                            if let Some(hashes) = file_facet.hashes.as_mut() {
                                hashes.quick_xor_hash = Some(qxh);
                            }
                        }
                    }
                }
                remote_acc.items_by_id.insert(item.item_id.clone(), di);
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
        let raw_remote_snap = remote_acc.to_tree_snapshot_checked()?;
        // Persist SharePoint governance metadata (Check-Out locks & Retention/Hold Labels) into SQLite WAL v7.
        if !opts.dry_run {
            let mut active_gov_ids: BTreeSet<String> = BTreeSet::new();
            for item in remote_acc.items_by_id.values() {
                if item.is_deleted() || item.is_root() {
                    continue;
                }
                if let Some(rel_p) = item.relative_path() {
                    if let Some(gov) = governance_from_drive_item(&drive_id, &rel_p, item) {
                        active_gov_ids.insert(item.id.clone());
                        self.db.upsert_sharepoint_governance(&gov)?;
                    }
                }
            }
            for existing_gov in self.db.list_sharepoint_governance()? {
                if !active_gov_ids.contains(&existing_gov.item_id) {
                    let _ = self
                        .db
                        .remove_sharepoint_governance(&existing_gov.item_id)?;
                }
            }
        }
        let mut remote_item_by_plain: BTreeMap<String, String> = BTreeMap::new();
        let mut remote_snap =
            if self.personal_vault.is_some() || self.config.vault_keyring.is_some() {
                let mut decoded_snap = BTreeMap::new();
                for (raw_path, mut entry) in raw_remote_snap {
                    let maybe_plain = if let Some(ref pv) = self.personal_vault {
                        if pv.is_encrypted_path(&raw_path) {
                            Some(pv.decrypt_rel_path_unlocked(&raw_path)?)
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                    .or_else(|| {
                        self.config
                            .vault_keyring
                            .as_ref()
                            .filter(|ring| ring.is_path_in_vault(&raw_path))
                            .and_then(|ring| ring.decrypt_rel_path(&raw_path).ok())
                    });
                    let decoded_plain = match maybe_plain {
                        Some(p) => Some(p),
                        None => {
                            if let Some(ref ring) = self.config.vault_keyring {
                                if ring.is_path_in_vault(&raw_path) {
                                    Some(ring.decrypt_rel_path(&raw_path)?)
                                } else {
                                    None
                                }
                            } else {
                                None
                            }
                        }
                    };
                    if let Some(plain_path) = decoded_plain {
                        entry.path = plain_path.clone();
                        if entry.kind == EntryKind::File {
                            let matched_unchanged = entry
                                .item_id
                                .as_deref()
                                .and_then(|id| {
                                    let t = tracked_by_id.get(id)?;
                                    let vm = vault_meta_by_id.get(id)?;
                                    Some((t, vm))
                                })
                                .filter(|(t, vm)| {
                                    t.etag == entry.etag
                                        && Some(vm.remote_ciphertext_qxh.as_str())
                                            == entry.hash.as_deref()
                                });
                            if let Some((t, _)) = matched_unchanged {
                                entry.hash = t.quickxorhash.clone();
                                entry.size = t.size;
                            } else if let Some(ct_qxh) = entry.hash.take() {
                                entry.hash = Some(format!("vault-ct:{ct_qxh}"));
                            }
                        }
                        if let Some(id) = entry.item_id.clone() {
                            remote_item_by_plain.insert(plain_path.clone(), id);
                        }
                        decoded_snap.insert(plain_path, entry);
                    } else {
                        if let Some(id) = entry.item_id.clone() {
                            remote_item_by_plain.insert(raw_path.clone(), id);
                        }
                        decoded_snap.insert(raw_path, entry);
                    }
                }
                decoded_snap
            } else {
                for (p, e) in &raw_remote_snap {
                    if let Some(id) = &e.item_id {
                        remote_item_by_plain.insert(p.clone(), id.clone());
                    }
                }
                raw_remote_snap
            };
        if !self.config.enforce_checkout_locks || !self.config.enforce_retention_labels {
            for entry in remote_snap.values_mut() {
                if !self.config.enforce_checkout_locks {
                    entry.checked_out_by = None;
                }
                if !self.config.enforce_retention_labels {
                    entry.retention_label = None;
                    entry.retention_locked = false;
                    entry.record_locked = false;
                }
            }
        }

        // 3. Scan local directory tree on disk (skipping escaping symlinks, FIFOs, sockets, devices)
        //    and project CloudOnly / Dehydrated placeholders so they are never misclassified as local deletions.
        let (mut local_snap, skipped_special_entries) = scan_directory_tree_with_report(
            &self.config.root_dir,
            &effective_config.ignore_rules,
            &effective_config.sync_list,
        )?;
        if effective_config.defer_office_locks {
            for lock_rel in scan_office_lock_files(&self.config.root_dir) {
                local_snap
                    .entry(lock_rel.clone())
                    .or_insert_with(|| SyncEntry::file(lock_rel, String::new(), 0));
            }
        }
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

        // 4b. Evaluate Mass-Delete Safety Circuit Breaker BEFORE mutating disk or remote Graph.
        let mass_delete_alert =
            evaluate_mass_delete_guard(&plan, &baseline, &self.config.mass_delete_policy);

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
                deferred_423_locked: 0,
                locked_items_recovered: 0,
                resync_410_recovered,
                selective_sync_evicted,
                skipped_special_entries,
                mass_delete_alert,
                mass_delete_override_used: false,
                scrub_repairs_applied: 0,
                semantic_merges: 0,
                office_lock_deferrals: 0,
                office_deferred_paths: Vec::new(),
                checked_out_deferred_paths: Vec::new(),
                retention_locked_paths: Vec::new(),
                lan_peer_pulls: 0,
                lan_peer_bytes_offloaded: 0,
                crashed: false,
            });
        }

        let mut mass_delete_override_used = false;
        if let Some(alert) = mass_delete_alert.clone() {
            if !opts.allow_mass_delete {
                self.db.append_audit(
                    "mass_delete_circuit_breaker_tripped",
                    None,
                    None,
                    &format!(
                        "drive={drive_id} direction={} planned_remote_deletes={} planned_local_deletes={} baseline_files={} max_delete_percent={}% ratio={}% sample={:?}",
                        alert.direction.as_str(),
                        alert.planned_remote_deletes,
                        alert.planned_local_deletes,
                        alert.baseline_files,
                        alert.max_delete_percent,
                        alert.dominant_percent_display(),
                        alert.sample_paths
                    ),
                )?;
                return Err(alert.into_error());
            }
            mass_delete_override_used = true;
            self.db.append_audit(
                "mass_delete_circuit_breaker_overridden",
                None,
                None,
                &format!(
                    "drive={drive_id} direction={} planned_remote_deletes={} planned_local_deletes={} baseline_files={} override=--allow-mass-delete",
                    alert.direction.as_str(),
                    alert.planned_remote_deletes,
                    alert.planned_local_deletes,
                    alert.baseline_files
                ),
            )?;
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
        let mut deferred_423_locked = 0usize;
        let mut locked_items_recovered = 0usize;
        let mut semantic_merges = 0usize;
        let mut office_lock_deferrals = 0usize;
        let mut office_deferred_paths: Vec<String> = Vec::new();
        let mut checked_out_deferred_paths: Vec<String> = Vec::new();
        let mut retention_locked_paths: Vec<String> = Vec::new();
        let mut lan_peer_pulls = 0usize;
        let mut lan_peer_bytes_offloaded = 0u64;
        let mut crashed = false;

        let mut known_paths: BTreeSet<String> = BTreeSet::new();
        known_paths.extend(baseline.keys().cloned());
        known_paths.extend(local_snap.keys().cloned());
        known_paths.extend(remote_snap.keys().cloned());

        let allow_concurrent = self.graph.config().max_concurrent_transfers > 1
            && opts.crash_after_actions.is_none()
            && opts.crash_after_chunks.is_none()
            && opts.crash_after_download_bytes.is_none()
            && !self.config.files_on_demand
            && self.config.vault_keyring.is_none()
            && self.personal_vault.is_none()
            && !self.config.semantic_merge
            && self.config.current_user_id.is_none()
            && self.config.lan_peer.is_none();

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
                    &mut deferred_423_locked,
                    &mut locked_items_recovered,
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
                &remote_item_by_plain,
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
                &mut deferred_423_locked,
                &mut locked_items_recovered,
                &mut semantic_merges,
                &mut office_lock_deferrals,
                &mut office_deferred_paths,
                &mut checked_out_deferred_paths,
                &mut retention_locked_paths,
                &mut lan_peer_pulls,
                &mut lan_peer_bytes_offloaded,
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
                                    let plain_override = if self.is_vault_path(path)
                                        && local_entry.kind == EntryKind::File
                                    {
                                        local_entry.hash.clone().map(|h| (h, local_entry.size))
                                    } else {
                                        None
                                    };
                                    let tracked = self.drive_item_to_tracked_with_plain(
                                        di,
                                        path,
                                        placeholder,
                                        local_entry.is_executable,
                                        existing_row.as_ref().and_then(|r| r.last_accessed_ns),
                                        plain_override,
                                    );
                                    self.db.upsert_item(&tracked)?;
                                    if self.is_vault_path(path) {
                                        if let Some(remote_p) = di.relative_path() {
                                            let kid = self.active_vault_key_id_hex();
                                            let existing_qxh =
                                                di.quick_xor_hash().unwrap_or_default().to_string();
                                            self.db.upsert_vault_item_meta(&VaultItemMeta {
                                                item_id: tracked.item_id.clone(),
                                                remote_path: remote_p,
                                                remote_ciphertext_qxh: existing_qxh,
                                                key_id_hex: kid,
                                            })?;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Refresh dual-hash (QuickXorHash + SHA-256) integrity digests for hydrated items.
            self.refresh_hydrated_item_digests()?;

            // Persist the pre-mutation delta_link & sync_list fingerprint atomically ONLY after clean completion!
            self.db.set_delta_link(Some(&delta_summary.delta_link))?;
            self.db.set_sync_list_fingerprint(Some(&sync_list_fp))?;
            self.db.append_audit(
                "sync_complete",
                None,
                None,
                &format!(
                    "drive={drive_id} applied={applied_actions} chunks={chunks_uploaded} uploads_resumed={uploads_resumed} downloads_resumed={downloads_resumed} etag_restarted={downloads_etag_restarted} concurrent={concurrent_transfers} cloud_only={cloud_only_placeholders_created} conflicts_412={conflicts_412_resolved} resync_410={resync_410_recovered} evicted={selective_sync_evicted} scrub_repairs={scrub_repairs_applied}"
                ),
            )?;
        }

        office_deferred_paths.sort();
        office_deferred_paths.dedup();
        checked_out_deferred_paths.sort();
        checked_out_deferred_paths.dedup();
        retention_locked_paths.sort();
        retention_locked_paths.dedup();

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
            deferred_423_locked,
            locked_items_recovered,
            resync_410_recovered,
            selective_sync_evicted,
            skipped_special_entries,
            mass_delete_alert,
            mass_delete_override_used,
            scrub_repairs_applied,
            semantic_merges,
            office_lock_deferrals,
            office_deferred_paths,
            checked_out_deferred_paths,
            retention_locked_paths,
            lan_peer_pulls,
            lan_peer_bytes_offloaded,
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
            let local_path = resolve_local_path_nfc_aware(&self.config.root_dir, path)?;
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
        let mut total_downloaded_bytes = 0u64;

        for (job, res) in outcomes {
            let dl = res?;
            total_downloaded_bytes = total_downloaded_bytes.saturating_add(dl.bytes_written);
            if job.prev_exec {
                apply_executable_bit(&job.local_path, true)?;
            }
            self.record_cas_file(&job.path, &job.local_path)?;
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
        let actor = self.compliance_actor();
        let drive_id = self.db.active_drive_id().to_string();
        let comp_batch: Vec<ComplianceEventInput> = upserts
            .iter()
            .map(|t| ComplianceEventInput {
                drive_id: Some(drive_id.clone()),
                timestamp_ns: now_ns,
                actor: actor.clone(),
                action: ComplianceAction::Download,
                path: t.path.clone(),
                content_hash: t.quickxorhash.clone().unwrap_or_default(),
                detail: format!("downloaded {} bytes via concurrent pool", t.size),
            })
            .collect();
        let _ = record_compliance_events_batch(&mut self.db, &comp_batch)?;
        if total_downloaded_bytes > 0 {
            self.db
                .increment_metric_counter(METRIC_BYTES_DOWNLOADED, total_downloaded_bytes)?;
        }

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
        deferred_423_locked: &mut usize,
        locked_items_recovered: &mut usize,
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
            let local_path = resolve_local_path_nfc_aware(&self.config.root_dir, path)?;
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
        let mut locked_paths: Vec<(String, Option<u64>, String)> = Vec::new();
        let mut uploaded_cas_paths: Vec<(String, PathBuf)> = Vec::new();
        let mut total_uploaded_bytes = 0u64;

        for (job, res) in outcomes {
            match res {
                Ok((di, size)) => {
                    total_uploaded_bytes = total_uploaded_bytes.saturating_add(size);
                    let tracked = self.drive_item_to_tracked(
                        &di,
                        &job.path,
                        job.placeholder,
                        false,
                        Some(now_ns),
                    );
                    audit_details.push((
                        job.path.clone(),
                        di.id,
                        format!("uploaded {size} bytes via concurrent simple PUT"),
                    ));
                    uploaded_cas_paths.push((job.path, job.local_path));
                    upserts.push(tracked);
                }
                Err(CoreError::PreconditionFailed { .. }) => {
                    conflict_paths.push(job.path);
                }
                Err(CoreError::ItemLocked {
                    retry_after_secs,
                    message,
                    ..
                }) => {
                    locked_paths.push((job.path, retry_after_secs, message));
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
            let actor = self.compliance_actor();
            let drive_id = self.db.active_drive_id().to_string();
            let comp_batch: Vec<ComplianceEventInput> = upserts
                .iter()
                .map(|t| ComplianceEventInput {
                    drive_id: Some(drive_id.clone()),
                    timestamp_ns: now_ns,
                    actor: actor.clone(),
                    action: ComplianceAction::Upload,
                    path: t.path.clone(),
                    content_hash: t.quickxorhash.clone().unwrap_or_default(),
                    detail: format!("uploaded {} bytes via concurrent simple PUT", t.size),
                })
                .collect();
            let _ = record_compliance_events_batch(&mut self.db, &comp_batch)?;
            if total_uploaded_bytes > 0 {
                self.db
                    .increment_metric_counter(METRIC_BYTES_UPLOADED, total_uploaded_bytes)?;
            }
            for (p, lp) in &uploaded_cas_paths {
                self.record_cas_file(p, lp)?;
                if self.clear_locked_item_if_present(p)? {
                    *locked_items_recovered += 1;
                }
            }
        }

        for (path, retry_after_secs, msg) in locked_paths {
            let existing_id = self.db.get_item_by_path(&path)?.map(|t| t.item_id);
            let local_hash = resolve_confined_path(&self.config.root_dir, &path)
                .ok()
                .and_then(|p| quickxorhash_file(&p).ok());
            self.defer_locked_item(
                &path,
                existing_id.as_deref(),
                "upload",
                local_hash.as_deref(),
                retry_after_secs,
                &msg,
            )?;
            *deferred_423_locked += 1;
        }

        for path in conflict_paths {
            self.resolve_412_conflict(
                &path,
                known_paths,
                host_name,
                chunks_uploaded,
                uploads_resumed,
            )?;
            let _ = self.clear_locked_item_if_present(&path)?;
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

        let dl = if self.is_vault_path(rel_path) {
            let remote_enc_path = self
                .db
                .get_vault_item_meta(&item.item_id)?
                .map(|m| m.remote_path)
                .unwrap_or(self.to_remote_path(rel_path)?);
            let expected_ct_qxh = self
                .db
                .get_vault_item_meta(&item.item_id)?
                .map(|m| m.remote_ciphertext_qxh);
            self.download_and_decrypt_vault_file(
                rel_path,
                &item.item_id,
                &remote_enc_path,
                &local_path,
                expected_ct_qxh.as_deref(),
                resume_etag.as_deref(),
                crash_after_bytes,
            )?
        } else {
            match self.graph.download_item_resumable(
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
            }
        };

        let _ = self.db.remove_pending_download(rel_path)?;
        if item.is_executable {
            apply_executable_bit(&local_path, true)?;
        }
        if !self.is_personal_vault_path(rel_path) {
            self.record_cas_file(rel_path, &local_path)?;
        }
        if !self.is_vault_path(rel_path) && dl.bytes_written > 0 {
            self.db
                .increment_metric_counter(METRIC_BYTES_DOWNLOADED, dl.bytes_written)?;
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
        self.record_compliance(
            ComplianceAction::Download,
            rel_path,
            &dl.quickxorhash,
            &format!("hydrated {} bytes", dl.bytes_written),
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
        remote_item_by_plain: &BTreeMap<String, String>,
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
        deferred_423_locked: &mut usize,
        locked_items_recovered: &mut usize,
        semantic_merges: &mut usize,
        office_lock_deferrals: &mut usize,
        office_deferred_paths: &mut Vec<String>,
        checked_out_deferred_paths: &mut Vec<String>,
        retention_locked_paths: &mut Vec<String>,
        lan_peer_pulls: &mut usize,
        lan_peer_bytes_offloaded: &mut u64,
    ) -> Result<ActionOutcome, CoreError> {
        let lookup_remote = |plain_path: &str| -> Option<&DriveItem> {
            remote_item_by_plain
                .get(plain_path)
                .and_then(|id| remote_acc.items_by_id.get(id))
                .or_else(|| find_remote_item_by_path(remote_acc, plain_path))
        };

        match action {
            SyncAction::CreateLocalDir { path } => {
                fs::create_dir_all(resolve_confined_path(&self.config.root_dir, path)?)?;
                if let Some(di) = lookup_remote(path) {
                    let tracked = self.drive_item_to_tracked(
                        di,
                        path,
                        PlaceholderState::Hydrated,
                        false,
                        Some(current_time_ns()),
                    );
                    self.db.upsert_item(&tracked)?;
                    if self.is_vault_path(path) {
                        if let Some(remote_p) = di.relative_path() {
                            let kid = self.active_vault_key_id_hex();
                            self.db.upsert_vault_item_meta(&VaultItemMeta {
                                item_id: tracked.item_id.clone(),
                                remote_path: remote_p,
                                remote_ciphertext_qxh: String::new(),
                                key_id_hex: kid,
                            })?;
                        }
                    }
                    self.db.append_audit(
                        "create_local_dir",
                        Some(path),
                        Some(&tracked.item_id),
                        "created local directory",
                    )?;
                }
            }
            SyncAction::CreateRemoteDir { path } => {
                let remote_path = if self.is_vault_path(path) {
                    self.to_remote_path(path)?
                } else {
                    to_nfc_cow(path).into_owned()
                };
                let di = self.graph.create_folder(&remote_path)?;
                let nfc_tracked_path = to_nfc_cow(path);
                let tracked = self.drive_item_to_tracked(
                    &di,
                    &nfc_tracked_path,
                    PlaceholderState::Hydrated,
                    false,
                    Some(current_time_ns()),
                );
                self.db.upsert_item(&tracked)?;
                if self.is_vault_path(path) {
                    let kid = self.active_vault_key_id_hex();
                    self.db.upsert_vault_item_meta(&VaultItemMeta {
                        item_id: tracked.item_id.clone(),
                        remote_path,
                        remote_ciphertext_qxh: String::new(),
                        key_id_hex: kid,
                    })?;
                }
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
                    Ok(UploadOutcome::Completed {
                        item: di,
                        plain_override,
                    }) => {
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
                        let canonical_tracked_path = if self.is_vault_path(path) {
                            path.as_str()
                        } else {
                            di.relative_path()
                                .map(|_| path.as_str())
                                .unwrap_or(path.as_str())
                        };
                        let nfc_tracked_path = to_nfc_cow(canonical_tracked_path);
                        let tracked = self.drive_item_to_tracked_with_plain(
                            &di,
                            &nfc_tracked_path,
                            state,
                            false,
                            Some(current_time_ns()),
                            plain_override,
                        );
                        self.db.upsert_item(&tracked)?;
                        if !self.is_personal_vault_path(path) {
                            if let Ok(lp) =
                                resolve_local_path_nfc_aware(&self.config.root_dir, path)
                            {
                                self.record_cas_file(&nfc_tracked_path, &lp)?;
                            }
                        }
                        if self.clear_locked_item_if_present(path)? {
                            *locked_items_recovered += 1;
                        }
                    }
                    Ok(UploadOutcome::CrashedMidUpload) => {
                        return Ok(ActionOutcome::Crashed);
                    }
                    Err(CoreError::PreconditionFailed { .. }) => {
                        let merged = if self.config.semantic_merge && !self.is_vault_path(path) {
                            let remote_enc_path = self.to_remote_path(path)?;
                            if let Ok(remote_di) = self.graph.get_item_by_path(&remote_enc_path) {
                                self.try_semantic_merge_conflict(
                                    path,
                                    path,
                                    &remote_di,
                                    chunks_uploaded,
                                    uploads_resumed,
                                )?
                            } else {
                                false
                            }
                        } else {
                            false
                        };
                        if merged {
                            *semantic_merges += 1;
                        } else {
                            self.resolve_412_conflict(
                                path,
                                known_paths,
                                host_name,
                                chunks_uploaded,
                                uploads_resumed,
                            )?;
                            *conflicts_412_resolved += 1;
                        }
                        let _ = self.clear_locked_item_if_present(path)?;
                    }
                    Err(CoreError::CheckedOutByOther { checked_out_by, .. }) => {
                        checked_out_deferred_paths.push(path.clone());
                        let detail =
                            format!("blocked overwrite of file checked out by '{checked_out_by}'");
                        self.db.append_audit(
                            "sharepoint_checkout_blocked",
                            Some(path),
                            existing_tracked.as_ref().map(|t| t.item_id.as_str()),
                            &detail,
                        )?;
                        self.record_compliance(
                            ComplianceAction::SharepointCheckoutBlocked,
                            path,
                            existing_tracked
                                .as_ref()
                                .and_then(|t| t.quickxorhash.as_deref())
                                .unwrap_or(""),
                            &detail,
                        )?;
                    }
                    Err(CoreError::RetentionLocked {
                        label_name, reason, ..
                    }) => {
                        retention_locked_paths.push(path.clone());
                        let _ = self
                            .db
                            .increment_metric_counter(METRIC_SHAREPOINT_RETENTION_BLOCKED, 1);
                        let detail = format!(
                            "retention/record label '{label_name}' blocked overwrite: {reason}"
                        );
                        self.db.append_audit(
                            "sharepoint_retention_locked",
                            Some(path),
                            existing_tracked.as_ref().map(|t| t.item_id.as_str()),
                            &detail,
                        )?;
                        self.record_compliance(
                            ComplianceAction::RetentionDeleteBlocked,
                            path,
                            existing_tracked
                                .as_ref()
                                .and_then(|t| t.quickxorhash.as_deref())
                                .unwrap_or(""),
                            &detail,
                        )?;
                    }
                    Err(CoreError::ItemLocked {
                        retry_after_secs,
                        message,
                        ..
                    }) => {
                        let local_hash = resolve_confined_path(&self.config.root_dir, path)
                            .ok()
                            .and_then(|p| quickxorhash_file(&p).ok());
                        self.defer_locked_item(
                            path,
                            existing_tracked.as_ref().map(|t| t.item_id.as_str()),
                            "upload",
                            local_hash.as_deref(),
                            retry_after_secs,
                            &message,
                        )?;
                        *deferred_423_locked += 1;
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
                    .or_else(|| lookup_remote(path));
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
                        if self.is_vault_path(path) {
                            if let Some(remote_p) = di.relative_path() {
                                let kid = self.active_vault_key_id_hex();
                                self.db.upsert_vault_item_meta(&VaultItemMeta {
                                    item_id: resolved_id.clone(),
                                    remote_path: remote_p,
                                    remote_ciphertext_qxh: di
                                        .quick_xor_hash()
                                        .unwrap_or_default()
                                        .to_string(),
                                    key_id_hex: kid,
                                })?;
                            }
                        }
                        self.db.append_audit(
                            "placeholder_cloud_only_create",
                            Some(path),
                            Some(&resolved_id),
                            "created Files On-Demand CloudOnly placeholder (0 bytes on disk)",
                        )?;
                        *cloud_only_placeholders_created += 1;
                    }
                } else {
                    let local_path = resolve_local_path_nfc_aware(&self.config.root_dir, path)?;
                    let pending_dl = self.db.get_pending_download(path)?;
                    let resume_etag = pending_dl
                        .as_ref()
                        .and_then(|p| p.etag.clone())
                        .or_else(|| remote_di.and_then(|d| d.etag.clone()));
                    let is_vault = self.is_vault_path(path);
                    let expected_qxh = if is_vault {
                        remote_di.and_then(|d| d.quick_xor_hash())
                    } else if hash.is_empty() {
                        remote_di.and_then(|d| d.quick_xor_hash())
                    } else {
                        Some(hash.as_str())
                    };
                    // Attempt authenticated LAN peer FastCDC delta pull BEFORE hitting WAN Graph!
                    let mut fulfilled_via_lan = false;
                    let mut lan_dl: Option<ResumableDownloadResult> = None;
                    if !is_vault && crash_after_download_bytes.is_none() {
                        if let (Some(endpoint), Some(exp_qxh), Some(cas)) = (
                            self.config.lan_peer.clone(),
                            expected_qxh,
                            self.cas_store.clone(),
                        ) {
                            let drive_id_str = self.db.active_drive_id().to_string();
                            let actor = self.compliance_actor();
                            match LanPeerClient::connect(endpoint) {
                                Ok(mut peer) => {
                                    let pull_res = peer.pull_file(
                                        &drive_id_str,
                                        path,
                                        &cas,
                                        Some(&local_path),
                                        Some(exp_qxh),
                                        Some(&mut self.db),
                                        Some(&actor),
                                    );
                                    peer.close();
                                    match pull_res {
                                        Ok(rep) if rep.complete => {
                                            fulfilled_via_lan = true;
                                            *lan_peer_pulls += 1;
                                            *lan_peer_bytes_offloaded = lan_peer_bytes_offloaded
                                                .saturating_add(rep.total_size);
                                            lan_dl = Some(ResumableDownloadResult {
                                                bytes_written: rep.total_size,
                                                quickxorhash: rep.file_quickxorhash,
                                                resumed_from_offset: 0,
                                                restarted_due_to_etag_change: false,
                                                etag: remote_di.and_then(|d| d.etag.clone()),
                                            });
                                        }
                                        Ok(_) => {
                                            let _ = self.db.append_audit(
                                                "lan_peer_fallback",
                                                Some(path),
                                                Some(&resolved_id),
                                                "LAN peer held partial chunks; falling back to WAN Graph download",
                                            );
                                        }
                                        Err(err) => {
                                            let _ = self.db.append_audit(
                                                "lan_peer_fallback",
                                                Some(path),
                                                Some(&resolved_id),
                                                &format!("LAN peer pull unavailable ({err}); falling back to WAN Graph download"),
                                            );
                                        }
                                    }
                                }
                                Err(err) => {
                                    let _ = self.db.append_audit(
                                        "lan_peer_fallback",
                                        Some(path),
                                        Some(&resolved_id),
                                        &format!("LAN peer connection/auth failed ({err}); falling back to WAN Graph download"),
                                    );
                                }
                            }
                        }
                    }

                    let dl = if let Some(d) = lan_dl {
                        d
                    } else {
                        let dl_res = if is_vault {
                            let remote_enc_path = remote_di
                                .and_then(DriveItem::relative_path)
                                .unwrap_or(self.to_remote_path(path)?);
                            self.download_and_decrypt_vault_file(
                                path,
                                &resolved_id,
                                &remote_enc_path,
                                &local_path,
                                expected_qxh,
                                resume_etag.as_deref(),
                                crash_after_download_bytes,
                            )
                        } else {
                            self.graph.download_item_resumable(
                                &resolved_id,
                                &local_path,
                                expected_qxh,
                                resume_etag.as_deref(),
                                crash_after_download_bytes,
                            )
                        };
                        match dl_res {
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
                        }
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
                    if !self.is_personal_vault_path(path) {
                        if !fulfilled_via_lan {
                            self.record_cas_file(path, &local_path)?;
                        } else if self.config.semantic_merge {
                            if let Some(ref cas) = self.cas_store {
                                let _ = cas.put_file_and_attach(
                                    self.db.active_drive_id(),
                                    path,
                                    &local_path,
                                )?;
                            }
                        }
                    }
                    if !is_vault && !fulfilled_via_lan && dl.bytes_written > 0 {
                        self.db
                            .increment_metric_counter(METRIC_BYTES_DOWNLOADED, dl.bytes_written)?;
                    }
                    let placeholder = existing
                        .as_ref()
                        .map(|t| t.placeholder_state)
                        .unwrap_or(PlaceholderState::Hydrated);
                    let now_ns = current_time_ns();
                    let plain_override = if is_vault {
                        Some((dl.quickxorhash.clone(), dl.bytes_written))
                    } else {
                        None
                    };
                    let tracked = if let Some(di) = remote_di {
                        let mut t = self.drive_item_to_tracked_with_plain(
                            di,
                            path,
                            placeholder,
                            prev_exec,
                            Some(now_ns),
                            plain_override,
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
                        if fulfilled_via_lan {
                            "lan_peer_pull"
                        } else {
                            "download"
                        },
                        Some(path),
                        Some(&resolved_id),
                        &format!(
                            "downloaded {} bytes (lan_offload={}, resumed_offset={}, etag_restart={})",
                            dl.bytes_written,
                            fulfilled_via_lan,
                            dl.resumed_from_offset,
                            dl.restarted_due_to_etag_change
                        ),
                    )?;
                    if !fulfilled_via_lan {
                        self.record_compliance(
                            ComplianceAction::Download,
                            path,
                            &dl.quickxorhash,
                            &format!("downloaded {} bytes", dl.bytes_written),
                        )?;
                    }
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
                if let Some(di) = lookup_remote(to) {
                    let placeholder = existing
                        .as_ref()
                        .map(|t| t.placeholder_state)
                        .unwrap_or(PlaceholderState::Hydrated);
                    let plain_override = if self.is_vault_path(to) {
                        existing
                            .as_ref()
                            .and_then(|e| e.quickxorhash.clone().map(|h| (h, e.size)))
                    } else {
                        None
                    };
                    let tracked = self.drive_item_to_tracked_with_plain(
                        di,
                        to,
                        placeholder,
                        prev_exec,
                        prev_accessed,
                        plain_override,
                    );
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
                if let Some(di) = lookup_remote(to) {
                    let placeholder = existing
                        .as_ref()
                        .map(|t| t.placeholder_state)
                        .unwrap_or(PlaceholderState::Hydrated);
                    let plain_override = if self.is_vault_path(to) {
                        existing
                            .as_ref()
                            .and_then(|e| e.quickxorhash.clone().map(|h| (h, e.size)))
                    } else {
                        None
                    };
                    let tracked = self.drive_item_to_tracked_with_plain(
                        di,
                        to,
                        placeholder,
                        prev_exec,
                        prev_accessed,
                        plain_override,
                    );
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
                    .or_else(|| lookup_remote(from).map(|d| d.id.clone()))
                    .ok_or_else(|| {
                        CoreError::DeltaProtocol(format!("missing item_id to rename '{from}'"))
                    })?;
                if self.is_vault_path(from) || self.is_vault_path(to) {
                    // Re-encrypt under the new remote path AAD + rotated nonce and delete the old object.
                    let outcome = self.upload_file_with_resume(
                        to,
                        None,
                        crash_after_chunks,
                        chunks_uploaded,
                        uploads_resumed,
                    )?;
                    match outcome {
                        UploadOutcome::Completed {
                            item: uploaded,
                            plain_override,
                        } => {
                            let placeholder = existing
                                .as_ref()
                                .map(|t| t.placeholder_state)
                                .unwrap_or(PlaceholderState::Hydrated);
                            let tracked = self.drive_item_to_tracked_with_plain(
                                &uploaded,
                                to,
                                placeholder,
                                prev_exec,
                                prev_accessed,
                                plain_override,
                            );
                            self.db.upsert_item(&tracked)?;
                            if uploaded.id != id {
                                let _ = self.graph.delete_item(&id, None);
                                let _ = self.db.delete_vault_item_meta(&id);
                                let _ = self.db.delete_item_by_path(from)?;
                            }
                            self.db.append_audit(
                                "rename_remote",
                                Some(to),
                                Some(&tracked.item_id),
                                &format!("vault rename {from} -> {to} (case_only={case_only})"),
                            )?;
                        }
                        UploadOutcome::CrashedMidUpload => return Ok(ActionOutcome::Crashed),
                    }
                } else {
                    let (_, new_name) = split_parent_name(to);
                    let etag = existing.as_ref().and_then(|t| t.etag.as_deref());
                    match self
                        .graph
                        .rename_or_move_item(&id, Some(new_name), None, None, etag)
                    {
                        Ok(updated) => {
                            let placeholder = existing
                                .as_ref()
                                .map(|t| t.placeholder_state)
                                .unwrap_or(PlaceholderState::Hydrated);
                            let tracked = self.drive_item_to_tracked(
                                &updated,
                                to,
                                placeholder,
                                prev_exec,
                                prev_accessed,
                            );
                            self.db.upsert_item(&tracked)?;
                            if let Ok(lp) = resolve_confined_path(&self.config.root_dir, to) {
                                self.detach_cas_path(from)?;
                                self.record_cas_file(to, &lp)?;
                            }
                            if self.clear_locked_item_if_present(from)?
                                || self.clear_locked_item_if_present(to)?
                            {
                                *locked_items_recovered += 1;
                            }
                            self.db.append_audit(
                                "rename_remote",
                                Some(to),
                                Some(&id),
                                &format!("{from} -> {to} (case_only={case_only})"),
                            )?;
                        }
                        Err(CoreError::CheckedOutByOther { checked_out_by, .. }) => {
                            checked_out_deferred_paths.push(from.clone());
                            let detail = format!(
                                "blocked remote rename of file checked out by '{checked_out_by}'"
                            );
                            self.db.append_audit(
                                "sharepoint_checkout_blocked",
                                Some(from),
                                Some(&id),
                                &detail,
                            )?;
                            self.record_compliance(
                                ComplianceAction::SharepointCheckoutBlocked,
                                from,
                                existing
                                    .as_ref()
                                    .and_then(|t| t.quickxorhash.as_deref())
                                    .unwrap_or(""),
                                &detail,
                            )?;
                        }
                        Err(CoreError::RetentionLocked {
                            label_name, reason, ..
                        }) => {
                            retention_locked_paths.push(from.clone());
                            let _ = self
                                .db
                                .increment_metric_counter(METRIC_SHAREPOINT_RETENTION_BLOCKED, 1);
                            let detail = format!(
                                "retention label '{label_name}' blocked remote rename: {reason}"
                            );
                            self.db.append_audit(
                                "sharepoint_retention_locked",
                                Some(from),
                                Some(&id),
                                &detail,
                            )?;
                            self.record_compliance(
                                ComplianceAction::RetentionDeleteBlocked,
                                from,
                                existing
                                    .as_ref()
                                    .and_then(|t| t.quickxorhash.as_deref())
                                    .unwrap_or(""),
                                &detail,
                            )?;
                        }
                        Err(CoreError::ItemLocked {
                            retry_after_secs,
                            message,
                            ..
                        }) => {
                            let local_hash = resolve_confined_path(&self.config.root_dir, to)
                                .ok()
                                .and_then(|p| quickxorhash_file(&p).ok());
                            self.defer_locked_item(
                                from,
                                Some(&id),
                                "rename",
                                local_hash.as_deref(),
                                retry_after_secs,
                                &message,
                            )?;
                            *deferred_423_locked += 1;
                        }
                        Err(CoreError::PreconditionFailed { .. })
                        | Err(CoreError::GraphApi { status: 404, .. }) => {
                            // Concurrent remote edit/delete won the race: preserve local renamed file as new upload.
                            if let UploadOutcome::Completed {
                                item: uploaded,
                                plain_override,
                            } = self.upload_file_with_resume(
                                to,
                                None,
                                crash_after_chunks,
                                chunks_uploaded,
                                uploads_resumed,
                            )? {
                                let tracked = self.drive_item_to_tracked_with_plain(
                                    &uploaded,
                                    to,
                                    PlaceholderState::Hydrated,
                                    prev_exec,
                                    Some(current_time_ns()),
                                    plain_override,
                                );
                                self.db.upsert_item(&tracked)?;
                                let _ = self.db.delete_item_by_path(from)?;
                                *conflicts_412_resolved += 1;
                            }
                        }
                        Err(e) => return Err(e),
                    }
                }
            }
            SyncAction::MoveRemote { from, to, item_id } => {
                let existing = self.db.get_item_by_path(from)?;
                let prev_exec = existing.as_ref().is_some_and(|t| t.is_executable);
                let prev_accessed = existing.as_ref().and_then(|t| t.last_accessed_ns);
                let id = item_id
                    .clone()
                    .or_else(|| existing.as_ref().map(|t| t.item_id.clone()))
                    .or_else(|| lookup_remote(from).map(|d| d.id.clone()))
                    .ok_or_else(|| {
                        CoreError::DeltaProtocol(format!("missing item_id to move '{from}'"))
                    })?;
                if self.is_vault_path(from) || self.is_vault_path(to) {
                    let outcome = self.upload_file_with_resume(
                        to,
                        None,
                        crash_after_chunks,
                        chunks_uploaded,
                        uploads_resumed,
                    )?;
                    match outcome {
                        UploadOutcome::Completed {
                            item: uploaded,
                            plain_override,
                        } => {
                            let placeholder = existing
                                .as_ref()
                                .map(|t| t.placeholder_state)
                                .unwrap_or(PlaceholderState::Hydrated);
                            let tracked = self.drive_item_to_tracked_with_plain(
                                &uploaded,
                                to,
                                placeholder,
                                prev_exec,
                                prev_accessed,
                                plain_override,
                            );
                            self.db.upsert_item(&tracked)?;
                            if uploaded.id != id {
                                let _ = self.graph.delete_item(&id, None);
                                let _ = self.db.delete_vault_item_meta(&id);
                                let _ = self.db.delete_item_by_path(from)?;
                            }
                            self.db.append_audit(
                                "move_remote",
                                Some(to),
                                Some(&tracked.item_id),
                                &format!("vault move {from} -> {to}"),
                            )?;
                        }
                        UploadOutcome::CrashedMidUpload => return Ok(ActionOutcome::Crashed),
                    }
                } else {
                    let (new_parent, new_name) = split_parent_name(to);
                    let etag = existing.as_ref().and_then(|t| t.etag.as_deref());
                    match self.graph.rename_or_move_item(
                        &id,
                        Some(new_name),
                        None,
                        Some(new_parent),
                        etag,
                    ) {
                        Ok(updated) => {
                            let placeholder = existing
                                .as_ref()
                                .map(|t| t.placeholder_state)
                                .unwrap_or(PlaceholderState::Hydrated);
                            let tracked = self.drive_item_to_tracked(
                                &updated,
                                to,
                                placeholder,
                                prev_exec,
                                prev_accessed,
                            );
                            self.db.upsert_item(&tracked)?;
                            if let Ok(lp) = resolve_confined_path(&self.config.root_dir, to) {
                                self.detach_cas_path(from)?;
                                self.record_cas_file(to, &lp)?;
                            }
                            if self.clear_locked_item_if_present(from)?
                                || self.clear_locked_item_if_present(to)?
                            {
                                *locked_items_recovered += 1;
                            }
                            self.db.append_audit(
                                "move_remote",
                                Some(to),
                                Some(&id),
                                &format!("{from} -> {to}"),
                            )?;
                        }
                        Err(CoreError::CheckedOutByOther { checked_out_by, .. }) => {
                            checked_out_deferred_paths.push(from.clone());
                            let detail = format!(
                                "blocked remote move of file checked out by '{checked_out_by}'"
                            );
                            self.db.append_audit(
                                "sharepoint_checkout_blocked",
                                Some(from),
                                Some(&id),
                                &detail,
                            )?;
                            self.record_compliance(
                                ComplianceAction::SharepointCheckoutBlocked,
                                from,
                                existing
                                    .as_ref()
                                    .and_then(|t| t.quickxorhash.as_deref())
                                    .unwrap_or(""),
                                &detail,
                            )?;
                        }
                        Err(CoreError::RetentionLocked {
                            label_name, reason, ..
                        }) => {
                            retention_locked_paths.push(from.clone());
                            let _ = self
                                .db
                                .increment_metric_counter(METRIC_SHAREPOINT_RETENTION_BLOCKED, 1);
                            let detail = format!(
                                "retention label '{label_name}' blocked remote move: {reason}"
                            );
                            self.db.append_audit(
                                "sharepoint_retention_locked",
                                Some(from),
                                Some(&id),
                                &detail,
                            )?;
                            self.record_compliance(
                                ComplianceAction::RetentionDeleteBlocked,
                                from,
                                existing
                                    .as_ref()
                                    .and_then(|t| t.quickxorhash.as_deref())
                                    .unwrap_or(""),
                                &detail,
                            )?;
                        }
                        Err(CoreError::ItemLocked {
                            retry_after_secs,
                            message,
                            ..
                        }) => {
                            let local_hash = resolve_confined_path(&self.config.root_dir, to)
                                .ok()
                                .and_then(|p| quickxorhash_file(&p).ok());
                            self.defer_locked_item(
                                from,
                                Some(&id),
                                "move",
                                local_hash.as_deref(),
                                retry_after_secs,
                                &message,
                            )?;
                            *deferred_423_locked += 1;
                        }
                        Err(CoreError::PreconditionFailed { .. })
                        | Err(CoreError::GraphApi { status: 404, .. }) => {
                            if let UploadOutcome::Completed {
                                item: uploaded,
                                plain_override,
                            } = self.upload_file_with_resume(
                                to,
                                None,
                                crash_after_chunks,
                                chunks_uploaded,
                                uploads_resumed,
                            )? {
                                let tracked = self.drive_item_to_tracked_with_plain(
                                    &uploaded,
                                    to,
                                    PlaceholderState::Hydrated,
                                    prev_exec,
                                    Some(current_time_ns()),
                                    plain_override,
                                );
                                self.db.upsert_item(&tracked)?;
                                let _ = self.db.delete_item_by_path(from)?;
                                *conflicts_412_resolved += 1;
                            }
                        }
                        Err(e) => return Err(e),
                    }
                }
            }
            SyncAction::DeleteLocal { path, kind } => {
                let prev_hash = if let Some(existing) = self.db.get_item_by_path(path)? {
                    let _ = self.db.delete_vault_item_meta(&existing.item_id);
                    existing.quickxorhash.unwrap_or_default()
                } else {
                    String::new()
                };
                remove_entry(
                    &resolve_local_path_nfc_aware(&self.config.root_dir, path)?,
                    *kind,
                )?;
                let _ = self.db.delete_item_by_path(path)?;
                let nfc_p = to_nfc_cow(path);
                if nfc_p.as_ref() != path.as_str() {
                    let _ = self.db.delete_item_by_path(&nfc_p)?;
                }
                self.detach_cas_path(path)?;
                self.db
                    .append_audit("delete_local", Some(path), None, "deleted local item")?;
                self.record_compliance(
                    ComplianceAction::Delete,
                    path,
                    &prev_hash,
                    "deleted local item",
                )?;
            }
            SyncAction::DeleteRemote { path, item_id, .. } => {
                let existing = self.db.get_item_by_path(path)?;
                let prev_hash = existing
                    .as_ref()
                    .and_then(|t| t.quickxorhash.clone())
                    .unwrap_or_default();
                let id = item_id
                    .clone()
                    .or_else(|| existing.as_ref().map(|t| t.item_id.clone()))
                    .or_else(|| lookup_remote(path).map(|d| d.id.clone()));
                if let Some(id_str) = id {
                    let etag = existing.as_ref().and_then(|t| t.etag.as_deref());
                    match self.graph.delete_item(&id_str, etag) {
                        Ok(()) | Err(CoreError::GraphApi { status: 404, .. }) => {
                            let _ = self.db.delete_vault_item_meta(&id_str);
                            let _ = self.db.delete_item_by_path(path)?;
                            self.detach_cas_path(path)?;
                            if self.clear_locked_item_if_present(path)? {
                                *locked_items_recovered += 1;
                            }
                            self.db.append_audit(
                                "delete_remote",
                                Some(path),
                                Some(&id_str),
                                "deleted remote item",
                            )?;
                            self.record_compliance(
                                ComplianceAction::Delete,
                                path,
                                &prev_hash,
                                "deleted remote item",
                            )?;
                        }
                        Err(CoreError::CheckedOutByOther { checked_out_by, .. }) => {
                            checked_out_deferred_paths.push(path.clone());
                            let detail = format!(
                                "blocked remote delete of file checked out by '{checked_out_by}'"
                            );
                            self.db.append_audit(
                                "sharepoint_checkout_blocked",
                                Some(path),
                                Some(&id_str),
                                &detail,
                            )?;
                            self.record_compliance(
                                ComplianceAction::SharepointCheckoutBlocked,
                                path,
                                &prev_hash,
                                &detail,
                            )?;
                        }
                        Err(CoreError::RetentionLocked {
                            label_name, reason, ..
                        }) => {
                            retention_locked_paths.push(path.clone());
                            let _ = self
                                .db
                                .increment_metric_counter(METRIC_SHAREPOINT_RETENTION_BLOCKED, 1);
                            let detail = format!(
                                "server HTTP 403 retention label '{label_name}' blocked remote delete: {reason}"
                            );
                            self.db.append_audit(
                                "sharepoint_retention_locked",
                                Some(path),
                                Some(&id_str),
                                &detail,
                            )?;
                            self.record_compliance(
                                ComplianceAction::RetentionDeleteBlocked,
                                path,
                                &prev_hash,
                                &detail,
                            )?;
                        }
                        Err(CoreError::ItemLocked {
                            retry_after_secs,
                            message,
                            ..
                        }) => {
                            self.defer_locked_item(
                                path,
                                Some(&id_str),
                                "delete",
                                None,
                                retry_after_secs,
                                &message,
                            )?;
                            *deferred_423_locked += 1;
                        }
                        Err(CoreError::PreconditionFailed { .. }) => {
                            // Another client modified this file concurrently: preserve the remote edit!
                            let remote_path = self.to_remote_path(path)?;
                            if let Ok(remote_di) = self.graph.get_item_by_path(&remote_path) {
                                let dst_disk = resolve_confined_path(&self.config.root_dir, path)?;
                                let plain_override = if self.is_vault_path(path) {
                                    let dl = self.download_and_decrypt_vault_file(
                                        path,
                                        &remote_di.id,
                                        &remote_path,
                                        &dst_disk,
                                        remote_di.quick_xor_hash(),
                                        remote_di.etag.as_deref(),
                                        None,
                                    )?;
                                    Some((dl.quickxorhash, dl.bytes_written))
                                } else {
                                    let _ = self.graph.download_item_to_file(
                                        &remote_di.id,
                                        &dst_disk,
                                        remote_di.quick_xor_hash(),
                                    )?;
                                    None
                                };
                                let tracked = self.drive_item_to_tracked_with_plain(
                                    &remote_di,
                                    path,
                                    PlaceholderState::Hydrated,
                                    false,
                                    Some(current_time_ns()),
                                    plain_override,
                                );
                                self.db.upsert_item(&tracked)?;
                            }
                            *conflicts_412_resolved += 1;
                            self.db.append_audit(
                                "conflict_412_delete_preserved",
                                Some(path),
                                Some(&id_str),
                                "HTTP 412 on remote delete; preserved concurrent remote edit",
                            )?;
                        }
                        Err(e) => return Err(e),
                    }
                } else {
                    let _ = self.db.delete_item_by_path(path)?;
                }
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

                // Pass 9: Attempt 3-way semantic auto-merge (JSON/CSV/Markdown) before creating conflict copies!
                if self.config.semantic_merge && !self.is_vault_path(path) {
                    let remote_enc_path = self.to_remote_path(path)?;
                    let remote_di = lookup_remote(path)
                        .cloned()
                        .map_or_else(|| self.graph.get_item_by_path(&remote_enc_path), Ok)?;
                    if self.try_semantic_merge_conflict(
                        path,
                        src_rel,
                        &remote_di,
                        chunks_uploaded,
                        uploads_resumed,
                    )? {
                        if let Some(old_src) = local_source_path {
                            if old_src != path && src_disk.exists() {
                                let _ = fs::remove_file(&src_disk);
                            }
                        }
                        *semantic_merges += 1;
                        return Ok(ActionOutcome::Completed);
                    }
                }

                let conflict_disk =
                    resolve_confined_path(&self.config.root_dir, conflict_copy_path)?;

                copy_file_atomic(&src_disk, &conflict_disk)?;
                known_paths.insert(conflict_copy_path.clone());

                let (uploaded_conflict, conflict_plain_override) = match self
                    .upload_file_with_resume(
                        conflict_copy_path,
                        None,
                        None,
                        chunks_uploaded,
                        uploads_resumed,
                    )? {
                    UploadOutcome::Completed {
                        item,
                        plain_override,
                    } => (item, plain_override),
                    UploadOutcome::CrashedMidUpload => return Ok(ActionOutcome::Crashed),
                };
                let now_ns = current_time_ns();
                let tracked_conflict = self.drive_item_to_tracked_with_plain(
                    &uploaded_conflict,
                    conflict_copy_path,
                    PlaceholderState::Hydrated,
                    false,
                    Some(now_ns),
                    conflict_plain_override,
                );
                self.db.upsert_item(&tracked_conflict)?;

                if let Some(old_src) = local_source_path {
                    if old_src != path && src_disk.exists() {
                        fs::remove_file(&src_disk)?;
                    }
                }

                let remote_enc_path = self.to_remote_path(path)?;
                let remote_di = lookup_remote(path)
                    .cloned()
                    .map_or_else(|| self.graph.get_item_by_path(&remote_enc_path), Ok)?;
                let dst_disk = resolve_confined_path(&self.config.root_dir, path)?;
                let remote_plain_override = if self.is_vault_path(path) {
                    let actual_remote_path = remote_di.relative_path().unwrap_or(remote_enc_path);
                    let dl = self.download_and_decrypt_vault_file(
                        path,
                        &remote_di.id,
                        &actual_remote_path,
                        &dst_disk,
                        remote_di.quick_xor_hash(),
                        remote_di.etag.as_deref(),
                        None,
                    )?;
                    Some((dl.quickxorhash, dl.bytes_written))
                } else {
                    let expected = if remote_hash.is_empty() {
                        remote_di.quick_xor_hash()
                    } else {
                        Some(remote_hash.as_str())
                    };
                    let _ = self
                        .graph
                        .download_item_to_file(&remote_di.id, &dst_disk, expected)?;
                    None
                };
                let tracked_remote = self.drive_item_to_tracked_with_plain(
                    &remote_di,
                    path,
                    PlaceholderState::Hydrated,
                    false,
                    Some(now_ns),
                    remote_plain_override,
                );
                self.db.upsert_item(&tracked_remote)?;
                self.db.upsert_conflict(&ConflictRecord {
                    drive_id: self.db.active_drive_id().to_string(),
                    original_path: path.clone(),
                    conflict_copy_path: conflict_copy_path.clone(),
                    kind: "edit_edit".into(),
                    local_hash: tracked_conflict.quickxorhash.clone(),
                    remote_hash: tracked_remote.quickxorhash.clone(),
                    detected_at_ns: now_ns,
                    resolved_at_ns: None,
                    resolution: None,
                })?;
                self.db.append_audit(
                    "conflict_edit_edit",
                    Some(path),
                    Some(&remote_di.id),
                    &format!("preserved local edit as '{conflict_copy_path}'"),
                )?;
                self.record_compliance(
                    ComplianceAction::ConflictCopy,
                    conflict_copy_path,
                    tracked_conflict.quickxorhash.as_deref().unwrap_or(""),
                    &format!("edit-edit conflict for '{path}' preserved as '{conflict_copy_path}'"),
                )?;
            }
            SyncAction::ResolveEditDeleteConflict {
                path,
                surviving_side,
                hash,
            } => match surviving_side {
                ConflictSide::Local => {
                    let (uploaded, plain_override) = match self.upload_file_with_resume(
                        path,
                        None,
                        crash_after_chunks,
                        chunks_uploaded,
                        uploads_resumed,
                    )? {
                        UploadOutcome::Completed {
                            item,
                            plain_override,
                        } => (item, plain_override),
                        UploadOutcome::CrashedMidUpload => return Ok(ActionOutcome::Crashed),
                    };
                    let tracked = self.drive_item_to_tracked_with_plain(
                        &uploaded,
                        path,
                        PlaceholderState::Hydrated,
                        false,
                        Some(current_time_ns()),
                        plain_override,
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
                    let remote_enc_path = self.to_remote_path(path)?;
                    let remote_di = lookup_remote(path)
                        .cloned()
                        .map_or_else(|| self.graph.get_item_by_path(&remote_enc_path), Ok)?;
                    let dst_disk = resolve_confined_path(&self.config.root_dir, path)?;
                    let plain_override = if self.is_vault_path(path) {
                        let actual_remote_path =
                            remote_di.relative_path().unwrap_or(remote_enc_path);
                        let dl = self.download_and_decrypt_vault_file(
                            path,
                            &remote_di.id,
                            &actual_remote_path,
                            &dst_disk,
                            remote_di.quick_xor_hash(),
                            remote_di.etag.as_deref(),
                            None,
                        )?;
                        Some((dl.quickxorhash, dl.bytes_written))
                    } else {
                        let expected = if hash.is_empty() {
                            remote_di.quick_xor_hash()
                        } else {
                            Some(hash.as_str())
                        };
                        let _ =
                            self.graph
                                .download_item_to_file(&remote_di.id, &dst_disk, expected)?;
                        None
                    };
                    let tracked = self.drive_item_to_tracked_with_plain(
                        &remote_di,
                        path,
                        PlaceholderState::Hydrated,
                        false,
                        Some(current_time_ns()),
                        plain_override,
                    );
                    self.db.upsert_item(&tracked)?;
                    self.db.append_audit(
                        "conflict_edit_delete",
                        Some(path),
                        Some(&tracked.item_id),
                        "restored surviving remote edit",
                    )?;
                    self.record_compliance(
                        ComplianceAction::Download,
                        path,
                        tracked.quickxorhash.as_deref().unwrap_or(""),
                        "restored surviving remote edit from edit-delete conflict",
                    )?;
                }
            },
            SyncAction::ResolveUnicodeCollision {
                source_path,
                canonical_path,
                preserved_copy_path,
                ..
            } => {
                let src_disk = resolve_confined_path(&self.config.root_dir, source_path)?;
                let dst_disk = resolve_confined_path(&self.config.root_dir, preserved_copy_path)?;
                if src_disk.is_file() {
                    rename_path_safe(&src_disk, &dst_disk, false)?;
                }
                // If `source_path` lived inside a colliding non-NFC folder that is now empty, clean it up.
                if let Some(parent) = src_disk.parent() {
                    if parent != self.config.root_dir
                        && parent.is_dir()
                        && fs::read_dir(parent).is_ok_and(|mut it| it.next().is_none())
                    {
                        let _ = fs::remove_dir(parent);
                    }
                }
                match self.upload_file_with_resume(
                    preserved_copy_path,
                    None,
                    crash_after_chunks,
                    chunks_uploaded,
                    uploads_resumed,
                )? {
                    UploadOutcome::Completed {
                        item: uploaded,
                        plain_override,
                    } => {
                        let now_ns = current_time_ns();
                        let tracked = self.drive_item_to_tracked_with_plain(
                            &uploaded,
                            preserved_copy_path,
                            PlaceholderState::Hydrated,
                            false,
                            Some(now_ns),
                            plain_override,
                        );
                        self.db.upsert_item(&tracked)?;
                        self.record_cas_file(preserved_copy_path, &dst_disk)?;
                        self.db.append_audit(
                            "unicode_collision_preserved",
                            Some(preserved_copy_path),
                            Some(&tracked.item_id),
                            &format!(
                                "preserved colliding Unicode NFC/NFD file '{source_path}' (canonical '{canonical_path}') at '{preserved_copy_path}'"
                            ),
                        )?;
                    }
                    UploadOutcome::CrashedMidUpload => return Ok(ActionOutcome::Crashed),
                }
            }
            SyncAction::DeferOfficeLocked { path, lock_file } => {
                *office_lock_deferrals += 1;
                office_deferred_paths.push(path.clone());
                let detail = format!("deferred sync while Office lock '{lock_file}' is active");
                self.db
                    .append_audit("office_lock_deferred", Some(path), None, &detail)?;
                self.record_compliance(
                    ComplianceAction::OfficeLockDeferred,
                    path,
                    lock_file,
                    &detail,
                )?;
            }
            SyncAction::CheckedOutByOther {
                path,
                item_id,
                checked_out_by,
                attempted_operation,
            } => {
                checked_out_deferred_paths.push(path.clone());
                let detail = format!(
                    "blocked {attempted_operation} because SharePoint item is checked out by '{checked_out_by}'"
                );
                self.db.append_audit(
                    "sharepoint_checkout_blocked",
                    Some(path),
                    item_id.as_deref(),
                    &detail,
                )?;
                self.record_compliance(
                    ComplianceAction::SharepointCheckoutBlocked,
                    path,
                    item_id.as_deref().unwrap_or(""),
                    &detail,
                )?;
            }
            SyncAction::RetentionLocked {
                path,
                item_id,
                label_name,
                attempted_operation,
                reason,
            } => {
                retention_locked_paths.push(path.clone());
                let _ = self
                    .db
                    .increment_metric_counter(METRIC_SHAREPOINT_RETENTION_BLOCKED, 1);
                let detail = format!(
                    "blocked {attempted_operation} due to SharePoint retention label '{label_name}': {reason}"
                );
                self.db.append_audit(
                    "sharepoint_retention_locked",
                    Some(path),
                    item_id.as_deref(),
                    &detail,
                )?;
                self.record_compliance(
                    ComplianceAction::RetentionDeleteBlocked,
                    path,
                    item_id.as_deref().unwrap_or(""),
                    &detail,
                )?;
            }
            SyncAction::RejectInvalidPath { path, reason } => {
                self.db
                    .append_audit("reject_invalid_path", Some(path), None, reason)?;
            }
        }
        Ok(ActionOutcome::Completed)
    }

    fn try_semantic_merge_conflict(
        &mut self,
        target_path: &str,
        local_source_path: &str,
        remote_di: &DriveItem,
        chunks_uploaded: &mut usize,
        uploads_resumed: &mut usize,
    ) -> Result<bool, CoreError> {
        let Some(ref cas) = self.cas_store else {
            return Ok(false);
        };
        let drive_id = self.db.active_drive_id().to_string();
        let Some(base_key) = cas.lookup_ref(&drive_id, target_path)? else {
            return Ok(false);
        };
        let Ok(base_bytes) = cas.get_bytes(&base_key) else {
            return Ok(false);
        };
        let src_disk = resolve_confined_path(&self.config.root_dir, local_source_path)?;
        let local_bytes = fs::read(&src_disk)?;
        let remote_bytes = self
            .graph
            .download_item_bytes(&remote_di.id, remote_di.quick_xor_hash())?;

        match three_way_semantic_merge(
            target_path,
            &base_bytes,
            &local_bytes,
            &remote_bytes,
            &self.config.semantic_merge_options,
        ) {
            SemanticMergeOutcome::Merged {
                merged_bytes,
                format,
                stats,
            } => {
                let dst_disk = resolve_confined_path(&self.config.root_dir, target_path)?;
                if let Some(parent) = dst_disk.parent() {
                    fs::create_dir_all(parent)?;
                }
                let file_name = dst_disk
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "merged".to_string());
                let tmp_path = dst_disk.with_file_name(format!(
                    ".onedrive-rs-tmp-merge-{}-{file_name}",
                    std::process::id()
                ));
                {
                    let mut f = File::create(&tmp_path)?;
                    f.write_all(&merged_bytes)?;
                    f.sync_all()?;
                }
                preserve_permissions_before_rename(&dst_disk, &tmp_path, false)?;
                fs::rename(&tmp_path, &dst_disk)?;

                let uploaded = match self.upload_file_with_resume(
                    target_path,
                    remote_di.etag.as_deref(),
                    None,
                    chunks_uploaded,
                    uploads_resumed,
                )? {
                    UploadOutcome::Completed { item, .. } => item,
                    UploadOutcome::CrashedMidUpload => return Ok(false),
                };

                let now_ns = current_time_ns();
                let tracked = self.drive_item_to_tracked(
                    &uploaded,
                    target_path,
                    PlaceholderState::Hydrated,
                    false,
                    Some(now_ns),
                );
                self.db.upsert_item(&tracked)?;
                self.record_cas_file(target_path, &dst_disk)?;
                let _ = self
                    .db
                    .increment_metric_counter(METRIC_CONFLICTS_AUTO_MERGED, 1);
                let detail = format!(
                    "auto-merged {} conflict cleanly (local_edits={} remote_edits={} converged={} qxh={})",
                    format.as_str(),
                    stats.local_edits_applied,
                    stats.remote_edits_applied,
                    stats.identical_edits_converged,
                    stats.merged_quickxorhash
                );
                self.db.append_audit(
                    "semantic_merge_resolved",
                    Some(target_path),
                    Some(&tracked.item_id),
                    &detail,
                )?;
                self.record_compliance(
                    ComplianceAction::SemanticMerge,
                    target_path,
                    &stats.merged_quickxorhash,
                    &detail,
                )?;
                Ok(true)
            }
            SemanticMergeOutcome::Conflict {
                format,
                conflicts,
                reason,
            } => {
                self.db.append_audit(
                    "semantic_merge_conflict_fallback",
                    Some(target_path),
                    Some(&remote_di.id),
                    &format!(
                        "{} semantic merge detected {} true overlapping conflict(s) ({reason}); falling back to conflict copy",
                        format.as_str(),
                        conflicts.len()
                    ),
                )?;
                Ok(false)
            }
            SemanticMergeOutcome::NotSupported { .. } => Ok(false),
        }
    }

    fn compliance_actor(&self) -> String {
        self.config
            .current_user_id
            .clone()
            .unwrap_or_else(|| self.config.sync_config.host_name.clone())
    }

    fn record_compliance(
        &mut self,
        action: ComplianceAction,
        path: &str,
        content_hash: &str,
        detail: &str,
    ) -> Result<(), CoreError> {
        let actor = self.compliance_actor();
        let _ = record_compliance_event(&mut self.db, &actor, action, path, content_hash, detail)?;
        Ok(())
    }

    fn record_cas_file(&self, rel_path: &str, local_path: &Path) -> Result<(), CoreError> {
        let Some(ref cas) = self.cas_store else {
            return Ok(());
        };
        if !local_path.is_file() {
            return Ok(());
        }
        let _ = cas.put_file_and_attach(self.db.active_drive_id(), rel_path, local_path)?;
        if self.config.enable_lan_fastcdc_publish {
            let _ = store_chunked_file(
                cas,
                self.db.active_drive_id(),
                rel_path,
                local_path,
                &FastCdcConfig::default(),
            )?;
        }
        Ok(())
    }

    fn detach_cas_path(&self, rel_path: &str) -> Result<(), CoreError> {
        let Some(ref cas) = self.cas_store else {
            return Ok(());
        };
        let _ = cas.detach_ref(self.db.active_drive_id(), rel_path)?;
        Ok(())
    }

    fn defer_locked_item(
        &mut self,
        path: &str,
        item_id: Option<&str>,
        operation: &str,
        local_hash: Option<&str>,
        retry_after_secs: Option<u64>,
        message: &str,
    ) -> Result<(), CoreError> {
        let now_ns = current_time_ns();
        let delay_secs = retry_after_secs.unwrap_or(5);
        let delay_ns = i64::try_from(delay_secs.saturating_mul(1_000_000_000)).unwrap_or(i64::MAX);
        let next_retry_at_ns = now_ns.saturating_add(delay_ns);
        let rec = LockedItemRecord {
            drive_id: self.db.active_drive_id().to_string(),
            path: path.to_string(),
            item_id: item_id.map(String::from),
            operation: operation.to_string(),
            local_hash: local_hash.map(String::from),
            retry_count: 1,
            retry_after_secs,
            next_retry_at_ns,
            locked_since_ns: now_ns,
            last_error: message.to_string(),
        };
        self.db.upsert_locked_item(&rec)?;
        self.db.append_audit(
            "locked_deferred",
            Some(path),
            item_id,
            &format!(
                "HTTP 423 Locked during {operation}; deferred without conflict copy (retry_after={:?}s): {message}",
                retry_after_secs
            ),
        )?;
        Ok(())
    }

    fn clear_locked_item_if_present(&mut self, path: &str) -> Result<bool, CoreError> {
        let removed = self.db.remove_locked_item(path)?;
        if removed {
            self.db.append_audit(
                "locked_recovered",
                Some(path),
                None,
                "remote 423 lock released; deferred operation converged cleanly",
            )?;
        }
        Ok(removed)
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

        let mut local_hash_for_conflict = None;
        if let UploadOutcome::Completed {
            item: conflict_di,
            plain_override,
        } = self.upload_file_with_resume(
            &conflict_copy,
            None,
            None,
            chunks_uploaded,
            uploads_resumed,
        )? {
            let tracked_conflict = self.drive_item_to_tracked_with_plain(
                &conflict_di,
                &conflict_copy,
                PlaceholderState::Hydrated,
                false,
                Some(now_ns),
                plain_override,
            );
            local_hash_for_conflict = tracked_conflict.quickxorhash.clone();
            self.db.upsert_item(&tracked_conflict)?;
        }

        let remote_enc_path = self.to_remote_path(path)?;
        let remote_di = self.graph.get_item_by_path(&remote_enc_path)?;
        let remote_plain_override = if self.is_vault_path(path) {
            let actual_remote_path = remote_di.relative_path().unwrap_or(remote_enc_path);
            let dl = self.download_and_decrypt_vault_file(
                path,
                &remote_di.id,
                &actual_remote_path,
                &src_disk,
                remote_di.quick_xor_hash(),
                remote_di.etag.as_deref(),
                None,
            )?;
            Some((dl.quickxorhash, dl.bytes_written))
        } else {
            let _ = self.graph.download_item_to_file(
                &remote_di.id,
                &src_disk,
                remote_di.quick_xor_hash(),
            )?;
            None
        };
        let tracked_remote = self.drive_item_to_tracked_with_plain(
            &remote_di,
            path,
            PlaceholderState::Hydrated,
            false,
            Some(now_ns),
            remote_plain_override,
        );
        self.db.upsert_item(&tracked_remote)?;
        let conflict_local_hash = local_hash_for_conflict.clone().unwrap_or_default();
        self.db.upsert_conflict(&ConflictRecord {
            drive_id: self.db.active_drive_id().to_string(),
            original_path: path.to_string(),
            conflict_copy_path: conflict_copy.clone(),
            kind: "etag_412".into(),
            local_hash: local_hash_for_conflict,
            remote_hash: tracked_remote.quickxorhash.clone(),
            detected_at_ns: now_ns,
            resolved_at_ns: None,
            resolution: None,
        })?;
        let detail = format!("HTTP 412 eTag conflict resolved; local saved as '{conflict_copy}'");
        self.db
            .append_audit("conflict_412", Some(path), Some(&remote_di.id), &detail)?;
        self.record_compliance(
            ComplianceAction::ConflictCopy,
            &conflict_copy,
            &conflict_local_hash,
            &detail,
        )?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn download_and_decrypt_vault_file(
        &mut self,
        rel_path: &str,
        item_id: &str,
        remote_enc_path: &str,
        local_path: &Path,
        expected_ct_qxh: Option<&str>,
        resume_etag: Option<&str>,
        crash_after_download_bytes: Option<u64>,
    ) -> Result<ResumableDownloadResult, CoreError> {
        if let Some(parent) = local_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file_name = local_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "vault-file".to_string());
        let ct_tmp = local_path.with_file_name(format!(".onedrive-rs-tmp-vault-{file_name}"));

        let dl = self.graph.download_item_resumable(
            item_id,
            &ct_tmp,
            expected_ct_qxh,
            resume_etag,
            crash_after_download_bytes,
        )?;
        let ciphertext = fs::read(&ct_tmp)?;
        let _ = fs::remove_file(&ct_tmp);
        if !ciphertext.is_empty() {
            let _ = self
                .db
                .increment_metric_counter(METRIC_BYTES_DOWNLOADED, ciphertext.len() as u64);
        }

        let (plaintext, key_id_hex, used_personal_vault) =
            if let Some(ref pv) = self.personal_vault {
                if pv.is_encrypted_path(rel_path) {
                    let pt =
                        pv.decrypt_bytes_unlocked(remote_enc_path, &ciphertext, expected_ct_qxh)?;
                    (pt, pv.key_id_hex().to_string(), true)
                } else {
                    let ring =
                        self.config.vault_keyring.as_ref().ok_or_else(|| {
                            CoreError::VaultCrypto("vault keyring missing".into())
                        })?;
                    let pt = ring.decrypt_bytes(&ciphertext, remote_enc_path)?;
                    let key_id_bytes = VaultKeyRing::inspect_key_id(&ciphertext)?;
                    let mut kid = String::with_capacity(16);
                    for b in key_id_bytes {
                        kid.push_str(&format!("{b:02x}"));
                    }
                    (pt, kid, false)
                }
            } else {
                let ring = self
                    .config
                    .vault_keyring
                    .as_ref()
                    .ok_or_else(|| CoreError::VaultCrypto("vault keyring missing".into()))?;
                let pt = ring.decrypt_bytes(&ciphertext, remote_enc_path)?;
                let key_id_bytes = VaultKeyRing::inspect_key_id(&ciphertext)?;
                let mut kid = String::with_capacity(16);
                for b in key_id_bytes {
                    kid.push_str(&format!("{b:02x}"));
                }
                (pt, kid, false)
            };

        let plain_qxh = quickxorhash_base64(&plaintext);
        let cipher_qxh = quickxorhash_base64(&ciphertext);

        // Cache ONLY authenticated ciphertext in FastCDC CAS when Personal Vault + CAS are enabled.
        if used_personal_vault {
            if let (Some(ref cas), Some(ref pv)) = (&self.cas_store, &self.personal_vault) {
                let drive_id = self.db.active_drive_id().to_string();
                let cdc_cfg = build_crypt_fastcdc_config(pv.record().chunk_size)?;
                let _ =
                    store_chunked_bytes(cas, &drive_id, remote_enc_path, &ciphertext, &cdc_cfg)?;
            }
        }

        // Atomically swap decrypted plaintext onto disk without touching target on tamper!
        let pt_tmp = local_path.with_file_name(format!(".onedrive-rs-tmp-plain-{file_name}"));
        {
            let mut f = File::create(&pt_tmp)?;
            f.write_all(&plaintext)?;
            f.sync_all()?;
        }
        preserve_permissions_before_rename(local_path, &pt_tmp, false)?;
        fs::rename(&pt_tmp, local_path)?;

        self.db.upsert_vault_item_meta(&VaultItemMeta {
            item_id: item_id.to_string(),
            remote_path: remote_enc_path.to_string(),
            remote_ciphertext_qxh: cipher_qxh,
            key_id_hex,
        })?;

        Ok(ResumableDownloadResult {
            bytes_written: plaintext.len() as u64,
            quickxorhash: plain_qxh,
            etag: dl.etag,
            resumed_from_offset: dl.resumed_from_offset,
            restarted_due_to_etag_change: dl.restarted_due_to_etag_change,
        })
    }

    fn upload_file_with_resume(
        &mut self,
        rel_path: &str,
        if_match_etag: Option<&str>,
        crash_after_chunks: Option<usize>,
        chunks_uploaded: &mut usize,
        uploads_resumed: &mut usize,
    ) -> Result<UploadOutcome, CoreError> {
        let local_path = resolve_local_path_nfc_aware(&self.config.root_dir, rel_path)?;
        let meta = fs::symlink_metadata(&local_path)?;
        if !meta.is_file() {
            return Err(CoreError::SecurityViolation {
                path: rel_path.to_string(),
                reason: "refusing to upload non-regular file or symlink".into(),
            });
        }

        if let Some(pv) = self.personal_vault.clone() {
            if pv.is_encrypted_path(rel_path) {
                let plaintext = fs::read(&local_path)?;
                let plain_size = plaintext.len() as u64;
                let plain_hash = quickxorhash_base64(&plaintext);
                let (remote_enc_path, ciphertext, cipher_hash) =
                    pv.encrypt_bytes_unlocked(rel_path, &plaintext)?;
                let cipher_size = ciphertext.len() as u64;

                let item = if cipher_size <= self.graph.config().simple_upload_max_bytes {
                    let it = self.graph.simple_upload_bytes(
                        &remote_enc_path,
                        &ciphertext,
                        if_match_etag,
                    )?;
                    if let Some(remote_hash) = it.quick_xor_hash() {
                        if remote_hash != cipher_hash {
                            return Err(CoreError::HashMismatch {
                                path: rel_path.to_string(),
                                expected: cipher_hash,
                                actual: remote_hash.to_string(),
                            });
                        }
                    }
                    self.db.append_audit(
                        "upload_simple",
                        Some(rel_path),
                        Some(&it.id),
                        &format!(
                            "uploaded ODC1 vault file ({plain_size} plaintext bytes -> {cipher_size} encrypted bytes)"
                        ),
                    )?;
                    it
                } else {
                    let chunk_size = self.graph.config().upload_chunk_size;
                    let session = self
                        .graph
                        .create_upload_session(&remote_enc_path, if_match_etag)?;
                    let mut session_state = UploadSessionState::start(
                        remote_enc_path.clone(),
                        &session,
                        cipher_size,
                        chunk_size,
                        cipher_hash.clone(),
                    )?;
                    let mut final_item = None;
                    while let Some(range) = session_state.next_chunk() {
                        let start = usize::try_from(range.start).map_err(|_| {
                            CoreError::InvalidRange("vault chunk offset exceeds usize".into())
                        })?;
                        let end = usize::try_from(range.end_inclusive).map_err(|_| {
                            CoreError::InvalidRange("vault chunk end exceeds usize".into())
                        })?;
                        let slice = ciphertext.get(start..=end).ok_or_else(|| {
                            CoreError::InvalidRange("vault chunk range out of bounds".into())
                        })?;
                        let resp = self.graph.upload_chunk(
                            &session_state.upload_url,
                            range,
                            cipher_size,
                            slice,
                        )?;
                        match resp {
                            UploadChunkResponse::Accepted {
                                next_expected_ranges,
                            } => {
                                session_state.apply_response(UploadChunkResponse::Accepted {
                                    next_expected_ranges,
                                })?;
                            }
                            UploadChunkResponse::Completed { item } => {
                                let cloned = (*item).clone();
                                session_state
                                    .apply_response(UploadChunkResponse::Completed { item })?;
                                final_item = Some(cloned);
                            }
                        }
                        *chunks_uploaded += 1;
                    }
                    let it = match final_item {
                        Some(it) => it,
                        None => self.graph.get_item_by_path(&remote_enc_path)?,
                    };
                    self.db.append_audit(
                        "upload_chunked_complete",
                        Some(rel_path),
                        Some(&it.id),
                        &format!(
                            "completed chunked ODC1 vault upload ({plain_size} plaintext -> {cipher_size} encrypted bytes)"
                        ),
                    )?;
                    it
                };

                if cipher_size > 0 {
                    let _ = self
                        .db
                        .increment_metric_counter(METRIC_BYTES_UPLOADED, cipher_size);
                }
                if let Some(ref cas) = self.cas_store {
                    let drive_id = self.db.active_drive_id().to_string();
                    let cdc_cfg = build_crypt_fastcdc_config(pv.record().chunk_size)?;
                    let _ = store_chunked_bytes(
                        cas,
                        &drive_id,
                        &remote_enc_path,
                        &ciphertext,
                        &cdc_cfg,
                    )?;
                }
                self.db.upsert_vault_item_meta(&VaultItemMeta {
                    item_id: item.id.clone(),
                    remote_path: remote_enc_path,
                    remote_ciphertext_qxh: cipher_hash.clone(),
                    key_id_hex: pv.key_id_hex().to_string(),
                })?;
                self.record_compliance(
                    ComplianceAction::Upload,
                    rel_path,
                    &plain_hash,
                    &format!("uploaded ODC1 vault file ({plain_size} plaintext bytes)"),
                )?;

                return Ok(UploadOutcome::Completed {
                    item: Box::new(item),
                    plain_override: Some((plain_hash, plain_size)),
                });
            }
        }

        if let Some(ring) = self.config.vault_keyring.clone() {
            if ring.is_path_in_vault(rel_path) {
                let plaintext = fs::read(&local_path)?;
                let plain_size = plaintext.len() as u64;
                let plain_hash = quickxorhash_base64(&plaintext);
                let remote_enc_path = ring.encrypt_rel_path(rel_path)?;
                let ciphertext = ring.encrypt_bytes(&plaintext, &remote_enc_path)?;
                let cipher_size = ciphertext.len() as u64;
                let cipher_hash = quickxorhash_base64(&ciphertext);

                let item = if cipher_size <= self.graph.config().simple_upload_max_bytes {
                    let it = self.graph.simple_upload_bytes(
                        &remote_enc_path,
                        &ciphertext,
                        if_match_etag,
                    )?;
                    if let Some(remote_hash) = it.quick_xor_hash() {
                        if remote_hash != cipher_hash {
                            return Err(CoreError::HashMismatch {
                                path: rel_path.to_string(),
                                expected: cipher_hash,
                                actual: remote_hash.to_string(),
                            });
                        }
                    }
                    self.db.append_audit(
                        "upload_simple",
                        Some(rel_path),
                        Some(&it.id),
                        &format!(
                            "uploaded vault file ({plain_size} plaintext bytes -> {cipher_size} encrypted bytes)"
                        ),
                    )?;
                    it
                } else {
                    let chunk_size = self.graph.config().upload_chunk_size;
                    let session = self
                        .graph
                        .create_upload_session(&remote_enc_path, if_match_etag)?;
                    let mut session_state = UploadSessionState::start(
                        remote_enc_path.clone(),
                        &session,
                        cipher_size,
                        chunk_size,
                        cipher_hash.clone(),
                    )?;
                    let mut final_item = None;
                    while let Some(range) = session_state.next_chunk() {
                        let start = usize::try_from(range.start).map_err(|_| {
                            CoreError::InvalidRange("vault chunk offset exceeds usize".into())
                        })?;
                        let end = usize::try_from(range.end_inclusive).map_err(|_| {
                            CoreError::InvalidRange("vault chunk end exceeds usize".into())
                        })?;
                        let slice = ciphertext.get(start..=end).ok_or_else(|| {
                            CoreError::InvalidRange("vault chunk range out of bounds".into())
                        })?;
                        let resp = self.graph.upload_chunk(
                            &session_state.upload_url,
                            range,
                            cipher_size,
                            slice,
                        )?;
                        match resp {
                            UploadChunkResponse::Accepted {
                                next_expected_ranges,
                            } => {
                                session_state.apply_response(UploadChunkResponse::Accepted {
                                    next_expected_ranges,
                                })?;
                            }
                            UploadChunkResponse::Completed { item } => {
                                let cloned = (*item).clone();
                                session_state
                                    .apply_response(UploadChunkResponse::Completed { item })?;
                                final_item = Some(cloned);
                            }
                        }
                        *chunks_uploaded += 1;
                    }
                    let it = match final_item {
                        Some(it) => it,
                        None => self.graph.get_item_by_path(&remote_enc_path)?,
                    };
                    self.db.append_audit(
                        "upload_chunked_complete",
                        Some(rel_path),
                        Some(&it.id),
                        &format!(
                            "completed chunked vault upload ({plain_size} plaintext -> {cipher_size} encrypted bytes)"
                        ),
                    )?;
                    it
                };

                if cipher_size > 0 {
                    let _ = self
                        .db
                        .increment_metric_counter(METRIC_BYTES_UPLOADED, cipher_size);
                }
                self.db.upsert_vault_item_meta(&VaultItemMeta {
                    item_id: item.id.clone(),
                    remote_path: remote_enc_path,
                    remote_ciphertext_qxh: cipher_hash.clone(),
                    key_id_hex: ring.active_key().key_id_hex(),
                })?;
                self.record_compliance(
                    ComplianceAction::Upload,
                    rel_path,
                    &plain_hash,
                    &format!("uploaded vault file ({plain_size} plaintext bytes)"),
                )?;

                return Ok(UploadOutcome::Completed {
                    item: Box::new(item),
                    plain_override: Some((plain_hash, plain_size)),
                });
            }
        }

        let total_size = meta.len();
        let local_hash = quickxorhash_file(&local_path)?;

        let existing_pending = self.db.get_pending_upload(rel_path)?;
        let use_chunked =
            total_size > self.graph.config().simple_upload_max_bytes || existing_pending.is_some();

        if !use_chunked {
            let bytes = fs::read(&local_path)?;
            let remote_upload_path = to_nfc_cow(rel_path);
            let item =
                self.graph
                    .simple_upload_bytes(&remote_upload_path, &bytes, if_match_etag)?;
            if let Some(remote_hash) = item.quick_xor_hash() {
                if remote_hash != local_hash {
                    return Err(CoreError::HashMismatch {
                        path: rel_path.to_string(),
                        expected: local_hash,
                        actual: remote_hash.to_string(),
                    });
                }
            }
            if total_size > 0 {
                let _ = self
                    .db
                    .increment_metric_counter(METRIC_BYTES_UPLOADED, total_size);
            }
            self.db.append_audit(
                "upload_simple",
                Some(rel_path),
                Some(&item.id),
                &format!("uploaded {total_size} bytes via simple PUT"),
            )?;
            self.record_compliance(
                ComplianceAction::Upload,
                rel_path,
                &local_hash,
                &format!("uploaded {total_size} bytes via simple PUT"),
            )?;
            return Ok(UploadOutcome::Completed {
                item: Box::new(item),
                plain_override: None,
            });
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
        if total_size > 0 {
            let _ = self
                .db
                .increment_metric_counter(METRIC_BYTES_UPLOADED, total_size);
        }
        self.db.append_audit(
            "upload_chunked_complete",
            Some(rel_path),
            Some(&item.id),
            &format!("completed chunked upload ({total_size} bytes, qxh={local_hash})"),
        )?;
        self.record_compliance(
            ComplianceAction::Upload,
            rel_path,
            &local_hash,
            &format!("completed chunked upload ({total_size} bytes)"),
        )?;
        Ok(UploadOutcome::Completed {
            item: Box::new(item),
            plain_override: None,
        })
    }

    fn drive_item_to_tracked(
        &self,
        di: &DriveItem,
        rel_path: &str,
        placeholder_state: PlaceholderState,
        preserve_exec: bool,
        last_accessed_ns: Option<i64>,
    ) -> TrackedItem {
        self.drive_item_to_tracked_with_plain(
            di,
            rel_path,
            placeholder_state,
            preserve_exec,
            last_accessed_ns,
            None,
        )
    }

    fn drive_item_to_tracked_with_plain(
        &self,
        di: &DriveItem,
        rel_path: &str,
        placeholder_state: PlaceholderState,
        preserve_exec: bool,
        last_accessed_ns: Option<i64>,
        plain_override: Option<(String, u64)>,
    ) -> TrackedItem {
        let (mtime_ns, local_inode, disk_exec) =
            match resolve_local_path_nfc_aware(&self.config.root_dir, rel_path) {
                Ok(local_path) => read_disk_meta(&local_path),
                Err(_) => (None, None, false),
            };
        let is_dir = di.folder.is_some() && di.file.is_none();
        let (qxh, size) = match plain_override {
            Some((h, s)) => (Some(h), s),
            None => (di.quick_xor_hash().map(String::from), di.size.unwrap_or(0)),
        };
        TrackedItem {
            item_id: di.id.clone(),
            path: rel_path.to_string(),
            parent_id: di.parent_reference.as_ref().and_then(|p| p.id.clone()),
            etag: di.etag.clone(),
            ctag: di.ctag.clone(),
            quickxorhash: qxh,
            size,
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
/// SQLite WAL database, a single OAuth2 `TokenManager`, optional shared bandwidth caps,
/// and an optional shared Content-Addressed Block Deduplication Store (`ContentAddressedStore`).
pub struct MultiDriveManager {
    db_path: PathBuf,
    token_manager: Arc<TokenManager>,
    upload_limiter: Option<Arc<RateLimiter>>,
    download_limiter: Option<Arc<RateLimiter>>,
    cas_store: Option<Arc<ContentAddressedStore>>,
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
            cas_store: None,
            drives: BTreeMap::new(),
        }
    }

    /// Attaches a shared `ContentAddressedStore` deduplicating hydrated blobs across all drives
    /// (personal OneDrive + SharePoint document libraries) registered in this manager.
    pub fn with_cas_dir(mut self, cas_dir: impl Into<PathBuf>) -> Result<Self, CoreError> {
        let store = ContentAddressedStore::open(cas_dir, &self.db_path)?;
        self.cas_store = Some(Arc::new(store));
        Ok(self)
    }

    /// Returns a reference to the shared `ContentAddressedStore`, if attached.
    #[must_use]
    pub fn cas_store(&self) -> Option<&Arc<ContentAddressedStore>> {
        self.cas_store.as_ref()
    }

    /// Registers a drive (personal OneDrive or SharePoint document library) and opens its
    /// isolated `DiskSyncClient` inside the shared SQLite WAL database.
    pub fn add_drive(&mut self, mut config: DiskSyncConfig) -> Result<String, CoreError> {
        config.db_path = self.db_path.clone();
        if let Some(ref cas) = self.cas_store {
            config.cas_dir = Some(cas.root_dir().to_path_buf());
        }
        let client = DiskSyncClient::open_with_shared_cas(
            config,
            Arc::clone(&self.token_manager),
            self.upload_limiter.clone(),
            self.download_limiter.clone(),
            self.cas_store.clone(),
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
    Completed {
        item: Box<DriveItem>,
        plain_override: Option<(String, u64)>,
    },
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
        publication: None,
        retention_label: None,
    }
}

fn scan_office_lock_files(root: &Path) -> Vec<String> {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<String>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let Ok(rel) = path.strip_prefix(root) else {
                continue;
            };
            let rel_str = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            if meta.is_dir() {
                if rel_str == ".onedrive-rs-cas" || rel_str.starts_with(".onedrive-rs-") {
                    continue;
                }
                walk(root, &path, out);
            } else if meta.is_file() && is_office_lock_or_temp_file(&rel_str) {
                out.push(rel_str);
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out.sort();
    out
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

/// Resolves `rel_path` confined within `root`, falling back to a unique canonically Unicode
/// NFC-equivalent existing entry on disk (e.g., matching macOS NFD `cafe\u{0301}.txt` when
/// OneDrive/SQLite tracks canonical NFC `caf\u{00e9}.txt`) while preserving strict confinement.
fn resolve_local_path_nfc_aware(root: &Path, rel_path: &str) -> Result<PathBuf, CoreError> {
    let direct = resolve_confined_path(root, rel_path)?;
    if direct.exists() || rel_path.is_ascii() {
        return Ok(direct);
    }
    let normalized = normalize_rel_path(rel_path);
    if normalized.is_empty() {
        return Ok(direct);
    }

    let mut current = root.to_path_buf();
    let mut matched_alt = false;
    for seg in normalized.split('/') {
        let candidate = current.join(seg);
        if candidate.exists() {
            current = candidate;
            continue;
        }
        let mut found_alt: Option<PathBuf> = None;
        if current.is_dir() {
            if let Ok(rd) = fs::read_dir(&current) {
                let mut names: Vec<(String, PathBuf)> = rd
                    .flatten()
                    .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
                    .collect();
                names.sort_by(|a, b| a.0.cmp(&b.0));
                for (entry_name, entry_path) in names {
                    if unicode_canonical_eq(&entry_name, seg) {
                        found_alt = Some(entry_path);
                        break;
                    }
                }
            }
        }
        if let Some(alt) = found_alt {
            current = alt;
            matched_alt = true;
        } else {
            current = candidate;
        }
    }

    if matched_alt {
        // Re-verify confinement of the resolved relative path under `root`.
        if let Ok(rel_resolved) = current.strip_prefix(root) {
            let mut parts = Vec::new();
            for c in rel_resolved.components() {
                parts.push(c.as_os_str().to_string_lossy().into_owned());
            }
            let rejoined = parts.join("/");
            return resolve_confined_path(root, &rejoined);
        }
    }
    Ok(direct)
}

fn load_personal_vault_best_effort(db: &mut SyncDb, now_ns: i64) -> Option<PersonalVaultOverlay> {
    match PersonalVaultOverlay::open_if_configured(db, now_ns) {
        Ok(Some(pv)) => Some(pv),
        Ok(None) => None,
        Err(_) => {
            // Session key missing/insecure: re-open the now-locked record cleanly so callers
            // receive `VaultLocked` and can call `unlock_personal_vault`.
            PersonalVaultOverlay::open_if_configured(db, now_ns)
                .ok()
                .flatten()
        }
    }
}
