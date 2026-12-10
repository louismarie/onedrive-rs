use crate::auth::redact_secrets;
use crate::safety::{ItemDigestRecord, ScrubRepairQueueRecord};
use crate::sync_engine::{EntryKind, SyncEntry, TreeSnapshot};
use crate::CoreError;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Default filename of the persistent SQLite WAL sync database inside a sync root.
pub const STATE_DB_FILENAME: &str = ".onedrive-rs-state.db";

/// Default drive identifier for personal OneDrive (`/me/drive`) in the multi-drive SQLite schema.
pub const DEFAULT_DRIVE_ID: &str = "me";

/// Current SQLite schema version (v9 adds the append-only SHA-256 hash-chained
/// `compliance_audit_chain` table for tamper-evident security/governance compliance logging).
pub const DB_SCHEMA_VERSION: u32 = 9;

/// Files On-Demand placeholder hydration state persisted per tracked item.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Default)]
#[serde(rename_all = "snake_case")]
pub enum PlaceholderState {
    /// Full file content is present on disk and kept in sync.
    #[default]
    Hydrated,
    /// Cloud-only placeholder (`CloudOnly`): content is stored remotely and hydrated on demand.
    /// Must never be misinterpreted as a local deletion.
    #[serde(alias = "cloud_only", alias = "CloudOnly")]
    Dehydrated,
    /// Always keep full content on this device (`AlwaysKeep`); refuses dehydration until unpinned.
    #[serde(alias = "always_keep", alias = "AlwaysKeep")]
    Pinned,
}

impl PlaceholderState {
    /// Alias for cloud-only placeholder state (`Dehydrated`).
    pub const CLOUD_ONLY: Self = Self::Dehydrated;

    /// Alias for always-keep-on-device pinned state (`Pinned`).
    pub const ALWAYS_KEEP: Self = Self::Pinned;

    /// Canonical string representation stored in SQLite.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hydrated => "hydrated",
            Self::Dehydrated => "dehydrated",
            Self::Pinned => "pinned",
        }
    }

    /// Human-readable Files On-Demand state label (`CloudOnly`, `Hydrated`, `AlwaysKeep`).
    #[must_use]
    pub const fn canonical_label(self) -> &'static str {
        match self {
            Self::Hydrated => "Hydrated",
            Self::Dehydrated => "CloudOnly",
            Self::Pinned => "AlwaysKeep",
        }
    }

    /// Returns `true` if this item is currently a cloud-only placeholder.
    #[must_use]
    pub const fn is_cloud_only(self) -> bool {
        matches!(self, Self::Dehydrated)
    }

    /// Returns `true` if this item is pinned (`AlwaysKeep`) and must never be dehydrated.
    #[must_use]
    pub const fn is_always_keep(self) -> bool {
        matches!(self, Self::Pinned)
    }

    /// Parses a stored SQLite or CLI string into a `PlaceholderState`.
    pub fn parse(raw: &str) -> Result<Self, CoreError> {
        match raw.trim() {
            "hydrated" | "Hydrated" => Ok(Self::Hydrated),
            "dehydrated" | "Dehydrated" | "cloud_only" | "CloudOnly" => Ok(Self::Dehydrated),
            "pinned" | "Pinned" | "always_keep" | "AlwaysKeep" => Ok(Self::Pinned),
            other => Err(CoreError::JournalCorrupt(format!(
                "invalid placeholder_state '{other}' in SQLite sync DB"
            ))),
        }
    }
}

/// Registered OneDrive or SharePoint document library tracked in the shared SQLite WAL database.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DriveRecord {
    pub drive_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site_id: Option<String>,
    pub display_name: String,
    pub local_root: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delta_link: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_list_fingerprint: Option<String>,
    #[serde(default)]
    pub files_on_demand: bool,
    #[serde(default)]
    pub created_at_ns: i64,
}

/// Persistent row representing a tracked file or directory in the SQLite sync DB.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrackedItem {
    pub item_id: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ctag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quickxorhash: Option<String>,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtime_ns: Option<i64>,
    pub is_dir: bool,
    pub placeholder_state: PlaceholderState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_inode: Option<u64>,
    #[serde(default)]
    pub is_executable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_accessed_ns: Option<i64>,
}

impl TrackedItem {
    /// Converts this persisted row into a three-way planner `SyncEntry`.
    #[must_use]
    pub fn to_sync_entry(&self) -> SyncEntry {
        SyncEntry {
            path: self.path.clone(),
            kind: if self.is_dir {
                EntryKind::Folder
            } else {
                EntryKind::File
            },
            hash: self.quickxorhash.clone(),
            size: self.size,
            item_id: Some(self.item_id.clone()),
            inode: self.local_inode,
            etag: self.etag.clone(),
            ctag: self.ctag.clone(),
            mtime_secs: self.mtime_ns.map(|ns| ns.div_euclid(1_000_000_000)),
            is_executable: self.is_executable,
            checked_out_by: None,
            retention_label: None,
            retention_locked: false,
            record_locked: false,
        }
    }
}

/// Persistent row representing an in-progress resumable Microsoft Graph upload session.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingUpload {
    pub upload_url: String,
    pub local_path: String,
    pub total_size: u64,
    pub next_offset: u64,
    pub chunk_size: u64,
    pub quickxorhash: String,
    pub expiration_date_time: String,
    pub created_at_ns: i64,
    pub updated_at_ns: i64,
}

/// Persistent row representing an in-progress resumable HTTP `Range` `.part` download.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingDownload {
    pub local_path: String,
    pub item_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_size: Option<u64>,
    pub bytes_downloaded: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_quickxorhash: Option<String>,
    pub part_path: String,
    pub updated_at_ns: i64,
}

/// Persistent row in the crash-safe sync audit log (all details are secret-redacted on write).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditLogEntry {
    pub id: i64,
    pub timestamp_ns: i64,
    pub event_kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item_id: Option<String>,
    pub detail: String,
}

/// Persistent row representing an active (or resolved) sync conflict tracked in SQLite WAL.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConflictRecord {
    pub drive_id: String,
    pub original_path: String,
    pub conflict_copy_path: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_hash: Option<String>,
    pub detected_at_ns: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_at_ns: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution: Option<String>,
}

/// Persistent mapping between a tracked plaintext vault item and its encrypted remote representation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultItemMeta {
    pub item_id: String,
    pub remote_path: String,
    pub remote_ciphertext_qxh: String,
    pub key_id_hex: String,
}

/// Persistent row representing a deduplicated content-addressed blob keyed by `(QuickXorHash, SHA-256)`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CasBlobRow {
    pub quickxorhash: String,
    pub sha256_hex: String,
    pub size: u64,
    pub ref_count: u64,
    pub created_at_ns: i64,
    pub last_accessed_ns: i64,
}

/// Persistent reference linking `(drive_id, logical_path)` to a deduplicated CAS blob.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CasRefRow {
    pub drive_id: String,
    pub logical_path: String,
    pub quickxorhash: String,
    pub sha256_hex: String,
    pub updated_at_ns: i64,
}

/// Persistent row tracking a transactional Mirror <-> Files-On-Demand storage mode migration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModeMigrationRecord {
    pub migration_id: String,
    pub drive_id: String,
    pub from_mode: String,
    pub to_mode: String,
    pub state: String,
    pub pin_paths_json: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_cache_bytes: Option<u64>,
    pub started_at_ns: i64,
    pub updated_at_ns: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at_ns: Option<i64>,
}

/// Persistent per-item checkpoint inside a transactional Mirror <-> Files-On-Demand migration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModeMigrationItemRecord {
    pub migration_id: String,
    pub drive_id: String,
    pub path: String,
    pub item_id: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_qxh: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<String>,
    pub original_size: u64,
    pub updated_at_ns: i64,
}

/// Persistent binding for a SharePoint document library (`org_id`, `site_id`, `drive_id`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SharePointLibraryRecord {
    pub org_id: String,
    pub site_id: String,
    pub drive_id: String,
    pub display_name: String,
    pub local_root: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_user_id: Option<String>,
    pub enforce_checkout_locks: bool,
    pub enforce_retention_labels: bool,
    pub bound_at_ns: i64,
}

/// Persistent SharePoint governance metadata (Check-Out lock & Retention/Hold label) per item.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SharePointGovernanceRecord {
    pub drive_id: String,
    pub item_id: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked_out_by_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked_out_by_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention_label_name: Option<String>,
    pub retention_delete_blocked: bool,
    pub retention_content_update_blocked: bool,
    pub is_record_locked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hold_reason: Option<String>,
    pub updated_at_ns: i64,
}

/// Persistent row representing a zero-knowledge encrypted folder overlay & Personal Vault lock state.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultOverlayRecord {
    pub drive_id: String,
    pub vault_id: String,
    pub folders_json: String,
    pub salt_hex: String,
    pub kdf_iterations: u32,
    pub key_id_hex: String,
    pub key_check_mac_hex: String,
    pub chunk_size: u32,
    pub dedup_mode: bool,
    pub auto_lock_secs: u64,
    pub is_locked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unlocked_at_ns: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_activity_ns: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locked_at_ns: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock_reason: Option<String>,
    pub failed_unlock_attempts: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_key_path: Option<String>,
    pub updated_at_ns: i64,
}

/// Persistent row representing bandwidth throttler schedule & pause/resume state across daemon restarts.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ThrottleStateRecord {
    pub drive_id: String,
    pub paused: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pause_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paused_at_ns: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume_at_ns: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resumed_at_ns: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule_spec: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_upload_bps: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_download_bps: Option<u64>,
    pub burst_ratio_ms: u64,
    pub updated_at_ns: i64,
}

/// Persistent `/me/drive/sharedWithMe` remote mount point record.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SharedMountRecord {
    pub mount_path: String,
    pub remote_drive_id: String,
    pub remote_item_id: String,
    pub name: String,
    pub is_dir: bool,
    pub read_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quickxorhash: Option<String>,
    pub size: u64,
    pub mounted_at_ns: i64,
}

/// Persistent row representing an item deferred due to Microsoft Graph `HTTP 423 Locked` (Office co-authoring).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LockedItemRecord {
    pub drive_id: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item_id: Option<String>,
    pub operation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_hash: Option<String>,
    pub retry_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_secs: Option<u64>,
    pub next_retry_at_ns: i64,
    pub locked_since_ns: i64,
    pub last_error: String,
}

/// Persistent POSIX VFS inode row stored in SQLite WAL for crash-safe FUSE/FileProvider projection.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VfsInodeRow {
    pub ino: u64,
    pub drive_id: String,
    pub path: String,
    pub parent_ino: u64,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item_id: Option<String>,
    pub is_dir: bool,
    pub size: u64,
    pub mode: u32,
    pub read_only: bool,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
    pub atime_ns: i64,
    pub placeholder_state: PlaceholderState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cas_qxh: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cas_sha256: Option<String>,
    pub dirty: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_drive_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_item_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quickxorhash: Option<String>,
}

/// Persistent async writeback operation enqueued by POSIX VFS `flush`/`fsync`/`rename`/`unlink`/`mkdir`/`rmdir`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VfsPendingOpRow {
    pub op_id: i64,
    pub drive_id: String,
    pub ino: u64,
    pub op_kind: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_drive_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_item_id: Option<String>,
    pub enqueued_at_ns: i64,
}

/// Persistent transactional SQLite WAL database backing single- or multi-drive `onedrive-rs` sync state.
#[derive(Debug)]
pub struct SyncDb {
    conn: Connection,
    active_drive_id: String,
}

impl SyncDb {
    /// Opens (or creates) a persistent SQLite WAL database at `path` scoped to the default personal drive (`"me"`).
    pub fn open(path: &Path) -> Result<Self, CoreError> {
        Self::open_for_drive(path, DEFAULT_DRIVE_ID)
    }

    /// Opens (or creates) a persistent SQLite WAL database at `path` scoped to `drive_id`.
    pub fn open_for_drive(path: &Path, drive_id: &str) -> Result<Self, CoreError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path)?;
        let db = Self {
            conn,
            active_drive_id: normalize_drive_id(drive_id),
        };
        db.configure_and_migrate(true)?;
        db.ensure_drive_row(&db.active_drive_id)?;
        Ok(db)
    }

    /// Opens an in-memory SQLite database scoped to the default personal drive (`"me"`).
    pub fn open_in_memory() -> Result<Self, CoreError> {
        Self::open_in_memory_for_drive(DEFAULT_DRIVE_ID)
    }

    /// Opens an in-memory SQLite database scoped to `drive_id`.
    pub fn open_in_memory_for_drive(drive_id: &str) -> Result<Self, CoreError> {
        let conn = Connection::open_in_memory()?;
        let db = Self {
            conn,
            active_drive_id: normalize_drive_id(drive_id),
        };
        db.configure_and_migrate(false)?;
        db.ensure_drive_row(&db.active_drive_id)?;
        Ok(db)
    }

    /// Returns the active drive identifier currently scoped on this `SyncDb` handle.
    #[must_use]
    pub fn active_drive_id(&self) -> &str {
        &self.active_drive_id
    }

    /// Switches the active drive scope on this `SyncDb` handle, ensuring its `drives` row exists.
    pub fn set_active_drive(&mut self, drive_id: &str) -> Result<(), CoreError> {
        let norm = normalize_drive_id(drive_id);
        self.ensure_drive_row(&norm)?;
        self.active_drive_id = norm;
        Ok(())
    }

    fn ensure_drive_row(&self, drive_id: &str) -> Result<(), CoreError> {
        let now_ns = current_time_ns();
        self.conn.execute(
            "INSERT OR IGNORE INTO drives (
                drive_id, site_id, display_name, local_root, delta_link,
                sync_list_fingerprint, files_on_demand, created_at_ns
             ) VALUES (?1, NULL, ?1, '', NULL, NULL, 0, ?2)",
            params![drive_id, now_ns],
        )?;
        Ok(())
    }

    fn configure_and_migrate(&self, enable_wal: bool) -> Result<(), CoreError> {
        self.conn.pragma_update(None, "foreign_keys", "ON")?;
        self.conn.pragma_update(None, "busy_timeout", 5000_i64)?;
        if enable_wal {
            let _: String =
                self.conn
                    .pragma_update_and_check(None, "journal_mode", "WAL", |row| row.get(0))?;
            self.conn.pragma_update(None, "synchronous", "FULL")?;
        }

        // Create baseline tables if this is a brand-new database.
        self.conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS sync_meta (
                key   TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS drives (
                drive_id              TEXT PRIMARY KEY,
                site_id               TEXT,
                display_name          TEXT NOT NULL DEFAULT '',
                local_root            TEXT NOT NULL DEFAULT '',
                delta_link            TEXT,
                sync_list_fingerprint TEXT,
                files_on_demand       INTEGER NOT NULL DEFAULT 0,
                created_at_ns         INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS pending_downloads (
                drive_id         TEXT NOT NULL DEFAULT 'me',
                local_path       TEXT NOT NULL,
                item_id          TEXT NOT NULL,
                etag             TEXT,
                total_size       INTEGER,
                bytes_downloaded INTEGER NOT NULL DEFAULT 0,
                expected_qxh     TEXT,
                part_path        TEXT NOT NULL,
                updated_at_ns    INTEGER NOT NULL,
                PRIMARY KEY (drive_id, local_path)
            );

            CREATE TABLE IF NOT EXISTS active_conflicts (
                drive_id           TEXT NOT NULL DEFAULT 'me',
                original_path      TEXT NOT NULL,
                conflict_copy_path TEXT NOT NULL,
                kind               TEXT NOT NULL DEFAULT 'edit_edit',
                local_hash         TEXT,
                remote_hash        TEXT,
                detected_at_ns     INTEGER NOT NULL,
                resolved_at_ns     INTEGER,
                resolution         TEXT,
                PRIMARY KEY (drive_id, original_path, conflict_copy_path)
            );

            CREATE TABLE IF NOT EXISTS vault_item_meta (
                drive_id              TEXT NOT NULL DEFAULT 'me',
                item_id               TEXT NOT NULL,
                remote_path           TEXT NOT NULL,
                remote_ciphertext_qxh TEXT NOT NULL,
                key_id_hex            TEXT NOT NULL,
                PRIMARY KEY (drive_id, item_id)
            );

            CREATE TABLE IF NOT EXISTS cas_blobs (
                quickxorhash     TEXT NOT NULL,
                sha256_hex       TEXT NOT NULL,
                size             INTEGER NOT NULL DEFAULT 0,
                ref_count        INTEGER NOT NULL DEFAULT 0,
                created_at_ns    INTEGER NOT NULL,
                last_accessed_ns INTEGER NOT NULL,
                PRIMARY KEY (quickxorhash, sha256_hex)
            );

            CREATE TABLE IF NOT EXISTS cas_refs (
                drive_id      TEXT NOT NULL DEFAULT 'me',
                logical_path  TEXT NOT NULL,
                quickxorhash  TEXT NOT NULL,
                sha256_hex    TEXT NOT NULL,
                updated_at_ns INTEGER NOT NULL,
                PRIMARY KEY (drive_id, logical_path)
            );
            CREATE INDEX IF NOT EXISTS idx_cas_refs_blob
                ON cas_refs(quickxorhash, sha256_hex);

            CREATE TABLE IF NOT EXISTS shared_mounts (
                mount_path         TEXT PRIMARY KEY,
                remote_drive_id    TEXT NOT NULL,
                remote_item_id     TEXT NOT NULL,
                name               TEXT NOT NULL,
                is_dir             INTEGER NOT NULL DEFAULT 0,
                read_only          INTEGER NOT NULL DEFAULT 1,
                owner_display_name TEXT,
                etag               TEXT,
                quickxorhash       TEXT,
                size               INTEGER NOT NULL DEFAULT 0,
                mounted_at_ns      INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS locked_items (
                drive_id         TEXT NOT NULL DEFAULT 'me',
                path             TEXT NOT NULL,
                item_id          TEXT,
                operation        TEXT NOT NULL,
                local_hash       TEXT,
                retry_count      INTEGER NOT NULL DEFAULT 1,
                retry_after_secs INTEGER,
                next_retry_at_ns INTEGER NOT NULL,
                locked_since_ns  INTEGER NOT NULL,
                last_error       TEXT NOT NULL,
                PRIMARY KEY (drive_id, path)
            );

            CREATE TABLE IF NOT EXISTS vfs_inodes (
                ino               INTEGER PRIMARY KEY,
                drive_id          TEXT NOT NULL DEFAULT 'me',
                path              TEXT NOT NULL,
                parent_ino        INTEGER NOT NULL,
                name              TEXT NOT NULL,
                item_id           TEXT,
                is_dir            INTEGER NOT NULL DEFAULT 0,
                size              INTEGER NOT NULL DEFAULT 0,
                mode              INTEGER NOT NULL DEFAULT 420,
                read_only         INTEGER NOT NULL DEFAULT 0,
                mtime_ns          INTEGER NOT NULL,
                ctime_ns          INTEGER NOT NULL,
                atime_ns          INTEGER NOT NULL,
                placeholder_state TEXT NOT NULL DEFAULT 'hydrated',
                cas_qxh           TEXT,
                cas_sha256        TEXT,
                dirty             INTEGER NOT NULL DEFAULT 0,
                remote_drive_id   TEXT,
                remote_item_id    TEXT,
                etag              TEXT,
                quickxorhash      TEXT,
                UNIQUE (drive_id, path)
            );
            CREATE INDEX IF NOT EXISTS idx_vfs_inodes_parent
                ON vfs_inodes(drive_id, parent_ino);

            CREATE TABLE IF NOT EXISTS vfs_pending_ops (
                op_id           INTEGER PRIMARY KEY AUTOINCREMENT,
                drive_id        TEXT NOT NULL DEFAULT 'me',
                ino             INTEGER NOT NULL,
                op_kind         TEXT NOT NULL,
                path            TEXT NOT NULL,
                old_path        TEXT,
                item_id         TEXT,
                remote_drive_id TEXT,
                remote_item_id  TEXT,
                enqueued_at_ns  INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_vfs_pending_ops_drive
                ON vfs_pending_ops(drive_id, op_id);

            CREATE TABLE IF NOT EXISTS item_digests (
                drive_id       TEXT NOT NULL DEFAULT 'me',
                item_id        TEXT NOT NULL,
                path           TEXT NOT NULL,
                quickxorhash   TEXT,
                sha256_hex     TEXT NOT NULL,
                size           INTEGER NOT NULL DEFAULT 0,
                verified_at_ns INTEGER NOT NULL,
                PRIMARY KEY (drive_id, item_id)
            );
            CREATE INDEX IF NOT EXISTS idx_item_digests_drive_path
                ON item_digests(drive_id, path);

            CREATE TABLE IF NOT EXISTS scrub_repair_queue (
                drive_id        TEXT NOT NULL DEFAULT 'me',
                path            TEXT NOT NULL,
                item_id         TEXT NOT NULL,
                reason          TEXT NOT NULL,
                expected_qxh    TEXT,
                actual_qxh      TEXT,
                expected_sha256 TEXT,
                actual_sha256   TEXT,
                detected_at_ns  INTEGER NOT NULL,
                PRIMARY KEY (drive_id, path)
            );

            CREATE TABLE IF NOT EXISTS mode_migrations (
                migration_id    TEXT PRIMARY KEY,
                drive_id        TEXT NOT NULL DEFAULT 'me',
                from_mode       TEXT NOT NULL,
                to_mode         TEXT NOT NULL,
                state           TEXT NOT NULL,
                pin_paths_json  TEXT NOT NULL DEFAULT '[]',
                max_cache_bytes INTEGER,
                started_at_ns   INTEGER NOT NULL,
                updated_at_ns   INTEGER NOT NULL,
                completed_at_ns INTEGER
            );
            CREATE INDEX IF NOT EXISTS idx_mode_migrations_drive_state
                ON mode_migrations(drive_id, state);

            CREATE TABLE IF NOT EXISTS mode_migration_items (
                migration_id    TEXT NOT NULL,
                drive_id        TEXT NOT NULL DEFAULT 'me',
                path            TEXT NOT NULL,
                item_id         TEXT NOT NULL,
                status          TEXT NOT NULL,
                expected_qxh    TEXT,
                expected_sha256 TEXT,
                original_size   INTEGER NOT NULL DEFAULT 0,
                updated_at_ns   INTEGER NOT NULL,
                PRIMARY KEY (migration_id, path)
            );
            CREATE INDEX IF NOT EXISTS idx_mode_migration_items_status
                ON mode_migration_items(migration_id, status);

            CREATE TABLE IF NOT EXISTS sharepoint_libraries (
                org_id                   TEXT NOT NULL,
                site_id                  TEXT NOT NULL,
                drive_id                 TEXT NOT NULL,
                display_name             TEXT NOT NULL DEFAULT '',
                local_root               TEXT NOT NULL,
                current_user_id          TEXT,
                enforce_checkout_locks   INTEGER NOT NULL DEFAULT 1,
                enforce_retention_labels INTEGER NOT NULL DEFAULT 1,
                bound_at_ns              INTEGER NOT NULL,
                PRIMARY KEY (site_id, drive_id)
            );
            CREATE INDEX IF NOT EXISTS idx_sharepoint_libraries_org
                ON sharepoint_libraries(org_id, site_id, drive_id);

            CREATE TABLE IF NOT EXISTS sharepoint_governance (
                drive_id                         TEXT NOT NULL DEFAULT 'me',
                item_id                          TEXT NOT NULL,
                path                             TEXT NOT NULL,
                checked_out_by_id                TEXT,
                checked_out_by_name              TEXT,
                retention_label_name             TEXT,
                retention_delete_blocked         INTEGER NOT NULL DEFAULT 0,
                retention_content_update_blocked INTEGER NOT NULL DEFAULT 0,
                is_record_locked                 INTEGER NOT NULL DEFAULT 0,
                hold_reason                      TEXT,
                updated_at_ns                    INTEGER NOT NULL,
                PRIMARY KEY (drive_id, item_id)
            );
            CREATE INDEX IF NOT EXISTS idx_sharepoint_governance_drive_path
                ON sharepoint_governance(drive_id, path);

            CREATE TABLE IF NOT EXISTS vault_overlays (
                drive_id               TEXT NOT NULL DEFAULT 'me',
                vault_id               TEXT NOT NULL,
                folders_json           TEXT NOT NULL,
                salt_hex               TEXT NOT NULL,
                kdf_iterations         INTEGER NOT NULL,
                key_id_hex             TEXT NOT NULL,
                key_check_mac_hex      TEXT NOT NULL,
                chunk_size             INTEGER NOT NULL DEFAULT 65536,
                dedup_mode             INTEGER NOT NULL DEFAULT 1,
                auto_lock_secs         INTEGER NOT NULL DEFAULT 1200,
                is_locked              INTEGER NOT NULL DEFAULT 1,
                unlocked_at_ns         INTEGER,
                last_activity_ns       INTEGER,
                locked_at_ns           INTEGER,
                lock_reason            TEXT,
                failed_unlock_attempts INTEGER NOT NULL DEFAULT 0,
                session_key_path       TEXT,
                updated_at_ns          INTEGER NOT NULL,
                PRIMARY KEY (drive_id, vault_id)
            );

            CREATE TABLE IF NOT EXISTS throttle_state (
                drive_id             TEXT PRIMARY KEY,
                paused               INTEGER NOT NULL DEFAULT 0,
                pause_reason         TEXT,
                paused_at_ns         INTEGER,
                resume_at_ns         INTEGER,
                resumed_at_ns        INTEGER,
                schedule_spec        TEXT,
                default_upload_bps   INTEGER,
                default_download_bps INTEGER,
                burst_ratio_ms       INTEGER NOT NULL DEFAULT 1000,
                updated_at_ns        INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sync_metrics_counters (
                drive_id      TEXT NOT NULL DEFAULT 'me',
                metric_name   TEXT NOT NULL,
                value         INTEGER NOT NULL DEFAULT 0,
                updated_at_ns INTEGER NOT NULL,
                PRIMARY KEY (drive_id, metric_name)
            );

            CREATE TABLE IF NOT EXISTS compliance_audit_chain (
                seq          INTEGER PRIMARY KEY,
                drive_id     TEXT NOT NULL DEFAULT 'me',
                timestamp_ns INTEGER NOT NULL,
                actor        TEXT NOT NULL,
                action       TEXT NOT NULL,
                path         TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                detail       TEXT NOT NULL DEFAULT '',
                prev_hash    TEXT NOT NULL,
                entry_hash   TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_compliance_audit_ts
                ON compliance_audit_chain(timestamp_ns, seq);
            CREATE INDEX IF NOT EXISTS idx_compliance_audit_action
                ON compliance_audit_chain(action, seq);
            CREATE INDEX IF NOT EXISTS idx_compliance_audit_drive
                ON compliance_audit_chain(drive_id, seq);
            ",
        )?;

        self.migrate_drives_v4()?;
        self.migrate_tracked_items_v3()?;
        self.migrate_pending_uploads_v3()?;
        self.migrate_audit_log_v3()?;
        self.migrate_legacy_meta_to_default_drive()?;

        self.conn.execute(
            "INSERT INTO sync_meta (key, value) VALUES ('schema_version', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![DB_SCHEMA_VERSION.to_string()],
        )?;
        Ok(())
    }

    fn migrate_drives_v4(&self) -> Result<(), CoreError> {
        let cols = table_columns(&self.conn, "drives")?;
        if !cols.iter().any(|c| c == "last_sync_ns") {
            self.conn
                .execute("ALTER TABLE drives ADD COLUMN last_sync_ns INTEGER", [])?;
        }
        Ok(())
    }

    fn migrate_tracked_items_v3(&self) -> Result<(), CoreError> {
        let cols = table_columns(&self.conn, "tracked_items")?;
        if cols.is_empty() {
            self.conn.execute_batch(
                "
                CREATE TABLE tracked_items (
                    drive_id          TEXT NOT NULL DEFAULT 'me',
                    item_id           TEXT NOT NULL,
                    path              TEXT NOT NULL,
                    parent_id         TEXT,
                    etag              TEXT,
                    ctag              TEXT,
                    quickxorhash      TEXT,
                    size              INTEGER NOT NULL DEFAULT 0,
                    mtime_ns          INTEGER,
                    is_dir            INTEGER NOT NULL DEFAULT 0,
                    placeholder_state TEXT NOT NULL DEFAULT 'hydrated',
                    local_inode       INTEGER,
                    is_executable     INTEGER NOT NULL DEFAULT 0,
                    last_accessed_ns  INTEGER,
                    PRIMARY KEY (drive_id, item_id),
                    UNIQUE (drive_id, path)
                );
                CREATE INDEX IF NOT EXISTS idx_tracked_items_drive_path
                    ON tracked_items(drive_id, path);
                CREATE INDEX IF NOT EXISTS idx_tracked_items_drive_parent
                    ON tracked_items(drive_id, parent_id);
                ",
            )?;
            return Ok(());
        }

        let has_drive_id = cols.iter().any(|c| c == "drive_id");
        let has_exec = cols.iter().any(|c| c == "is_executable");
        let has_accessed = cols.iter().any(|c| c == "last_accessed_ns");

        if !has_drive_id {
            // Non-destructive v1/v2 -> v3 table rebuild preserving all existing rows under drive 'me'.
            let exec_expr = if has_exec { "is_executable" } else { "0" };
            let accessed_expr = if has_accessed {
                "last_accessed_ns"
            } else {
                "mtime_ns"
            };
            let sql = format!(
                "
                BEGIN IMMEDIATE;
                ALTER TABLE tracked_items RENAME TO tracked_items_legacy_v2;
                CREATE TABLE tracked_items (
                    drive_id          TEXT NOT NULL DEFAULT 'me',
                    item_id           TEXT NOT NULL,
                    path              TEXT NOT NULL,
                    parent_id         TEXT,
                    etag              TEXT,
                    ctag              TEXT,
                    quickxorhash      TEXT,
                    size              INTEGER NOT NULL DEFAULT 0,
                    mtime_ns          INTEGER,
                    is_dir            INTEGER NOT NULL DEFAULT 0,
                    placeholder_state TEXT NOT NULL DEFAULT 'hydrated',
                    local_inode       INTEGER,
                    is_executable     INTEGER NOT NULL DEFAULT 0,
                    last_accessed_ns  INTEGER,
                    PRIMARY KEY (drive_id, item_id),
                    UNIQUE (drive_id, path)
                );
                INSERT INTO tracked_items (
                    drive_id, item_id, path, parent_id, etag, ctag, quickxorhash, size,
                    mtime_ns, is_dir, placeholder_state, local_inode, is_executable, last_accessed_ns
                )
                SELECT
                    'me', item_id, path, parent_id, etag, ctag, quickxorhash, size,
                    mtime_ns, is_dir, placeholder_state, local_inode, {exec_expr}, {accessed_expr}
                FROM tracked_items_legacy_v2;
                DROP TABLE tracked_items_legacy_v2;
                CREATE INDEX IF NOT EXISTS idx_tracked_items_drive_path
                    ON tracked_items(drive_id, path);
                CREATE INDEX IF NOT EXISTS idx_tracked_items_drive_parent
                    ON tracked_items(drive_id, parent_id);
                COMMIT;
                "
            );
            self.conn.execute_batch(&sql)?;
        } else {
            if !has_exec {
                self.conn.execute(
                    "ALTER TABLE tracked_items ADD COLUMN is_executable INTEGER NOT NULL DEFAULT 0",
                    [],
                )?;
            }
            if !has_accessed {
                self.conn.execute(
                    "ALTER TABLE tracked_items ADD COLUMN last_accessed_ns INTEGER",
                    [],
                )?;
            }
            self.conn.execute_batch(
                "
                CREATE INDEX IF NOT EXISTS idx_tracked_items_drive_path
                    ON tracked_items(drive_id, path);
                CREATE INDEX IF NOT EXISTS idx_tracked_items_drive_parent
                    ON tracked_items(drive_id, parent_id);
                ",
            )?;
        }
        Ok(())
    }

    fn migrate_pending_uploads_v3(&self) -> Result<(), CoreError> {
        let cols = table_columns(&self.conn, "pending_uploads")?;
        if cols.is_empty() {
            self.conn.execute_batch(
                "
                CREATE TABLE pending_uploads (
                    drive_id             TEXT NOT NULL DEFAULT 'me',
                    local_path           TEXT NOT NULL,
                    upload_url           TEXT NOT NULL,
                    total_size           INTEGER NOT NULL,
                    next_offset          INTEGER NOT NULL,
                    chunk_size           INTEGER NOT NULL,
                    quickxorhash         TEXT NOT NULL,
                    expiration_date_time TEXT NOT NULL,
                    created_at_ns        INTEGER NOT NULL,
                    updated_at_ns        INTEGER NOT NULL,
                    PRIMARY KEY (drive_id, local_path)
                );
                ",
            )?;
            return Ok(());
        }

        if !cols.iter().any(|c| c == "drive_id") {
            self.conn.execute_batch(
                "
                BEGIN IMMEDIATE;
                ALTER TABLE pending_uploads RENAME TO pending_uploads_legacy_v2;
                CREATE TABLE pending_uploads (
                    drive_id             TEXT NOT NULL DEFAULT 'me',
                    local_path           TEXT NOT NULL,
                    upload_url           TEXT NOT NULL,
                    total_size           INTEGER NOT NULL,
                    next_offset          INTEGER NOT NULL,
                    chunk_size           INTEGER NOT NULL,
                    quickxorhash         TEXT NOT NULL,
                    expiration_date_time TEXT NOT NULL,
                    created_at_ns        INTEGER NOT NULL,
                    updated_at_ns        INTEGER NOT NULL,
                    PRIMARY KEY (drive_id, local_path)
                );
                INSERT INTO pending_uploads (
                    drive_id, local_path, upload_url, total_size, next_offset, chunk_size,
                    quickxorhash, expiration_date_time, created_at_ns, updated_at_ns
                )
                SELECT
                    'me', local_path, upload_url, total_size, next_offset, chunk_size,
                    quickxorhash, expiration_date_time, created_at_ns, updated_at_ns
                FROM pending_uploads_legacy_v2;
                DROP TABLE pending_uploads_legacy_v2;
                COMMIT;
                ",
            )?;
        }
        Ok(())
    }

    fn migrate_audit_log_v3(&self) -> Result<(), CoreError> {
        let cols = table_columns(&self.conn, "sync_audit_log")?;
        if cols.is_empty() {
            self.conn.execute_batch(
                "
                CREATE TABLE sync_audit_log (
                    id           INTEGER PRIMARY KEY AUTOINCREMENT,
                    drive_id     TEXT NOT NULL DEFAULT 'me',
                    timestamp_ns INTEGER NOT NULL,
                    event_kind   TEXT NOT NULL,
                    path         TEXT,
                    item_id      TEXT,
                    detail       TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_sync_audit_log_path
                    ON sync_audit_log(drive_id, path);
                ",
            )?;
            return Ok(());
        }

        if !cols.iter().any(|c| c == "drive_id") {
            self.conn.execute(
                "ALTER TABLE sync_audit_log ADD COLUMN drive_id TEXT NOT NULL DEFAULT 'me'",
                [],
            )?;
        }
        self.conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_sync_audit_log_drive_path ON sync_audit_log(drive_id, path);",
        )?;
        Ok(())
    }

    fn migrate_legacy_meta_to_default_drive(&self) -> Result<(), CoreError> {
        self.ensure_drive_row(DEFAULT_DRIVE_ID)?;
        let legacy_delta = self.get_meta("delta_link")?;
        let legacy_fp = self.get_meta("sync_list_fingerprint")?;
        if let Some(delta) = legacy_delta {
            self.conn.execute(
                "UPDATE drives SET delta_link = COALESCE(delta_link, ?1) WHERE drive_id = ?2",
                params![delta, DEFAULT_DRIVE_ID],
            )?;
        }
        if let Some(fp) = legacy_fp {
            self.conn.execute(
                "UPDATE drives SET sync_list_fingerprint = COALESCE(sync_list_fingerprint, ?1) WHERE drive_id = ?2",
                params![fp, DEFAULT_DRIVE_ID],
            )?;
        }
        Ok(())
    }

    /// Returns the active SQLite `journal_mode` (e.g. `"wal"` for on-disk databases).
    pub fn journal_mode(&self) -> Result<String, CoreError> {
        let mode: String = self
            .conn
            .pragma_query_value(None, "journal_mode", |row| row.get(0))?;
        Ok(mode)
    }

    /// Registers or updates a drive entry in the multi-drive `drives` table without clobbering
    /// an existing `delta_link` unless `drive.delta_link` is `Some(...)`.
    pub fn register_drive(&mut self, drive: &DriveRecord) -> Result<(), CoreError> {
        let tx = self.conn.transaction()?;
        let now_ns = if drive.created_at_ns == 0 {
            current_time_ns()
        } else {
            drive.created_at_ns
        };
        tx.execute(
            "INSERT INTO drives (
                drive_id, site_id, display_name, local_root, delta_link,
                sync_list_fingerprint, files_on_demand, created_at_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(drive_id) DO UPDATE SET
                site_id = excluded.site_id,
                display_name = excluded.display_name,
                local_root = excluded.local_root,
                delta_link = COALESCE(excluded.delta_link, drives.delta_link),
                sync_list_fingerprint = COALESCE(excluded.sync_list_fingerprint, drives.sync_list_fingerprint),
                files_on_demand = excluded.files_on_demand",
            params![
                drive.drive_id,
                drive.site_id,
                drive.display_name,
                drive.local_root,
                drive.delta_link,
                drive.sync_list_fingerprint,
                if drive.files_on_demand { 1_i64 } else { 0_i64 },
                now_ns,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Looks up a registered drive by `drive_id`.
    pub fn get_drive(&self, drive_id: &str) -> Result<Option<DriveRecord>, CoreError> {
        let row = self
            .conn
            .query_row(
                "SELECT drive_id, site_id, display_name, local_root, delta_link,
                        sync_list_fingerprint, files_on_demand, created_at_ns
                 FROM drives WHERE drive_id = ?1",
                params![drive_id],
                row_to_drive_record,
            )
            .optional()?;
        Ok(row)
    }

    /// Lists all registered drives deterministically ordered by `drive_id ASC`.
    pub fn list_drives(&self) -> Result<Vec<DriveRecord>, CoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT drive_id, site_id, display_name, local_root, delta_link,
                    sync_list_fingerprint, files_on_demand, created_at_ns
             FROM drives ORDER BY drive_id ASC",
        )?;
        let rows = stmt.query_map([], row_to_drive_record)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Removes a drive and all of its isolated rows from the SQLite database.
    pub fn remove_drive(&mut self, drive_id: &str) -> Result<bool, CoreError> {
        let tx = self.conn.transaction()?;
        tx.execute(
            "DELETE FROM tracked_items WHERE drive_id = ?1",
            params![drive_id],
        )?;
        tx.execute(
            "DELETE FROM pending_uploads WHERE drive_id = ?1",
            params![drive_id],
        )?;
        tx.execute(
            "DELETE FROM pending_downloads WHERE drive_id = ?1",
            params![drive_id],
        )?;
        tx.execute(
            "DELETE FROM sync_audit_log WHERE drive_id = ?1",
            params![drive_id],
        )?;
        tx.execute(
            "DELETE FROM active_conflicts WHERE drive_id = ?1",
            params![drive_id],
        )?;
        tx.execute(
            "DELETE FROM vault_item_meta WHERE drive_id = ?1",
            params![drive_id],
        )?;
        let affected = tx.execute("DELETE FROM drives WHERE drive_id = ?1", params![drive_id])?;
        tx.commit()?;
        Ok(affected > 0)
    }

    /// Returns the stored metadata value for `key`, if present.
    pub fn get_meta(&self, key: &str) -> Result<Option<String>, CoreError> {
        let val = self
            .conn
            .query_row(
                "SELECT value FROM sync_meta WHERE key = ?1",
                params![key],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        Ok(val)
    }

    /// Atomically sets or removes a metadata key.
    pub fn set_meta(&mut self, key: &str, value: Option<&str>) -> Result<(), CoreError> {
        let tx = self.conn.transaction()?;
        match value {
            Some(v) => {
                tx.execute(
                    "INSERT INTO sync_meta (key, value) VALUES (?1, ?2)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    params![key, v],
                )?;
            }
            None => {
                tx.execute("DELETE FROM sync_meta WHERE key = ?1", params![key])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Returns the persisted Microsoft Graph `@odata.deltaLink` cursor for the active drive.
    pub fn get_delta_link(&self) -> Result<Option<String>, CoreError> {
        self.get_drive_delta_link(&self.active_drive_id)
    }

    /// Returns the persisted Microsoft Graph `@odata.deltaLink` cursor for `drive_id`.
    pub fn get_drive_delta_link(&self, drive_id: &str) -> Result<Option<String>, CoreError> {
        let val = self
            .conn
            .query_row(
                "SELECT delta_link FROM drives WHERE drive_id = ?1",
                params![drive_id],
                |row| row.get::<_, Option<String>>(0),
            )
            .optional()?
            .flatten();
        if val.is_none() && drive_id == DEFAULT_DRIVE_ID {
            return self.get_meta("delta_link");
        }
        Ok(val)
    }

    /// Atomically persists (or clears) the `@odata.deltaLink` cursor for the active drive.
    pub fn set_delta_link(&mut self, delta_link: Option<&str>) -> Result<(), CoreError> {
        let drive_id = self.active_drive_id.clone();
        self.set_drive_delta_link(&drive_id, delta_link)
    }

    /// Atomically persists (or clears) the `@odata.deltaLink` cursor for `drive_id`.
    pub fn set_drive_delta_link(
        &mut self,
        drive_id: &str,
        delta_link: Option<&str>,
    ) -> Result<(), CoreError> {
        self.ensure_drive_row(drive_id)?;
        let now_ns = current_time_ns();
        let tx = self.conn.transaction()?;
        tx.execute(
            "UPDATE drives SET delta_link = ?1, last_sync_ns = CASE WHEN ?1 IS NOT NULL THEN ?2 ELSE last_sync_ns END WHERE drive_id = ?3",
            params![delta_link, now_ns, drive_id],
        )?;
        if drive_id == DEFAULT_DRIVE_ID {
            match delta_link {
                Some(v) => {
                    tx.execute(
                        "INSERT INTO sync_meta (key, value) VALUES ('delta_link', ?1)
                         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                        params![v],
                    )?;
                }
                None => {
                    tx.execute("DELETE FROM sync_meta WHERE key = 'delta_link'", [])?;
                }
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Returns the persisted selective-sync `sync_list` fingerprint for the active drive.
    pub fn get_sync_list_fingerprint(&self) -> Result<Option<String>, CoreError> {
        self.get_drive_sync_list_fingerprint(&self.active_drive_id)
    }

    /// Returns the persisted selective-sync `sync_list` fingerprint for `drive_id`.
    pub fn get_drive_sync_list_fingerprint(
        &self,
        drive_id: &str,
    ) -> Result<Option<String>, CoreError> {
        let val = self
            .conn
            .query_row(
                "SELECT sync_list_fingerprint FROM drives WHERE drive_id = ?1",
                params![drive_id],
                |row| row.get::<_, Option<String>>(0),
            )
            .optional()?
            .flatten();
        if val.is_none() && drive_id == DEFAULT_DRIVE_ID {
            return self.get_meta("sync_list_fingerprint");
        }
        Ok(val)
    }

    /// Atomically persists the selective-sync `sync_list` fingerprint for the active drive.
    pub fn set_sync_list_fingerprint(&mut self, fp: Option<&str>) -> Result<(), CoreError> {
        let drive_id = self.active_drive_id.clone();
        self.set_drive_sync_list_fingerprint(&drive_id, fp)
    }

    /// Atomically persists the selective-sync `sync_list` fingerprint for `drive_id`.
    pub fn set_drive_sync_list_fingerprint(
        &mut self,
        drive_id: &str,
        fp: Option<&str>,
    ) -> Result<(), CoreError> {
        self.ensure_drive_row(drive_id)?;
        let tx = self.conn.transaction()?;
        tx.execute(
            "UPDATE drives SET sync_list_fingerprint = ?1 WHERE drive_id = ?2",
            params![fp, drive_id],
        )?;
        if drive_id == DEFAULT_DRIVE_ID {
            match fp {
                Some(v) => {
                    tx.execute(
                        "INSERT INTO sync_meta (key, value) VALUES ('sync_list_fingerprint', ?1)
                         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                        params![v],
                    )?;
                }
                None => {
                    tx.execute(
                        "DELETE FROM sync_meta WHERE key = 'sync_list_fingerprint'",
                        [],
                    )?;
                }
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Atomically upserts a single tracked item in the active drive.
    pub fn upsert_item(&mut self, item: &TrackedItem) -> Result<(), CoreError> {
        let drive_id = self.active_drive_id.clone();
        let tx = self.conn.transaction()?;
        upsert_item_in_tx(&tx, &drive_id, item)?;
        tx.commit()?;
        Ok(())
    }

    /// Atomically upserts a batch of tracked items in the active drive in a single transaction.
    pub fn upsert_items_atomic(&mut self, items: &[TrackedItem]) -> Result<(), CoreError> {
        let drive_id = self.active_drive_id.clone();
        let tx = self.conn.transaction()?;
        for item in items {
            upsert_item_in_tx(&tx, &drive_id, item)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Looks up a tracked item by drive-relative path in the active drive.
    pub fn get_item_by_path(&self, path: &str) -> Result<Option<TrackedItem>, CoreError> {
        self.get_item_by_path_for_drive(&self.active_drive_id, path)
    }

    /// Looks up a tracked item by drive-relative path in `drive_id`.
    pub fn get_item_by_path_for_drive(
        &self,
        drive_id: &str,
        path: &str,
    ) -> Result<Option<TrackedItem>, CoreError> {
        let row = self
            .conn
            .query_row(
                "SELECT item_id, path, parent_id, etag, ctag, quickxorhash, size, mtime_ns,
                        is_dir, placeholder_state, local_inode, is_executable, last_accessed_ns
                 FROM tracked_items WHERE drive_id = ?1 AND path = ?2",
                params![drive_id, path],
                row_to_tracked_item,
            )
            .optional()?;
        match row {
            Some(res) => Ok(Some(res?)),
            None => Ok(None),
        }
    }

    /// Looks up a tracked item by Microsoft Graph `item_id` in the active drive.
    pub fn get_item_by_id(&self, item_id: &str) -> Result<Option<TrackedItem>, CoreError> {
        let row = self
            .conn
            .query_row(
                "SELECT item_id, path, parent_id, etag, ctag, quickxorhash, size, mtime_ns,
                        is_dir, placeholder_state, local_inode, is_executable, last_accessed_ns
                 FROM tracked_items WHERE drive_id = ?1 AND item_id = ?2",
                params![self.active_drive_id, item_id],
                row_to_tracked_item,
            )
            .optional()?;
        match row {
            Some(res) => Ok(Some(res?)),
            None => Ok(None),
        }
    }

    /// Deletes a tracked item by drive-relative path in the active drive.
    pub fn delete_item_by_path(&mut self, path: &str) -> Result<bool, CoreError> {
        let tx = self.conn.transaction()?;
        let affected = tx.execute(
            "DELETE FROM tracked_items WHERE drive_id = ?1 AND path = ?2",
            params![self.active_drive_id, path],
        )?;
        tx.commit()?;
        Ok(affected > 0)
    }

    /// Deletes a tracked item by `item_id` in the active drive.
    pub fn delete_item_by_id(&mut self, item_id: &str) -> Result<bool, CoreError> {
        let tx = self.conn.transaction()?;
        let affected = tx.execute(
            "DELETE FROM tracked_items WHERE drive_id = ?1 AND item_id = ?2",
            params![self.active_drive_id, item_id],
        )?;
        tx.commit()?;
        Ok(affected > 0)
    }

    /// Lists all tracked items in the active drive ordered deterministically by `path ASC`.
    pub fn list_items(&self) -> Result<Vec<TrackedItem>, CoreError> {
        self.list_items_for_drive(&self.active_drive_id)
    }

    /// Lists all tracked items in `drive_id` ordered deterministically by `path ASC`.
    pub fn list_items_for_drive(&self, drive_id: &str) -> Result<Vec<TrackedItem>, CoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT item_id, path, parent_id, etag, ctag, quickxorhash, size, mtime_ns,
                    is_dir, placeholder_state, local_inode, is_executable, last_accessed_ns
             FROM tracked_items WHERE drive_id = ?1 ORDER BY path ASC",
        )?;
        let rows = stmt.query_map(params![drive_id], row_to_tracked_item)?;
        let mut out = Vec::new();
        for row_res in rows {
            out.push(row_res??);
        }
        Ok(out)
    }

    /// Materializes all tracked items in the active drive as a deterministic `TreeSnapshot`.
    pub fn to_tree_snapshot(&self) -> Result<TreeSnapshot, CoreError> {
        let items = self.list_items()?;
        let mut snap = TreeSnapshot::new();
        for item in items {
            snap.insert(item.path.clone(), item.to_sync_entry());
        }
        Ok(snap)
    }

    /// Atomically updates the `PlaceholderState` for a tracked path in the active drive.
    pub fn set_placeholder_state(
        &mut self,
        path: &str,
        state: PlaceholderState,
    ) -> Result<(), CoreError> {
        let tx = self.conn.transaction()?;
        let affected = tx.execute(
            "UPDATE tracked_items SET placeholder_state = ?1 WHERE drive_id = ?2 AND path = ?3",
            params![state.as_str(), self.active_drive_id, path],
        )?;
        if affected == 0 {
            return Err(CoreError::PlaceholderState {
                path: path.to_string(),
                reason: "item is not tracked in SQLite sync database".into(),
            });
        }
        tx.commit()?;
        Ok(())
    }

    /// Updates `last_accessed_ns` for a tracked item in the active drive (used for LRU dehydration).
    pub fn touch_item_access(&mut self, path: &str, accessed_ns: i64) -> Result<bool, CoreError> {
        let tx = self.conn.transaction()?;
        let affected = tx.execute(
            "UPDATE tracked_items SET last_accessed_ns = ?1 WHERE drive_id = ?2 AND path = ?3",
            params![accessed_ns, self.active_drive_id, path],
        )?;
        tx.commit()?;
        Ok(affected > 0)
    }

    /// Persists (inserts or updates) a pending resumable upload session atomically in the active drive.
    pub fn upsert_pending_upload(&mut self, upload: &PendingUpload) -> Result<(), CoreError> {
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO pending_uploads (
                drive_id, local_path, upload_url, total_size, next_offset, chunk_size,
                quickxorhash, expiration_date_time, created_at_ns, updated_at_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(drive_id, local_path) DO UPDATE SET
                upload_url = excluded.upload_url,
                total_size = excluded.total_size,
                next_offset = excluded.next_offset,
                chunk_size = excluded.chunk_size,
                quickxorhash = excluded.quickxorhash,
                expiration_date_time = excluded.expiration_date_time,
                updated_at_ns = excluded.updated_at_ns",
            params![
                self.active_drive_id,
                upload.local_path,
                upload.upload_url,
                u64_to_i64(upload.total_size),
                u64_to_i64(upload.next_offset),
                u64_to_i64(upload.chunk_size),
                upload.quickxorhash,
                upload.expiration_date_time,
                upload.created_at_ns,
                upload.updated_at_ns,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Advances `next_offset` for an active pending upload session atomically.
    pub fn update_pending_upload_offset(
        &mut self,
        local_path: &str,
        next_offset: u64,
    ) -> Result<bool, CoreError> {
        let now_ns = current_time_ns();
        let tx = self.conn.transaction()?;
        let affected = tx.execute(
            "UPDATE pending_uploads SET next_offset = ?1, updated_at_ns = ?2
             WHERE drive_id = ?3 AND local_path = ?4",
            params![
                u64_to_i64(next_offset),
                now_ns,
                self.active_drive_id,
                local_path
            ],
        )?;
        tx.commit()?;
        Ok(affected > 0)
    }

    /// Looks up a pending resumable upload session by `local_path` in the active drive.
    pub fn get_pending_upload(&self, local_path: &str) -> Result<Option<PendingUpload>, CoreError> {
        let row = self
            .conn
            .query_row(
                "SELECT local_path, upload_url, total_size, next_offset, chunk_size,
                        quickxorhash, expiration_date_time, created_at_ns, updated_at_ns
                 FROM pending_uploads WHERE drive_id = ?1 AND local_path = ?2",
                params![self.active_drive_id, local_path],
                row_to_pending_upload,
            )
            .optional()?;
        Ok(row)
    }

    /// Lists all pending resumable upload sessions in the active drive ordered by `local_path ASC`.
    pub fn list_pending_uploads(&self) -> Result<Vec<PendingUpload>, CoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT local_path, upload_url, total_size, next_offset, chunk_size,
                    quickxorhash, expiration_date_time, created_at_ns, updated_at_ns
             FROM pending_uploads WHERE drive_id = ?1 ORDER BY local_path ASC",
        )?;
        let rows = stmt.query_map(params![self.active_drive_id], row_to_pending_upload)?;
        let mut out = Vec::new();
        for row_res in rows {
            out.push(row_res?);
        }
        Ok(out)
    }

    /// Removes a completed or cancelled pending upload session atomically.
    pub fn remove_pending_upload(&mut self, local_path: &str) -> Result<bool, CoreError> {
        let tx = self.conn.transaction()?;
        let affected = tx.execute(
            "DELETE FROM pending_uploads WHERE drive_id = ?1 AND local_path = ?2",
            params![self.active_drive_id, local_path],
        )?;
        tx.commit()?;
        Ok(affected > 0)
    }

    /// Persists an in-progress resumable `.part` download record atomically in the active drive.
    pub fn upsert_pending_download(&mut self, dl: &PendingDownload) -> Result<(), CoreError> {
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO pending_downloads (
                drive_id, local_path, item_id, etag, total_size,
                bytes_downloaded, expected_qxh, part_path, updated_at_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(drive_id, local_path) DO UPDATE SET
                item_id = excluded.item_id,
                etag = excluded.etag,
                total_size = excluded.total_size,
                bytes_downloaded = excluded.bytes_downloaded,
                expected_qxh = excluded.expected_qxh,
                part_path = excluded.part_path,
                updated_at_ns = excluded.updated_at_ns",
            params![
                self.active_drive_id,
                dl.local_path,
                dl.item_id,
                dl.etag,
                dl.total_size.map(u64_to_i64),
                u64_to_i64(dl.bytes_downloaded),
                dl.expected_quickxorhash,
                dl.part_path,
                dl.updated_at_ns,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Looks up a pending resumable download by `local_path` in the active drive.
    pub fn get_pending_download(
        &self,
        local_path: &str,
    ) -> Result<Option<PendingDownload>, CoreError> {
        let row = self
            .conn
            .query_row(
                "SELECT local_path, item_id, etag, total_size, bytes_downloaded,
                        expected_qxh, part_path, updated_at_ns
                 FROM pending_downloads WHERE drive_id = ?1 AND local_path = ?2",
                params![self.active_drive_id, local_path],
                row_to_pending_download,
            )
            .optional()?;
        Ok(row)
    }

    /// Lists all pending resumable downloads in the active drive ordered by `local_path ASC`.
    pub fn list_pending_downloads(&self) -> Result<Vec<PendingDownload>, CoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT local_path, item_id, etag, total_size, bytes_downloaded,
                    expected_qxh, part_path, updated_at_ns
             FROM pending_downloads WHERE drive_id = ?1 ORDER BY local_path ASC",
        )?;
        let rows = stmt.query_map(params![self.active_drive_id], row_to_pending_download)?;
        let mut out = Vec::new();
        for row_res in rows {
            out.push(row_res?);
        }
        Ok(out)
    }

    /// Removes a completed or cancelled pending resumable download atomically.
    pub fn remove_pending_download(&mut self, local_path: &str) -> Result<bool, CoreError> {
        let tx = self.conn.transaction()?;
        let affected = tx.execute(
            "DELETE FROM pending_downloads WHERE drive_id = ?1 AND local_path = ?2",
            params![self.active_drive_id, local_path],
        )?;
        tx.commit()?;
        Ok(affected > 0)
    }

    /// Appends a crash-safe, secret-redacted audit log event for the active drive.
    pub fn append_audit(
        &mut self,
        event_kind: &str,
        path: Option<&str>,
        item_id: Option<&str>,
        detail: &str,
    ) -> Result<i64, CoreError> {
        let now_ns = current_time_ns();
        let safe_detail = redact_secrets(detail);
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO sync_audit_log (drive_id, timestamp_ns, event_kind, path, item_id, detail)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                self.active_drive_id,
                now_ns,
                event_kind,
                path,
                item_id,
                safe_detail
            ],
        )?;
        let id = tx.last_insert_rowid();
        tx.commit()?;
        Ok(id)
    }

    /// Lists up to `limit` audit log entries for the active drive in chronological order (`id ASC`).
    /// Pass `0` to return all rows.
    pub fn list_audit_log(&self, limit: usize) -> Result<Vec<AuditLogEntry>, CoreError> {
        self.list_audit_log_for_drive(&self.active_drive_id, limit)
    }

    /// Lists up to `limit` audit log entries for `drive_id` in chronological order (`id ASC`).
    pub fn list_audit_log_for_drive(
        &self,
        drive_id: &str,
        limit: usize,
    ) -> Result<Vec<AuditLogEntry>, CoreError> {
        let mut out = Vec::new();
        if limit == 0 {
            let mut stmt = self.conn.prepare(
                "SELECT id, timestamp_ns, event_kind, path, item_id, detail
                 FROM sync_audit_log WHERE drive_id = ?1 ORDER BY id ASC",
            )?;
            let rows = stmt.query_map(params![drive_id], row_to_audit_entry)?;
            for row_res in rows {
                out.push(row_res?);
            }
        } else {
            let mut stmt = self.conn.prepare(
                "SELECT id, timestamp_ns, event_kind, path, item_id, detail
                 FROM (
                    SELECT id, timestamp_ns, event_kind, path, item_id, detail
                    FROM sync_audit_log WHERE drive_id = ?1 ORDER BY id DESC LIMIT ?2
                 ) ORDER BY id ASC",
            )?;
            let rows = stmt.query_map(params![drive_id, limit as i64], row_to_audit_entry)?;
            for row_res in rows {
                out.push(row_res?);
            }
        }
        Ok(out)
    }

    /// Atomically commits tracked item upserts, tracked item deletions, optional `delta_link`
    /// update, and redacted audit log entries for the active drive in a single ACID SQLite transaction.
    pub fn commit_sync_batch(
        &mut self,
        upserts: &[TrackedItem],
        deletions_by_path: &[String],
        new_delta_link: Option<&str>,
        audit_entries: &[(&str, Option<&str>, Option<&str>, &str)],
    ) -> Result<(), CoreError> {
        let drive_id = self.active_drive_id.clone();
        self.ensure_drive_row(&drive_id)?;
        let tx = self.conn.transaction()?;
        for path in deletions_by_path {
            tx.execute(
                "DELETE FROM tracked_items WHERE drive_id = ?1 AND path = ?2",
                params![drive_id, path],
            )?;
        }
        for item in upserts {
            upsert_item_in_tx(&tx, &drive_id, item)?;
        }
        let now_ns = current_time_ns();
        if let Some(delta) = new_delta_link {
            tx.execute(
                "UPDATE drives SET delta_link = ?1, last_sync_ns = ?2 WHERE drive_id = ?3",
                params![delta, now_ns, drive_id],
            )?;
            if drive_id == DEFAULT_DRIVE_ID {
                tx.execute(
                    "INSERT INTO sync_meta (key, value) VALUES ('delta_link', ?1)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    params![delta],
                )?;
            }
        }
        for &(event_kind, path, item_id, detail) in audit_entries {
            let safe_detail = redact_secrets(detail);
            tx.execute(
                "INSERT INTO sync_audit_log (drive_id, timestamp_ns, event_kind, path, item_id, detail)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![drive_id, now_ns, event_kind, path, item_id, safe_detail],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Executes a `PRAGMA wal_checkpoint(TRUNCATE)` for clean shutdowns or tests.
    pub fn checkpoint_wal(&self) -> Result<(), CoreError> {
        self.conn
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        Ok(())
    }

    /// Executes SQLite `PRAGMA integrity_check` and returns all reported lines (`["ok"]` when healthy).
    pub fn integrity_check(&self) -> Result<Vec<String>, CoreError> {
        let mut stmt = self.conn.prepare("PRAGMA integrity_check")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Returns the last successful delta sync timestamp (`last_sync_ns`) for `drive_id`, if any.
    pub fn get_drive_last_sync_ns(&self, drive_id: &str) -> Result<Option<i64>, CoreError> {
        let val = self
            .conn
            .query_row(
                "SELECT last_sync_ns FROM drives WHERE drive_id = ?1",
                params![drive_id],
                |row| row.get::<_, Option<i64>>(0),
            )
            .optional()?
            .flatten();
        Ok(val)
    }

    /// Lists all pending uploads for a specific `drive_id`.
    pub fn list_pending_uploads_for_drive(
        &self,
        drive_id: &str,
    ) -> Result<Vec<PendingUpload>, CoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT local_path, upload_url, total_size, next_offset, chunk_size,
                    quickxorhash, expiration_date_time, created_at_ns, updated_at_ns
             FROM pending_uploads WHERE drive_id = ?1 ORDER BY local_path ASC",
        )?;
        let rows = stmt.query_map(params![drive_id], row_to_pending_upload)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Lists all pending downloads for a specific `drive_id`.
    pub fn list_pending_downloads_for_drive(
        &self,
        drive_id: &str,
    ) -> Result<Vec<PendingDownload>, CoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT local_path, item_id, etag, total_size, bytes_downloaded,
                    expected_qxh, part_path, updated_at_ns
             FROM pending_downloads WHERE drive_id = ?1 ORDER BY local_path ASC",
        )?;
        let rows = stmt.query_map(params![drive_id], row_to_pending_download)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Records or updates an active conflict entry for the active drive.
    pub fn upsert_conflict(&mut self, record: &ConflictRecord) -> Result<(), CoreError> {
        let drive_id = if record.drive_id.is_empty() {
            self.active_drive_id.clone()
        } else {
            record.drive_id.clone()
        };
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO active_conflicts (
                drive_id, original_path, conflict_copy_path, kind,
                local_hash, remote_hash, detected_at_ns, resolved_at_ns, resolution
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(drive_id, original_path, conflict_copy_path) DO UPDATE SET
                kind = excluded.kind,
                local_hash = excluded.local_hash,
                remote_hash = excluded.remote_hash,
                detected_at_ns = excluded.detected_at_ns,
                resolved_at_ns = excluded.resolved_at_ns,
                resolution = excluded.resolution",
            params![
                drive_id,
                record.original_path,
                record.conflict_copy_path,
                record.kind,
                record.local_hash,
                record.remote_hash,
                record.detected_at_ns,
                record.resolved_at_ns,
                record.resolution,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Lists all unresolved conflicts for the active drive ordered deterministically.
    pub fn list_active_conflicts(&self) -> Result<Vec<ConflictRecord>, CoreError> {
        self.list_active_conflicts_for_drive(&self.active_drive_id)
    }

    /// Lists all unresolved conflicts for `drive_id` ordered by `(original_path ASC, conflict_copy_path ASC)`.
    pub fn list_active_conflicts_for_drive(
        &self,
        drive_id: &str,
    ) -> Result<Vec<ConflictRecord>, CoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT drive_id, original_path, conflict_copy_path, kind,
                    local_hash, remote_hash, detected_at_ns, resolved_at_ns, resolution
             FROM active_conflicts
             WHERE drive_id = ?1 AND resolved_at_ns IS NULL
             ORDER BY original_path ASC, conflict_copy_path ASC",
        )?;
        let rows = stmt.query_map(params![drive_id], row_to_conflict_record)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Marks an active conflict as resolved with the chosen strategy label.
    pub fn mark_conflict_resolved(
        &mut self,
        original_path: &str,
        conflict_copy_path: &str,
        resolution: &str,
    ) -> Result<bool, CoreError> {
        let now_ns = current_time_ns();
        let tx = self.conn.transaction()?;
        let affected = tx.execute(
            "UPDATE active_conflicts
             SET resolved_at_ns = ?1, resolution = ?2
             WHERE drive_id = ?3 AND original_path = ?4 AND conflict_copy_path = ?5",
            params![
                now_ns,
                resolution,
                self.active_drive_id,
                original_path,
                conflict_copy_path,
            ],
        )?;
        tx.commit()?;
        Ok(affected > 0)
    }

    /// Upserts encrypted vault remote metadata for a tracked item in the active drive.
    pub fn upsert_vault_item_meta(&mut self, meta: &VaultItemMeta) -> Result<(), CoreError> {
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO vault_item_meta (
                drive_id, item_id, remote_path, remote_ciphertext_qxh, key_id_hex
             ) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(drive_id, item_id) DO UPDATE SET
                remote_path = excluded.remote_path,
                remote_ciphertext_qxh = excluded.remote_ciphertext_qxh,
                key_id_hex = excluded.key_id_hex",
            params![
                self.active_drive_id,
                meta.item_id,
                meta.remote_path,
                meta.remote_ciphertext_qxh,
                meta.key_id_hex,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Fetches encrypted vault remote metadata for `item_id` in the active drive.
    pub fn get_vault_item_meta(&self, item_id: &str) -> Result<Option<VaultItemMeta>, CoreError> {
        let row = self
            .conn
            .query_row(
                "SELECT item_id, remote_path, remote_ciphertext_qxh, key_id_hex
                 FROM vault_item_meta WHERE drive_id = ?1 AND item_id = ?2",
                params![self.active_drive_id, item_id],
                row_to_vault_item_meta,
            )
            .optional()?;
        Ok(row)
    }

    /// Lists all encrypted vault item metadata records for the active drive.
    pub fn list_vault_item_meta(&self) -> Result<Vec<VaultItemMeta>, CoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT item_id, remote_path, remote_ciphertext_qxh, key_id_hex
             FROM vault_item_meta WHERE drive_id = ?1 ORDER BY item_id ASC",
        )?;
        let rows = stmt.query_map(params![self.active_drive_id], row_to_vault_item_meta)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Deletes encrypted vault remote metadata for `item_id` in the active drive.
    pub fn delete_vault_item_meta(&mut self, item_id: &str) -> Result<bool, CoreError> {
        let tx = self.conn.transaction()?;
        let affected = tx.execute(
            "DELETE FROM vault_item_meta WHERE drive_id = ?1 AND item_id = ?2",
            params![self.active_drive_id, item_id],
        )?;
        tx.commit()?;
        Ok(affected > 0)
    }

    /// Counts audit log events matching `event_kind` for `drive_id`.
    pub fn count_audit_events_for_drive(
        &self,
        drive_id: &str,
        event_kind: &str,
    ) -> Result<u64, CoreError> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM sync_audit_log WHERE drive_id = ?1 AND event_kind = ?2",
            params![drive_id, event_kind],
            |row| row.get(0),
        )?;
        Ok(i64_to_u64(count))
    }

    // -----------------------------------------------------------------------
    // Schema v5: Content-Addressed Store (CAS) metadata & reference counting
    // -----------------------------------------------------------------------

    /// Inserts a CAS blob row if absent, or refreshes `last_accessed_ns` if already present.
    /// Returns `true` if the blob already existed (deduplicated hit).
    pub fn upsert_cas_blob(
        &mut self,
        quickxorhash: &str,
        sha256_hex: &str,
        size: u64,
    ) -> Result<bool, CoreError> {
        let now_ns = current_time_ns();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<i64> = tx
            .query_row(
                "SELECT size FROM cas_blobs WHERE quickxorhash = ?1 AND sha256_hex = ?2",
                params![quickxorhash, sha256_hex],
                |row| row.get(0),
            )
            .optional()?;
        let existed = existing.is_some();
        if existed {
            tx.execute(
                "UPDATE cas_blobs SET last_accessed_ns = ?1
                 WHERE quickxorhash = ?2 AND sha256_hex = ?3",
                params![now_ns, quickxorhash, sha256_hex],
            )?;
        } else {
            tx.execute(
                "INSERT INTO cas_blobs (
                    quickxorhash, sha256_hex, size, ref_count, created_at_ns, last_accessed_ns
                 ) VALUES (?1, ?2, ?3, 0, ?4, ?4)",
                params![quickxorhash, sha256_hex, u64_to_i64(size), now_ns],
            )?;
        }
        tx.commit()?;
        Ok(existed)
    }

    /// Atomically binds `(drive_id, logical_path)` to `(quickxorhash, sha256_hex)`, updating
    /// reference counts on both the previous blob (if changed) and the new blob.
    /// Returns the updated `ref_count` of the target blob.
    pub fn attach_cas_ref(
        &mut self,
        drive_id: &str,
        logical_path: &str,
        quickxorhash: &str,
        sha256_hex: &str,
    ) -> Result<u64, CoreError> {
        let drv = normalize_drive_id(drive_id);
        let now_ns = current_time_ns();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;

        let prev: Option<(String, String)> = tx
            .query_row(
                "SELECT quickxorhash, sha256_hex FROM cas_refs
                 WHERE drive_id = ?1 AND logical_path = ?2",
                params![drv, logical_path],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;

        let same_blob = prev
            .as_ref()
            .is_some_and(|(q, s)| q == quickxorhash && s == sha256_hex);

        if !same_blob {
            if let Some((old_qxh, old_sha)) = prev {
                tx.execute(
                    "UPDATE cas_blobs SET ref_count = MAX(ref_count - 1, 0)
                     WHERE quickxorhash = ?1 AND sha256_hex = ?2",
                    params![old_qxh, old_sha],
                )?;
            }
            tx.execute(
                "INSERT INTO cas_refs (drive_id, logical_path, quickxorhash, sha256_hex, updated_at_ns)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(drive_id, logical_path) DO UPDATE SET
                    quickxorhash = excluded.quickxorhash,
                    sha256_hex = excluded.sha256_hex,
                    updated_at_ns = excluded.updated_at_ns",
                params![drv, logical_path, quickxorhash, sha256_hex, now_ns],
            )?;
            tx.execute(
                "UPDATE cas_blobs SET ref_count = ref_count + 1, last_accessed_ns = ?1
                 WHERE quickxorhash = ?2 AND sha256_hex = ?3",
                params![now_ns, quickxorhash, sha256_hex],
            )?;
        } else {
            tx.execute(
                "UPDATE cas_blobs SET last_accessed_ns = ?1
                 WHERE quickxorhash = ?2 AND sha256_hex = ?3",
                params![now_ns, quickxorhash, sha256_hex],
            )?;
        }

        let new_rc: i64 = tx
            .query_row(
                "SELECT ref_count FROM cas_blobs WHERE quickxorhash = ?1 AND sha256_hex = ?2",
                params![quickxorhash, sha256_hex],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or(0);
        tx.commit()?;
        Ok(i64_to_u64(new_rc))
    }

    /// Detaches `(drive_id, logical_path)` and decrements the referenced blob's `ref_count`.
    pub fn detach_cas_ref(
        &mut self,
        drive_id: &str,
        logical_path: &str,
    ) -> Result<Option<(String, String)>, CoreError> {
        let drv = normalize_drive_id(drive_id);
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let prev: Option<(String, String)> = tx
            .query_row(
                "SELECT quickxorhash, sha256_hex FROM cas_refs
                 WHERE drive_id = ?1 AND logical_path = ?2",
                params![drv, logical_path],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        if let Some((ref old_qxh, ref old_sha)) = prev {
            tx.execute(
                "DELETE FROM cas_refs WHERE drive_id = ?1 AND logical_path = ?2",
                params![drv, logical_path],
            )?;
            tx.execute(
                "UPDATE cas_blobs SET ref_count = MAX(ref_count - 1, 0)
                 WHERE quickxorhash = ?1 AND sha256_hex = ?2",
                params![old_qxh, old_sha],
            )?;
        }
        tx.commit()?;
        Ok(prev)
    }

    /// Looks up the CAS blob bound to `(drive_id, logical_path)`.
    pub fn get_cas_ref(
        &self,
        drive_id: &str,
        logical_path: &str,
    ) -> Result<Option<CasRefRow>, CoreError> {
        let drv = normalize_drive_id(drive_id);
        let row = self
            .conn
            .query_row(
                "SELECT drive_id, logical_path, quickxorhash, sha256_hex, updated_at_ns
                 FROM cas_refs WHERE drive_id = ?1 AND logical_path = ?2",
                params![drv, logical_path],
                row_to_cas_ref,
            )
            .optional()?;
        Ok(row)
    }

    /// Fetches a single CAS blob row by `(quickxorhash, sha256_hex)`.
    pub fn get_cas_blob(
        &self,
        quickxorhash: &str,
        sha256_hex: &str,
    ) -> Result<Option<CasBlobRow>, CoreError> {
        let row = self
            .conn
            .query_row(
                "SELECT quickxorhash, sha256_hex, size, ref_count, created_at_ns, last_accessed_ns
                 FROM cas_blobs WHERE quickxorhash = ?1 AND sha256_hex = ?2",
                params![quickxorhash, sha256_hex],
                row_to_cas_blob,
            )
            .optional()?;
        Ok(row)
    }

    /// Lists all CAS blobs in deterministic `(sha256_hex, quickxorhash)` order.
    pub fn list_cas_blobs(&self) -> Result<Vec<CasBlobRow>, CoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT quickxorhash, sha256_hex, size, ref_count, created_at_ns, last_accessed_ns
             FROM cas_blobs ORDER BY sha256_hex ASC, quickxorhash ASC",
        )?;
        let rows = stmt.query_map([], row_to_cas_blob)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Lists all CAS references in deterministic `(drive_id, logical_path)` order.
    pub fn list_cas_refs(&self) -> Result<Vec<CasRefRow>, CoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT drive_id, logical_path, quickxorhash, sha256_hex, updated_at_ns
             FROM cas_refs ORDER BY drive_id ASC, logical_path ASC",
        )?;
        let rows = stmt.query_map([], row_to_cas_ref)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Deletes a CAS blob row only if its `ref_count == 0` and no `cas_refs` rows reference it.
    pub fn delete_unreferenced_cas_blob(
        &mut self,
        quickxorhash: &str,
        sha256_hex: &str,
    ) -> Result<bool, CoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let live_refs: i64 = tx.query_row(
            "SELECT COUNT(*) FROM cas_refs WHERE quickxorhash = ?1 AND sha256_hex = ?2",
            params![quickxorhash, sha256_hex],
            |row| row.get(0),
        )?;
        if live_refs > 0 {
            tx.execute(
                "UPDATE cas_blobs SET ref_count = ?1 WHERE quickxorhash = ?2 AND sha256_hex = ?3",
                params![live_refs, quickxorhash, sha256_hex],
            )?;
            tx.commit()?;
            return Ok(false);
        }
        let affected = tx.execute(
            "DELETE FROM cas_blobs WHERE quickxorhash = ?1 AND sha256_hex = ?2 AND ref_count = 0",
            params![quickxorhash, sha256_hex],
        )?;
        tx.commit()?;
        Ok(affected > 0)
    }

    // -----------------------------------------------------------------------
    // Schema v5: `/me/drive/sharedWithMe` remote mount points
    // -----------------------------------------------------------------------

    /// Persists or updates a `sharedWithMe` remote mount point record.
    pub fn upsert_shared_mount(&mut self, rec: &SharedMountRecord) -> Result<(), CoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO shared_mounts (
                mount_path, remote_drive_id, remote_item_id, name, is_dir, read_only,
                owner_display_name, etag, quickxorhash, size, mounted_at_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(mount_path) DO UPDATE SET
                remote_drive_id = excluded.remote_drive_id,
                remote_item_id = excluded.remote_item_id,
                name = excluded.name,
                is_dir = excluded.is_dir,
                read_only = excluded.read_only,
                owner_display_name = excluded.owner_display_name,
                etag = excluded.etag,
                quickxorhash = excluded.quickxorhash,
                size = excluded.size",
            params![
                rec.mount_path,
                rec.remote_drive_id,
                rec.remote_item_id,
                rec.name,
                if rec.is_dir { 1_i64 } else { 0_i64 },
                if rec.read_only { 1_i64 } else { 0_i64 },
                rec.owner_display_name,
                rec.etag,
                rec.quickxorhash,
                u64_to_i64(rec.size),
                rec.mounted_at_ns,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Looks up a shared mount by `mount_path`.
    pub fn get_shared_mount(
        &self,
        mount_path: &str,
    ) -> Result<Option<SharedMountRecord>, CoreError> {
        let row = self
            .conn
            .query_row(
                "SELECT mount_path, remote_drive_id, remote_item_id, name, is_dir, read_only,
                        owner_display_name, etag, quickxorhash, size, mounted_at_ns
                 FROM shared_mounts WHERE mount_path = ?1",
                params![mount_path],
                row_to_shared_mount,
            )
            .optional()?;
        Ok(row)
    }

    /// Lists all `sharedWithMe` remote mounts in deterministic `mount_path` order.
    pub fn list_shared_mounts(&self) -> Result<Vec<SharedMountRecord>, CoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT mount_path, remote_drive_id, remote_item_id, name, is_dir, read_only,
                    owner_display_name, etag, quickxorhash, size, mounted_at_ns
             FROM shared_mounts ORDER BY mount_path ASC",
        )?;
        let rows = stmt.query_map([], row_to_shared_mount)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Removes a shared mount record by `mount_path`.
    pub fn remove_shared_mount(&mut self, mount_path: &str) -> Result<bool, CoreError> {
        let tx = self.conn.transaction()?;
        let affected = tx.execute(
            "DELETE FROM shared_mounts WHERE mount_path = ?1",
            params![mount_path],
        )?;
        tx.commit()?;
        Ok(affected > 0)
    }

    // -----------------------------------------------------------------------
    // Schema v5: HTTP 423 Locked (Office co-authoring) deferral queue
    // -----------------------------------------------------------------------

    /// Records or increments a deferred `HTTP 423 Locked` item in SQLite WAL.
    pub fn upsert_locked_item(&mut self, rec: &LockedItemRecord) -> Result<(), CoreError> {
        let drv = normalize_drive_id(&rec.drive_id);
        let safe_err = redact_secrets(&rec.last_error);
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO locked_items (
                drive_id, path, item_id, operation, local_hash, retry_count,
                retry_after_secs, next_retry_at_ns, locked_since_ns, last_error
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(drive_id, path) DO UPDATE SET
                item_id = COALESCE(excluded.item_id, locked_items.item_id),
                operation = excluded.operation,
                local_hash = COALESCE(excluded.local_hash, locked_items.local_hash),
                retry_count = locked_items.retry_count + 1,
                retry_after_secs = excluded.retry_after_secs,
                next_retry_at_ns = excluded.next_retry_at_ns,
                last_error = excluded.last_error",
            params![
                drv,
                rec.path,
                rec.item_id,
                rec.operation,
                rec.local_hash,
                i64::from(rec.retry_count.max(1)),
                rec.retry_after_secs.map(u64_to_i64),
                rec.next_retry_at_ns,
                rec.locked_since_ns,
                safe_err,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Fetches a deferred locked item for `path` in the active drive.
    pub fn get_locked_item(&self, path: &str) -> Result<Option<LockedItemRecord>, CoreError> {
        let row = self
            .conn
            .query_row(
                "SELECT drive_id, path, item_id, operation, local_hash, retry_count,
                        retry_after_secs, next_retry_at_ns, locked_since_ns, last_error
                 FROM locked_items WHERE drive_id = ?1 AND path = ?2",
                params![self.active_drive_id, path],
                row_to_locked_item,
            )
            .optional()?;
        Ok(row)
    }

    /// Lists all deferred `423 Locked` items for the active drive in deterministic `path` order.
    pub fn list_locked_items(&self) -> Result<Vec<LockedItemRecord>, CoreError> {
        self.list_locked_items_for_drive(&self.active_drive_id)
    }

    /// Lists all deferred `423 Locked` items for `drive_id` in deterministic `path` order.
    pub fn list_locked_items_for_drive(
        &self,
        drive_id: &str,
    ) -> Result<Vec<LockedItemRecord>, CoreError> {
        let drv = normalize_drive_id(drive_id);
        let mut stmt = self.conn.prepare(
            "SELECT drive_id, path, item_id, operation, local_hash, retry_count,
                    retry_after_secs, next_retry_at_ns, locked_since_ns, last_error
             FROM locked_items WHERE drive_id = ?1 ORDER BY path ASC",
        )?;
        let rows = stmt.query_map(params![drv], row_to_locked_item)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Removes a deferred locked item once the lock is released and the operation succeeds.
    pub fn remove_locked_item(&mut self, path: &str) -> Result<bool, CoreError> {
        let tx = self.conn.transaction()?;
        let affected = tx.execute(
            "DELETE FROM locked_items WHERE drive_id = ?1 AND path = ?2",
            params![self.active_drive_id, path],
        )?;
        tx.commit()?;
        Ok(affected > 0)
    }

    // -----------------------------------------------------------------------
    // Schema v5: POSIX VFS projection inodes & async writeback queue
    // -----------------------------------------------------------------------

    /// Inserts or updates a VFS inode row in SQLite WAL.
    pub fn upsert_vfs_inode(&mut self, row: &VfsInodeRow) -> Result<(), CoreError> {
        let drv = normalize_drive_id(&row.drive_id);
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO vfs_inodes (
                ino, drive_id, path, parent_ino, name, item_id, is_dir, size, mode, read_only,
                mtime_ns, ctime_ns, atime_ns, placeholder_state, cas_qxh, cas_sha256, dirty,
                remote_drive_id, remote_item_id, etag, quickxorhash
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10,
                ?11, ?12, ?13, ?14, ?15, ?16, ?17,
                ?18, ?19, ?20, ?21
             )
             ON CONFLICT(ino) DO UPDATE SET
                drive_id = excluded.drive_id,
                path = excluded.path,
                parent_ino = excluded.parent_ino,
                name = excluded.name,
                item_id = excluded.item_id,
                is_dir = excluded.is_dir,
                size = excluded.size,
                mode = excluded.mode,
                read_only = excluded.read_only,
                mtime_ns = excluded.mtime_ns,
                ctime_ns = excluded.ctime_ns,
                atime_ns = excluded.atime_ns,
                placeholder_state = excluded.placeholder_state,
                cas_qxh = excluded.cas_qxh,
                cas_sha256 = excluded.cas_sha256,
                dirty = excluded.dirty,
                remote_drive_id = excluded.remote_drive_id,
                remote_item_id = excluded.remote_item_id,
                etag = excluded.etag,
                quickxorhash = excluded.quickxorhash",
            params![
                u64_to_i64(row.ino),
                drv,
                row.path,
                u64_to_i64(row.parent_ino),
                row.name,
                row.item_id,
                if row.is_dir { 1_i64 } else { 0_i64 },
                u64_to_i64(row.size),
                i64::from(row.mode),
                if row.read_only { 1_i64 } else { 0_i64 },
                row.mtime_ns,
                row.ctime_ns,
                row.atime_ns,
                row.placeholder_state.as_str(),
                row.cas_qxh,
                row.cas_sha256,
                if row.dirty { 1_i64 } else { 0_i64 },
                row.remote_drive_id,
                row.remote_item_id,
                row.etag,
                row.quickxorhash,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Fetches a VFS inode by `ino`.
    pub fn get_vfs_inode(&self, ino: u64) -> Result<Option<VfsInodeRow>, CoreError> {
        let row = self
            .conn
            .query_row(
                "SELECT ino, drive_id, path, parent_ino, name, item_id, is_dir, size, mode, read_only,
                        mtime_ns, ctime_ns, atime_ns, placeholder_state, cas_qxh, cas_sha256, dirty,
                        remote_drive_id, remote_item_id, etag, quickxorhash
                 FROM vfs_inodes WHERE ino = ?1",
                params![u64_to_i64(ino)],
                row_to_vfs_inode,
            )
            .optional()?;
        match row {
            Some(Ok(v)) => Ok(Some(v)),
            Some(Err(e)) => Err(e),
            None => Ok(None),
        }
    }

    /// Lists all VFS inodes for the active drive in deterministic `ino` order.
    pub fn list_vfs_inodes(&self) -> Result<Vec<VfsInodeRow>, CoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT ino, drive_id, path, parent_ino, name, item_id, is_dir, size, mode, read_only,
                    mtime_ns, ctime_ns, atime_ns, placeholder_state, cas_qxh, cas_sha256, dirty,
                    remote_drive_id, remote_item_id, etag, quickxorhash
             FROM vfs_inodes WHERE drive_id = ?1 ORDER BY ino ASC",
        )?;
        let rows = stmt.query_map(params![self.active_drive_id], row_to_vfs_inode)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r??);
        }
        Ok(out)
    }

    /// Deletes a VFS inode by `ino`.
    pub fn delete_vfs_inode(&mut self, ino: u64) -> Result<bool, CoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let affected = tx.execute(
            "DELETE FROM vfs_inodes WHERE ino = ?1",
            params![u64_to_i64(ino)],
        )?;
        tx.commit()?;
        Ok(affected > 0)
    }

    /// Returns the next available inode number (`max(ino) + 1`, minimum `2`).
    pub fn next_vfs_ino(&self) -> Result<u64, CoreError> {
        let max_ino: Option<i64> =
            self.conn
                .query_row("SELECT MAX(ino) FROM vfs_inodes", [], |row| row.get(0))?;
        let base = max_ino.map(i64_to_u64).unwrap_or(1);
        Ok(base.max(1).saturating_add(1))
    }

    /// Enqueues a pending VFS writeback operation into SQLite WAL (deduplicating identical pending `upload` ops for the same inode).
    pub fn enqueue_vfs_pending_op(&mut self, op: &VfsPendingOpRow) -> Result<i64, CoreError> {
        let drv = normalize_drive_id(&op.drive_id);
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if op.op_kind == "upload" {
            let existing: Option<i64> = tx
                .query_row(
                    "SELECT op_id FROM vfs_pending_ops
                     WHERE drive_id = ?1 AND ino = ?2 AND op_kind = 'upload'
                     ORDER BY op_id DESC LIMIT 1",
                    params![drv, u64_to_i64(op.ino)],
                    |row| row.get(0),
                )
                .optional()?;
            if let Some(op_id) = existing {
                tx.execute(
                    "UPDATE vfs_pending_ops
                     SET path = ?1, item_id = COALESCE(?2, item_id),
                         remote_drive_id = COALESCE(?3, remote_drive_id),
                         remote_item_id = COALESCE(?4, remote_item_id),
                         enqueued_at_ns = ?5
                     WHERE op_id = ?6",
                    params![
                        op.path,
                        op.item_id,
                        op.remote_drive_id,
                        op.remote_item_id,
                        op.enqueued_at_ns,
                        op_id,
                    ],
                )?;
                tx.commit()?;
                return Ok(op_id);
            }
        }
        tx.execute(
            "INSERT INTO vfs_pending_ops (
                drive_id, ino, op_kind, path, old_path, item_id,
                remote_drive_id, remote_item_id, enqueued_at_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                drv,
                u64_to_i64(op.ino),
                op.op_kind,
                op.path,
                op.old_path,
                op.item_id,
                op.remote_drive_id,
                op.remote_item_id,
                op.enqueued_at_ns,
            ],
        )?;
        let op_id = tx.last_insert_rowid();
        tx.commit()?;
        Ok(op_id)
    }

    /// Lists all pending VFS writeback operations for the active drive in FIFO `op_id` order.
    pub fn list_vfs_pending_ops(&self) -> Result<Vec<VfsPendingOpRow>, CoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT op_id, drive_id, ino, op_kind, path, old_path, item_id,
                    remote_drive_id, remote_item_id, enqueued_at_ns
             FROM vfs_pending_ops WHERE drive_id = ?1 ORDER BY op_id ASC",
        )?;
        let rows = stmt.query_map(params![self.active_drive_id], row_to_vfs_pending_op)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Removes a completed VFS pending operation by `op_id`.
    pub fn remove_vfs_pending_op(&mut self, op_id: i64) -> Result<bool, CoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let affected = tx.execute(
            "DELETE FROM vfs_pending_ops WHERE op_id = ?1",
            params![op_id],
        )?;
        tx.commit()?;
        Ok(affected > 0)
    }

    /// Removes all pending VFS upload/mkdir ops associated with `ino` (e.g., before unlinking an unuploaded file).
    pub fn remove_vfs_pending_ops_for_ino(&mut self, ino: u64) -> Result<usize, CoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let affected = tx.execute(
            "DELETE FROM vfs_pending_ops WHERE drive_id = ?1 AND ino = ?2",
            params![self.active_drive_id, u64_to_i64(ino)],
        )?;
        tx.commit()?;
        Ok(affected)
    }

    // -----------------------------------------------------------------------
    // SQLite WAL v6: Dual-hash item_digests & scrub_repair_queue
    // -----------------------------------------------------------------------

    /// Upserts a persisted `(QuickXorHash, SHA-256)` integrity digest for a tracked item in the active drive.
    pub fn upsert_item_digest(
        &mut self,
        item_id: &str,
        path: &str,
        quickxorhash: Option<&str>,
        sha256_hex: &str,
        size: u64,
    ) -> Result<(), CoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO item_digests (
                drive_id, item_id, path, quickxorhash, sha256_hex, size, verified_at_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(drive_id, item_id) DO UPDATE SET
                path = excluded.path,
                quickxorhash = excluded.quickxorhash,
                sha256_hex = excluded.sha256_hex,
                size = excluded.size,
                verified_at_ns = excluded.verified_at_ns",
            params![
                self.active_drive_id,
                item_id,
                path,
                quickxorhash,
                sha256_hex,
                u64_to_i64(size),
                current_time_ns(),
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Fetches the persisted dual-hash digest for `item_id` in the active drive.
    pub fn get_item_digest_by_id(
        &self,
        item_id: &str,
    ) -> Result<Option<ItemDigestRecord>, CoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT drive_id, item_id, path, quickxorhash, sha256_hex, size, verified_at_ns
             FROM item_digests WHERE drive_id = ?1 AND item_id = ?2",
        )?;
        let row = stmt
            .query_row(params![self.active_drive_id, item_id], row_to_item_digest)
            .optional()?;
        Ok(row)
    }

    /// Lists all persisted dual-hash digests in deterministic path order for the active drive.
    pub fn list_item_digests(&self) -> Result<Vec<ItemDigestRecord>, CoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT drive_id, item_id, path, quickxorhash, sha256_hex, size, verified_at_ns
             FROM item_digests WHERE drive_id = ?1 ORDER BY path ASC, item_id ASC",
        )?;
        let rows = stmt.query_map(params![self.active_drive_id], row_to_item_digest)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Deletes a persisted dual-hash digest for `item_id` in the active drive.
    pub fn delete_item_digest(&mut self, item_id: &str) -> Result<bool, CoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let affected = tx.execute(
            "DELETE FROM item_digests WHERE drive_id = ?1 AND item_id = ?2",
            params![self.active_drive_id, item_id],
        )?;
        tx.commit()?;
        Ok(affected > 0)
    }

    /// Enqueues a corrupted/truncated/missing item for clean re-download so the next sync or
    /// `scrub --repair` restores pristine remote bytes instead of uploading bit-rot.
    pub fn enqueue_scrub_repair(&mut self, rec: &ScrubRepairQueueRecord) -> Result<(), CoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO scrub_repair_queue (
                drive_id, path, item_id, reason, expected_qxh, actual_qxh,
                expected_sha256, actual_sha256, detected_at_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(drive_id, path) DO UPDATE SET
                item_id = excluded.item_id,
                reason = excluded.reason,
                expected_qxh = excluded.expected_qxh,
                actual_qxh = excluded.actual_qxh,
                expected_sha256 = excluded.expected_sha256,
                actual_sha256 = excluded.actual_sha256,
                detected_at_ns = excluded.detected_at_ns",
            params![
                self.active_drive_id,
                rec.path,
                rec.item_id,
                rec.reason,
                rec.expected_qxh,
                rec.actual_qxh,
                rec.expected_sha256,
                rec.actual_sha256,
                rec.detected_at_ns,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Lists all queued scrub repair re-downloads for the active drive in deterministic path order.
    pub fn list_scrub_repairs(&self) -> Result<Vec<ScrubRepairQueueRecord>, CoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT drive_id, path, item_id, reason, expected_qxh, actual_qxh,
                    expected_sha256, actual_sha256, detected_at_ns
             FROM scrub_repair_queue WHERE drive_id = ?1 ORDER BY path ASC",
        )?;
        let rows = stmt.query_map(params![self.active_drive_id], row_to_scrub_repair)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Removes a completed scrub repair queue entry by drive-relative `path`.
    pub fn remove_scrub_repair(&mut self, path: &str) -> Result<bool, CoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let affected = tx.execute(
            "DELETE FROM scrub_repair_queue WHERE drive_id = ?1 AND path = ?2",
            params![self.active_drive_id, path],
        )?;
        tx.commit()?;
        Ok(affected > 0)
    }

    // -----------------------------------------------------------------------
    // Pass 9 (v7): Crash-Safe Mode Migrations & SharePoint Governance
    // -----------------------------------------------------------------------

    /// Updates the `files_on_demand` flag for the active drive inside `drives`.
    pub fn set_drive_files_on_demand(&mut self, files_on_demand: bool) -> Result<(), CoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE drives SET files_on_demand = ?1 WHERE drive_id = ?2",
            params![
                if files_on_demand { 1_i64 } else { 0_i64 },
                self.active_drive_id
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Starts a new transactional storage mode migration and checkpoints all initial items atomically.
    pub fn begin_mode_migration(
        &mut self,
        record: &ModeMigrationRecord,
        items: &[ModeMigrationItemRecord],
    ) -> Result<(), CoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO mode_migrations (
                migration_id, drive_id, from_mode, to_mode, state, pin_paths_json,
                max_cache_bytes, started_at_ns, updated_at_ns, completed_at_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                record.migration_id,
                record.drive_id,
                record.from_mode,
                record.to_mode,
                record.state,
                record.pin_paths_json,
                record.max_cache_bytes.map(u64_to_i64),
                record.started_at_ns,
                record.updated_at_ns,
                record.completed_at_ns,
            ],
        )?;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO mode_migration_items (
                    migration_id, drive_id, path, item_id, status, expected_qxh,
                    expected_sha256, original_size, updated_at_ns
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            )?;
            for item in items {
                stmt.execute(params![
                    item.migration_id,
                    item.drive_id,
                    item.path,
                    item.item_id,
                    item.status,
                    item.expected_qxh,
                    item.expected_sha256,
                    u64_to_i64(item.original_size),
                    item.updated_at_ns,
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Returns any incomplete (`state = 'in_progress'`) mode migration for the active drive.
    pub fn get_in_progress_migration(&self) -> Result<Option<ModeMigrationRecord>, CoreError> {
        let row = self
            .conn
            .query_row(
                "SELECT migration_id, drive_id, from_mode, to_mode, state, pin_paths_json,
                        max_cache_bytes, started_at_ns, updated_at_ns, completed_at_ns
                 FROM mode_migrations
                 WHERE drive_id = ?1 AND state = 'in_progress'
                 ORDER BY started_at_ns DESC
                 LIMIT 1",
                params![self.active_drive_id],
                row_to_mode_migration,
            )
            .optional()?;
        Ok(row)
    }

    /// Lists all checkpointed items for `migration_id` in deterministic path order.
    pub fn list_migration_items(
        &self,
        migration_id: &str,
    ) -> Result<Vec<ModeMigrationItemRecord>, CoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT migration_id, drive_id, path, item_id, status, expected_qxh,
                    expected_sha256, original_size, updated_at_ns
             FROM mode_migration_items
             WHERE migration_id = ?1
             ORDER BY path ASC",
        )?;
        let rows = stmt.query_map(params![migration_id], row_to_mode_migration_item)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Atomically updates the status and optional verified digests of one migration item checkpoint.
    pub fn update_migration_item_status(
        &mut self,
        migration_id: &str,
        path: &str,
        status: &str,
        expected_qxh: Option<&str>,
        expected_sha256: Option<&str>,
    ) -> Result<(), CoreError> {
        let now = current_time_ns();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE mode_migration_items
             SET status = ?1,
                 expected_qxh = COALESCE(?2, expected_qxh),
                 expected_sha256 = COALESCE(?3, expected_sha256),
                 updated_at_ns = ?4
             WHERE migration_id = ?5 AND path = ?6",
            params![
                status,
                expected_qxh,
                expected_sha256,
                now,
                migration_id,
                path
            ],
        )?;
        tx.execute(
            "UPDATE mode_migrations SET updated_at_ns = ?1 WHERE migration_id = ?2",
            params![now, migration_id],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Marks a mode migration as completed (or failed) atomically.
    pub fn finish_mode_migration(
        &mut self,
        migration_id: &str,
        state: &str,
        files_on_demand: Option<bool>,
    ) -> Result<(), CoreError> {
        let now = current_time_ns();
        let completed_at = if state == "completed" {
            Some(now)
        } else {
            None
        };
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE mode_migrations
             SET state = ?1, updated_at_ns = ?2, completed_at_ns = ?3
             WHERE migration_id = ?4",
            params![state, now, completed_at, migration_id],
        )?;
        if let Some(fod) = files_on_demand {
            tx.execute(
                "UPDATE drives SET files_on_demand = ?1 WHERE drive_id = ?2",
                params![if fod { 1_i64 } else { 0_i64 }, self.active_drive_id],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Persists or updates a SharePoint document library binding for an organization.
    pub fn upsert_sharepoint_library(
        &mut self,
        lib: &SharePointLibraryRecord,
    ) -> Result<(), CoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO sharepoint_libraries (
                org_id, site_id, drive_id, display_name, local_root, current_user_id,
                enforce_checkout_locks, enforce_retention_labels, bound_at_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(site_id, drive_id) DO UPDATE SET
                org_id = excluded.org_id,
                display_name = excluded.display_name,
                local_root = excluded.local_root,
                current_user_id = excluded.current_user_id,
                enforce_checkout_locks = excluded.enforce_checkout_locks,
                enforce_retention_labels = excluded.enforce_retention_labels,
                bound_at_ns = excluded.bound_at_ns",
            params![
                lib.org_id,
                lib.site_id,
                lib.drive_id,
                lib.display_name,
                lib.local_root,
                lib.current_user_id,
                if lib.enforce_checkout_locks {
                    1_i64
                } else {
                    0_i64
                },
                if lib.enforce_retention_labels {
                    1_i64
                } else {
                    0_i64
                },
                lib.bound_at_ns,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Lists all bound SharePoint document libraries (optionally filtered by `org_id`) in deterministic order.
    pub fn list_sharepoint_libraries(
        &self,
        org_id: Option<&str>,
    ) -> Result<Vec<SharePointLibraryRecord>, CoreError> {
        let mut out = Vec::new();
        if let Some(org) = org_id {
            let mut stmt = self.conn.prepare(
                "SELECT org_id, site_id, drive_id, display_name, local_root, current_user_id,
                        enforce_checkout_locks, enforce_retention_labels, bound_at_ns
                 FROM sharepoint_libraries
                 WHERE org_id = ?1
                 ORDER BY org_id ASC, site_id ASC, drive_id ASC",
            )?;
            let rows = stmt.query_map(params![org], row_to_sharepoint_library)?;
            for r in rows {
                out.push(r?);
            }
        } else {
            let mut stmt = self.conn.prepare(
                "SELECT org_id, site_id, drive_id, display_name, local_root, current_user_id,
                        enforce_checkout_locks, enforce_retention_labels, bound_at_ns
                 FROM sharepoint_libraries
                 ORDER BY org_id ASC, site_id ASC, drive_id ASC",
            )?;
            let rows = stmt.query_map([], row_to_sharepoint_library)?;
            for r in rows {
                out.push(r?);
            }
        }
        Ok(out)
    }

    /// Removes a SharePoint document library binding by `(site_id, drive_id)`.
    pub fn remove_sharepoint_library(
        &mut self,
        site_id: &str,
        drive_id: &str,
    ) -> Result<bool, CoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let affected = tx.execute(
            "DELETE FROM sharepoint_libraries WHERE site_id = ?1 AND drive_id = ?2",
            params![site_id, drive_id],
        )?;
        tx.commit()?;
        Ok(affected > 0)
    }

    /// Upserts SharePoint governance metadata (Check-Out lock & Retention/Hold label) for an item.
    pub fn upsert_sharepoint_governance(
        &mut self,
        rec: &SharePointGovernanceRecord,
    ) -> Result<(), CoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM sharepoint_governance WHERE drive_id = ?1 AND path = ?2 AND item_id != ?3",
            params![self.active_drive_id, rec.path, rec.item_id],
        )?;
        tx.execute(
            "INSERT INTO sharepoint_governance (
                drive_id, item_id, path, checked_out_by_id, checked_out_by_name,
                retention_label_name, retention_delete_blocked, retention_content_update_blocked,
                is_record_locked, hold_reason, updated_at_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(drive_id, item_id) DO UPDATE SET
                path = excluded.path,
                checked_out_by_id = excluded.checked_out_by_id,
                checked_out_by_name = excluded.checked_out_by_name,
                retention_label_name = excluded.retention_label_name,
                retention_delete_blocked = excluded.retention_delete_blocked,
                retention_content_update_blocked = excluded.retention_content_update_blocked,
                is_record_locked = excluded.is_record_locked,
                hold_reason = excluded.hold_reason,
                updated_at_ns = excluded.updated_at_ns",
            params![
                self.active_drive_id,
                rec.item_id,
                rec.path,
                rec.checked_out_by_id,
                rec.checked_out_by_name,
                rec.retention_label_name,
                if rec.retention_delete_blocked {
                    1_i64
                } else {
                    0_i64
                },
                if rec.retention_content_update_blocked {
                    1_i64
                } else {
                    0_i64
                },
                if rec.is_record_locked { 1_i64 } else { 0_i64 },
                rec.hold_reason,
                rec.updated_at_ns,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Removes SharePoint governance metadata for an item (e.g., when checked in and unlabeled).
    pub fn remove_sharepoint_governance(&mut self, item_id: &str) -> Result<bool, CoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let affected = tx.execute(
            "DELETE FROM sharepoint_governance WHERE drive_id = ?1 AND item_id = ?2",
            params![self.active_drive_id, item_id],
        )?;
        tx.commit()?;
        Ok(affected > 0)
    }

    /// Looks up SharePoint governance metadata for the active drive by relative path.
    pub fn get_sharepoint_governance_by_path(
        &self,
        path: &str,
    ) -> Result<Option<SharePointGovernanceRecord>, CoreError> {
        let row = self
            .conn
            .query_row(
                "SELECT drive_id, item_id, path, checked_out_by_id, checked_out_by_name,
                        retention_label_name, retention_delete_blocked,
                        retention_content_update_blocked, is_record_locked, hold_reason, updated_at_ns
                 FROM sharepoint_governance
                 WHERE drive_id = ?1 AND path = ?2",
                params![self.active_drive_id, path],
                row_to_sharepoint_governance,
            )
            .optional()?;
        Ok(row)
    }

    /// Lists all active SharePoint governance records for the active drive in deterministic path order.
    pub fn list_sharepoint_governance(&self) -> Result<Vec<SharePointGovernanceRecord>, CoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT drive_id, item_id, path, checked_out_by_id, checked_out_by_name,
                    retention_label_name, retention_delete_blocked,
                    retention_content_update_blocked, is_record_locked, hold_reason, updated_at_ns
             FROM sharepoint_governance
             WHERE drive_id = ?1
             ORDER BY path ASC",
        )?;
        let rows = stmt.query_map(params![self.active_drive_id], row_to_sharepoint_governance)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    // -----------------------------------------------------------------------
    // Pass 10 (v8): Vault Overlays, Throttle Pause/Resume & Metrics Counters
    // -----------------------------------------------------------------------

    /// Atomically upserts a zero-knowledge encrypted folder overlay / Personal Vault state record.
    pub fn upsert_vault_overlay(&mut self, rec: &VaultOverlayRecord) -> Result<(), CoreError> {
        let drive_id = if rec.drive_id.trim().is_empty() {
            self.active_drive_id.as_str()
        } else {
            rec.drive_id.as_str()
        };
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO vault_overlays (
                drive_id, vault_id, folders_json, salt_hex, kdf_iterations, key_id_hex,
                key_check_mac_hex, chunk_size, dedup_mode, auto_lock_secs, is_locked,
                unlocked_at_ns, last_activity_ns, locked_at_ns, lock_reason,
                failed_unlock_attempts, session_key_path, updated_at_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)
             ON CONFLICT(drive_id, vault_id) DO UPDATE SET
                folders_json = excluded.folders_json,
                salt_hex = excluded.salt_hex,
                kdf_iterations = excluded.kdf_iterations,
                key_id_hex = excluded.key_id_hex,
                key_check_mac_hex = excluded.key_check_mac_hex,
                chunk_size = excluded.chunk_size,
                dedup_mode = excluded.dedup_mode,
                auto_lock_secs = excluded.auto_lock_secs,
                is_locked = excluded.is_locked,
                unlocked_at_ns = excluded.unlocked_at_ns,
                last_activity_ns = excluded.last_activity_ns,
                locked_at_ns = excluded.locked_at_ns,
                lock_reason = excluded.lock_reason,
                failed_unlock_attempts = excluded.failed_unlock_attempts,
                session_key_path = excluded.session_key_path,
                updated_at_ns = excluded.updated_at_ns",
            params![
                drive_id,
                rec.vault_id,
                rec.folders_json,
                rec.salt_hex,
                i64::from(rec.kdf_iterations),
                rec.key_id_hex,
                rec.key_check_mac_hex,
                i64::from(rec.chunk_size),
                if rec.dedup_mode { 1_i64 } else { 0_i64 },
                u64_to_i64(rec.auto_lock_secs),
                if rec.is_locked { 1_i64 } else { 0_i64 },
                rec.unlocked_at_ns,
                rec.last_activity_ns,
                rec.locked_at_ns,
                rec.lock_reason,
                i64::from(rec.failed_unlock_attempts),
                rec.session_key_path,
                rec.updated_at_ns,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Loads a specific vault overlay record by `vault_id` for the active drive.
    pub fn get_vault_overlay(
        &self,
        vault_id: &str,
    ) -> Result<Option<VaultOverlayRecord>, CoreError> {
        let row = self
            .conn
            .query_row(
                "SELECT drive_id, vault_id, folders_json, salt_hex, kdf_iterations, key_id_hex,
                        key_check_mac_hex, chunk_size, dedup_mode, auto_lock_secs, is_locked,
                        unlocked_at_ns, last_activity_ns, locked_at_ns, lock_reason,
                        failed_unlock_attempts, session_key_path, updated_at_ns
                 FROM vault_overlays
                 WHERE drive_id = ?1 AND vault_id = ?2",
                params![self.active_drive_id, vault_id],
                row_to_vault_overlay,
            )
            .optional()?;
        Ok(row)
    }

    /// Loads the primary/default vault overlay record for the active drive (deterministic ordering).
    pub fn get_default_vault_overlay(&self) -> Result<Option<VaultOverlayRecord>, CoreError> {
        let row = self
            .conn
            .query_row(
                "SELECT drive_id, vault_id, folders_json, salt_hex, kdf_iterations, key_id_hex,
                        key_check_mac_hex, chunk_size, dedup_mode, auto_lock_secs, is_locked,
                        unlocked_at_ns, last_activity_ns, locked_at_ns, lock_reason,
                        failed_unlock_attempts, session_key_path, updated_at_ns
                 FROM vault_overlays
                 WHERE drive_id = ?1
                 ORDER BY vault_id ASC
                 LIMIT 1",
                params![self.active_drive_id],
                row_to_vault_overlay,
            )
            .optional()?;
        Ok(row)
    }

    /// Lists all vault overlays for a given drive in deterministic `vault_id` order.
    pub fn list_vault_overlays_for_drive(
        &self,
        drive_id: &str,
    ) -> Result<Vec<VaultOverlayRecord>, CoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT drive_id, vault_id, folders_json, salt_hex, kdf_iterations, key_id_hex,
                    key_check_mac_hex, chunk_size, dedup_mode, auto_lock_secs, is_locked,
                    unlocked_at_ns, last_activity_ns, locked_at_ns, lock_reason,
                    failed_unlock_attempts, session_key_path, updated_at_ns
             FROM vault_overlays
             WHERE drive_id = ?1
             ORDER BY vault_id ASC",
        )?;
        let rows = stmt.query_map(params![drive_id], row_to_vault_overlay)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Lists all vault overlays across all drives in deterministic `(drive_id, vault_id)` order.
    pub fn list_all_vault_overlays(&self) -> Result<Vec<VaultOverlayRecord>, CoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT drive_id, vault_id, folders_json, salt_hex, kdf_iterations, key_id_hex,
                    key_check_mac_hex, chunk_size, dedup_mode, auto_lock_secs, is_locked,
                    unlocked_at_ns, last_activity_ns, locked_at_ns, lock_reason,
                    failed_unlock_attempts, session_key_path, updated_at_ns
             FROM vault_overlays
             ORDER BY drive_id ASC, vault_id ASC",
        )?;
        let rows = stmt.query_map([], row_to_vault_overlay)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Deletes a vault overlay record for the active drive.
    pub fn delete_vault_overlay(&mut self, vault_id: &str) -> Result<bool, CoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let affected = tx.execute(
            "DELETE FROM vault_overlays WHERE drive_id = ?1 AND vault_id = ?2",
            params![self.active_drive_id, vault_id],
        )?;
        tx.commit()?;
        Ok(affected > 0)
    }

    /// Atomically persists bandwidth throttler schedule & pause/resume state across daemon restarts.
    pub fn upsert_throttle_state(&mut self, rec: &ThrottleStateRecord) -> Result<(), CoreError> {
        let drive_id = if rec.drive_id.trim().is_empty() {
            self.active_drive_id.as_str()
        } else {
            rec.drive_id.as_str()
        };
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO throttle_state (
                drive_id, paused, pause_reason, paused_at_ns, resume_at_ns, resumed_at_ns,
                schedule_spec, default_upload_bps, default_download_bps, burst_ratio_ms,
                updated_at_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(drive_id) DO UPDATE SET
                paused = excluded.paused,
                pause_reason = excluded.pause_reason,
                paused_at_ns = excluded.paused_at_ns,
                resume_at_ns = excluded.resume_at_ns,
                resumed_at_ns = excluded.resumed_at_ns,
                schedule_spec = excluded.schedule_spec,
                default_upload_bps = excluded.default_upload_bps,
                default_download_bps = excluded.default_download_bps,
                burst_ratio_ms = excluded.burst_ratio_ms,
                updated_at_ns = excluded.updated_at_ns",
            params![
                drive_id,
                if rec.paused { 1_i64 } else { 0_i64 },
                rec.pause_reason,
                rec.paused_at_ns,
                rec.resume_at_ns,
                rec.resumed_at_ns,
                rec.schedule_spec,
                rec.default_upload_bps.map(u64_to_i64),
                rec.default_download_bps.map(u64_to_i64),
                u64_to_i64(rec.burst_ratio_ms),
                rec.updated_at_ns,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Reads the persisted throttler & pause/resume state for the active drive.
    pub fn get_throttle_state(&self) -> Result<Option<ThrottleStateRecord>, CoreError> {
        self.get_throttle_state_for_drive(&self.active_drive_id)
    }

    /// Reads the persisted throttler & pause/resume state for `drive_id`.
    pub fn get_throttle_state_for_drive(
        &self,
        drive_id: &str,
    ) -> Result<Option<ThrottleStateRecord>, CoreError> {
        let row = self
            .conn
            .query_row(
                "SELECT drive_id, paused, pause_reason, paused_at_ns, resume_at_ns, resumed_at_ns,
                        schedule_spec, default_upload_bps, default_download_bps, burst_ratio_ms,
                        updated_at_ns
                 FROM throttle_state
                 WHERE drive_id = ?1",
                params![drive_id],
                row_to_throttle_state,
            )
            .optional()?;
        Ok(row)
    }

    /// Lists all persisted throttler states in deterministic `drive_id` order.
    pub fn list_throttle_states(&self) -> Result<Vec<ThrottleStateRecord>, CoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT drive_id, paused, pause_reason, paused_at_ns, resume_at_ns, resumed_at_ns,
                    schedule_spec, default_upload_bps, default_download_bps, burst_ratio_ms,
                    updated_at_ns
             FROM throttle_state
             ORDER BY drive_id ASC",
        )?;
        let rows = stmt.query_map([], row_to_throttle_state)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Atomically increments a cumulative Prometheus telemetry counter for the active drive.
    pub fn increment_metric_counter(
        &mut self,
        metric_name: &str,
        delta: u64,
    ) -> Result<u64, CoreError> {
        let drive_id = self.active_drive_id.clone();
        self.increment_metric_counter_for_drive(&drive_id, metric_name, delta)
    }

    /// Atomically increments a cumulative Prometheus telemetry counter for `drive_id`.
    pub fn increment_metric_counter_for_drive(
        &mut self,
        drive_id: &str,
        metric_name: &str,
        delta: u64,
    ) -> Result<u64, CoreError> {
        let now_ns = current_time_ns();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let cur: u64 = tx
            .query_row(
                "SELECT value FROM sync_metrics_counters WHERE drive_id = ?1 AND metric_name = ?2",
                params![drive_id, metric_name],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
            .map(i64_to_u64)
            .unwrap_or(0);
        let next = cur.saturating_add(delta);
        tx.execute(
            "INSERT INTO sync_metrics_counters (drive_id, metric_name, value, updated_at_ns)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(drive_id, metric_name) DO UPDATE SET
                value = excluded.value,
                updated_at_ns = excluded.updated_at_ns",
            params![drive_id, metric_name, u64_to_i64(next), now_ns],
        )?;
        tx.commit()?;
        Ok(next)
    }

    /// Reads a cumulative Prometheus telemetry counter for `drive_id`.
    pub fn get_metric_counter_for_drive(
        &self,
        drive_id: &str,
        metric_name: &str,
    ) -> Result<u64, CoreError> {
        let val = self
            .conn
            .query_row(
                "SELECT value FROM sync_metrics_counters WHERE drive_id = ?1 AND metric_name = ?2",
                params![drive_id, metric_name],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
            .map(i64_to_u64)
            .unwrap_or(0);
        Ok(val)
    }

    /// Returns all persisted telemetry counters for `drive_id` in deterministic `BTreeMap` order.
    pub fn list_metric_counters_for_drive(
        &self,
        drive_id: &str,
    ) -> Result<BTreeMap<String, u64>, CoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT metric_name, value
             FROM sync_metrics_counters
             WHERE drive_id = ?1
             ORDER BY metric_name ASC",
        )?;
        let rows = stmt.query_map(params![drive_id], |r| {
            Ok((r.get::<_, String>(0)?, i64_to_u64(r.get::<_, i64>(1)?)))
        })?;
        let mut out = BTreeMap::new();
        for r in rows {
            let (k, v) = r?;
            out.insert(k, v);
        }
        Ok(out)
    }

    /// Returns all persisted telemetry counters across all drives in deterministic order.
    pub fn list_all_metric_counters(&self) -> Result<BTreeMap<(String, String), u64>, CoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT drive_id, metric_name, value
             FROM sync_metrics_counters
             ORDER BY drive_id ASC, metric_name ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                (r.get::<_, String>(0)?, r.get::<_, String>(1)?),
                i64_to_u64(r.get::<_, i64>(2)?),
            ))
        })?;
        let mut out = BTreeMap::new();
        for r in rows {
            let (k, v) = r?;
            out.insert(k, v);
        }
        Ok(out)
    }

    /// Atomically appends a tamper-evident SHA-256 hash-chained row into `compliance_audit_chain`
    /// inside a `BEGIN IMMEDIATE` transaction (preventing sequence races or forked chains under
    /// concurrent WAL writers) and updates the persisted chain head anchor in `sync_meta`.
    #[allow(clippy::too_many_arguments)]
    pub fn append_compliance_chain_row(
        &mut self,
        drive_id: Option<&str>,
        timestamp_ns: i64,
        actor: &str,
        action: &str,
        path: &str,
        content_hash: &str,
        detail: &str,
        compute_hash: impl FnOnce(&str, u64, i64, &str, &str, &str, &str) -> String,
        genesis_prev_hash: &str,
    ) -> Result<ComplianceAuditRow, CoreError> {
        let effective_drive = drive_id
            .map(normalize_drive_id)
            .unwrap_or_else(|| self.active_drive_id.clone());
        let safe_actor = redact_secrets(actor);
        let safe_path = redact_secrets(path);
        let safe_content_hash = redact_secrets(content_hash);
        let safe_detail = redact_secrets(detail);

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let last: Option<(i64, String)> = tx
            .query_row(
                "SELECT seq, entry_hash FROM compliance_audit_chain ORDER BY seq DESC LIMIT 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;

        let (next_seq, prev_hash) = match last {
            Some((last_seq, last_hash)) => (i64_to_u64(last_seq).saturating_add(1), last_hash),
            None => (1u64, genesis_prev_hash.to_string()),
        };

        let entry_hash = compute_hash(
            &prev_hash,
            next_seq,
            timestamp_ns,
            &safe_actor,
            action,
            &safe_path,
            &safe_content_hash,
        );

        tx.execute(
            "INSERT INTO compliance_audit_chain (
                seq, drive_id, timestamp_ns, actor, action, path, content_hash, detail, prev_hash, entry_hash
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                u64_to_i64(next_seq),
                effective_drive,
                timestamp_ns,
                safe_actor,
                action,
                safe_path,
                safe_content_hash,
                safe_detail,
                prev_hash,
                entry_hash,
            ],
        )?;

        tx.execute(
            "INSERT INTO sync_meta (key, value) VALUES ('compliance_chain_head_seq', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![next_seq.to_string()],
        )?;
        tx.execute(
            "INSERT INTO sync_meta (key, value) VALUES ('compliance_chain_head_hash', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![entry_hash],
        )?;
        tx.commit()?;

        Ok(ComplianceAuditRow {
            seq: next_seq,
            drive_id: effective_drive,
            timestamp_ns,
            actor: safe_actor,
            action: action.to_string(),
            path: safe_path,
            content_hash: safe_content_hash,
            detail: safe_detail,
            prev_hash,
            entry_hash,
        })
    }

    /// Reads every row from `compliance_audit_chain` in strict `seq ASC` order.
    pub fn list_all_compliance_chain_rows(&self) -> Result<Vec<ComplianceAuditRow>, CoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT seq, drive_id, timestamp_ns, actor, action, path, content_hash, detail, prev_hash, entry_hash
             FROM compliance_audit_chain ORDER BY seq ASC",
        )?;
        let rows = stmt.query_map([], row_to_compliance_audit)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Reads the persisted `(head_seq, head_hash)` compliance chain anchor from `sync_meta`, if present.
    pub fn get_compliance_chain_anchor(&self) -> Result<(Option<u64>, Option<String>), CoreError> {
        let seq_raw = self.get_meta("compliance_chain_head_seq")?;
        let seq = seq_raw.and_then(|s| s.parse::<u64>().ok());
        let hash = self.get_meta("compliance_chain_head_hash")?;
        Ok((seq, hash))
    }

    /// Atomically appends a batch of hash-chained compliance rows in a single `BEGIN IMMEDIATE`
    /// SQLite WAL transaction, preserving exact sequential `seq` and `prev_hash` links.
    pub fn append_compliance_chain_batch<F>(
        &mut self,
        rows_in: &[ComplianceChainBatchItem<'_>],
        compute_hash: F,
        genesis_prev_hash: &str,
    ) -> Result<Vec<ComplianceAuditRow>, CoreError>
    where
        F: Fn(&str, u64, i64, &str, &str, &str, &str) -> String,
    {
        if rows_in.is_empty() {
            return Ok(Vec::new());
        }
        let default_drive = self.active_drive_id.clone();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let last: Option<(i64, String)> = tx
            .query_row(
                "SELECT seq, entry_hash FROM compliance_audit_chain ORDER BY seq DESC LIMIT 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;

        let (mut next_seq, mut prev_hash) = match last {
            Some((last_seq, last_hash)) => (i64_to_u64(last_seq).saturating_add(1), last_hash),
            None => (1u64, genesis_prev_hash.to_string()),
        };

        let mut out = Vec::with_capacity(rows_in.len());
        {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO compliance_audit_chain (
                    seq, drive_id, timestamp_ns, actor, action, path, content_hash, detail, prev_hash, entry_hash
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            )?;
            for item in rows_in {
                let effective_drive = item
                    .drive_id
                    .map(normalize_drive_id)
                    .unwrap_or_else(|| default_drive.clone());
                let safe_actor = redact_secrets(item.actor);
                let safe_path = redact_secrets(item.path);
                let safe_content_hash = redact_secrets(item.content_hash);
                let safe_detail = redact_secrets(item.detail);

                let entry_hash = compute_hash(
                    &prev_hash,
                    next_seq,
                    item.timestamp_ns,
                    &safe_actor,
                    item.action,
                    &safe_path,
                    &safe_content_hash,
                );

                stmt.execute(params![
                    u64_to_i64(next_seq),
                    effective_drive,
                    item.timestamp_ns,
                    safe_actor,
                    item.action,
                    safe_path,
                    safe_content_hash,
                    safe_detail,
                    prev_hash,
                    entry_hash,
                ])?;

                out.push(ComplianceAuditRow {
                    seq: next_seq,
                    drive_id: effective_drive,
                    timestamp_ns: item.timestamp_ns,
                    actor: safe_actor,
                    action: item.action.to_string(),
                    path: safe_path,
                    content_hash: safe_content_hash,
                    detail: safe_detail,
                    prev_hash: prev_hash.clone(),
                    entry_hash: entry_hash.clone(),
                });

                prev_hash = entry_hash;
                next_seq = next_seq.saturating_add(1);
            }
        }

        if let Some(last_row) = out.last() {
            tx.execute(
                "INSERT INTO sync_meta (key, value) VALUES ('compliance_chain_head_seq', ?1)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![last_row.seq.to_string()],
            )?;
            tx.execute(
                "INSERT INTO sync_meta (key, value) VALUES ('compliance_chain_head_hash', ?1)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![last_row.entry_hash],
            )?;
        }
        tx.commit()?;
        Ok(out)
    }
}

/// Borrowed input row for transactional batch insertion into `compliance_audit_chain`.
#[derive(Debug, Clone, Copy)]
pub struct ComplianceChainBatchItem<'a> {
    pub drive_id: Option<&'a str>,
    pub timestamp_ns: i64,
    pub actor: &'a str,
    pub action: &'a str,
    pub path: &'a str,
    pub content_hash: &'a str,
    pub detail: &'a str,
}

/// Persistent row in the append-only SHA-256 hash-chained `compliance_audit_chain` SQLite table.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ComplianceAuditRow {
    pub seq: u64,
    pub drive_id: String,
    pub timestamp_ns: i64,
    pub actor: String,
    pub action: String,
    pub path: String,
    pub content_hash: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

fn row_to_compliance_audit(row: &rusqlite::Row<'_>) -> rusqlite::Result<ComplianceAuditRow> {
    let seq_raw: i64 = row.get(0)?;
    Ok(ComplianceAuditRow {
        seq: i64_to_u64(seq_raw),
        drive_id: row.get(1)?,
        timestamp_ns: row.get(2)?,
        actor: row.get(3)?,
        action: row.get(4)?,
        path: row.get(5)?,
        content_hash: row.get(6)?,
        detail: row.get(7)?,
        prev_hash: row.get(8)?,
        entry_hash: row.get(9)?,
    })
}

fn row_to_vault_overlay(row: &rusqlite::Row<'_>) -> rusqlite::Result<VaultOverlayRecord> {
    let kdf_raw: i64 = row.get(4)?;
    let chunk_raw: i64 = row.get(7)?;
    let dedup_raw: i64 = row.get(8)?;
    let auto_lock_raw: i64 = row.get(9)?;
    let locked_raw: i64 = row.get(10)?;
    let failed_raw: i64 = row.get(15)?;
    Ok(VaultOverlayRecord {
        drive_id: row.get(0)?,
        vault_id: row.get(1)?,
        folders_json: row.get(2)?,
        salt_hex: row.get(3)?,
        kdf_iterations: u32::try_from(kdf_raw.max(1)).unwrap_or(10_000),
        key_id_hex: row.get(5)?,
        key_check_mac_hex: row.get(6)?,
        chunk_size: u32::try_from(chunk_raw.max(1)).unwrap_or(65_536),
        dedup_mode: dedup_raw != 0,
        auto_lock_secs: i64_to_u64(auto_lock_raw),
        is_locked: locked_raw != 0,
        unlocked_at_ns: row.get(11)?,
        last_activity_ns: row.get(12)?,
        locked_at_ns: row.get(13)?,
        lock_reason: row.get(14)?,
        failed_unlock_attempts: u32::try_from(failed_raw.max(0)).unwrap_or(u32::MAX),
        session_key_path: row.get(16)?,
        updated_at_ns: row.get(17)?,
    })
}

fn row_to_throttle_state(row: &rusqlite::Row<'_>) -> rusqlite::Result<ThrottleStateRecord> {
    let paused_raw: i64 = row.get(1)?;
    let up_raw: Option<i64> = row.get(7)?;
    let down_raw: Option<i64> = row.get(8)?;
    let burst_raw: i64 = row.get(9)?;
    Ok(ThrottleStateRecord {
        drive_id: row.get(0)?,
        paused: paused_raw != 0,
        pause_reason: row.get(2)?,
        paused_at_ns: row.get(3)?,
        resume_at_ns: row.get(4)?,
        resumed_at_ns: row.get(5)?,
        schedule_spec: row.get(6)?,
        default_upload_bps: up_raw.map(i64_to_u64),
        default_download_bps: down_raw.map(i64_to_u64),
        burst_ratio_ms: i64_to_u64(burst_raw),
        updated_at_ns: row.get(10)?,
    })
}

fn row_to_mode_migration(row: &rusqlite::Row<'_>) -> rusqlite::Result<ModeMigrationRecord> {
    let max_cache_raw: Option<i64> = row.get(6)?;
    Ok(ModeMigrationRecord {
        migration_id: row.get(0)?,
        drive_id: row.get(1)?,
        from_mode: row.get(2)?,
        to_mode: row.get(3)?,
        state: row.get(4)?,
        pin_paths_json: row.get(5)?,
        max_cache_bytes: max_cache_raw.map(i64_to_u64),
        started_at_ns: row.get(7)?,
        updated_at_ns: row.get(8)?,
        completed_at_ns: row.get(9)?,
    })
}

fn row_to_mode_migration_item(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<ModeMigrationItemRecord> {
    Ok(ModeMigrationItemRecord {
        migration_id: row.get(0)?,
        drive_id: row.get(1)?,
        path: row.get(2)?,
        item_id: row.get(3)?,
        status: row.get(4)?,
        expected_qxh: row.get(5)?,
        expected_sha256: row.get(6)?,
        original_size: i64_to_u64(row.get(7)?),
        updated_at_ns: row.get(8)?,
    })
}

fn row_to_sharepoint_library(row: &rusqlite::Row<'_>) -> rusqlite::Result<SharePointLibraryRecord> {
    let co_raw: i64 = row.get(6)?;
    let ret_raw: i64 = row.get(7)?;
    Ok(SharePointLibraryRecord {
        org_id: row.get(0)?,
        site_id: row.get(1)?,
        drive_id: row.get(2)?,
        display_name: row.get(3)?,
        local_root: row.get(4)?,
        current_user_id: row.get(5)?,
        enforce_checkout_locks: co_raw != 0,
        enforce_retention_labels: ret_raw != 0,
        bound_at_ns: row.get(8)?,
    })
}

fn row_to_sharepoint_governance(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<SharePointGovernanceRecord> {
    let del_raw: i64 = row.get(6)?;
    let upd_raw: i64 = row.get(7)?;
    let rec_raw: i64 = row.get(8)?;
    Ok(SharePointGovernanceRecord {
        drive_id: row.get(0)?,
        item_id: row.get(1)?,
        path: row.get(2)?,
        checked_out_by_id: row.get(3)?,
        checked_out_by_name: row.get(4)?,
        retention_label_name: row.get(5)?,
        retention_delete_blocked: del_raw != 0,
        retention_content_update_blocked: upd_raw != 0,
        is_record_locked: rec_raw != 0,
        hold_reason: row.get(9)?,
        updated_at_ns: row.get(10)?,
    })
}

fn row_to_item_digest(row: &rusqlite::Row<'_>) -> rusqlite::Result<ItemDigestRecord> {
    Ok(ItemDigestRecord {
        drive_id: row.get(0)?,
        item_id: row.get(1)?,
        path: row.get(2)?,
        quickxorhash: row.get(3)?,
        sha256_hex: row.get(4)?,
        size: i64_to_u64(row.get(5)?),
        verified_at_ns: row.get(6)?,
    })
}

fn row_to_scrub_repair(row: &rusqlite::Row<'_>) -> rusqlite::Result<ScrubRepairQueueRecord> {
    Ok(ScrubRepairQueueRecord {
        drive_id: row.get(0)?,
        path: row.get(1)?,
        item_id: row.get(2)?,
        reason: row.get(3)?,
        expected_qxh: row.get(4)?,
        actual_qxh: row.get(5)?,
        expected_sha256: row.get(6)?,
        actual_sha256: row.get(7)?,
        detected_at_ns: row.get(8)?,
    })
}

fn row_to_cas_blob(row: &rusqlite::Row<'_>) -> rusqlite::Result<CasBlobRow> {
    Ok(CasBlobRow {
        quickxorhash: row.get(0)?,
        sha256_hex: row.get(1)?,
        size: i64_to_u64(row.get(2)?),
        ref_count: i64_to_u64(row.get(3)?),
        created_at_ns: row.get(4)?,
        last_accessed_ns: row.get(5)?,
    })
}

fn row_to_cas_ref(row: &rusqlite::Row<'_>) -> rusqlite::Result<CasRefRow> {
    Ok(CasRefRow {
        drive_id: row.get(0)?,
        logical_path: row.get(1)?,
        quickxorhash: row.get(2)?,
        sha256_hex: row.get(3)?,
        updated_at_ns: row.get(4)?,
    })
}

fn row_to_shared_mount(row: &rusqlite::Row<'_>) -> rusqlite::Result<SharedMountRecord> {
    let is_dir_raw: i64 = row.get(4)?;
    let ro_raw: i64 = row.get(5)?;
    Ok(SharedMountRecord {
        mount_path: row.get(0)?,
        remote_drive_id: row.get(1)?,
        remote_item_id: row.get(2)?,
        name: row.get(3)?,
        is_dir: is_dir_raw != 0,
        read_only: ro_raw != 0,
        owner_display_name: row.get(6)?,
        etag: row.get(7)?,
        quickxorhash: row.get(8)?,
        size: i64_to_u64(row.get(9)?),
        mounted_at_ns: row.get(10)?,
    })
}

fn row_to_locked_item(row: &rusqlite::Row<'_>) -> rusqlite::Result<LockedItemRecord> {
    let retry_raw: i64 = row.get(5)?;
    let retry_after_raw: Option<i64> = row.get(6)?;
    Ok(LockedItemRecord {
        drive_id: row.get(0)?,
        path: row.get(1)?,
        item_id: row.get(2)?,
        operation: row.get(3)?,
        local_hash: row.get(4)?,
        retry_count: u32::try_from(retry_raw.max(0)).unwrap_or(u32::MAX),
        retry_after_secs: retry_after_raw.map(i64_to_u64),
        next_retry_at_ns: row.get(7)?,
        locked_since_ns: row.get(8)?,
        last_error: row.get(9)?,
    })
}

fn row_to_vfs_inode(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<VfsInodeRow, CoreError>> {
    let is_dir_raw: i64 = row.get(6)?;
    let mode_raw: i64 = row.get(8)?;
    let ro_raw: i64 = row.get(9)?;
    let ph_raw: String = row.get(13)?;
    let dirty_raw: i64 = row.get(16)?;
    let placeholder_state = match PlaceholderState::parse(&ph_raw) {
        Ok(s) => s,
        Err(e) => return Ok(Err(e)),
    };
    Ok(Ok(VfsInodeRow {
        ino: i64_to_u64(row.get(0)?),
        drive_id: row.get(1)?,
        path: row.get(2)?,
        parent_ino: i64_to_u64(row.get(3)?),
        name: row.get(4)?,
        item_id: row.get(5)?,
        is_dir: is_dir_raw != 0,
        size: i64_to_u64(row.get(7)?),
        mode: u32::try_from(mode_raw.max(0)).unwrap_or(0o644),
        read_only: ro_raw != 0,
        mtime_ns: row.get(10)?,
        ctime_ns: row.get(11)?,
        atime_ns: row.get(12)?,
        placeholder_state,
        cas_qxh: row.get(14)?,
        cas_sha256: row.get(15)?,
        dirty: dirty_raw != 0,
        remote_drive_id: row.get(17)?,
        remote_item_id: row.get(18)?,
        etag: row.get(19)?,
        quickxorhash: row.get(20)?,
    }))
}

fn row_to_vfs_pending_op(row: &rusqlite::Row<'_>) -> rusqlite::Result<VfsPendingOpRow> {
    Ok(VfsPendingOpRow {
        op_id: row.get(0)?,
        drive_id: row.get(1)?,
        ino: i64_to_u64(row.get(2)?),
        op_kind: row.get(3)?,
        path: row.get(4)?,
        old_path: row.get(5)?,
        item_id: row.get(6)?,
        remote_drive_id: row.get(7)?,
        remote_item_id: row.get(8)?,
        enqueued_at_ns: row.get(9)?,
    })
}

fn row_to_conflict_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<ConflictRecord> {
    Ok(ConflictRecord {
        drive_id: row.get(0)?,
        original_path: row.get(1)?,
        conflict_copy_path: row.get(2)?,
        kind: row.get(3)?,
        local_hash: row.get(4)?,
        remote_hash: row.get(5)?,
        detected_at_ns: row.get(6)?,
        resolved_at_ns: row.get(7)?,
        resolution: row.get(8)?,
    })
}

fn row_to_vault_item_meta(row: &rusqlite::Row<'_>) -> rusqlite::Result<VaultItemMeta> {
    Ok(VaultItemMeta {
        item_id: row.get(0)?,
        remote_path: row.get(1)?,
        remote_ciphertext_qxh: row.get(2)?,
        key_id_hex: row.get(3)?,
    })
}

fn normalize_drive_id(drive_id: &str) -> String {
    let trimmed = drive_id.trim();
    if trimmed.is_empty() {
        DEFAULT_DRIVE_ID.to_string()
    } else {
        trimmed.to_string()
    }
}

fn table_columns(conn: &Connection, table_name: &str) -> Result<Vec<String>, CoreError> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table_name})"))?;
    let rows = stmt.query_map([], |row| row.get::<_, String>(1))?;
    let mut cols = Vec::new();
    for c in rows {
        cols.push(c?);
    }
    Ok(cols)
}

fn upsert_item_in_tx(
    tx: &rusqlite::Transaction<'_>,
    drive_id: &str,
    item: &TrackedItem,
) -> Result<(), CoreError> {
    // Clear any stale row occupying the same path under a different item_id within the same drive.
    let mut del_stmt = tx.prepare_cached(
        "DELETE FROM tracked_items WHERE drive_id = ?1 AND path = ?2 AND item_id != ?3",
    )?;
    del_stmt.execute(params![drive_id, item.path, item.item_id])?;

    let effective_accessed = item.last_accessed_ns.or(item.mtime_ns);
    let mut ins_stmt = tx.prepare_cached(
        "INSERT INTO tracked_items (
            drive_id, item_id, path, parent_id, etag, ctag, quickxorhash, size,
            mtime_ns, is_dir, placeholder_state, local_inode, is_executable, last_accessed_ns
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
         ON CONFLICT(drive_id, item_id) DO UPDATE SET
            path = excluded.path,
            parent_id = excluded.parent_id,
            etag = excluded.etag,
            ctag = excluded.ctag,
            quickxorhash = excluded.quickxorhash,
            size = excluded.size,
            mtime_ns = excluded.mtime_ns,
            is_dir = excluded.is_dir,
            placeholder_state = excluded.placeholder_state,
            local_inode = excluded.local_inode,
            is_executable = excluded.is_executable,
            last_accessed_ns = COALESCE(excluded.last_accessed_ns, tracked_items.last_accessed_ns)",
    )?;
    ins_stmt.execute(params![
        drive_id,
        item.item_id,
        item.path,
        item.parent_id,
        item.etag,
        item.ctag,
        item.quickxorhash,
        u64_to_i64(item.size),
        item.mtime_ns,
        if item.is_dir { 1_i64 } else { 0_i64 },
        item.placeholder_state.as_str(),
        item.local_inode.map(u64_to_i64),
        if item.is_executable { 1_i64 } else { 0_i64 },
        effective_accessed,
    ])?;
    Ok(())
}

fn row_to_drive_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<DriveRecord> {
    let fod_raw: i64 = row.get(6)?;
    Ok(DriveRecord {
        drive_id: row.get(0)?,
        site_id: row.get(1)?,
        display_name: row.get(2)?,
        local_root: row.get(3)?,
        delta_link: row.get(4)?,
        sync_list_fingerprint: row.get(5)?,
        files_on_demand: fod_raw != 0,
        created_at_ns: row.get(7)?,
    })
}

fn row_to_tracked_item(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<TrackedItem, CoreError>> {
    let item_id: String = row.get(0)?;
    let path: String = row.get(1)?;
    let parent_id: Option<String> = row.get(2)?;
    let etag: Option<String> = row.get(3)?;
    let ctag: Option<String> = row.get(4)?;
    let quickxorhash: Option<String> = row.get(5)?;
    let size_raw: i64 = row.get(6)?;
    let mtime_ns: Option<i64> = row.get(7)?;
    let is_dir_raw: i64 = row.get(8)?;
    let placeholder_raw: String = row.get(9)?;
    let local_inode_raw: Option<i64> = row.get(10)?;
    let is_executable_raw: i64 = row.get(11)?;
    let last_accessed_ns: Option<i64> = row.get(12)?;

    let placeholder_state = match PlaceholderState::parse(&placeholder_raw) {
        Ok(s) => s,
        Err(e) => return Ok(Err(e)),
    };

    Ok(Ok(TrackedItem {
        item_id,
        path,
        parent_id,
        etag,
        ctag,
        quickxorhash,
        size: i64_to_u64(size_raw),
        mtime_ns,
        is_dir: is_dir_raw != 0,
        placeholder_state,
        local_inode: local_inode_raw.map(i64_to_u64),
        is_executable: is_executable_raw != 0,
        last_accessed_ns,
    }))
}

fn row_to_pending_upload(row: &rusqlite::Row<'_>) -> rusqlite::Result<PendingUpload> {
    Ok(PendingUpload {
        local_path: row.get(0)?,
        upload_url: row.get(1)?,
        total_size: i64_to_u64(row.get(2)?),
        next_offset: i64_to_u64(row.get(3)?),
        chunk_size: i64_to_u64(row.get(4)?),
        quickxorhash: row.get(5)?,
        expiration_date_time: row.get(6)?,
        created_at_ns: row.get(7)?,
        updated_at_ns: row.get(8)?,
    })
}

fn row_to_pending_download(row: &rusqlite::Row<'_>) -> rusqlite::Result<PendingDownload> {
    let total_raw: Option<i64> = row.get(3)?;
    Ok(PendingDownload {
        local_path: row.get(0)?,
        item_id: row.get(1)?,
        etag: row.get(2)?,
        total_size: total_raw.map(i64_to_u64),
        bytes_downloaded: i64_to_u64(row.get(4)?),
        expected_quickxorhash: row.get(5)?,
        part_path: row.get(6)?,
        updated_at_ns: row.get(7)?,
    })
}

fn row_to_audit_entry(row: &rusqlite::Row<'_>) -> rusqlite::Result<AuditLogEntry> {
    Ok(AuditLogEntry {
        id: row.get(0)?,
        timestamp_ns: row.get(1)?,
        event_kind: row.get(2)?,
        path: row.get(3)?,
        item_id: row.get(4)?,
        detail: row.get(5)?,
    })
}

fn u64_to_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn i64_to_u64(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

/// Returns current wall-clock UTC timestamp in nanoseconds since Unix epoch.
#[must_use]
pub fn current_time_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_nanos()).ok())
        .unwrap_or(0)
}
