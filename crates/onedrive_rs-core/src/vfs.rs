use crate::cas::{CasKey, CasStats, ContentAddressedStore};
use crate::db::{
    current_time_ns, LockedItemRecord, PlaceholderState, SharedMountRecord, SyncDb, VaultItemMeta,
    VfsInodeRow, VfsPendingOpRow,
};
use crate::graph::{DeltaAccumulator, DriveItem};
use crate::http_graph::{DriveTarget, HttpGraphClient, HttpGraphConfig};
use crate::policy::{normalize_rel_path, validate_segment};
use crate::quickxorhash::quickxorhash_base64;
use crate::vault::VaultKeyRing;
use crate::CoreError;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Root directory inode number (standard FUSE / POSIX root inode = 1).
pub const VFS_ROOT_INO: u64 = 1;

/// Standard POSIX / Linux errno values enforced by the VFS projection engine.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PosixErrno {
    /// No such file or directory (`ENOENT = 2`).
    Enoent = 2,
    /// Input/output error (`EIO = 5`).
    Eio = 5,
    /// Bad file descriptor (`EBADF = 9`).
    Ebadf = 9,
    /// Permission denied (`EACCES = 13`, e.g. write on read-only shared item).
    Eacces = 13,
    /// File exists (`EEXIST = 17`).
    Eexist = 17,
    /// Not a directory (`ENOTDIR = 20`).
    Enotdir = 20,
    /// Is a directory (`EISDIR = 21`).
    Eisdir = 21,
    /// Invalid argument (`EINVAL = 22`, e.g. OneDrive-illegal filename or invalid move).
    Einval = 22,
    /// Function not implemented (`ENOSYS = 38`).
    Enosys = 38,
    /// Directory not empty (`ENOTEMPTY = 39`).
    Enotempty = 39,
}

impl PosixErrno {
    /// Returns the numeric POSIX errno code suitable for FUSE / FileProvider replies.
    #[must_use]
    pub const fn as_i32(self) -> i32 {
        self as i32
    }

    /// Returns the canonical POSIX errno name (e.g. `"ENOENT"`, `"EACCES"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enoent => "ENOENT",
            Self::Eio => "EIO",
            Self::Ebadf => "EBADF",
            Self::Eacces => "EACCES",
            Self::Eexist => "EEXIST",
            Self::Enotdir => "ENOTDIR",
            Self::Eisdir => "EISDIR",
            Self::Einval => "EINVAL",
            Self::Enosys => "ENOSYS",
            Self::Enotempty => "ENOTEMPTY",
        }
    }
}

/// Typed POSIX VFS error carrying an exact `PosixErrno` and diagnostic detail.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PosixError {
    pub errno: PosixErrno,
    pub message: String,
}

impl PosixError {
    /// Constructs a new `PosixError`.
    #[must_use]
    pub fn new(errno: PosixErrno, message: impl Into<String>) -> Self {
        Self {
            errno,
            message: message.into(),
        }
    }
}

impl fmt::Display for PosixError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} ({}): {}",
            self.errno.as_str(),
            self.errno.as_i32(),
            self.message
        )
    }
}

impl std::error::Error for PosixError {}

impl From<PosixError> for CoreError {
    fn from(err: PosixError) -> Self {
        Self::Vfs {
            errno: err.errno.as_i32(),
            path: String::new(),
            reason: err.message,
        }
    }
}

/// File type projected by the POSIX VFS layer.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum VfsFileType {
    RegularFile,
    Directory,
}

/// POSIX file attributes returned by `lookup`, `getattr`, `create`, `mkdir`, and `truncate`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VfsAttr {
    pub ino: u64,
    pub parent_ino: u64,
    pub kind: VfsFileType,
    pub size: u64,
    pub mode: u32,
    pub nlink: u32,
    pub read_only: bool,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
    pub atime_ns: i64,
    pub placeholder_state: PlaceholderState,
    pub dirty: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item_id: Option<String>,
}

/// Deterministic directory entry returned by `readdir`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VfsDirEntry {
    pub ino: u64,
    pub offset: u64,
    pub kind: VfsFileType,
    pub name: String,
}

/// Opaque open file handle returned by `open` and `create`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VfsFileHandle(pub u64);

/// Pure-Rust POSIX open flags bitmask (`READ`, `WRITE`, `RDWR`, `TRUNC`, `APPEND`, `CREATE`).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct OpenFlags(u32);

impl OpenFlags {
    pub const READ: Self = Self(0x01);
    pub const WRITE: Self = Self(0x02);
    pub const RDWR: Self = Self(0x03);
    pub const TRUNC: Self = Self(0x04);
    pub const APPEND: Self = Self(0x08);
    pub const CREATE: Self = Self(0x10);

    /// Combines two `OpenFlags` sets.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns `true` if the handle allows reading.
    #[must_use]
    pub const fn is_readable(self) -> bool {
        (self.0 & Self::READ.0) != 0
    }

    /// Returns `true` if the handle allows writing.
    #[must_use]
    pub const fn is_writable(self) -> bool {
        (self.0 & Self::WRITE.0) != 0
    }

    /// Returns `true` if `O_TRUNC` was requested.
    #[must_use]
    pub const fn is_trunc(self) -> bool {
        (self.0 & Self::TRUNC.0) != 0
    }

    /// Returns `true` if `O_APPEND` was requested.
    #[must_use]
    pub const fn is_append(self) -> bool {
        (self.0 & Self::APPEND.0) != 0
    }

    /// Returns `true` if `O_CREAT` was requested.
    #[must_use]
    pub const fn is_create(self) -> bool {
        (self.0 & Self::CREATE.0) != 0
    }
}

/// Configuration for `VfsProjection`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VfsConfig {
    /// Path to the persistent SQLite WAL database.
    pub db_path: PathBuf,
    /// Local cache directory for dirty writeback files and optional CAS blobs.
    pub cache_dir: PathBuf,
    /// Microsoft Graph HTTP client configuration.
    pub graph_config: HttpGraphConfig,
    /// Enable content-addressed `(QuickXorHash, SHA-256)` deduplication for hydrated VFS blobs.
    pub use_cas: bool,
    /// Mount directory name under VFS root for `/me/drive/sharedWithMe` items (default `"SharedWithMe"`).
    pub shared_mount_prefix: String,
    /// Optional client-side zero-knowledge AES-256-GCM encrypted vault keyring.
    #[serde(skip)]
    pub vault_keyring: Option<VaultKeyRing>,
}

impl VfsConfig {
    /// Creates a default `VfsConfig` targeting `graph_base_url` with CAS deduplication enabled.
    #[must_use]
    pub fn new(
        db_path: impl Into<PathBuf>,
        cache_dir: impl Into<PathBuf>,
        graph_base_url: impl Into<String>,
    ) -> Self {
        Self {
            db_path: db_path.into(),
            cache_dir: cache_dir.into(),
            graph_config: HttpGraphConfig::with_base_url(graph_base_url),
            use_cas: true,
            shared_mount_prefix: "SharedWithMe".to_string(),
            vault_keyring: None,
        }
    }

    /// Attaches an optional client-side encrypted vault keyring to this VFS mount.
    #[must_use]
    pub fn with_vault(mut self, keyring: VaultKeyRing) -> Self {
        self.vault_keyring = Some(keyring);
        self
    }
}

/// Summary returned by `VfsProjection::sync_metadata`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct VfsRefreshReport {
    pub delta_pages: usize,
    pub items_projected: usize,
    pub tombstones_applied: usize,
    pub dirty_preserved: usize,
}

/// Summary returned by `VfsProjection::flush_upload_queue`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct VfsFlushReport {
    pub ops_flushed: usize,
    pub uploaded: usize,
    pub mkdirs: usize,
    pub renamed: usize,
    pub deleted: usize,
    pub deferred_locked: usize,
    pub conflicts_412: usize,
}

/// Live observability snapshot of a `VfsProjection` mount.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VfsStats {
    pub drive_id: String,
    pub total_inodes: usize,
    pub hydrated_files: usize,
    pub cloud_only_files: usize,
    pub dirty_files: usize,
    pub pending_ops: usize,
    pub open_handles: usize,
    pub hydrations_performed: u64,
    pub shared_mounts: usize,
    pub locked_deferred: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cas_stats: Option<CasStats>,
}

#[derive(Debug, Clone)]
struct OpenHandleState {
    ino: u64,
    flags: OpenFlags,
}

struct VfsInner {
    db: SyncDb,
    handles: BTreeMap<u64, OpenHandleState>,
    next_fh: u64,
    hydrations_performed: u64,
    delta_acc: DeltaAccumulator,
}

/// Deterministic, thread-safe (`Send + Sync`) Pure-Rust POSIX Virtual Filesystem Projection Engine
/// backed by SQLite WAL, ready to bind directly into Linux FUSE (`fuser`) or macOS FileProvider
/// without kernel dependencies in tests.
pub struct VfsProjection {
    config: VfsConfig,
    drive_id: String,
    graph: HttpGraphClient,
    cas_store: Option<Arc<ContentAddressedStore>>,
    dirty_dir: PathBuf,
    clean_dir: PathBuf,
    inner: Mutex<VfsInner>,
}

impl fmt::Debug for VfsProjection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VfsProjection")
            .field("drive_id", &self.drive_id)
            .field("use_cas", &self.config.use_cas)
            .field("cache_dir", &self.config.cache_dir)
            .finish()
    }
}

impl VfsProjection {
    /// Mounts (or restores from SQLite WAL) a `VfsProjection` instance.
    pub fn mount(config: VfsConfig) -> Result<Self, CoreError> {
        let cas_store = if config.use_cas {
            Some(Arc::new(ContentAddressedStore::open(
                config.cache_dir.join("cas"),
                &config.db_path,
            )?))
        } else {
            None
        };
        Self::mount_with_cas(config, cas_store)
    }

    /// Mounts a `VfsProjection` backed by an in-memory SQLite database (same SQL schema & POSIX
    /// semantics as WAL mode, ideal for high-speed 2,000-case property-based fuzzing).
    pub fn mount_in_memory(
        cache_dir: impl Into<PathBuf>,
        graph_base_url: impl Into<String>,
    ) -> Result<Self, CoreError> {
        let cache_dir = cache_dir.into();
        let dirty_dir = cache_dir.join("dirty");
        let clean_dir = cache_dir.join("clean");
        fs::create_dir_all(&dirty_dir)?;
        fs::create_dir_all(&clean_dir)?;

        let config = VfsConfig {
            db_path: cache_dir.join(":memory:"),
            cache_dir: cache_dir.clone(),
            graph_config: HttpGraphConfig::with_base_url(graph_base_url),
            use_cas: false,
            shared_mount_prefix: "SharedWithMe".to_string(),
            vault_keyring: None,
        };
        let drive_id = config.graph_config.drive_target.db_drive_id();
        let mut db = SyncDb::open_in_memory_for_drive(&drive_id)?;
        let graph = HttpGraphClient::new(config.graph_config.clone())?;
        let now = current_time_ns();
        db.upsert_vfs_inode(&VfsInodeRow {
            ino: VFS_ROOT_INO,
            drive_id: drive_id.clone(),
            path: String::new(),
            parent_ino: VFS_ROOT_INO,
            name: String::new(),
            item_id: Some("root".to_string()),
            is_dir: true,
            size: 0,
            mode: 0o755,
            read_only: false,
            mtime_ns: now,
            ctime_ns: now,
            atime_ns: now,
            placeholder_state: PlaceholderState::Hydrated,
            cas_qxh: None,
            cas_sha256: None,
            dirty: false,
            remote_drive_id: None,
            remote_item_id: None,
            etag: None,
            quickxorhash: None,
        })?;
        Ok(Self {
            config,
            drive_id,
            graph,
            cas_store: None,
            dirty_dir,
            clean_dir,
            inner: Mutex::new(VfsInner {
                db,
                handles: BTreeMap::new(),
                next_fh: 1,
                hydrations_performed: 0,
                delta_acc: DeltaAccumulator::new(),
            }),
        })
    }

    /// Mounts a `VfsProjection` sharing an explicit `ContentAddressedStore` (e.g. shared across drives).
    pub fn mount_with_cas(
        config: VfsConfig,
        cas_store: Option<Arc<ContentAddressedStore>>,
    ) -> Result<Self, CoreError> {
        let dirty_dir = config.cache_dir.join("dirty");
        let clean_dir = config.cache_dir.join("clean");
        fs::create_dir_all(&dirty_dir)?;
        fs::create_dir_all(&clean_dir)?;

        let drive_id = config.graph_config.drive_target.db_drive_id();
        let mut db = SyncDb::open_for_drive(&config.db_path, &drive_id)?;
        let graph = HttpGraphClient::new(config.graph_config.clone())?;

        // Ensure root inode (ino = 1) exists in SQLite WAL.
        if db.get_vfs_inode(VFS_ROOT_INO)?.is_none() {
            let now = current_time_ns();
            db.upsert_vfs_inode(&VfsInodeRow {
                ino: VFS_ROOT_INO,
                drive_id: drive_id.clone(),
                path: String::new(),
                parent_ino: VFS_ROOT_INO,
                name: String::new(),
                item_id: Some("root".to_string()),
                is_dir: true,
                size: 0,
                mode: 0o755,
                read_only: false,
                mtime_ns: now,
                ctime_ns: now,
                atime_ns: now,
                placeholder_state: PlaceholderState::Hydrated,
                cas_qxh: None,
                cas_sha256: None,
                dirty: false,
                remote_drive_id: None,
                remote_item_id: None,
                etag: None,
                quickxorhash: None,
            })?;
        }

        Ok(Self {
            config,
            drive_id,
            graph,
            cas_store,
            dirty_dir,
            clean_dir,
            inner: Mutex::new(VfsInner {
                db,
                handles: BTreeMap::new(),
                next_fh: 1,
                hydrations_performed: 0,
                delta_acc: DeltaAccumulator::new(),
            }),
        })
    }

    /// Returns a reference to the attached `ContentAddressedStore`, if enabled.
    #[must_use]
    pub fn cas_store(&self) -> Option<&Arc<ContentAddressedStore>> {
        self.cas_store.as_ref()
    }

    /// Returns a reference to the underlying `HttpGraphClient`.
    #[must_use]
    pub fn graph(&self) -> &HttpGraphClient {
        &self.graph
    }

    fn dirty_file_path(&self, ino: u64) -> PathBuf {
        self.dirty_dir.join(format!("ino-{ino}.bin"))
    }

    fn clean_file_path(&self, ino: u64) -> PathBuf {
        self.clean_dir.join(format!("ino-{ino}.bin"))
    }

    fn is_vault_path(&self, rel_path: &str) -> bool {
        self.config
            .vault_keyring
            .as_ref()
            .is_some_and(|r| r.is_path_in_vault(rel_path))
    }

    fn lock_inner(&self) -> Result<std::sync::MutexGuard<'_, VfsInner>, PosixError> {
        self.inner
            .lock()
            .map_err(|_| PosixError::new(PosixErrno::Eio, "VFS state mutex poisoned"))
    }

    // -----------------------------------------------------------------------
    // Core POSIX VFS Operations (FUSE / FileProvider Interface)
    // -----------------------------------------------------------------------

    /// POSIX `lookup(parent_ino, name)` — resolves a child name inside `parent_ino`.
    pub fn lookup(&self, parent_ino: u64, name: &str) -> Result<VfsAttr, PosixError> {
        let guard = self.lock_inner()?;
        let parent = get_inode_or_enoent(&guard.db, parent_ino)?;
        if !parent.is_dir {
            return Err(PosixError::new(
                PosixErrno::Enotdir,
                format!("inode {parent_ino} is not a directory"),
            ));
        }
        if name.is_empty() || name.contains('/') || name.contains('\0') {
            return Err(PosixError::new(
                PosixErrno::Einval,
                format!("invalid lookup name '{name}'"),
            ));
        }
        if name == "." {
            return Ok(row_to_attr(&parent, &guard.db));
        }
        if name == ".." {
            let gp = get_inode_or_enoent(&guard.db, parent.parent_ino)?;
            return Ok(row_to_attr(&gp, &guard.db));
        }
        let child = find_child_in_dir(&guard.db, parent_ino, name)?
            .ok_or_else(|| PosixError::new(PosixErrno::Enoent, format!("'{name}' not found")))?;
        Ok(row_to_attr(&child, &guard.db))
    }

    /// Convenience helper: walks a slash-separated relative path from `VFS_ROOT_INO` using `lookup`.
    pub fn resolve_path(&self, rel_path: &str) -> Result<VfsAttr, PosixError> {
        let norm = normalize_rel_path(rel_path);
        if norm.is_empty() {
            return self.getattr(VFS_ROOT_INO);
        }
        let mut cur = VFS_ROOT_INO;
        let mut last = self.getattr(VFS_ROOT_INO)?;
        for seg in norm.split('/') {
            last = self.lookup(cur, seg)?;
            cur = last.ino;
        }
        Ok(last)
    }

    /// POSIX `getattr(ino)` — returns POSIX metadata for `ino`.
    pub fn getattr(&self, ino: u64) -> Result<VfsAttr, PosixError> {
        let guard = self.lock_inner()?;
        let row = get_inode_or_enoent(&guard.db, ino)?;
        Ok(row_to_attr(&row, &guard.db))
    }

    /// POSIX `readdir(ino, offset)` — lists deterministic sorted directory entries after `offset`.
    ///
    /// Offsets follow standard FUSE convention: `1` = `"."`, `2` = `".."`, `3..` = sorted children.
    /// Pass `offset = 0` to read from the beginning.
    pub fn readdir(&self, ino: u64, offset: u64) -> Result<Vec<VfsDirEntry>, PosixError> {
        let guard = self.lock_inner()?;
        let dir = get_inode_or_enoent(&guard.db, ino)?;
        if !dir.is_dir {
            return Err(PosixError::new(
                PosixErrno::Enotdir,
                format!("inode {ino} is not a directory"),
            ));
        }
        let mut entries = Vec::new();
        entries.push(VfsDirEntry {
            ino: dir.ino,
            offset: 1,
            kind: VfsFileType::Directory,
            name: ".".to_string(),
        });
        entries.push(VfsDirEntry {
            ino: dir.parent_ino,
            offset: 2,
            kind: VfsFileType::Directory,
            name: "..".to_string(),
        });

        let mut children = list_children_of(&guard.db, ino)?;
        children.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.ino.cmp(&b.ino)));
        for (idx, child) in children.into_iter().enumerate() {
            entries.push(VfsDirEntry {
                ino: child.ino,
                offset: 3_u64.saturating_add(idx as u64),
                kind: if child.is_dir {
                    VfsFileType::Directory
                } else {
                    VfsFileType::RegularFile
                },
                name: child.name,
            });
        }

        Ok(entries.into_iter().filter(|e| e.offset > offset).collect())
    }

    /// POSIX `open(ino, flags)` — opens a file handle, enforcing `EISDIR` and `EACCES` on read-only mounts.
    pub fn open(&self, ino: u64, flags: OpenFlags) -> Result<VfsFileHandle, PosixError> {
        let mut guard = self.lock_inner()?;
        let mut row = get_inode_or_enoent(&guard.db, ino)?;
        if row.is_dir {
            return Err(PosixError::new(
                PosixErrno::Eisdir,
                format!("inode {ino} is a directory"),
            ));
        }
        if (flags.is_writable() || flags.is_trunc()) && row.read_only {
            return Err(PosixError::new(
                PosixErrno::Eacces,
                format!("cannot open read-only item '{}' for writing", row.path),
            ));
        }

        if flags.is_trunc() {
            let dirty_path = self.dirty_file_path(ino);
            File::create(&dirty_path).map_err(io_to_posix)?;
            let now = current_time_ns();
            row.size = 0;
            row.dirty = true;
            row.placeholder_state = PlaceholderState::Hydrated;
            row.mtime_ns = now;
            row.ctime_ns = now;
            guard.db.upsert_vfs_inode(&row).map_err(core_to_posix)?;
        }

        let fh = guard.next_fh;
        guard.next_fh = guard.next_fh.saturating_add(1);
        guard.handles.insert(fh, OpenHandleState { ino, flags });
        Ok(VfsFileHandle(fh))
    }

    /// POSIX `read(ino, fh, offset, size)` — reads byte range `[offset .. offset + size]`,
    /// transparently hydrating `CloudOnly` files on demand from live Microsoft Graph (and
    /// decrypting vault items / deduplicating through CAS when enabled).
    pub fn read(
        &self,
        ino: u64,
        fh: VfsFileHandle,
        offset: u64,
        size: usize,
    ) -> Result<Vec<u8>, PosixError> {
        if size == 0 {
            let guard = self.lock_inner()?;
            validate_handle(&guard.handles, ino, fh, true, false)?;
            let row = get_inode_or_enoent(&guard.db, ino)?;
            if row.is_dir {
                return Err(PosixError::new(
                    PosixErrno::Eisdir,
                    format!("inode {ino} is a directory"),
                ));
            }
            return Ok(Vec::new());
        }

        // Fast path: inspect inode & handle under lock; if hydration is needed, release lock during HTTP fetch!
        let needs_hydration_row: Option<VfsInodeRow> = {
            let guard = self.lock_inner()?;
            validate_handle(&guard.handles, ino, fh, true, false)?;
            let row = get_inode_or_enoent(&guard.db, ino)?;
            if row.is_dir {
                return Err(PosixError::new(
                    PosixErrno::Eisdir,
                    format!("inode {ino} is a directory"),
                ));
            }
            if row.dirty {
                let dirty_path = self.dirty_file_path(ino);
                return read_file_range(&dirty_path, offset, size);
            }
            let cached_ready = if !row.placeholder_state.is_cloud_only() {
                if let (Some(cas), Some(qxh), Some(sha)) =
                    (&self.cas_store, &row.cas_qxh, &row.cas_sha256)
                {
                    let key = CasKey {
                        quickxorhash: qxh.clone(),
                        sha256_hex: sha.clone(),
                    };
                    if cas.blob_exists(&key).unwrap_or(false) {
                        return cas.get_range(&key, offset, size).map_err(core_to_posix);
                    }
                    false
                } else {
                    let clean_path = self.clean_file_path(ino);
                    if clean_path.is_file() {
                        return read_file_range(&clean_path, offset, size);
                    }
                    false
                }
            } else {
                false
            };

            if cached_ready {
                None
            } else {
                Some(row)
            }
        };

        if let Some(row_to_hydrate) = needs_hydration_row {
            let bytes = self.fetch_remote_plaintext(&row_to_hydrate)?;
            let slice = slice_bytes(&bytes, offset, size);

            // Persist hydrated content into CAS or local clean cache, then update SQLite WAL!
            let cas_key = if let Some(ref cas) = self.cas_store {
                let info = cas
                    .put_and_attach(&self.drive_id, &row_to_hydrate.path, &bytes)
                    .map_err(core_to_posix)?;
                Some(info.key)
            } else {
                let clean_path = self.clean_file_path(ino);
                write_file_atomic(&clean_path, &bytes).map_err(io_to_posix)?;
                None
            };

            let mut guard = self.lock_inner()?;
            if let Some(mut fresh) = guard.db.get_vfs_inode(ino).map_err(core_to_posix)? {
                if !fresh.dirty {
                    let now = current_time_ns();
                    fresh.placeholder_state = PlaceholderState::Hydrated;
                    fresh.size = bytes.len() as u64;
                    fresh.atime_ns = now;
                    fresh.quickxorhash = Some(quickxorhash_base64(&bytes));
                    if let Some(key) = cas_key {
                        fresh.cas_qxh = Some(key.quickxorhash);
                        fresh.cas_sha256 = Some(key.sha256_hex);
                    }
                    guard.db.upsert_vfs_inode(&fresh).map_err(core_to_posix)?;
                    guard.hydrations_performed = guard.hydrations_performed.saturating_add(1);
                }
            }
            return Ok(slice);
        }

        Ok(Vec::new())
    }

    /// POSIX `create(parent_ino, name, mode)` — creates a new file and opens a writable handle,
    /// enforcing OneDrive filename policy (`EINVAL`), case-insensitive `EEXIST`, and read-only `EACCES`.
    pub fn create(
        &self,
        parent_ino: u64,
        name: &str,
        mode: u32,
    ) -> Result<(VfsAttr, VfsFileHandle), PosixError> {
        validate_vfs_name(name)?;
        let mut guard = self.lock_inner()?;
        let parent = get_inode_or_enoent(&guard.db, parent_ino)?;
        if !parent.is_dir {
            return Err(PosixError::new(
                PosixErrno::Enotdir,
                format!("parent inode {parent_ino} is not a directory"),
            ));
        }
        if parent.read_only {
            return Err(PosixError::new(
                PosixErrno::Eacces,
                format!(
                    "cannot create '{name}' inside read-only directory '{}'",
                    parent.path
                ),
            ));
        }
        if find_child_in_dir(&guard.db, parent_ino, name)?.is_some() {
            return Err(PosixError::new(
                PosixErrno::Eexist,
                format!("entry '{name}' already exists in '{}'", parent.path),
            ));
        }

        let rel_path = join_rel_path(&parent.path, name);
        let ino = guard.db.next_vfs_ino().map_err(core_to_posix)?;
        let now = current_time_ns();
        let effective_mode = if mode == 0 { 0o644 } else { mode & 0o777 };

        let dirty_path = self.dirty_file_path(ino);
        File::create(&dirty_path).map_err(io_to_posix)?;

        let row = VfsInodeRow {
            ino,
            drive_id: self.drive_id.clone(),
            path: rel_path,
            parent_ino,
            name: name.to_string(),
            item_id: None,
            is_dir: false,
            size: 0,
            mode: effective_mode,
            read_only: false,
            mtime_ns: now,
            ctime_ns: now,
            atime_ns: now,
            placeholder_state: PlaceholderState::Hydrated,
            cas_qxh: None,
            cas_sha256: None,
            dirty: true,
            remote_drive_id: parent.remote_drive_id.clone(),
            remote_item_id: None,
            etag: None,
            quickxorhash: None,
        };
        guard.db.upsert_vfs_inode(&row).map_err(core_to_posix)?;

        let fh = guard.next_fh;
        guard.next_fh = guard.next_fh.saturating_add(1);
        guard.handles.insert(
            fh,
            OpenHandleState {
                ino,
                flags: OpenFlags::RDWR.union(OpenFlags::CREATE),
            },
        );

        let attr = row_to_attr(&row, &guard.db);
        Ok((attr, VfsFileHandle(fh)))
    }

    /// POSIX `write(ino, fh, offset, data)` — writes into the dirty writeback cache with strict
    /// copy-on-write isolation from shared CAS blobs, enforcing `EACCES`, `EBADF`, and `EISDIR`.
    pub fn write(
        &self,
        ino: u64,
        fh: VfsFileHandle,
        offset: u64,
        data: &[u8],
    ) -> Result<usize, PosixError> {
        let (flags, cow_source) = {
            let guard = self.lock_inner()?;
            let flags = validate_handle(&guard.handles, ino, fh, false, true)?;
            let row = get_inode_or_enoent(&guard.db, ino)?;
            if row.is_dir {
                return Err(PosixError::new(
                    PosixErrno::Eisdir,
                    format!("inode {ino} is a directory"),
                ));
            }
            if row.read_only {
                return Err(PosixError::new(
                    PosixErrno::Eacces,
                    format!("cannot write to read-only item '{}'", row.path),
                ));
            }
            let cow = if !row.dirty { Some(row) } else { None };
            (flags, cow)
        };

        // If transitioning from clean/CAS/CloudOnly -> dirty, prepare independent CoW dirty buffer!
        if let Some(row) = cow_source {
            let base_bytes = self.load_current_clean_bytes(&row)?;
            let dirty_path = self.dirty_file_path(ino);
            write_file_atomic(&dirty_path, &base_bytes).map_err(io_to_posix)?;
        }

        let mut guard = self.lock_inner()?;
        validate_handle(&guard.handles, ino, fh, false, true)?;
        let mut row = get_inode_or_enoent(&guard.db, ino)?;
        if row.read_only {
            return Err(PosixError::new(
                PosixErrno::Eacces,
                format!("cannot write to read-only item '{}'", row.path),
            ));
        }

        let dirty_path = self.dirty_file_path(ino);
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&dirty_path)
            .map_err(io_to_posix)?;
        let current_len = file.metadata().map_err(io_to_posix)?.len();
        let write_offset = if flags.is_append() {
            current_len
        } else {
            offset
        };
        if write_offset > current_len {
            file.set_len(write_offset).map_err(io_to_posix)?;
        }
        file.seek(SeekFrom::Start(write_offset))
            .map_err(io_to_posix)?;
        file.write_all(data).map_err(io_to_posix)?;
        let new_len = file.metadata().map_err(io_to_posix)?.len();

        let now = current_time_ns();
        row.dirty = true;
        row.placeholder_state = PlaceholderState::Hydrated;
        row.size = new_len;
        row.mtime_ns = now;
        row.ctime_ns = now;
        guard.db.upsert_vfs_inode(&row).map_err(core_to_posix)?;
        Ok(data.len())
    }

    /// POSIX `truncate(ino, new_size)` — resizes a file via copy-on-write dirty cache,
    /// zero-extending on grow or shrinking on truncate.
    pub fn truncate(&self, ino: u64, new_size: u64) -> Result<VfsAttr, PosixError> {
        let cow_source = {
            let guard = self.lock_inner()?;
            let row = get_inode_or_enoent(&guard.db, ino)?;
            if row.is_dir {
                return Err(PosixError::new(
                    PosixErrno::Eisdir,
                    format!("cannot truncate directory inode {ino}"),
                ));
            }
            if row.read_only {
                return Err(PosixError::new(
                    PosixErrno::Eacces,
                    format!("cannot truncate read-only item '{}'", row.path),
                ));
            }
            if !row.dirty {
                Some(row)
            } else {
                None
            }
        };

        if let Some(row) = cow_source {
            let base_bytes = if new_size == 0 {
                Vec::new()
            } else {
                self.load_current_clean_bytes(&row)?
            };
            let dirty_path = self.dirty_file_path(ino);
            write_file_atomic(&dirty_path, &base_bytes).map_err(io_to_posix)?;
        }

        let mut guard = self.lock_inner()?;
        let mut row = get_inode_or_enoent(&guard.db, ino)?;
        let dirty_path = self.dirty_file_path(ino);
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&dirty_path)
            .map_err(io_to_posix)?;
        file.set_len(new_size).map_err(io_to_posix)?;
        file.sync_all().map_err(io_to_posix)?;

        let now = current_time_ns();
        row.dirty = true;
        row.placeholder_state = PlaceholderState::Hydrated;
        row.size = new_size;
        row.mtime_ns = now;
        row.ctime_ns = now;
        guard.db.upsert_vfs_inode(&row).map_err(core_to_posix)?;
        enqueue_upload_op(&mut guard.db, &row)?;
        Ok(row_to_attr(&row, &guard.db))
    }

    /// POSIX `mkdir(parent_ino, name, mode)` — creates a directory inode and enqueues remote mkdir.
    pub fn mkdir(&self, parent_ino: u64, name: &str, mode: u32) -> Result<VfsAttr, PosixError> {
        validate_vfs_name(name)?;
        let mut guard = self.lock_inner()?;
        let parent = get_inode_or_enoent(&guard.db, parent_ino)?;
        if !parent.is_dir {
            return Err(PosixError::new(
                PosixErrno::Enotdir,
                format!("parent inode {parent_ino} is not a directory"),
            ));
        }
        if parent.read_only {
            return Err(PosixError::new(
                PosixErrno::Eacces,
                format!(
                    "cannot mkdir '{name}' inside read-only directory '{}'",
                    parent.path
                ),
            ));
        }
        if find_child_in_dir(&guard.db, parent_ino, name)?.is_some() {
            return Err(PosixError::new(
                PosixErrno::Eexist,
                format!("entry '{name}' already exists"),
            ));
        }

        let rel_path = join_rel_path(&parent.path, name);
        let ino = guard.db.next_vfs_ino().map_err(core_to_posix)?;
        let now = current_time_ns();
        let effective_mode = if mode == 0 { 0o755 } else { mode & 0o777 };

        let row = VfsInodeRow {
            ino,
            drive_id: self.drive_id.clone(),
            path: rel_path.clone(),
            parent_ino,
            name: name.to_string(),
            item_id: None,
            is_dir: true,
            size: 0,
            mode: effective_mode,
            read_only: false,
            mtime_ns: now,
            ctime_ns: now,
            atime_ns: now,
            placeholder_state: PlaceholderState::Hydrated,
            cas_qxh: None,
            cas_sha256: None,
            dirty: false,
            remote_drive_id: parent.remote_drive_id.clone(),
            remote_item_id: None,
            etag: None,
            quickxorhash: None,
        };
        guard.db.upsert_vfs_inode(&row).map_err(core_to_posix)?;
        guard
            .db
            .enqueue_vfs_pending_op(&VfsPendingOpRow {
                op_id: 0,
                drive_id: self.drive_id.clone(),
                ino,
                op_kind: "mkdir".to_string(),
                path: rel_path,
                old_path: None,
                item_id: None,
                remote_drive_id: parent.remote_drive_id,
                remote_item_id: None,
                enqueued_at_ns: now,
            })
            .map_err(core_to_posix)?;
        Ok(row_to_attr(&row, &guard.db))
    }

    /// POSIX `rmdir(parent_ino, name)` — removes an empty directory, enforcing `ENOTEMPTY`, `ENOTDIR`, and `EACCES`.
    pub fn rmdir(&self, parent_ino: u64, name: &str) -> Result<(), PosixError> {
        let mut guard = self.lock_inner()?;
        let parent = get_inode_or_enoent(&guard.db, parent_ino)?;
        if !parent.is_dir {
            return Err(PosixError::new(
                PosixErrno::Enotdir,
                format!("parent inode {parent_ino} is not a directory"),
            ));
        }
        if parent.read_only {
            return Err(PosixError::new(
                PosixErrno::Eacces,
                format!(
                    "cannot rmdir '{name}' inside read-only directory '{}'",
                    parent.path
                ),
            ));
        }
        let target = find_child_in_dir(&guard.db, parent_ino, name)?
            .ok_or_else(|| PosixError::new(PosixErrno::Enoent, format!("'{name}' not found")))?;
        if !target.is_dir {
            return Err(PosixError::new(
                PosixErrno::Enotdir,
                format!("'{}' is not a directory", target.path),
            ));
        }
        if target.read_only {
            return Err(PosixError::new(
                PosixErrno::Eacces,
                format!("cannot rmdir read-only directory '{}'", target.path),
            ));
        }
        let children = list_children_of(&guard.db, target.ino)?;
        if !children.is_empty() {
            return Err(PosixError::new(
                PosixErrno::Enotempty,
                format!("directory '{}' is not empty", target.path),
            ));
        }

        let _ = guard
            .db
            .remove_vfs_pending_ops_for_ino(target.ino)
            .map_err(core_to_posix)?;
        guard
            .db
            .delete_vfs_inode(target.ino)
            .map_err(core_to_posix)?;
        if let Some(ref item_id) = target.item_id {
            guard
                .db
                .enqueue_vfs_pending_op(&VfsPendingOpRow {
                    op_id: 0,
                    drive_id: self.drive_id.clone(),
                    ino: target.ino,
                    op_kind: "delete".to_string(),
                    path: target.path,
                    old_path: None,
                    item_id: Some(item_id.clone()),
                    remote_drive_id: target.remote_drive_id,
                    remote_item_id: target.remote_item_id,
                    enqueued_at_ns: current_time_ns(),
                })
                .map_err(core_to_posix)?;
        }
        Ok(())
    }

    /// POSIX `unlink(parent_ino, name)` — deletes a file, detaching CAS refs and enqueueing remote delete.
    pub fn unlink(&self, parent_ino: u64, name: &str) -> Result<(), PosixError> {
        let mut guard = self.lock_inner()?;
        let parent = get_inode_or_enoent(&guard.db, parent_ino)?;
        if !parent.is_dir {
            return Err(PosixError::new(
                PosixErrno::Enotdir,
                format!("parent inode {parent_ino} is not a directory"),
            ));
        }
        if parent.read_only {
            return Err(PosixError::new(
                PosixErrno::Eacces,
                format!(
                    "cannot unlink '{name}' inside read-only directory '{}'",
                    parent.path
                ),
            ));
        }
        let target = find_child_in_dir(&guard.db, parent_ino, name)?
            .ok_or_else(|| PosixError::new(PosixErrno::Enoent, format!("'{name}' not found")))?;
        if target.is_dir {
            return Err(PosixError::new(
                PosixErrno::Eisdir,
                format!("cannot unlink directory '{}'", target.path),
            ));
        }
        if target.read_only {
            return Err(PosixError::new(
                PosixErrno::Eacces,
                format!("cannot unlink read-only file '{}'", target.path),
            ));
        }

        let _ = fs::remove_file(self.dirty_file_path(target.ino));
        let _ = fs::remove_file(self.clean_file_path(target.ino));
        if let Some(ref cas) = self.cas_store {
            let _ = cas.detach_ref(&self.drive_id, &target.path);
        }
        let _ = guard
            .db
            .remove_vfs_pending_ops_for_ino(target.ino)
            .map_err(core_to_posix)?;
        guard
            .db
            .delete_vfs_inode(target.ino)
            .map_err(core_to_posix)?;
        if let Some(ref item_id) = target.item_id {
            guard
                .db
                .enqueue_vfs_pending_op(&VfsPendingOpRow {
                    op_id: 0,
                    drive_id: self.drive_id.clone(),
                    ino: target.ino,
                    op_kind: "delete".to_string(),
                    path: target.path,
                    old_path: None,
                    item_id: Some(item_id.clone()),
                    remote_drive_id: target.remote_drive_id,
                    remote_item_id: target.remote_item_id,
                    enqueued_at_ns: current_time_ns(),
                })
                .map_err(core_to_posix)?;
        }
        Ok(())
    }

    /// POSIX `rename(old_parent_ino, old_name, new_parent_ino, new_name)` — renames/moves files or
    /// directory subtrees atomically in SQLite WAL, enforcing POSIX & OneDrive invariants.
    pub fn rename(
        &self,
        old_parent_ino: u64,
        old_name: &str,
        new_parent_ino: u64,
        new_name: &str,
    ) -> Result<(), PosixError> {
        validate_vfs_name(new_name)?;
        let mut guard = self.lock_inner()?;
        let old_parent = get_inode_or_enoent(&guard.db, old_parent_ino)?;
        let new_parent = get_inode_or_enoent(&guard.db, new_parent_ino)?;
        if !old_parent.is_dir || !new_parent.is_dir {
            return Err(PosixError::new(
                PosixErrno::Enotdir,
                "rename parent inode is not a directory",
            ));
        }
        if old_parent.read_only || new_parent.read_only {
            return Err(PosixError::new(
                PosixErrno::Eacces,
                "cannot rename into or out of a read-only directory",
            ));
        }

        let mut src = find_child_in_dir(&guard.db, old_parent_ino, old_name)?.ok_or_else(|| {
            PosixError::new(PosixErrno::Enoent, format!("'{old_name}' not found"))
        })?;
        if src.read_only {
            return Err(PosixError::new(
                PosixErrno::Eacces,
                format!("cannot rename read-only item '{}'", src.path),
            ));
        }
        if old_parent_ino == new_parent_ino && src.name == new_name {
            return Ok(());
        }

        // Reject moving a directory into itself or any of its descendants.
        if src.is_dir && is_descendant_or_self(&guard.db, src.ino, new_parent_ino)? {
            return Err(PosixError::new(
                PosixErrno::Einval,
                format!("cannot move directory '{}' into its own subtree", src.path),
            ));
        }

        let new_path = join_rel_path(&new_parent.path, new_name);
        let old_path = src.path.clone();

        // Check destination collision (ignoring case-only rename of the exact same inode!).
        if let Some(dest) = find_child_in_dir(&guard.db, new_parent_ino, new_name)? {
            if dest.ino != src.ino {
                if dest.read_only {
                    return Err(PosixError::new(
                        PosixErrno::Eacces,
                        format!("cannot overwrite read-only destination '{}'", dest.path),
                    ));
                }
                if src.is_dir && !dest.is_dir {
                    return Err(PosixError::new(
                        PosixErrno::Enotdir,
                        format!("cannot replace file '{}' with directory", dest.path),
                    ));
                }
                if !src.is_dir && dest.is_dir {
                    return Err(PosixError::new(
                        PosixErrno::Eisdir,
                        format!("cannot replace directory '{}' with file", dest.path),
                    ));
                }
                if dest.is_dir && !list_children_of(&guard.db, dest.ino)?.is_empty() {
                    return Err(PosixError::new(
                        PosixErrno::Enotempty,
                        format!("destination directory '{}' is not empty", dest.path),
                    ));
                }
                // Evict replaced destination cleanly.
                let _ = fs::remove_file(self.dirty_file_path(dest.ino));
                let _ = fs::remove_file(self.clean_file_path(dest.ino));
                if let Some(ref cas) = self.cas_store {
                    let _ = cas.detach_ref(&self.drive_id, &dest.path);
                }
                let _ = guard
                    .db
                    .remove_vfs_pending_ops_for_ino(dest.ino)
                    .map_err(core_to_posix)?;
                guard.db.delete_vfs_inode(dest.ino).map_err(core_to_posix)?;
                if let Some(ref dest_id) = dest.item_id {
                    guard
                        .db
                        .enqueue_vfs_pending_op(&VfsPendingOpRow {
                            op_id: 0,
                            drive_id: self.drive_id.clone(),
                            ino: dest.ino,
                            op_kind: "delete".to_string(),
                            path: dest.path,
                            old_path: None,
                            item_id: Some(dest_id.clone()),
                            remote_drive_id: dest.remote_drive_id,
                            remote_item_id: dest.remote_item_id,
                            enqueued_at_ns: current_time_ns(),
                        })
                        .map_err(core_to_posix)?;
                }
            }
        }

        let now = current_time_ns();
        src.parent_ino = new_parent_ino;
        src.name = new_name.to_string();
        src.path = new_path.clone();
        src.ctime_ns = now;
        guard.db.upsert_vfs_inode(&src).map_err(core_to_posix)?;

        // Rebind CAS ref for moved file.
        if !src.is_dir {
            if let Some(ref cas) = self.cas_store {
                if let (Some(ref qxh), Some(ref sha)) = (&src.cas_qxh, &src.cas_sha256) {
                    let key = CasKey {
                        quickxorhash: qxh.clone(),
                        sha256_hex: sha.clone(),
                    };
                    let _ = cas.detach_ref(&self.drive_id, &old_path);
                    let _ = cas.attach_ref(&self.drive_id, &new_path, &key);
                }
            }
        } else {
            // Rewrite every descendant path under the renamed directory!
            let all_inodes = guard.db.list_vfs_inodes().map_err(core_to_posix)?;
            let prefix = format!("{old_path}/");
            for mut desc in all_inodes {
                if let Some(suffix) = desc.path.strip_prefix(&prefix) {
                    let old_desc_path = desc.path.clone();
                    let updated_path = format!("{new_path}/{suffix}");
                    desc.path = updated_path.clone();
                    desc.ctime_ns = now;
                    guard.db.upsert_vfs_inode(&desc).map_err(core_to_posix)?;
                    if !desc.is_dir {
                        if let Some(ref cas) = self.cas_store {
                            if let (Some(ref qxh), Some(ref sha)) =
                                (&desc.cas_qxh, &desc.cas_sha256)
                            {
                                let key = CasKey {
                                    quickxorhash: qxh.clone(),
                                    sha256_hex: sha.clone(),
                                };
                                let _ = cas.detach_ref(&self.drive_id, &old_desc_path);
                                let _ = cas.attach_ref(&self.drive_id, &updated_path, &key);
                            }
                        }
                    }
                }
            }
        }

        if let Some(ref item_id) = src.item_id {
            guard
                .db
                .enqueue_vfs_pending_op(&VfsPendingOpRow {
                    op_id: 0,
                    drive_id: self.drive_id.clone(),
                    ino: src.ino,
                    op_kind: "rename".to_string(),
                    path: new_path,
                    old_path: Some(old_path),
                    item_id: Some(item_id.clone()),
                    remote_drive_id: src.remote_drive_id,
                    remote_item_id: src.remote_item_id,
                    enqueued_at_ns: now,
                })
                .map_err(core_to_posix)?;
        } else if src.dirty {
            enqueue_upload_op(&mut guard.db, &src)?;
        }
        Ok(())
    }

    /// POSIX `flush(ino, fh)` — fsyncs any dirty writeback buffer and enqueues an async upload op.
    pub fn flush(&self, ino: u64, fh: VfsFileHandle) -> Result<(), PosixError> {
        let mut guard = self.lock_inner()?;
        validate_handle(&guard.handles, ino, fh, false, false)?;
        let row = get_inode_or_enoent(&guard.db, ino)?;
        if row.dirty {
            let dirty_path = self.dirty_file_path(ino);
            if dirty_path.is_file() {
                let f = File::open(&dirty_path).map_err(io_to_posix)?;
                f.sync_all().map_err(io_to_posix)?;
            }
            enqueue_upload_op(&mut guard.db, &row)?;
        }
        Ok(())
    }

    /// POSIX `fsync(ino, fh)` — durable sync of dirty writeback buffer + upload queue enqueue.
    pub fn fsync(&self, ino: u64, fh: VfsFileHandle) -> Result<(), PosixError> {
        self.flush(ino, fh)
    }

    /// POSIX `release(ino, fh)` — flushes dirty state and closes the open file handle.
    pub fn release(&self, ino: u64, fh: VfsFileHandle) -> Result<(), PosixError> {
        self.flush(ino, fh)?;
        let mut guard = self.lock_inner()?;
        guard.handles.remove(&fh.0);
        Ok(())
    }

    /// Dehydrates a clean `Hydrated` VFS file back to `CloudOnly` (refusing dirty or directory inodes).
    pub fn dehydrate_inode(&self, ino: u64) -> Result<(), PosixError> {
        let mut guard = self.lock_inner()?;
        let mut row = get_inode_or_enoent(&guard.db, ino)?;
        if row.is_dir {
            return Err(PosixError::new(
                PosixErrno::Eisdir,
                format!("cannot dehydrate directory '{}'", row.path),
            ));
        }
        if row.dirty {
            return Err(PosixError::new(
                PosixErrno::Eacces,
                format!("refusing to dehydrate dirty unsynced file '{}'", row.path),
            ));
        }
        if row.item_id.is_none() && row.remote_item_id.is_none() {
            return Err(PosixError::new(
                PosixErrno::Eacces,
                format!("refusing to dehydrate unuploaded local file '{}'", row.path),
            ));
        }
        let _ = fs::remove_file(self.clean_file_path(ino));
        if let Some(ref cas) = self.cas_store {
            let _ = cas.detach_ref(&self.drive_id, &row.path);
        }
        row.placeholder_state = PlaceholderState::CLOUD_ONLY;
        row.cas_qxh = None;
        row.cas_sha256 = None;
        guard.db.upsert_vfs_inode(&row).map_err(core_to_posix)?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Live Microsoft Graph Projection, SharedWithMe Mounting, & Async Flush
    // -----------------------------------------------------------------------

    /// Pulls `/delta` from live Microsoft Graph and projects remote items into the SQLite VFS inode tree.
    ///
    /// - New remote files are projected as `CloudOnly` placeholders (0 bytes downloaded until `read()`!).
    /// - Dirty local writeback buffers are strictly preserved and never overwritten!
    pub fn sync_metadata(&self) -> Result<VfsRefreshReport, CoreError> {
        let mut guard = self.lock_inner()?;
        let cursor = guard.db.get_delta_link()?;
        let mut acc = guard.delta_acc.clone();
        let summary = match self.graph.fetch_delta_into(&mut acc, cursor.as_deref()) {
            Ok(s) => s,
            Err(CoreError::ResyncRequired { .. }) => {
                acc = DeltaAccumulator::new();
                self.graph.fetch_delta_into(&mut acc, None)?
            }
            Err(e) => return Err(e),
        };

        let mut report = VfsRefreshReport {
            delta_pages: summary.pages_fetched,
            items_projected: 0,
            tombstones_applied: 0,
            dirty_preserved: 0,
        };

        // Decode vault paths if vault keyring is attached.
        let mut active_by_plain: BTreeMap<String, (DriveItem, Option<String>)> = BTreeMap::new();
        for item in acc.items_by_id.values() {
            if item.is_root() || item.is_deleted() {
                continue;
            }
            let Some(raw_path) = item.validated_relative_path()? else {
                continue;
            };
            if let Some(ref ring) = self.config.vault_keyring {
                if ring.is_path_in_vault(&raw_path) {
                    let plain = ring.decrypt_rel_path(&raw_path)?;
                    active_by_plain.insert(plain, (item.clone(), Some(raw_path)));
                    continue;
                }
            }
            active_by_plain.insert(raw_path, (item.clone(), None));
        }

        // First project directories (shallowest first), then files!
        let mut dirs: Vec<(String, DriveItem, Option<String>)> = Vec::new();
        let mut files: Vec<(String, DriveItem, Option<String>)> = Vec::new();
        for (plain, (di, enc)) in active_by_plain {
            if di.folder.is_some() && di.file.is_none() {
                dirs.push((plain, di, enc));
            } else {
                files.push((plain, di, enc));
            }
        }
        dirs.sort_by(|a, b| {
            a.0.matches('/')
                .count()
                .cmp(&b.0.matches('/').count())
                .then_with(|| a.0.cmp(&b.0))
        });

        let mut projected_paths: BTreeSet<String> = BTreeSet::new();
        let now = current_time_ns();

        for (plain, di, enc_path) in dirs {
            projected_paths.insert(plain.clone());
            let parent_ino = ensure_vfs_parent_dirs(&mut guard.db, &self.drive_id, &plain, false)?;
            let name = plain.rsplit('/').next().unwrap_or(&plain).to_string();
            let existing = find_inode_by_path(&guard.db, &plain)?;
            let ino = match existing {
                Some(row) => row.ino,
                None => guard.db.next_vfs_ino()?,
            };
            guard.db.upsert_vfs_inode(&VfsInodeRow {
                ino,
                drive_id: self.drive_id.clone(),
                path: plain.clone(),
                parent_ino,
                name,
                item_id: Some(di.id.clone()),
                is_dir: true,
                size: 0,
                mode: 0o755,
                read_only: false,
                mtime_ns: now,
                ctime_ns: now,
                atime_ns: now,
                placeholder_state: PlaceholderState::Hydrated,
                cas_qxh: None,
                cas_sha256: None,
                dirty: false,
                remote_drive_id: None,
                remote_item_id: None,
                etag: di.etag.clone(),
                quickxorhash: None,
            })?;
            if let (Some(ring), Some(remote_p)) = (&self.config.vault_keyring, enc_path) {
                guard.db.upsert_vault_item_meta(&VaultItemMeta {
                    item_id: di.id.clone(),
                    remote_path: remote_p,
                    remote_ciphertext_qxh: String::new(),
                    key_id_hex: ring.active_key().key_id_hex(),
                })?;
            }
            report.items_projected += 1;
        }

        for (plain, di, enc_path) in files {
            projected_paths.insert(plain.clone());
            let parent_ino = ensure_vfs_parent_dirs(&mut guard.db, &self.drive_id, &plain, false)?;
            let name = plain.rsplit('/').next().unwrap_or(&plain).to_string();
            let existing = find_inode_by_path(&guard.db, &plain)?;

            if let Some(ref ex) = existing {
                if ex.dirty {
                    report.dirty_preserved += 1;
                    continue;
                }
            }

            let unchanged = existing.as_ref().is_some_and(|ex| {
                ex.item_id.as_deref() == Some(di.id.as_str())
                    && ex.etag == di.etag
                    && !ex.placeholder_state.is_cloud_only()
            });

            if let (Some(ring), Some(remote_p)) = (&self.config.vault_keyring, enc_path) {
                guard.db.upsert_vault_item_meta(&VaultItemMeta {
                    item_id: di.id.clone(),
                    remote_path: remote_p,
                    remote_ciphertext_qxh: di.quick_xor_hash().unwrap_or_default().to_string(),
                    key_id_hex: ring.active_key().key_id_hex(),
                })?;
            }

            if unchanged {
                report.items_projected += 1;
                continue;
            }

            let (ino, existing_cas_qxh, existing_cas_sha) = match existing {
                Some(row) => (row.ino, row.cas_qxh, row.cas_sha256),
                None => (guard.db.next_vfs_ino()?, None, None),
            };
            // Remote content changed or newly discovered: mark CloudOnly until read() hydrates it!
            let _ = fs::remove_file(self.clean_file_path(ino));
            let _ = (existing_cas_qxh, existing_cas_sha);
            guard.db.upsert_vfs_inode(&VfsInodeRow {
                ino,
                drive_id: self.drive_id.clone(),
                path: plain,
                parent_ino,
                name,
                item_id: Some(di.id.clone()),
                is_dir: false,
                size: di.size.unwrap_or(0),
                mode: 0o644,
                read_only: false,
                mtime_ns: now,
                ctime_ns: now,
                atime_ns: now,
                placeholder_state: PlaceholderState::CLOUD_ONLY,
                cas_qxh: None,
                cas_sha256: None,
                dirty: false,
                remote_drive_id: None,
                remote_item_id: None,
                etag: di.etag.clone(),
                quickxorhash: di.quick_xor_hash().map(String::from),
            })?;
            report.items_projected += 1;
        }

        // Apply remote tombstones to non-dirty, non-shared inodes that disappeared from Graph.
        let shared_prefix = normalize_rel_path(&self.config.shared_mount_prefix);
        let all_inodes = guard.db.list_vfs_inodes()?;
        for row in all_inodes.into_iter().rev() {
            if row.ino == VFS_ROOT_INO
                || row.dirty
                || row.remote_drive_id.is_some()
                || (!shared_prefix.is_empty()
                    && (row.path == shared_prefix
                        || row.path.starts_with(&format!("{shared_prefix}/"))))
            {
                continue;
            }
            if row.item_id.is_some() && !projected_paths.contains(&row.path) {
                let _ = fs::remove_file(self.clean_file_path(row.ino));
                if let Some(ref cas) = self.cas_store {
                    let _ = cas.detach_ref(&self.drive_id, &row.path);
                }
                guard.db.delete_vfs_inode(row.ino)?;
                report.tombstones_applied += 1;
            }
        }

        guard.delta_acc = acc;
        guard.db.set_delta_link(Some(&summary.delta_link))?;
        Ok(report)
    }

    /// Discovers `/me/drive/sharedWithMe` items from Microsoft Graph and projects them under
    /// `config.shared_mount_prefix` (default `"SharedWithMe/"`), preserving `read_only` permissions
    /// so read-only shared items strictly return `PosixErrno::EACCES` on mutating POSIX calls.
    pub fn mount_shared_with_me(&self) -> Result<Vec<SharedMountRecord>, CoreError> {
        let shared_items = self.graph.list_shared_with_me()?;
        let prefix = normalize_rel_path(&self.config.shared_mount_prefix);
        let mut records = Vec::with_capacity(shared_items.len());
        let now = current_time_ns();

        for item in shared_items {
            let mount_path = if prefix.is_empty() {
                item.name.clone()
            } else {
                format!("{prefix}/{}", item.name)
            };
            let is_ro = item.permission.is_read_only();

            let rec = SharedMountRecord {
                mount_path: mount_path.clone(),
                remote_drive_id: item.remote_drive_id.clone(),
                remote_item_id: item.remote_item_id.clone(),
                name: item.name.clone(),
                is_dir: item.is_dir,
                read_only: is_ro,
                owner_display_name: item.owner_display_name.clone(),
                etag: item.etag.clone(),
                quickxorhash: item.quickxorhash.clone(),
                size: item.size,
                mounted_at_ns: now,
            };

            let folder_children = if item.is_dir {
                let remote_client = self.graph.for_drive_target(DriveTarget::Drive {
                    drive_id: item.remote_drive_id.clone(),
                })?;
                remote_client.list_children_by_id(&item.remote_item_id)?
            } else {
                Vec::new()
            };

            let mut guard = self.lock_inner()?;
            guard.db.upsert_shared_mount(&rec)?;
            let parent_ino =
                ensure_vfs_parent_dirs(&mut guard.db, &self.drive_id, &mount_path, false)?;
            let ino = match find_inode_by_path(&guard.db, &mount_path)? {
                Some(ex) => ex.ino,
                None => guard.db.next_vfs_ino()?,
            };
            guard.db.upsert_vfs_inode(&VfsInodeRow {
                ino,
                drive_id: self.drive_id.clone(),
                path: mount_path.clone(),
                parent_ino,
                name: item.name.clone(),
                item_id: Some(item.remote_item_id.clone()),
                is_dir: item.is_dir,
                size: item.size,
                mode: if item.is_dir {
                    if is_ro {
                        0o555
                    } else {
                        0o755
                    }
                } else if is_ro {
                    0o444
                } else {
                    0o644
                },
                read_only: is_ro,
                mtime_ns: now,
                ctime_ns: now,
                atime_ns: now,
                placeholder_state: if item.is_dir {
                    PlaceholderState::Hydrated
                } else {
                    PlaceholderState::CLOUD_ONLY
                },
                cas_qxh: None,
                cas_sha256: None,
                dirty: false,
                remote_drive_id: Some(item.remote_drive_id.clone()),
                remote_item_id: Some(item.remote_item_id.clone()),
                etag: item.etag.clone(),
                quickxorhash: item.quickxorhash.clone(),
            })?;

            for child in folder_children {
                let child_path = format!("{mount_path}/{}", child.name);
                let child_is_dir = child.folder.is_some() && child.file.is_none();
                let child_ino = match find_inode_by_path(&guard.db, &child_path)? {
                    Some(ex) => ex.ino,
                    None => guard.db.next_vfs_ino()?,
                };
                guard.db.upsert_vfs_inode(&VfsInodeRow {
                    ino: child_ino,
                    drive_id: self.drive_id.clone(),
                    path: child_path,
                    parent_ino: ino,
                    name: child.name.clone(),
                    item_id: Some(child.id.clone()),
                    is_dir: child_is_dir,
                    size: child.size.unwrap_or(0),
                    mode: if child_is_dir {
                        if is_ro {
                            0o555
                        } else {
                            0o755
                        }
                    } else if is_ro {
                        0o444
                    } else {
                        0o644
                    },
                    read_only: is_ro,
                    mtime_ns: now,
                    ctime_ns: now,
                    atime_ns: now,
                    placeholder_state: if child_is_dir {
                        PlaceholderState::Hydrated
                    } else {
                        PlaceholderState::CLOUD_ONLY
                    },
                    cas_qxh: None,
                    cas_sha256: None,
                    dirty: false,
                    remote_drive_id: Some(item.remote_drive_id.clone()),
                    remote_item_id: Some(child.id.clone()),
                    etag: child.etag.clone(),
                    quickxorhash: child.quick_xor_hash().map(String::from),
                })?;
            }

            records.push(rec);
        }

        Ok(records)
    }

    /// Drains the persistent SQLite `vfs_pending_ops` writeback queue against live Microsoft Graph.
    ///
    /// - Encrypts vault files (`ODV1` + HMAC filename) before upload when `vault_keyring` covers the path.
    /// - Routes read-write `sharedWithMe` edits to `/drives/{remote_drive_id}/items/{remote_item_id}`.
    /// - On `HTTP 423 Locked` (Office co-authoring lock), defers gracefully into `locked_items`
    ///   without losing the dirty writeback buffer or creating conflict storms!
    pub fn flush_upload_queue(&self) -> Result<VfsFlushReport, CoreError> {
        let ops = {
            let guard = self.lock_inner()?;
            guard.db.list_vfs_pending_ops()?
        };
        let mut report = VfsFlushReport::default();

        for op in ops {
            match op.op_kind.as_str() {
                "mkdir" => {
                    let node_opt = {
                        let guard = self.lock_inner()?;
                        guard.db.get_vfs_inode(op.ino)?
                    };
                    let Some(mut node) = node_opt else {
                        let mut guard = self.lock_inner()?;
                        let _ = guard.db.remove_vfs_pending_op(op.op_id)?;
                        continue;
                    };
                    let remote_path = self.to_remote_path(&node.path)?;
                    match self.graph.create_folder(&remote_path) {
                        Ok(di) => {
                            node.item_id = Some(di.id.clone());
                            node.etag = di.etag.clone();
                            let mut guard = self.lock_inner()?;
                            guard.db.upsert_vfs_inode(&node)?;
                            if let Some(ref ring) = self.config.vault_keyring {
                                if ring.is_path_in_vault(&node.path) {
                                    guard.db.upsert_vault_item_meta(&VaultItemMeta {
                                        item_id: di.id,
                                        remote_path,
                                        remote_ciphertext_qxh: String::new(),
                                        key_id_hex: ring.active_key().key_id_hex(),
                                    })?;
                                }
                            }
                            guard.db.remove_vfs_pending_op(op.op_id)?;
                            report.mkdirs += 1;
                            report.ops_flushed += 1;
                        }
                        Err(CoreError::ItemLocked {
                            retry_after_secs,
                            message,
                            ..
                        }) => {
                            self.record_vfs_locked(
                                &node.path,
                                node.item_id.as_deref(),
                                "mkdir",
                                None,
                                retry_after_secs,
                                &message,
                            )?;
                            report.deferred_locked += 1;
                        }
                        Err(e) => return Err(e),
                    }
                }
                "upload" => {
                    let node_opt = {
                        let guard = self.lock_inner()?;
                        guard.db.get_vfs_inode(op.ino)?
                    };
                    let Some(mut node) = node_opt else {
                        let mut guard = self.lock_inner()?;
                        let _ = guard.db.remove_vfs_pending_op(op.op_id)?;
                        continue;
                    };
                    let dirty_path = self.dirty_file_path(node.ino);
                    if !dirty_path.is_file() {
                        let mut guard = self.lock_inner()?;
                        let _ = guard.db.remove_vfs_pending_op(op.op_id)?;
                        continue;
                    }
                    let plaintext = fs::read(&dirty_path)?;
                    let plain_qxh = quickxorhash_base64(&plaintext);

                    let upload_res = if let Some(ref remote_drive_id) = node.remote_drive_id {
                        let remote_client = self.graph.for_drive_target(DriveTarget::Drive {
                            drive_id: remote_drive_id.clone(),
                        })?;
                        if let Some(ref rid) = node.remote_item_id {
                            remote_client.upload_item_by_id_bytes(
                                rid,
                                &plaintext,
                                node.etag.as_deref(),
                            )
                        } else {
                            // Newly created file inside a read-write shared folder!
                            let parent_remote_id = {
                                let guard = self.lock_inner()?;
                                guard
                                    .db
                                    .get_vfs_inode(node.parent_ino)?
                                    .and_then(|p| p.remote_item_id)
                            }
                            .ok_or_else(|| {
                                CoreError::DeltaProtocol(format!(
                                    "missing parent remote_item_id for shared file '{}'",
                                    node.path
                                ))
                            })?;
                            remote_client.upload_child_by_parent_id(
                                &parent_remote_id,
                                &node.name,
                                &plaintext,
                                None,
                            )
                        }
                    } else if let Some(ref ring) = self.config.vault_keyring {
                        if ring.is_path_in_vault(&node.path) {
                            let remote_enc_path = ring.encrypt_rel_path(&node.path)?;
                            let ciphertext = ring.encrypt_bytes(&plaintext, &remote_enc_path)?;
                            let res = self.graph.simple_upload_bytes(
                                &remote_enc_path,
                                &ciphertext,
                                node.etag.as_deref(),
                            );
                            if let Ok(ref di) = res {
                                let mut guard = self.lock_inner()?;
                                guard.db.upsert_vault_item_meta(&VaultItemMeta {
                                    item_id: di.id.clone(),
                                    remote_path: remote_enc_path,
                                    remote_ciphertext_qxh: quickxorhash_base64(&ciphertext),
                                    key_id_hex: ring.active_key().key_id_hex(),
                                })?;
                            }
                            res
                        } else {
                            self.graph.simple_upload_bytes(
                                &node.path,
                                &plaintext,
                                node.etag.as_deref(),
                            )
                        }
                    } else {
                        self.graph
                            .simple_upload_bytes(&node.path, &plaintext, node.etag.as_deref())
                    };

                    match upload_res {
                        Ok(di) => {
                            // Deduplicate uploaded plaintext in CAS (or store in clean cache) and clear dirty!
                            let cas_key = if let Some(ref cas) = self.cas_store {
                                let info =
                                    cas.put_and_attach(&self.drive_id, &node.path, &plaintext)?;
                                Some(info.key)
                            } else {
                                write_file_atomic(&self.clean_file_path(node.ino), &plaintext)?;
                                None
                            };
                            let _ = fs::remove_file(&dirty_path);

                            node.item_id = Some(di.id.clone());
                            if node.remote_drive_id.is_some() {
                                node.remote_item_id = Some(di.id.clone());
                            }
                            node.etag = di.etag.clone();
                            node.size = plaintext.len() as u64;
                            node.quickxorhash = Some(plain_qxh);
                            node.dirty = false;
                            node.placeholder_state = PlaceholderState::Hydrated;
                            if let Some(key) = cas_key {
                                node.cas_qxh = Some(key.quickxorhash);
                                node.cas_sha256 = Some(key.sha256_hex);
                            }

                            let mut guard = self.lock_inner()?;
                            guard.db.upsert_vfs_inode(&node)?;
                            let _ = guard.db.remove_locked_item(&node.path)?;
                            guard.db.remove_vfs_pending_op(op.op_id)?;
                            report.uploaded += 1;
                            report.ops_flushed += 1;
                        }
                        Err(CoreError::ItemLocked {
                            retry_after_secs,
                            message,
                            ..
                        }) => {
                            // Keep dirty buffer & pending op intact so local edits are NEVER lost!
                            self.record_vfs_locked(
                                &node.path,
                                node.item_id.as_deref(),
                                "upload",
                                Some(&plain_qxh),
                                retry_after_secs,
                                &message,
                            )?;
                            report.deferred_locked += 1;
                        }
                        Err(CoreError::PreconditionFailed { .. }) => {
                            // Preserve local dirty edit under a conflict copy path!
                            let conflict_path = crate::sync_engine::make_conflict_copy_path(
                                &node.path,
                                "vfs",
                                &BTreeSet::new(),
                            );
                            let _ =
                                self.graph
                                    .simple_upload_bytes(&conflict_path, &plaintext, None)?;
                            let mut guard = self.lock_inner()?;
                            let _ = guard.db.remove_locked_item(&node.path)?;
                            guard.db.remove_vfs_pending_op(op.op_id)?;
                            report.conflicts_412 += 1;
                            report.ops_flushed += 1;
                        }
                        Err(e) => return Err(e),
                    }
                }
                "rename" => {
                    let Some(item_id) = op.item_id.clone() else {
                        let mut guard = self.lock_inner()?;
                        let _ = guard.db.remove_vfs_pending_op(op.op_id)?;
                        continue;
                    };
                    let (new_parent, new_name) = match op.path.rsplit_once('/') {
                        Some((p, n)) => (p, n),
                        None => ("", op.path.as_str()),
                    };
                    match self.graph.rename_or_move_item(
                        &item_id,
                        Some(new_name),
                        None,
                        Some(new_parent),
                        None,
                    ) {
                        Ok(updated) => {
                            let mut guard = self.lock_inner()?;
                            if let Some(mut node) = guard.db.get_vfs_inode(op.ino)? {
                                node.etag = updated.etag;
                                guard.db.upsert_vfs_inode(&node)?;
                            }
                            let _ = guard.db.remove_locked_item(&op.path)?;
                            guard.db.remove_vfs_pending_op(op.op_id)?;
                            report.renamed += 1;
                            report.ops_flushed += 1;
                        }
                        Err(CoreError::ItemLocked {
                            retry_after_secs,
                            message,
                            ..
                        }) => {
                            self.record_vfs_locked(
                                &op.path,
                                Some(&item_id),
                                "rename",
                                None,
                                retry_after_secs,
                                &message,
                            )?;
                            report.deferred_locked += 1;
                        }
                        Err(e) => return Err(e),
                    }
                }
                "delete" => {
                    let Some(item_id) = op.item_id.clone() else {
                        let mut guard = self.lock_inner()?;
                        let _ = guard.db.remove_vfs_pending_op(op.op_id)?;
                        continue;
                    };
                    let del_res = if let Some(ref remote_drive_id) = op.remote_drive_id {
                        let remote_client = self.graph.for_drive_target(DriveTarget::Drive {
                            drive_id: remote_drive_id.clone(),
                        })?;
                        let rid = op.remote_item_id.as_deref().unwrap_or(&item_id);
                        remote_client.delete_item(rid, None)
                    } else {
                        self.graph.delete_item(&item_id, None)
                    };
                    match del_res {
                        Ok(()) => {
                            let mut guard = self.lock_inner()?;
                            let _ = guard.db.remove_locked_item(&op.path)?;
                            guard.db.remove_vfs_pending_op(op.op_id)?;
                            report.deleted += 1;
                            report.ops_flushed += 1;
                        }
                        Err(CoreError::ItemLocked {
                            retry_after_secs,
                            message,
                            ..
                        }) => {
                            self.record_vfs_locked(
                                &op.path,
                                Some(&item_id),
                                "delete",
                                None,
                                retry_after_secs,
                                &message,
                            )?;
                            report.deferred_locked += 1;
                        }
                        Err(e) => return Err(e),
                    }
                }
                _ => {
                    let mut guard = self.lock_inner()?;
                    let _ = guard.db.remove_vfs_pending_op(op.op_id)?;
                }
            }
        }

        Ok(report)
    }

    /// Returns a live observability snapshot of the VFS mount (including CAS stats when enabled).
    pub fn stats(&self) -> Result<VfsStats, CoreError> {
        let cas_stats = match &self.cas_store {
            Some(cas) => Some(cas.stats()?),
            None => None,
        };
        let guard = self.lock_inner()?;
        let inodes = guard.db.list_vfs_inodes()?;
        let pending_ops = guard.db.list_vfs_pending_ops()?.len();
        let shared_mounts = guard.db.list_shared_mounts()?.len();
        let locked_deferred = guard.db.list_locked_items()?.len();

        let mut hydrated_files = 0usize;
        let mut cloud_only_files = 0usize;
        let mut dirty_files = 0usize;
        for node in &inodes {
            if !node.is_dir {
                if node.dirty {
                    dirty_files += 1;
                }
                if node.placeholder_state.is_cloud_only() {
                    cloud_only_files += 1;
                } else {
                    hydrated_files += 1;
                }
            }
        }

        Ok(VfsStats {
            drive_id: self.drive_id.clone(),
            total_inodes: inodes.len(),
            hydrated_files,
            cloud_only_files,
            dirty_files,
            pending_ops,
            open_handles: guard.handles.len(),
            hydrations_performed: guard.hydrations_performed,
            shared_mounts,
            locked_deferred,
            cas_stats,
        })
    }

    /// Lists all active `HTTP 423 Locked` items deferred by this VFS mount.
    pub fn list_locked_items(&self) -> Result<Vec<LockedItemRecord>, CoreError> {
        let guard = self.lock_inner()?;
        guard.db.list_locked_items()
    }

    fn to_remote_path(&self, plain_rel_path: &str) -> Result<String, CoreError> {
        if let Some(ref ring) = self.config.vault_keyring {
            if ring.is_path_in_vault(plain_rel_path) {
                return ring.encrypt_rel_path(plain_rel_path);
            }
        }
        Ok(plain_rel_path.to_string())
    }

    fn fetch_remote_plaintext(&self, row: &VfsInodeRow) -> Result<Vec<u8>, PosixError> {
        let raw = if let Some(ref remote_drive_id) = row.remote_drive_id {
            let rid = row
                .remote_item_id
                .as_deref()
                .or(row.item_id.as_deref())
                .ok_or_else(|| {
                    PosixError::new(
                        PosixErrno::Eio,
                        format!("missing remote_item_id for shared file '{}'", row.path),
                    )
                })?;
            let remote_client = self
                .graph
                .for_drive_target(DriveTarget::Drive {
                    drive_id: remote_drive_id.clone(),
                })
                .map_err(core_to_posix)?;
            remote_client
                .download_item_bytes(rid, row.quickxorhash.as_deref())
                .map_err(core_to_posix)?
        } else {
            let id = row.item_id.as_deref().ok_or_else(|| {
                PosixError::new(
                    PosixErrno::Eio,
                    format!("missing remote item_id to hydrate '{}'", row.path),
                )
            })?;
            let expected_qxh = if self.is_vault_path(&row.path) {
                None
            } else {
                row.quickxorhash.as_deref()
            };
            self.graph
                .download_item_bytes(id, expected_qxh)
                .map_err(core_to_posix)?
        };

        if let Some(ref ring) = self.config.vault_keyring {
            if ring.is_path_in_vault(&row.path) {
                let remote_enc_path = {
                    let guard = self.lock_inner()?;
                    row.item_id
                        .as_deref()
                        .and_then(|id| guard.db.get_vault_item_meta(id).ok().flatten())
                        .map(|m| m.remote_path)
                };
                let aad_path = match remote_enc_path {
                    Some(p) => p,
                    None => ring.encrypt_rel_path(&row.path).map_err(core_to_posix)?,
                };
                return ring.decrypt_bytes(&raw, &aad_path).map_err(core_to_posix);
            }
        }
        Ok(raw)
    }

    fn load_current_clean_bytes(&self, row: &VfsInodeRow) -> Result<Vec<u8>, PosixError> {
        if !row.placeholder_state.is_cloud_only() {
            if let (Some(cas), Some(qxh), Some(sha)) =
                (&self.cas_store, &row.cas_qxh, &row.cas_sha256)
            {
                let key = CasKey {
                    quickxorhash: qxh.clone(),
                    sha256_hex: sha.clone(),
                };
                if cas.blob_exists(&key).unwrap_or(false) {
                    return cas.get_bytes(&key).map_err(core_to_posix);
                }
            }
            let clean_path = self.clean_file_path(row.ino);
            if clean_path.is_file() {
                return fs::read(&clean_path).map_err(io_to_posix);
            }
        }
        if row.item_id.is_some() || row.remote_item_id.is_some() {
            return self.fetch_remote_plaintext(row);
        }
        Ok(Vec::new())
    }

    fn record_vfs_locked(
        &self,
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
        let mut guard = self.lock_inner()?;
        guard.db.upsert_locked_item(&LockedItemRecord {
            drive_id: self.drive_id.clone(),
            path: path.to_string(),
            item_id: item_id.map(String::from),
            operation: operation.to_string(),
            local_hash: local_hash.map(String::from),
            retry_count: 1,
            retry_after_secs,
            next_retry_at_ns: now_ns.saturating_add(delay_ns),
            locked_since_ns: now_ns,
            last_error: message.to_string(),
        })?;
        guard.db.append_audit(
            "vfs_locked_deferred",
            Some(path),
            item_id,
            &format!("HTTP 423 Locked during VFS {operation}; dirty buffer preserved: {message}"),
        )?;
        Ok(())
    }
}

fn validate_vfs_name(name: &str) -> Result<(), PosixError> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        return Err(PosixError::new(
            PosixErrno::Einval,
            format!("illegal filename '{name}'"),
        ));
    }
    let violations = validate_segment(name);
    if let Some(first) = violations.first() {
        return Err(PosixError::new(
            PosixErrno::Einval,
            format!("OneDrive-illegal filename '{name}': {first:?}"),
        ));
    }
    Ok(())
}

fn join_rel_path(parent_path: &str, name: &str) -> String {
    if parent_path.is_empty() {
        name.to_string()
    } else {
        format!("{parent_path}/{name}")
    }
}

fn get_inode_or_enoent(db: &SyncDb, ino: u64) -> Result<VfsInodeRow, PosixError> {
    db.get_vfs_inode(ino)
        .map_err(core_to_posix)?
        .ok_or_else(|| PosixError::new(PosixErrno::Enoent, format!("inode {ino} does not exist")))
}

fn list_children_of(db: &SyncDb, parent_ino: u64) -> Result<Vec<VfsInodeRow>, PosixError> {
    let all = db.list_vfs_inodes().map_err(core_to_posix)?;
    Ok(all
        .into_iter()
        .filter(|r| r.ino != VFS_ROOT_INO && r.parent_ino == parent_ino)
        .collect())
}

fn find_child_in_dir(
    db: &SyncDb,
    parent_ino: u64,
    name: &str,
) -> Result<Option<VfsInodeRow>, PosixError> {
    let children = list_children_of(db, parent_ino)?;
    if let Some(exact) = children.iter().find(|c| c.name == name) {
        return Ok(Some(exact.clone()));
    }
    let folded = name.to_lowercase();
    Ok(children
        .into_iter()
        .find(|c| c.name.to_lowercase() == folded))
}

fn find_inode_by_path(db: &SyncDb, rel_path: &str) -> Result<Option<VfsInodeRow>, CoreError> {
    let norm = normalize_rel_path(rel_path);
    let all = db.list_vfs_inodes()?;
    if let Some(exact) = all.iter().find(|r| r.path == norm) {
        return Ok(Some(exact.clone()));
    }
    let folded = norm.to_lowercase();
    Ok(all.into_iter().find(|r| r.path.to_lowercase() == folded))
}

fn ensure_vfs_parent_dirs(
    db: &mut SyncDb,
    drive_id: &str,
    rel_path: &str,
    read_only: bool,
) -> Result<u64, CoreError> {
    let parts: Vec<&str> = rel_path.split('/').filter(|s| !s.is_empty()).collect();
    if parts.len() <= 1 {
        return Ok(VFS_ROOT_INO);
    }
    let mut cur_ino = VFS_ROOT_INO;
    let mut cur_path = String::new();
    let now = current_time_ns();
    for seg in parts.iter().take(parts.len().saturating_sub(1)) {
        if !cur_path.is_empty() {
            cur_path.push('/');
        }
        cur_path.push_str(seg);
        if let Some(existing) = find_inode_by_path(db, &cur_path)? {
            cur_ino = existing.ino;
        } else {
            let new_ino = db.next_vfs_ino()?;
            db.upsert_vfs_inode(&VfsInodeRow {
                ino: new_ino,
                drive_id: drive_id.to_string(),
                path: cur_path.clone(),
                parent_ino: cur_ino,
                name: (*seg).to_string(),
                item_id: None,
                is_dir: true,
                size: 0,
                mode: if read_only { 0o555 } else { 0o755 },
                read_only,
                mtime_ns: now,
                ctime_ns: now,
                atime_ns: now,
                placeholder_state: PlaceholderState::Hydrated,
                cas_qxh: None,
                cas_sha256: None,
                dirty: false,
                remote_drive_id: None,
                remote_item_id: None,
                etag: None,
                quickxorhash: None,
            })?;
            cur_ino = new_ino;
        }
    }
    Ok(cur_ino)
}

fn is_descendant_or_self(
    db: &SyncDb,
    ancestor_ino: u64,
    candidate_ino: u64,
) -> Result<bool, PosixError> {
    let mut cur = candidate_ino;
    for _ in 0..512 {
        if cur == ancestor_ino {
            return Ok(true);
        }
        if cur == VFS_ROOT_INO {
            return Ok(false);
        }
        let row = get_inode_or_enoent(db, cur)?;
        if row.parent_ino == cur {
            return Ok(false);
        }
        cur = row.parent_ino;
    }
    Ok(false)
}

fn validate_handle(
    handles: &BTreeMap<u64, OpenHandleState>,
    ino: u64,
    fh: VfsFileHandle,
    need_read: bool,
    need_write: bool,
) -> Result<OpenFlags, PosixError> {
    let Some(st) = handles.get(&fh.0) else {
        return Err(PosixError::new(
            PosixErrno::Ebadf,
            format!("invalid or closed file handle {}", fh.0),
        ));
    };
    if st.ino != ino {
        return Err(PosixError::new(
            PosixErrno::Ebadf,
            format!("file handle {} does not belong to inode {ino}", fh.0),
        ));
    }
    if need_read && !st.flags.is_readable() {
        return Err(PosixError::new(
            PosixErrno::Ebadf,
            format!("file handle {} not opened for reading", fh.0),
        ));
    }
    if need_write && !st.flags.is_writable() {
        return Err(PosixError::new(
            PosixErrno::Ebadf,
            format!("file handle {} not opened for writing", fh.0),
        ));
    }
    Ok(st.flags)
}

fn enqueue_upload_op(db: &mut SyncDb, row: &VfsInodeRow) -> Result<(), PosixError> {
    db.enqueue_vfs_pending_op(&VfsPendingOpRow {
        op_id: 0,
        drive_id: row.drive_id.clone(),
        ino: row.ino,
        op_kind: "upload".to_string(),
        path: row.path.clone(),
        old_path: None,
        item_id: row.item_id.clone(),
        remote_drive_id: row.remote_drive_id.clone(),
        remote_item_id: row.remote_item_id.clone(),
        enqueued_at_ns: current_time_ns(),
    })
    .map_err(core_to_posix)?;
    Ok(())
}

fn row_to_attr(row: &VfsInodeRow, db: &SyncDb) -> VfsAttr {
    let nlink = if row.is_dir {
        let subdirs = list_children_of(db, row.ino)
            .map(|c| c.iter().filter(|x| x.is_dir).count() as u32)
            .unwrap_or(0);
        2_u32.saturating_add(subdirs)
    } else {
        1
    };
    VfsAttr {
        ino: row.ino,
        parent_ino: row.parent_ino,
        kind: if row.is_dir {
            VfsFileType::Directory
        } else {
            VfsFileType::RegularFile
        },
        size: row.size,
        mode: row.mode,
        nlink,
        read_only: row.read_only,
        mtime_ns: row.mtime_ns,
        ctime_ns: row.ctime_ns,
        atime_ns: row.atime_ns,
        placeholder_state: row.placeholder_state,
        dirty: row.dirty,
        item_id: row.item_id.clone(),
    }
}

fn read_file_range(path: &Path, offset: u64, size: usize) -> Result<Vec<u8>, PosixError> {
    let mut f = File::open(path).map_err(io_to_posix)?;
    let total = f.metadata().map_err(io_to_posix)?.len();
    if offset >= total {
        return Ok(Vec::new());
    }
    let avail = usize::try_from(total.saturating_sub(offset)).unwrap_or(usize::MAX);
    let to_read = size.min(avail);
    f.seek(SeekFrom::Start(offset)).map_err(io_to_posix)?;
    let mut out = vec![0u8; to_read];
    f.read_exact(&mut out).map_err(io_to_posix)?;
    Ok(out)
}

fn slice_bytes(bytes: &[u8], offset: u64, size: usize) -> Vec<u8> {
    let Ok(start) = usize::try_from(offset) else {
        return Vec::new();
    };
    if start >= bytes.len() {
        return Vec::new();
    }
    let end = start.saturating_add(size).min(bytes.len());
    bytes.get(start..end).unwrap_or_default().to_vec()
}

fn write_file_atomic(dest: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    let seq = TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = dest.with_extension(format!("{}-{seq}.tmp", std::process::id()));
    {
        let mut f = File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, dest)?;
    Ok(())
}

fn io_to_posix(err: std::io::Error) -> PosixError {
    let errno = match err.kind() {
        std::io::ErrorKind::NotFound => PosixErrno::Enoent,
        std::io::ErrorKind::PermissionDenied => PosixErrno::Eacces,
        std::io::ErrorKind::AlreadyExists => PosixErrno::Eexist,
        std::io::ErrorKind::InvalidInput => PosixErrno::Einval,
        _ => PosixErrno::Eio,
    };
    PosixError::new(errno, err.to_string())
}

fn core_to_posix(err: CoreError) -> PosixError {
    match err {
        CoreError::Io(e) => io_to_posix(e),
        CoreError::ReadOnlyItem { reason, .. } => PosixError::new(PosixErrno::Eacces, reason),
        CoreError::InvalidPath { reason, .. } => PosixError::new(PosixErrno::Einval, reason),
        other => PosixError::new(PosixErrno::Eio, other.to_string()),
    }
}
