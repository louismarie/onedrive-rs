use crate::db::{CasBlobRow, CasRefRow, SyncDb};
use crate::quickxorhash::{hex_encode, quickxorhash_base64, QuickXorHash};
use crate::vault::{sha256, Sha256};
use crate::CoreError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

/// Default filename of the standalone SQLite WAL index when a `ContentAddressedStore`
/// is opened without sharing an existing sync database.
pub const CAS_INDEX_DB_FILENAME: &str = ".cas-index.db";

/// Dual-hash content address uniquely identifying an immutable blob by `(QuickXorHash, SHA-256)`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct CasKey {
    /// Microsoft OneDrive 160-bit Base64 QuickXorHash.
    pub quickxorhash: String,
    /// Lowercase hex-encoded 256-bit SHA-256 digest (64 hex chars).
    pub sha256_hex: String,
}

impl CasKey {
    /// Computes the `(QuickXorHash, SHA-256)` dual content address for an in-memory byte slice.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Self {
        let quickxorhash = quickxorhash_base64(bytes);
        let digest = sha256(bytes);
        let sha256_hex = hex_encode(&digest);
        Self {
            quickxorhash,
            sha256_hex,
        }
    }

    /// Streams a file from disk to compute `(QuickXorHash, SHA-256)` and its exact byte length.
    pub fn from_file(path: &Path) -> Result<(Self, u64), CoreError> {
        let mut file = File::open(path)?;
        let mut qxh = QuickXorHash::new();
        let mut sha = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        let mut total = 0u64;
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            let slice = buf
                .get(..n)
                .ok_or_else(|| CoreError::Cas("read length exceeded buffer".into()))?;
            qxh.update(slice);
            sha.update(slice);
            total = total.saturating_add(n as u64);
        }
        Ok((
            Self {
                quickxorhash: qxh.finalize_base64(),
                sha256_hex: hex_encode(&sha.finalize()),
            },
            total,
        ))
    }

    /// Validates that both hashes are well-formed and safe for deterministic on-disk addressing.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.sha256_hex.len() != 64 || !self.sha256_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(CoreError::Cas(format!(
                "invalid SHA-256 hex digest '{}'",
                self.sha256_hex
            )));
        }
        if self.quickxorhash.is_empty()
            || !self
                .quickxorhash
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
        {
            return Err(CoreError::Cas(format!(
                "invalid QuickXorHash base64 digest '{}'",
                self.quickxorhash
            )));
        }
        Ok(())
    }

    /// Computes the deterministic, traversal-free relative blob path under `objects/`.
    pub fn blob_rel_path(&self) -> Result<PathBuf, CoreError> {
        self.validate()?;
        let sha_lower = self.sha256_hex.to_ascii_lowercase();
        let prefix = sha_lower
            .get(..2)
            .ok_or_else(|| CoreError::Cas("SHA-256 prefix missing".into()))?;
        let qxh_safe: String = self
            .quickxorhash
            .chars()
            .filter(|&c| c != '=')
            .map(|c| match c {
                '+' => '-',
                '/' => '_',
                other => other,
            })
            .collect();
        Ok(PathBuf::from("objects")
            .join(prefix)
            .join(format!("{sha_lower}-{qxh_safe}.blob")))
    }
}

/// Summary returned when storing a blob in `ContentAddressedStore`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CasBlobInfo {
    pub key: CasKey,
    pub size: u64,
    /// `true` when an identical physical blob already existed and was reused (deduplicated hit).
    pub deduplicated: bool,
    pub ref_count: u64,
    pub physical_path: PathBuf,
}

/// Space-savings & deduplication statistics across all drives sharing a `ContentAddressedStore`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CasStats {
    pub logical_refs: usize,
    pub unique_blobs: usize,
    pub live_blobs: usize,
    pub unreferenced_blobs: usize,
    pub logical_bytes: u64,
    pub physical_bytes: u64,
    pub bytes_saved: u64,
    pub dedup_savings_pct: f64,
}

/// Summary returned by `ContentAddressedStore::gc`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CasGcReport {
    pub blobs_removed: usize,
    pub orphan_files_removed: usize,
    pub bytes_reclaimed: u64,
    pub live_blobs_remaining: usize,
    pub live_bytes_remaining: u64,
}

/// Summary returned by `ContentAddressedStore::verify_integrity`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CasVerifyReport {
    pub checked_blobs: usize,
    pub valid_blobs: usize,
    pub corrupted_blobs: Vec<CasKey>,
    pub missing_blobs: Vec<CasKey>,
}

/// Thread-safe, pure-Rust Content-Addressed Local Block Deduplication Store.
///
/// Stores immutable content blobs keyed by `(QuickXorHash, SHA-256)` on disk with ACID SQLite WAL
/// reference counting across personal OneDrive, SharePoint document libraries, `sharedWithMe`
/// mounts, and POSIX VFS projections. Copy-on-write edits always allocate a new immutable blob and
/// atomically rebind references so shared blobs are never mutated in-place.
static GLOBAL_CAS_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug)]
pub struct ContentAddressedStore {
    root_dir: PathBuf,
    db_path: PathBuf,
    db: Mutex<SyncDb>,
}

impl ContentAddressedStore {
    /// Opens a `ContentAddressedStore` storing physical blobs under `root_dir` and sharing
    /// SQLite WAL reference-counting tables inside `db_path`.
    pub fn open(
        root_dir: impl Into<PathBuf>,
        db_path: impl Into<PathBuf>,
    ) -> Result<Self, CoreError> {
        let root_dir = root_dir.into();
        let db_path = db_path.into();
        fs::create_dir_all(root_dir.join("objects"))?;
        let db = SyncDb::open(&db_path)?;
        Ok(Self {
            root_dir,
            db_path,
            db: Mutex::new(db),
        })
    }

    /// Opens a standalone `ContentAddressedStore` using `root_dir/.cas-index.db`.
    pub fn open_standalone(root_dir: impl Into<PathBuf>) -> Result<Self, CoreError> {
        let root = root_dir.into();
        let db_path = root.join(CAS_INDEX_DB_FILENAME);
        Self::open(root, db_path)
    }

    /// Opens a `ContentAddressedStore` storing physical blobs under `root_dir` with an in-memory
    /// SQLite index (ideal for high-throughput property-based testing).
    pub fn open_in_memory_index(root_dir: impl Into<PathBuf>) -> Result<Self, CoreError> {
        let root_dir = root_dir.into();
        fs::create_dir_all(root_dir.join("objects"))?;
        let db = SyncDb::open_in_memory()?;
        Ok(Self {
            db_path: root_dir.join(":memory:"),
            root_dir,
            db: Mutex::new(db),
        })
    }

    /// Returns the root directory storing deduplicated content blobs.
    #[must_use]
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    /// Returns the SQLite WAL database path backing reference counting.
    #[must_use]
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Resolves the absolute physical file path for `key`.
    pub fn blob_path(&self, key: &CasKey) -> Result<PathBuf, CoreError> {
        Ok(self.root_dir.join(key.blob_rel_path()?))
    }

    /// Returns `true` if the physical blob for `key` exists on disk.
    pub fn blob_exists(&self, key: &CasKey) -> Result<bool, CoreError> {
        let p = self.blob_path(key)?;
        Ok(fs::symlink_metadata(p).is_ok_and(|m| m.is_file()))
    }

    /// Stores `bytes` as an immutable content-addressed blob keyed by `(QuickXorHash, SHA-256)`.
    ///
    /// If an identical blob already exists on disk and in SQLite, no rewrite occurs and
    /// `deduplicated` is `true`.
    pub fn put_bytes(&self, bytes: &[u8]) -> Result<CasBlobInfo, CoreError> {
        let key = CasKey::from_bytes(bytes);
        let physical_path = self.blob_path(&key)?;
        let size = bytes.len() as u64;

        let already_on_disk = fs::symlink_metadata(&physical_path)
            .ok()
            .is_some_and(|m| m.is_file() && m.len() == size);

        if !already_on_disk {
            self.write_blob_atomic(&physical_path, bytes)?;
        }

        let mut db = self
            .db
            .lock()
            .map_err(|_| CoreError::Cas("CAS SQLite mutex poisoned".into()))?;
        let existed_in_db = db.upsert_cas_blob(&key.quickxorhash, &key.sha256_hex, size)?;
        let ref_count = db
            .get_cas_blob(&key.quickxorhash, &key.sha256_hex)?
            .map(|r| r.ref_count)
            .unwrap_or(0);

        Ok(CasBlobInfo {
            key,
            size,
            deduplicated: already_on_disk && existed_in_db,
            ref_count,
            physical_path,
        })
    }

    /// Streams `src_path` into the CAS store, computing `(QuickXorHash, SHA-256)` on the fly.
    pub fn put_file(&self, src_path: &Path) -> Result<CasBlobInfo, CoreError> {
        let (key, size) = CasKey::from_file(src_path)?;
        let physical_path = self.blob_path(&key)?;

        let already_on_disk = fs::symlink_metadata(&physical_path)
            .ok()
            .is_some_and(|m| m.is_file() && m.len() == size);

        if !already_on_disk {
            self.copy_file_atomic(src_path, &physical_path)?;
        }

        let mut db = self
            .db
            .lock()
            .map_err(|_| CoreError::Cas("CAS SQLite mutex poisoned".into()))?;
        let existed_in_db = db.upsert_cas_blob(&key.quickxorhash, &key.sha256_hex, size)?;
        let ref_count = db
            .get_cas_blob(&key.quickxorhash, &key.sha256_hex)?
            .map(|r| r.ref_count)
            .unwrap_or(0);

        Ok(CasBlobInfo {
            key,
            size,
            deduplicated: already_on_disk && existed_in_db,
            ref_count,
            physical_path,
        })
    }

    /// Atomically binds `(drive_id, logical_path)` to `key`, updating reference counts.
    pub fn attach_ref(
        &self,
        drive_id: &str,
        logical_path: &str,
        key: &CasKey,
    ) -> Result<u64, CoreError> {
        key.validate()?;
        let mut db = self
            .db
            .lock()
            .map_err(|_| CoreError::Cas("CAS SQLite mutex poisoned".into()))?;
        db.attach_cas_ref(drive_id, logical_path, &key.quickxorhash, &key.sha256_hex)
    }

    /// Detaches `(drive_id, logical_path)` and decrements the referenced blob's `ref_count`.
    pub fn detach_ref(
        &self,
        drive_id: &str,
        logical_path: &str,
    ) -> Result<Option<CasKey>, CoreError> {
        let mut db = self
            .db
            .lock()
            .map_err(|_| CoreError::Cas("CAS SQLite mutex poisoned".into()))?;
        let prev = db.detach_cas_ref(drive_id, logical_path)?;
        Ok(prev.map(|(quickxorhash, sha256_hex)| CasKey {
            quickxorhash,
            sha256_hex,
        }))
    }

    /// Stores `bytes` and atomically attaches `(drive_id, logical_path)` to the resulting blob.
    pub fn put_and_attach(
        &self,
        drive_id: &str,
        logical_path: &str,
        bytes: &[u8],
    ) -> Result<CasBlobInfo, CoreError> {
        let mut info = self.put_bytes(bytes)?;
        let rc = self.attach_ref(drive_id, logical_path, &info.key)?;
        info.ref_count = rc;
        Ok(info)
    }

    /// Stores `src_path` and atomically attaches `(drive_id, logical_path)` to the resulting blob.
    pub fn put_file_and_attach(
        &self,
        drive_id: &str,
        logical_path: &str,
        src_path: &Path,
    ) -> Result<CasBlobInfo, CoreError> {
        let mut info = self.put_file(src_path)?;
        let rc = self.attach_ref(drive_id, logical_path, &info.key)?;
        info.ref_count = rc;
        Ok(info)
    }

    /// Performs a copy-on-write edit for `(drive_id, logical_path)`: stores `new_bytes` as a new
    /// immutable blob and atomically rebinds `(drive_id, logical_path)` to it without ever
    /// modifying the previous shared blob!
    pub fn copy_on_write_edit(
        &self,
        drive_id: &str,
        logical_path: &str,
        new_bytes: &[u8],
    ) -> Result<CasBlobInfo, CoreError> {
        self.put_and_attach(drive_id, logical_path, new_bytes)
    }

    /// Looks up the `CasKey` currently bound to `(drive_id, logical_path)`.
    pub fn lookup_ref(
        &self,
        drive_id: &str,
        logical_path: &str,
    ) -> Result<Option<CasKey>, CoreError> {
        let db = self
            .db
            .lock()
            .map_err(|_| CoreError::Cas("CAS SQLite mutex poisoned".into()))?;
        let row = db.get_cas_ref(drive_id, logical_path)?;
        Ok(row.map(|r| CasKey {
            quickxorhash: r.quickxorhash,
            sha256_hex: r.sha256_hex,
        }))
    }

    /// Returns the current SQLite reference count for `key`.
    pub fn ref_count(&self, key: &CasKey) -> Result<u64, CoreError> {
        let db = self
            .db
            .lock()
            .map_err(|_| CoreError::Cas("CAS SQLite mutex poisoned".into()))?;
        Ok(db
            .get_cas_blob(&key.quickxorhash, &key.sha256_hex)?
            .map(|r| r.ref_count)
            .unwrap_or(0))
    }

    /// Reads the complete content of `key` and verifies BOTH `QuickXorHash` and `SHA-256` integrity.
    pub fn get_bytes(&self, key: &CasKey) -> Result<Vec<u8>, CoreError> {
        let path = self.blob_path(key)?;
        let bytes = fs::read(&path)?;
        let actual = CasKey::from_bytes(&bytes);
        if actual.quickxorhash != key.quickxorhash || actual.sha256_hex != key.sha256_hex {
            return Err(CoreError::HashMismatch {
                path: path.display().to_string(),
                expected: format!("qxh={},sha256={}", key.quickxorhash, key.sha256_hex),
                actual: format!("qxh={},sha256={}", actual.quickxorhash, actual.sha256_hex),
            });
        }
        Ok(bytes)
    }

    /// Reads a byte range `[offset .. offset + len]` from `key` (clamped at EOF).
    pub fn get_range(&self, key: &CasKey, offset: u64, len: usize) -> Result<Vec<u8>, CoreError> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let path = self.blob_path(key)?;
        let mut file = File::open(&path)?;
        let total = file.metadata()?.len();
        if offset >= total {
            return Ok(Vec::new());
        }
        let avail = usize::try_from(total.saturating_sub(offset)).unwrap_or(usize::MAX);
        let to_read = len.min(avail);
        file.seek(SeekFrom::Start(offset))?;
        let mut out = vec![0u8; to_read];
        file.read_exact(&mut out)?;
        Ok(out)
    }

    /// Materializes an independent, copy-on-write-safe verified copy of `key` at `dest_path`.
    /// Mutating `dest_path` afterwards can never corrupt the CAS blob or any other reference.
    pub fn materialize_copy(&self, key: &CasKey, dest_path: &Path) -> Result<u64, CoreError> {
        let bytes = self.get_bytes(key)?;
        if let Some(parent) = dest_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let seq = GLOBAL_CAS_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = dest_path.with_file_name(format!(
            ".onedrive-rs-cas-mat-{}-{seq}.tmp",
            std::process::id()
        ));
        {
            let mut f = File::create(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
        }
        fs::rename(&tmp, dest_path)?;
        Ok(bytes.len() as u64)
    }

    /// Runs deterministic reference-counted garbage collection:
    /// 1. Removes all indexed blobs with `ref_count == 0` (double-checking zero live `cas_refs`).
    /// 2. Scans `objects/` for any orphan files on disk not present in live `cas_blobs` and removes them.
    /// 3. Guarantees live blobs (`ref_count > 0`) are NEVER deleted.
    pub fn gc(&self) -> Result<CasGcReport, CoreError> {
        let mut blobs_removed = 0usize;
        let mut orphan_files_removed = 0usize;
        let mut bytes_reclaimed = 0u64;
        let mut live_blobs_remaining = 0usize;
        let mut live_bytes_remaining = 0u64;
        let mut expected_live_paths: BTreeSet<PathBuf> = BTreeSet::new();

        {
            let mut db = self
                .db
                .lock()
                .map_err(|_| CoreError::Cas("CAS SQLite mutex poisoned".into()))?;
            let all_blobs = db.list_cas_blobs()?;
            for blob in all_blobs {
                let key = CasKey {
                    quickxorhash: blob.quickxorhash.clone(),
                    sha256_hex: blob.sha256_hex.clone(),
                };
                let physical = self.blob_path(&key)?;
                if blob.ref_count == 0 {
                    if db.delete_unreferenced_cas_blob(&blob.quickxorhash, &blob.sha256_hex)? {
                        if let Ok(meta) = fs::symlink_metadata(&physical) {
                            if meta.is_file() {
                                bytes_reclaimed = bytes_reclaimed.saturating_add(meta.len());
                                let _ = fs::remove_file(&physical);
                            }
                        }
                        blobs_removed += 1;
                    } else {
                        // A live ref was found during reconciliation; keep this blob!
                        expected_live_paths.insert(physical);
                        live_blobs_remaining += 1;
                        live_bytes_remaining = live_bytes_remaining.saturating_add(blob.size);
                    }
                } else {
                    expected_live_paths.insert(physical);
                    live_blobs_remaining += 1;
                    live_bytes_remaining = live_bytes_remaining.saturating_add(blob.size);
                }
            }
        }

        // Scan `objects/` on disk to reclaim any unindexed crash orphans.
        let objects_dir = self.root_dir.join("objects");
        if objects_dir.is_dir() {
            let mut disk_files = Vec::new();
            collect_files_sorted(&objects_dir, &mut disk_files)?;
            for p in disk_files {
                if !expected_live_paths.contains(&p) {
                    if let Ok(meta) = fs::symlink_metadata(&p) {
                        if meta.is_file() {
                            bytes_reclaimed = bytes_reclaimed.saturating_add(meta.len());
                            fs::remove_file(&p)?;
                            orphan_files_removed += 1;
                        }
                    }
                }
            }
        }

        Ok(CasGcReport {
            blobs_removed,
            orphan_files_removed,
            bytes_reclaimed,
            live_blobs_remaining,
            live_bytes_remaining,
        })
    }

    /// Lists all logical CAS references across all drives in deterministic order.
    pub fn list_refs(&self) -> Result<Vec<CasRefRow>, CoreError> {
        let db = self
            .db
            .lock()
            .map_err(|_| CoreError::Cas("CAS SQLite mutex poisoned".into()))?;
        db.list_cas_refs()
    }

    /// Lists all indexed CAS blobs in deterministic order.
    pub fn list_blobs(&self) -> Result<Vec<CasBlobRow>, CoreError> {
        let db = self
            .db
            .lock()
            .map_err(|_| CoreError::Cas("CAS SQLite mutex poisoned".into()))?;
        db.list_cas_blobs()
    }

    /// Returns a deterministic `sha256_hex -> CasKey` index of all blobs currently present on disk.
    pub fn index_present_blobs_by_sha256(
        &self,
    ) -> Result<std::collections::BTreeMap<String, CasKey>, CoreError> {
        let blobs = self.list_blobs()?;
        let mut index = std::collections::BTreeMap::new();
        for b in blobs {
            let key = CasKey {
                quickxorhash: b.quickxorhash,
                sha256_hex: b.sha256_hex.to_ascii_lowercase(),
            };
            if self.blob_exists(&key)? {
                index.entry(key.sha256_hex.clone()).or_insert(key);
            }
        }
        Ok(index)
    }

    /// Looks up an on-disk `CasKey` matching `sha256_hex` (case-insensitive), if present.
    pub fn lookup_by_sha256(&self, sha256_hex: &str) -> Result<Option<CasKey>, CoreError> {
        let needle = sha256_hex.trim().to_ascii_lowercase();
        if needle.len() != 64 || !needle.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(None);
        }
        let blobs = self.list_blobs()?;
        for b in blobs {
            if b.sha256_hex.eq_ignore_ascii_case(&needle) {
                let key = CasKey {
                    quickxorhash: b.quickxorhash,
                    sha256_hex: b.sha256_hex.to_ascii_lowercase(),
                };
                if self.blob_exists(&key)? {
                    return Ok(Some(key));
                }
            }
        }
        Ok(None)
    }

    /// Computes deduplication & space-savings statistics across all logical references and physical blobs.
    pub fn stats(&self) -> Result<CasStats, CoreError> {
        let (blobs, refs): (Vec<CasBlobRow>, Vec<CasRefRow>) = {
            let db = self
                .db
                .lock()
                .map_err(|_| CoreError::Cas("CAS SQLite mutex poisoned".into()))?;
            (db.list_cas_blobs()?, db.list_cas_refs()?)
        };

        let mut blob_size_by_key = std::collections::BTreeMap::new();
        let mut live_blobs = 0usize;
        let mut unreferenced_blobs = 0usize;
        let mut physical_bytes = 0u64;

        for b in &blobs {
            blob_size_by_key.insert((b.quickxorhash.clone(), b.sha256_hex.clone()), b.size);
            if b.ref_count > 0 {
                live_blobs += 1;
            } else {
                unreferenced_blobs += 1;
            }
            let key = CasKey {
                quickxorhash: b.quickxorhash.clone(),
                sha256_hex: b.sha256_hex.clone(),
            };
            if let Ok(p) = self.blob_path(&key) {
                if let Ok(meta) = fs::symlink_metadata(p) {
                    if meta.is_file() {
                        physical_bytes = physical_bytes.saturating_add(meta.len());
                    }
                }
            }
        }

        let mut logical_bytes = 0u64;
        for r in &refs {
            if let Some(&sz) = blob_size_by_key.get(&(r.quickxorhash.clone(), r.sha256_hex.clone()))
            {
                logical_bytes = logical_bytes.saturating_add(sz);
            }
        }

        let bytes_saved = logical_bytes.saturating_sub(physical_bytes);
        let dedup_savings_pct = if logical_bytes == 0 {
            0.0
        } else {
            (bytes_saved as f64) * 100.0 / (logical_bytes as f64)
        };

        Ok(CasStats {
            logical_refs: refs.len(),
            unique_blobs: blobs.len(),
            live_blobs,
            unreferenced_blobs,
            logical_bytes,
            physical_bytes,
            bytes_saved,
            dedup_savings_pct,
        })
    }

    /// Verifies dual-hash `(QuickXorHash, SHA-256)` integrity of every indexed CAS blob on disk.
    pub fn verify_integrity(&self) -> Result<CasVerifyReport, CoreError> {
        let blobs = {
            let db = self
                .db
                .lock()
                .map_err(|_| CoreError::Cas("CAS SQLite mutex poisoned".into()))?;
            db.list_cas_blobs()?
        };
        let mut valid_blobs = 0usize;
        let mut corrupted_blobs = Vec::new();
        let mut missing_blobs = Vec::new();

        for b in &blobs {
            let key = CasKey {
                quickxorhash: b.quickxorhash.clone(),
                sha256_hex: b.sha256_hex.clone(),
            };
            let path = self.blob_path(&key)?;
            if !path.is_file() {
                missing_blobs.push(key);
                continue;
            }
            match CasKey::from_file(&path) {
                Ok((actual, sz))
                    if actual.quickxorhash == key.quickxorhash
                        && actual.sha256_hex == key.sha256_hex
                        && sz == b.size =>
                {
                    valid_blobs += 1;
                }
                _ => {
                    corrupted_blobs.push(key);
                }
            }
        }

        Ok(CasVerifyReport {
            checked_blobs: blobs.len(),
            valid_blobs,
            corrupted_blobs,
            missing_blobs,
        })
    }

    fn write_blob_atomic(&self, dest: &Path, bytes: &[u8]) -> Result<(), CoreError> {
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        let seq = GLOBAL_CAS_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = dest.with_file_name(format!(".cas-write-{}-{seq}.tmp", std::process::id()));
        {
            let mut f = File::create(&tmp)?;
            f.write_all(bytes)?;
            f.sync_all()?;
        }
        if dest.is_file() {
            // Another thread already wrote this identical immutable blob — discard our temp copy.
            let _ = fs::remove_file(&tmp);
            return Ok(());
        }
        fs::rename(&tmp, dest)?;
        Ok(())
    }

    fn copy_file_atomic(&self, src: &Path, dest: &Path) -> Result<(), CoreError> {
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        let seq = GLOBAL_CAS_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = dest.with_file_name(format!(".cas-copy-{}-{seq}.tmp", std::process::id()));
        {
            let mut reader = File::open(src)?;
            let mut writer = File::create(&tmp)?;
            let mut buf = [0u8; 64 * 1024];
            loop {
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                let slice = buf
                    .get(..n)
                    .ok_or_else(|| CoreError::Cas("read slice exceeded buffer".into()))?;
                writer.write_all(slice)?;
            }
            writer.sync_all()?;
        }
        if dest.is_file() {
            let _ = fs::remove_file(&tmp);
            return Ok(());
        }
        fs::rename(&tmp, dest)?;
        Ok(())
    }
}

fn collect_files_sorted(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), CoreError> {
    let mut entries = Vec::new();
    for entry in fs::read_dir(dir)? {
        entries.push(entry?.path());
    }
    entries.sort();
    for p in entries {
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.is_dir() {
            collect_files_sorted(&p, out)?;
        } else if meta.is_file() {
            out.push(p);
        }
    }
    Ok(())
}
