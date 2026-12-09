use crate::sync_engine::{EntryKind, SyncEntry, TreeSnapshot};
use crate::CoreError;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Default filename of the persistent SQLite WAL sync database inside a sync root.
pub const STATE_DB_FILENAME: &str = ".onedrive-rs-state.db";

/// Current SQLite schema version.
pub const DB_SCHEMA_VERSION: u32 = 2;

/// Files On-Demand placeholder hydration state persisted per tracked item.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Default)]
#[serde(rename_all = "snake_case")]
pub enum PlaceholderState {
    /// Full file content is present on disk and kept in sync.
    #[default]
    Hydrated,
    /// Metadata-only cloud placeholder: content is stored remotely and hydrated on demand.
    /// Must never be misinterpreted as a local deletion.
    Dehydrated,
    /// Always keep full content on this device; refuses dehydration until unpinned.
    Pinned,
}

impl PlaceholderState {
    /// Canonical string representation stored in SQLite.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hydrated => "hydrated",
            Self::Dehydrated => "dehydrated",
            Self::Pinned => "pinned",
        }
    }

    /// Parses a stored SQLite string into a `PlaceholderState`.
    pub fn parse(raw: &str) -> Result<Self, CoreError> {
        match raw {
            "hydrated" => Ok(Self::Hydrated),
            "dehydrated" => Ok(Self::Dehydrated),
            "pinned" => Ok(Self::Pinned),
            other => Err(CoreError::JournalCorrupt(format!(
                "invalid placeholder_state '{other}' in SQLite sync DB"
            ))),
        }
    }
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

/// Persistent row in the crash-safe sync audit log.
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

/// Persistent transactional SQLite WAL database backing `onedrive-rs` sync state.
#[derive(Debug)]
pub struct SyncDb {
    conn: Connection,
}

impl SyncDb {
    /// Opens (or creates) a persistent SQLite WAL database at `path`.
    pub fn open(path: &Path) -> Result<Self, CoreError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path)?;
        let db = Self { conn };
        db.configure_and_migrate(true)?;
        Ok(db)
    }

    /// Opens an in-memory SQLite database (primarily for tests & deterministic simulations).
    pub fn open_in_memory() -> Result<Self, CoreError> {
        let conn = Connection::open_in_memory()?;
        let db = Self { conn };
        db.configure_and_migrate(false)?;
        Ok(db)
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

        self.conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS sync_meta (
                key   TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS tracked_items (
                item_id           TEXT PRIMARY KEY,
                path              TEXT NOT NULL UNIQUE,
                parent_id         TEXT,
                etag              TEXT,
                ctag              TEXT,
                quickxorhash      TEXT,
                size              INTEGER NOT NULL DEFAULT 0,
                mtime_ns          INTEGER,
                is_dir            INTEGER NOT NULL DEFAULT 0,
                placeholder_state TEXT NOT NULL DEFAULT 'hydrated',
                local_inode       INTEGER,
                is_executable     INTEGER NOT NULL DEFAULT 0
            );

            CREATE INDEX IF NOT EXISTS idx_tracked_items_path ON tracked_items(path);
            CREATE INDEX IF NOT EXISTS idx_tracked_items_parent ON tracked_items(parent_id);

            CREATE TABLE IF NOT EXISTS pending_uploads (
                local_path           TEXT PRIMARY KEY,
                upload_url           TEXT NOT NULL,
                total_size           INTEGER NOT NULL,
                next_offset          INTEGER NOT NULL,
                chunk_size           INTEGER NOT NULL,
                quickxorhash         TEXT NOT NULL,
                expiration_date_time TEXT NOT NULL,
                created_at_ns        INTEGER NOT NULL,
                updated_at_ns        INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sync_audit_log (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp_ns INTEGER NOT NULL,
                event_kind   TEXT NOT NULL,
                path         TEXT,
                item_id      TEXT,
                detail       TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_sync_audit_log_path ON sync_audit_log(path);
            ",
        )?;

        // Non-destructive migration for v1 databases missing `is_executable`.
        let mut has_exec_col = false;
        {
            let mut stmt = self.conn.prepare("PRAGMA table_info(tracked_items)")?;
            let cols = stmt.query_map([], |row| row.get::<_, String>(1))?;
            for col in cols {
                if col? == "is_executable" {
                    has_exec_col = true;
                }
            }
        }
        if !has_exec_col {
            self.conn.execute(
                "ALTER TABLE tracked_items ADD COLUMN is_executable INTEGER NOT NULL DEFAULT 0",
                [],
            )?;
        }

        self.conn.execute(
            "INSERT INTO sync_meta (key, value) VALUES ('schema_version', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![DB_SCHEMA_VERSION.to_string()],
        )?;
        Ok(())
    }

    /// Returns the active SQLite `journal_mode` (e.g. `"wal"` for on-disk databases).
    pub fn journal_mode(&self) -> Result<String, CoreError> {
        let mode: String = self
            .conn
            .pragma_query_value(None, "journal_mode", |row| row.get(0))?;
        Ok(mode)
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

    /// Returns the persisted Microsoft Graph `@odata.deltaLink` cursor, if any.
    pub fn get_delta_link(&self) -> Result<Option<String>, CoreError> {
        self.get_meta("delta_link")
    }

    /// Atomically persists (or clears) the Microsoft Graph `@odata.deltaLink` cursor.
    pub fn set_delta_link(&mut self, delta_link: Option<&str>) -> Result<(), CoreError> {
        self.set_meta("delta_link", delta_link)
    }

    /// Atomically upserts a single tracked item, replacing any conflicting path/id row.
    pub fn upsert_item(&mut self, item: &TrackedItem) -> Result<(), CoreError> {
        let tx = self.conn.transaction()?;
        upsert_item_in_tx(&tx, item)?;
        tx.commit()?;
        Ok(())
    }

    /// Atomically upserts a batch of tracked items in a single SQLite transaction.
    pub fn upsert_items_atomic(&mut self, items: &[TrackedItem]) -> Result<(), CoreError> {
        let tx = self.conn.transaction()?;
        for item in items {
            upsert_item_in_tx(&tx, item)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Looks up a tracked item by drive-relative path.
    pub fn get_item_by_path(&self, path: &str) -> Result<Option<TrackedItem>, CoreError> {
        let row = self
            .conn
            .query_row(
                "SELECT item_id, path, parent_id, etag, ctag, quickxorhash, size, mtime_ns, is_dir, placeholder_state, local_inode, is_executable
                 FROM tracked_items WHERE path = ?1",
                params![path],
                row_to_tracked_item,
            )
            .optional()?;
        match row {
            Some(res) => Ok(Some(res?)),
            None => Ok(None),
        }
    }

    /// Looks up a tracked item by Microsoft Graph `item_id`.
    pub fn get_item_by_id(&self, item_id: &str) -> Result<Option<TrackedItem>, CoreError> {
        let row = self
            .conn
            .query_row(
                "SELECT item_id, path, parent_id, etag, ctag, quickxorhash, size, mtime_ns, is_dir, placeholder_state, local_inode, is_executable
                 FROM tracked_items WHERE item_id = ?1",
                params![item_id],
                row_to_tracked_item,
            )
            .optional()?;
        match row {
            Some(res) => Ok(Some(res?)),
            None => Ok(None),
        }
    }

    /// Deletes a tracked item by drive-relative path. Returns `true` if a row was removed.
    pub fn delete_item_by_path(&mut self, path: &str) -> Result<bool, CoreError> {
        let tx = self.conn.transaction()?;
        let affected = tx.execute("DELETE FROM tracked_items WHERE path = ?1", params![path])?;
        tx.commit()?;
        Ok(affected > 0)
    }

    /// Deletes a tracked item by `item_id`. Returns `true` if a row was removed.
    pub fn delete_item_by_id(&mut self, item_id: &str) -> Result<bool, CoreError> {
        let tx = self.conn.transaction()?;
        let affected = tx.execute(
            "DELETE FROM tracked_items WHERE item_id = ?1",
            params![item_id],
        )?;
        tx.commit()?;
        Ok(affected > 0)
    }

    /// Lists all tracked items ordered deterministically by `path ASC`.
    pub fn list_items(&self) -> Result<Vec<TrackedItem>, CoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT item_id, path, parent_id, etag, ctag, quickxorhash, size, mtime_ns, is_dir, placeholder_state, local_inode, is_executable
             FROM tracked_items ORDER BY path ASC",
        )?;
        let rows = stmt.query_map([], row_to_tracked_item)?;
        let mut out = Vec::new();
        for row_res in rows {
            out.push(row_res??);
        }
        Ok(out)
    }

    /// Materializes all tracked items as a deterministic `TreeSnapshot` baseline.
    pub fn to_tree_snapshot(&self) -> Result<TreeSnapshot, CoreError> {
        let items = self.list_items()?;
        let mut snap = TreeSnapshot::new();
        for item in items {
            snap.insert(item.path.clone(), item.to_sync_entry());
        }
        Ok(snap)
    }

    /// Atomically updates the `PlaceholderState` for a tracked path.
    pub fn set_placeholder_state(
        &mut self,
        path: &str,
        state: PlaceholderState,
    ) -> Result<(), CoreError> {
        let tx = self.conn.transaction()?;
        let affected = tx.execute(
            "UPDATE tracked_items SET placeholder_state = ?1 WHERE path = ?2",
            params![state.as_str(), path],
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

    /// Persists (inserts or updates) a pending resumable upload session atomically.
    pub fn upsert_pending_upload(&mut self, upload: &PendingUpload) -> Result<(), CoreError> {
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO pending_uploads (
                local_path, upload_url, total_size, next_offset, chunk_size,
                quickxorhash, expiration_date_time, created_at_ns, updated_at_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(local_path) DO UPDATE SET
                upload_url = excluded.upload_url,
                total_size = excluded.total_size,
                next_offset = excluded.next_offset,
                chunk_size = excluded.chunk_size,
                quickxorhash = excluded.quickxorhash,
                expiration_date_time = excluded.expiration_date_time,
                updated_at_ns = excluded.updated_at_ns",
            params![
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
            "UPDATE pending_uploads SET next_offset = ?1, updated_at_ns = ?2 WHERE local_path = ?3",
            params![u64_to_i64(next_offset), now_ns, local_path],
        )?;
        tx.commit()?;
        Ok(affected > 0)
    }

    /// Looks up a pending resumable upload session by `local_path`.
    pub fn get_pending_upload(&self, local_path: &str) -> Result<Option<PendingUpload>, CoreError> {
        let row = self
            .conn
            .query_row(
                "SELECT local_path, upload_url, total_size, next_offset, chunk_size,
                        quickxorhash, expiration_date_time, created_at_ns, updated_at_ns
                 FROM pending_uploads WHERE local_path = ?1",
                params![local_path],
                row_to_pending_upload,
            )
            .optional()?;
        Ok(row)
    }

    /// Lists all pending resumable upload sessions ordered deterministically by `local_path ASC`.
    pub fn list_pending_uploads(&self) -> Result<Vec<PendingUpload>, CoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT local_path, upload_url, total_size, next_offset, chunk_size,
                    quickxorhash, expiration_date_time, created_at_ns, updated_at_ns
             FROM pending_uploads ORDER BY local_path ASC",
        )?;
        let rows = stmt.query_map([], row_to_pending_upload)?;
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
            "DELETE FROM pending_uploads WHERE local_path = ?1",
            params![local_path],
        )?;
        tx.commit()?;
        Ok(affected > 0)
    }

    /// Appends a crash-safe audit log event and returns its row id.
    pub fn append_audit(
        &mut self,
        event_kind: &str,
        path: Option<&str>,
        item_id: Option<&str>,
        detail: &str,
    ) -> Result<i64, CoreError> {
        let now_ns = current_time_ns();
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO sync_audit_log (timestamp_ns, event_kind, path, item_id, detail)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![now_ns, event_kind, path, item_id, detail],
        )?;
        let id = tx.last_insert_rowid();
        tx.commit()?;
        Ok(id)
    }

    /// Lists up to `limit` audit log entries in chronological order (`id ASC`).
    /// Pass `0` to return all rows.
    pub fn list_audit_log(&self, limit: usize) -> Result<Vec<AuditLogEntry>, CoreError> {
        let mut out = Vec::new();
        if limit == 0 {
            let mut stmt = self.conn.prepare(
                "SELECT id, timestamp_ns, event_kind, path, item_id, detail
                 FROM sync_audit_log ORDER BY id ASC",
            )?;
            let rows = stmt.query_map([], row_to_audit_entry)?;
            for row_res in rows {
                out.push(row_res?);
            }
        } else {
            let mut stmt = self.conn.prepare(
                "SELECT id, timestamp_ns, event_kind, path, item_id, detail
                 FROM (
                    SELECT id, timestamp_ns, event_kind, path, item_id, detail
                    FROM sync_audit_log ORDER BY id DESC LIMIT ?1
                 ) ORDER BY id ASC",
            )?;
            let rows = stmt.query_map(params![limit as i64], row_to_audit_entry)?;
            for row_res in rows {
                out.push(row_res?);
            }
        }
        Ok(out)
    }

    /// Atomically commits tracked item upserts, tracked item deletions, optional `delta_link`
    /// update, and audit log entries in a single ACID SQLite transaction.
    pub fn commit_sync_batch(
        &mut self,
        upserts: &[TrackedItem],
        deletions_by_path: &[String],
        new_delta_link: Option<&str>,
        audit_entries: &[(&str, Option<&str>, Option<&str>, &str)],
    ) -> Result<(), CoreError> {
        let tx = self.conn.transaction()?;
        for path in deletions_by_path {
            tx.execute("DELETE FROM tracked_items WHERE path = ?1", params![path])?;
        }
        for item in upserts {
            upsert_item_in_tx(&tx, item)?;
        }
        if let Some(delta) = new_delta_link {
            tx.execute(
                "INSERT INTO sync_meta (key, value) VALUES ('delta_link', ?1)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![delta],
            )?;
        }
        let now_ns = current_time_ns();
        for &(event_kind, path, item_id, detail) in audit_entries {
            tx.execute(
                "INSERT INTO sync_audit_log (timestamp_ns, event_kind, path, item_id, detail)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![now_ns, event_kind, path, item_id, detail],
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
}

fn upsert_item_in_tx(tx: &rusqlite::Transaction<'_>, item: &TrackedItem) -> Result<(), CoreError> {
    // Clear any stale row occupying the same path under a different item_id (e.g. replaced item).
    let mut del_stmt =
        tx.prepare_cached("DELETE FROM tracked_items WHERE path = ?1 AND item_id != ?2")?;
    del_stmt.execute(params![item.path, item.item_id])?;

    let mut ins_stmt = tx.prepare_cached(
        "INSERT INTO tracked_items (
            item_id, path, parent_id, etag, ctag, quickxorhash, size,
            mtime_ns, is_dir, placeholder_state, local_inode, is_executable
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
         ON CONFLICT(item_id) DO UPDATE SET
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
            is_executable = excluded.is_executable",
    )?;
    ins_stmt.execute(params![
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
    ])?;
    Ok(())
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
