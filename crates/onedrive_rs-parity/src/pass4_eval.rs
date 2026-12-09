use onedrive_rs_core::{
    download_part_path, quickxorhash_base64, redact_secrets, CoreError, CredentialStore,
    DiskSyncClient, DiskSyncConfig, DriveTarget, HttpGraphClient, HttpGraphConfig,
    MultiDriveManager, OAuth2RefreshConfig, OAuth2Token, PlaceholderState, SyncDb, SyncList,
    SyncRunOptions, TokenBucket, TokenManager, TransferPool, DB_SCHEMA_VERSION,
};
use onedrive_rs_parity::LiveMockGraphServer;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Result<Self, std::io::Error> {
        static N: AtomicU64 = AtomicU64::new(0);
        let idx = N.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "onedrive-rs-pass4-parity-{label}-{}-{idx}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p)?;
        Ok(Self { path: p })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn write_disk_file(root: &Path, rel: &str, bytes: &[u8]) -> Result<(), std::io::Error> {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(full, bytes)
}

fn make_deterministic_bytes(len: usize, seed: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    for i in 0..len {
        let b = ((i.wrapping_mul(31).wrapping_add(usize::from(seed) * 17)) & 0xFF) as u8;
        out.push(b);
    }
    out
}

fn fast_config(root: PathBuf, host: &str, base_url: &str) -> DiskSyncConfig {
    let mut cfg = DiskSyncConfig::new(root, host, base_url);
    cfg.graph_config.initial_backoff_ms = 5;
    cfg.graph_config.max_backoff_ms = 25;
    cfg.graph_config.retry_after_cap_ms = Some(25);
    cfg
}

pub fn eval_pass4_fixture(
    kind: &str,
    fixture: serde_json::Value,
) -> Option<Result<(bool, String), Box<dyn std::error::Error>>> {
    match kind {
        "fod_cloud_only_hydrate" => Some(eval_fod_cloud_only_hydrate(fixture)),
        "fod_lru_budget" => Some(eval_fod_lru_budget(fixture)),
        "fod_lru_safety_invariants" => Some(eval_fod_lru_safety_invariants(fixture)),
        "fod_hydrate_corruption_guard" => Some(eval_fod_hydrate_corruption_guard(fixture)),
        "multi_drive_sharepoint_isolation" => Some(eval_multi_drive_sharepoint_isolation(fixture)),
        "multi_drive_discovery_sync_list" => Some(eval_multi_drive_discovery_sync_list(fixture)),
        "multi_drive_sqlite_v2_migration" => Some(eval_multi_drive_sqlite_v2_migration(fixture)),
        "range_download_crash_resume" => Some(eval_range_download_crash_resume(fixture)),
        "range_download_etag_mutation" => Some(eval_range_download_etag_mutation(fixture)),
        "bandwidth_token_bucket_pacing" => Some(eval_bandwidth_token_bucket_pacing(fixture)),
        "oauth2_single_flight_refresh" => Some(eval_oauth2_single_flight_refresh(fixture)),
        "oauth2_zero_token_leak" => Some(eval_oauth2_zero_token_leak(fixture)),
        "oauth2_credential_store_0600" => Some(eval_oauth2_credential_store_0600(fixture)),
        "concurrent_transfer_pool_sync" => Some(eval_concurrent_transfer_pool_sync(fixture)),
        "cli_fod_multi_drive_live" => Some(eval_cli_fod_multi_drive_live(fixture)),
        "adversarial_crash_race_stress" => Some(eval_adversarial_crash_race_stress(fixture)),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// 41. Files On-Demand CloudOnly initial sync + hydrate <path>
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct FodCloudOnlyFixture {
    files: BTreeMap<String, String>,
    hydrate_path: String,
}

fn eval_fod_cloud_only_hydrate(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: FodCloudOnlyFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let guard = TempDirGuard::new("fod-cloud-only")?;
    for (p, content) in &f.files {
        server.put_file_direct(p, content.as_bytes().to_vec());
    }

    let mut cfg = fast_config(guard.path().to_path_buf(), "fod-host", server.base_url());
    cfg.files_on_demand = true;
    let mut client = DiskSyncClient::open(cfg)?;

    let rep1 = client.sync_once()?;
    // All remote files must be CloudOnly in SQLite and 0 bytes on disk!
    let all_cloud_only = f.files.keys().all(|p| {
        !guard.path().join(p).exists()
            && client
                .db()
                .get_item_by_path(p)
                .ok()
                .flatten()
                .is_some_and(|t| t.placeholder_state == PlaceholderState::CLOUD_ONLY)
    });

    // Re-sync must NOT delete any CloudOnly file remotely!
    let rep2 = client.sync_once()?;
    let zero_remote_deletes =
        server.delete_request_count() == 0 && server.active_files().len() == f.files.len();

    // Hydrate target file via HTTP Graph with QuickXorHash verification & atomic swap.
    let dl = client.hydrate_file(&f.hydrate_path)?;
    let expected_bytes = f
        .files
        .get(&f.hydrate_path)
        .map(|s| s.as_bytes())
        .unwrap_or(&[]);
    let hydrated_ok = fs::read(guard.path().join(&f.hydrate_path))? == expected_bytes
        && dl.quickxorhash == quickxorhash_base64(expected_bytes)
        && client
            .db()
            .get_item_by_path(&f.hydrate_path)?
            .is_some_and(|t| t.placeholder_state == PlaceholderState::Hydrated);

    let others_still_cloud_only = f
        .files
        .keys()
        .filter(|p| *p != &f.hydrate_path)
        .all(|p| !guard.path().join(p).exists());

    let ok = rep1.cloud_only_placeholders_created == f.files.len()
        && all_cloud_only
        && rep2.plan.is_empty()
        && zero_remote_deletes
        && hydrated_ok
        && others_still_cloud_only;

    Ok((
        ok,
        format!(
            "cloud_only_created={} zero_deletes={zero_remote_deletes} hydrated_ok={hydrated_ok} others_cloud_only={others_still_cloud_only}",
            rep1.cloud_only_placeholders_created
        ),
    ))
}

// ---------------------------------------------------------------------------
// 42. Safe LRU Dehydration Budget
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct LruFileSpec {
    path: String,
    size: usize,
    accessed_ns: i64,
}

#[derive(Debug, Deserialize)]
struct FodLruBudgetFixture {
    files: Vec<LruFileSpec>,
    max_cache_bytes: u64,
    expected_evicted: Vec<String>,
    expected_hydrated: Vec<String>,
}

fn eval_fod_lru_budget(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: FodLruBudgetFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let guard = TempDirGuard::new("fod-lru")?;

    for (idx, spec) in f.files.iter().enumerate() {
        server.put_file_direct(
            &spec.path,
            make_deterministic_bytes(spec.size, idx as u8 + 1),
        );
    }

    let mut client = DiskSyncClient::open(fast_config(
        guard.path().to_path_buf(),
        "lru-host",
        server.base_url(),
    ))?;
    client.sync_once()?;

    for spec in &f.files {
        client.touch_file_access(&spec.path, spec.accessed_ns)?;
    }

    let report = client.dehydrate_lru(f.max_cache_bytes)?;

    let evicted_match = report.evicted_paths == f.expected_evicted;
    let budget_ok = report.bytes_after <= f.max_cache_bytes;
    let hydrated_ok = f.expected_hydrated.iter().all(|p| {
        guard.path().join(p).is_file()
            && client
                .db()
                .get_item_by_path(p)
                .ok()
                .flatten()
                .is_some_and(|t| t.placeholder_state == PlaceholderState::Hydrated)
    });
    let evicted_disk_ok = f.expected_evicted.iter().all(|p| {
        !guard.path().join(p).exists()
            && client
                .db()
                .get_item_by_path(p)
                .ok()
                .flatten()
                .is_some_and(|t| t.placeholder_state == PlaceholderState::CLOUD_ONLY)
    });
    // Subsequent sync MUST NOT delete evicted files remotely!
    client.sync_once()?;
    let remote_intact =
        server.active_files().len() == f.files.len() && server.delete_request_count() == 0;

    let ok = evicted_match && budget_ok && hydrated_ok && evicted_disk_ok && remote_intact;
    Ok((
        ok,
        format!(
            "before={} after={} freed={} evicted={} remote_intact={remote_intact}",
            report.bytes_before,
            report.bytes_after,
            report.bytes_freed,
            report.evicted_paths.len()
        ),
    ))
}

// ---------------------------------------------------------------------------
// 43. Safe LRU Dehydration: Dirty & AlwaysKeep Pinned Protection
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct SafetyFileSpec {
    path: String,
    content: String,
    accessed_ns: i64,
    #[serde(default)]
    make_dirty_content: Option<String>,
    #[serde(default)]
    pin: bool,
}

#[derive(Debug, Deserialize)]
struct FodLruSafetyFixture {
    files: Vec<SafetyFileSpec>,
    max_cache_bytes: u64,
    expected_evicted: Vec<String>,
    expected_skipped_dirty: Vec<String>,
    expected_skipped_pinned: Vec<String>,
}

fn eval_fod_lru_safety_invariants(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: FodLruSafetyFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let guard = TempDirGuard::new("fod-safety")?;

    for spec in &f.files {
        server.put_file_direct(&spec.path, spec.content.as_bytes().to_vec());
    }

    let mut client = DiskSyncClient::open(fast_config(
        guard.path().to_path_buf(),
        "safety-host",
        server.base_url(),
    ))?;
    client.sync_once()?;

    for spec in &f.files {
        client.touch_file_access(&spec.path, spec.accessed_ns)?;
        if spec.pin {
            client.pin_file(&spec.path)?;
        }
        if let Some(ref dirty) = spec.make_dirty_content {
            write_disk_file(guard.path(), &spec.path, dirty.as_bytes())?;
        }
    }

    let rep = client.dehydrate_lru(f.max_cache_bytes)?;

    // Verify dirty content is 100% intact on disk and AlwaysKeep pinned file is 100% intact!
    let mut dirty_bytes_intact = true;
    for spec in &f.files {
        if let Some(ref dirty) = spec.make_dirty_content {
            if fs::read(guard.path().join(&spec.path))? != dirty.as_bytes() {
                dirty_bytes_intact = false;
            }
        }
        if spec.pin && fs::read(guard.path().join(&spec.path))? != spec.content.as_bytes() {
            dirty_bytes_intact = false;
        }
    }

    let ok = rep.evicted_paths == f.expected_evicted
        && rep.skipped_dirty_paths == f.expected_skipped_dirty
        && rep.skipped_pinned_paths == f.expected_skipped_pinned
        && dirty_bytes_intact;

    Ok((
        ok,
        format!(
            "evicted={} skipped_dirty={} skipped_pinned={} intact={dirty_bytes_intact}",
            rep.evicted_paths.len(),
            rep.skipped_dirty_paths.len(),
            rep.skipped_pinned_paths.len()
        ),
    ))
}

// ---------------------------------------------------------------------------
// 44. Hydrate Corrupted Stream Rejection
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct FodHydrateCorruptionFixture {
    path: String,
    payload_size: usize,
}

fn eval_fod_hydrate_corruption_guard(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: FodHydrateCorruptionFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let guard = TempDirGuard::new("fod-corrupt")?;
    let payload = make_deterministic_bytes(f.payload_size, 77);
    server.put_file_direct(&f.path, payload.clone());

    let mut cfg = fast_config(
        guard.path().to_path_buf(),
        "corrupt-host",
        server.base_url(),
    );
    cfg.files_on_demand = true;
    let mut client = DiskSyncClient::open(cfg)?;
    client.sync_once()?;

    // Arm corruption on first hydrate attempt -> must fail with HashMismatch, leave no .part/file, stay CloudOnly!
    server.corrupt_next_download();
    let err = client.hydrate_file(&f.path);
    let rejected = matches!(err, Err(CoreError::HashMismatch { .. }));
    let stayed_cloud_only = !guard.path().join(&f.path).exists()
        && !download_part_path(&guard.path().join(&f.path)).exists()
        && client
            .db()
            .get_item_by_path(&f.path)?
            .is_some_and(|t| t.placeholder_state == PlaceholderState::CLOUD_ONLY);

    // Clean retry succeeds and swaps atomically!
    let dl = client.hydrate_file(&f.path)?;
    let retry_ok = fs::read(guard.path().join(&f.path))? == payload
        && dl.quickxorhash == quickxorhash_base64(&payload)
        && client
            .db()
            .get_item_by_path(&f.path)?
            .is_some_and(|t| t.placeholder_state == PlaceholderState::Hydrated);

    let ok = rejected && stayed_cloud_only && retry_ok;
    Ok((
        ok,
        format!("rejected={rejected} stayed_cloud_only={stayed_cloud_only} retry_ok={retry_ok}"),
    ))
}

// ---------------------------------------------------------------------------
// 45. Multi-Drive Personal + SharePoint Document Libraries Isolation
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct DriveSpec {
    kind: String,
    drive_id: String,
    display_name: String,
    remote_files: BTreeMap<String, String>,
    local_files: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct MultiDriveIsolationFixture {
    site_id: String,
    drives: Vec<DriveSpec>,
}

fn eval_multi_drive_sharepoint_isolation(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: MultiDriveIsolationFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let guard = TempDirGuard::new("multi-drive")?;
    let shared_db = guard.path().join("shared-multi-drive.db");

    let token_mgr = Arc::new(TokenManager::new(None, None));
    let mut manager = MultiDriveManager::new(&shared_db, token_mgr, None, None);

    let mut drive_roots: BTreeMap<String, (String, PathBuf, DriveSpec)> = BTreeMap::new();

    for spec in f.drives {
        let target = if spec.kind == "me" {
            DriveTarget::Me
        } else {
            server.create_drive(&spec.drive_id, Some(&f.site_id), &spec.display_name);
            DriveTarget::SharePointDrive {
                site_id: f.site_id.clone(),
                drive_id: spec.drive_id.clone(),
            }
        };

        for (p, content) in &spec.remote_files {
            server.put_file_direct_in_drive(&spec.drive_id, p, content.as_bytes().to_vec());
        }

        let local_root = guard.path().join(format!("root_{}", spec.drive_id));
        fs::create_dir_all(&local_root)?;
        for (p, content) in &spec.local_files {
            write_disk_file(&local_root, p, content.as_bytes())?;
        }

        let cfg = DiskSyncConfig::for_drive(
            &local_root,
            &shared_db,
            "multi-host",
            server.base_url(),
            target,
        );
        let db_id = manager.add_drive(cfg)?;
        drive_roots.insert(db_id, (spec.drive_id.clone(), local_root, spec));
    }

    let reports = manager.sync_all()?;

    // Verify independent deltaLinks, independent local files (even for colliding `docs/spec.md`!),
    // and single shared SQLite WAL DB containing all drives cleanly isolated!
    let mut delta_links = BTreeSet::new();
    let mut all_isolated = true;
    for (db_id, (srv_drive_id, local_root, spec)) in &drive_roots {
        if let Some(rep) = reports.get(db_id) {
            delta_links.insert(rep.delta_link.clone());
        } else {
            all_isolated = false;
        }
        // Check every remote file landed in its own root with exact content
        for (p, content) in &spec.remote_files {
            if fs::read(local_root.join(p))? != content.as_bytes() {
                all_isolated = false;
            }
        }
        // Check every local upload landed in its own remote drive ONLY
        let srv_files = server.active_files_in_drive(srv_drive_id);
        let expected_total = spec.remote_files.len() + spec.local_files.len();
        if srv_files.len() != expected_total {
            all_isolated = false;
        }
        for (p, content) in &spec.local_files {
            if srv_files.get(p).map(Vec::as_slice) != Some(content.as_bytes()) {
                all_isolated = false;
            }
        }
    }

    // Reopen the single shared DB and confirm all drives & per-drive deltaLinks persisted cleanly!
    let check_db = SyncDb::open(&shared_db)?;
    let registered_drives = check_db.list_drives()?;
    let second_reports = manager.sync_all()?;
    let idempotent = second_reports.values().all(|r| r.plan.is_empty());

    let ok = all_isolated
        && delta_links.len() == drive_roots.len()
        && registered_drives.len() == drive_roots.len()
        && idempotent;

    Ok((
        ok,
        format!(
            "drives={} unique_delta_links={} isolated={all_isolated} idempotent={idempotent}",
            registered_drives.len(),
            delta_links.len()
        ),
    ))
}

// ---------------------------------------------------------------------------
// 46. SharePoint Site Drive Discovery & Independent Per-Drive Selective Sync
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct MultiDriveDiscoveryFixture {
    site_id: String,
    drive_a_id: String,
    drive_b_id: String,
    drive_a_sync_list: String,
    drive_b_sync_list: String,
}

fn eval_multi_drive_discovery_sync_list(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: MultiDriveDiscoveryFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let guard = TempDirGuard::new("sp-discovery")?;
    let shared_db = guard.path().join("sp-shared.db");

    server.create_drive(&f.drive_a_id, Some(&f.site_id), "Operations Docs");
    server.create_drive(&f.drive_b_id, Some(&f.site_id), "Operations Media");

    server.put_file_direct_in_drive(&f.drive_a_id, "Active/plan.md", b"active-plan".to_vec());
    server.put_file_direct_in_drive(&f.drive_a_id, "Archive/old.md", b"archive-old".to_vec());
    server.put_file_direct_in_drive(&f.drive_b_id, "Published/deck.md", b"deck".to_vec());
    server.put_file_direct_in_drive(&f.drive_b_id, "Active/ignored_here.md", b"nope".to_vec());

    // Discover SharePoint drives via GET /sites/{site_id}/drives
    let graph = HttpGraphClient::new(HttpGraphConfig::with_base_url(server.base_url()))?;
    let discovered = graph.list_site_drives(&f.site_id)?;
    let discovered_ids: BTreeSet<String> = discovered.iter().map(|d| d.id.clone()).collect();
    let discovery_ok = discovered_ids.contains(&f.drive_a_id)
        && discovered_ids.contains(&f.drive_b_id)
        && discovered.len() == 2;

    let root_a = guard.path().join("drive_a");
    let root_b = guard.path().join("drive_b");
    let mut cfg_a = DiskSyncConfig::for_drive(
        &root_a,
        &shared_db,
        "host",
        server.base_url(),
        DriveTarget::SharePointDrive {
            site_id: f.site_id.clone(),
            drive_id: f.drive_a_id.clone(),
        },
    );
    cfg_a.sync_config.sync_list = SyncList::parse(&f.drive_a_sync_list);

    let mut cfg_b = DiskSyncConfig::for_drive(
        &root_b,
        &shared_db,
        "host",
        server.base_url(),
        DriveTarget::SharePointDrive {
            site_id: f.site_id.clone(),
            drive_id: f.drive_b_id.clone(),
        },
    );
    cfg_b.sync_config.sync_list = SyncList::parse(&f.drive_b_sync_list);

    let mut mgr = MultiDriveManager::new(
        &shared_db,
        Arc::new(TokenManager::new(None, None)),
        None,
        None,
    );
    mgr.add_drive(cfg_a)?;
    mgr.add_drive(cfg_b)?;
    mgr.sync_all()?;

    let a_ok = root_a.join("Active/plan.md").is_file() && !root_a.join("Archive/old.md").exists();
    let b_ok = root_b.join("Published/deck.md").is_file()
        && !root_b.join("Active/ignored_here.md").exists();

    let ok = discovery_ok && a_ok && b_ok;
    Ok((
        ok,
        format!(
            "discovered={} drive_a_filtered={a_ok} drive_b_filtered={b_ok}",
            discovered.len()
        ),
    ))
}

// ---------------------------------------------------------------------------
// 47. SQLite v2 -> v3 Non-Destructive Multi-Drive Migration
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct LegacyV2ItemSpec {
    item_id: String,
    path: String,
    size: u64,
    is_executable: bool,
}

#[derive(Debug, Deserialize)]
struct SqliteV2MigrationFixture {
    legacy_items: Vec<LegacyV2ItemSpec>,
    legacy_delta_link: String,
    new_sharepoint_drive_id: String,
}

fn eval_multi_drive_sqlite_v2_migration(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: SqliteV2MigrationFixture = serde_json::from_value(fixture)?;
    let guard = TempDirGuard::new("v2-migrate")?;
    let db_path = guard.path().join("legacy_v2.db");

    {
        let conn = rusqlite::Connection::open(&db_path)?;
        conn.execute_batch(
            "
            CREATE TABLE sync_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            INSERT INTO sync_meta (key, value) VALUES ('schema_version', '2');
            CREATE TABLE tracked_items (
                item_id TEXT PRIMARY KEY,
                path TEXT NOT NULL UNIQUE,
                parent_id TEXT,
                etag TEXT,
                ctag TEXT,
                quickxorhash TEXT,
                size INTEGER NOT NULL DEFAULT 0,
                mtime_ns INTEGER,
                is_dir INTEGER NOT NULL DEFAULT 0,
                placeholder_state TEXT NOT NULL DEFAULT 'hydrated',
                local_inode INTEGER,
                is_executable INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE pending_uploads (
                local_path TEXT PRIMARY KEY,
                upload_url TEXT NOT NULL,
                total_size INTEGER NOT NULL,
                next_offset INTEGER NOT NULL,
                chunk_size INTEGER NOT NULL,
                quickxorhash TEXT NOT NULL,
                expiration_date_time TEXT NOT NULL,
                created_at_ns INTEGER NOT NULL,
                updated_at_ns INTEGER NOT NULL
            );
            CREATE TABLE sync_audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp_ns INTEGER NOT NULL,
                event_kind TEXT NOT NULL,
                path TEXT,
                item_id TEXT,
                detail TEXT NOT NULL
            );
            ",
        )?;
        conn.execute(
            "INSERT INTO sync_meta (key, value) VALUES ('delta_link', ?1)",
            rusqlite::params![f.legacy_delta_link],
        )?;
        for it in &f.legacy_items {
            conn.execute(
                "INSERT INTO tracked_items (item_id, path, size, is_executable) VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![it.item_id, it.path, it.size as i64, i64::from(it.is_executable)],
            )?;
        }
    }

    let db_me = SyncDb::open(&db_path)?;
    let version_ok = db_me.get_meta("schema_version")?.as_deref()
        == Some(DB_SCHEMA_VERSION.to_string().as_str());
    let delta_ok = db_me.get_delta_link()?.as_deref() == Some(f.legacy_delta_link.as_str());
    let me_items = db_me.list_items()?;
    let items_preserved = me_items.len() == f.legacy_items.len()
        && f.legacy_items.iter().all(|exp| {
            me_items
                .iter()
                .any(|got| got.item_id == exp.item_id && got.is_executable == exp.is_executable)
        });

    // Open a second SharePoint drive in the exact same migrated DB and insert colliding path!
    let mut db_sp = SyncDb::open_for_drive(&db_path, &f.new_sharepoint_drive_id)?;
    db_sp.set_delta_link(Some("sp-delta-v1"))?;
    let mut cloned_row = me_items
        .first()
        .cloned()
        .ok_or("expected legacy item after migration")?;
    cloned_row.etag = Some("\"sp-etag-1\"".into());
    db_sp.upsert_item(&cloned_row)?;

    let isolated = db_sp.get_delta_link()?.as_deref() == Some("sp-delta-v1")
        && db_me.get_delta_link()?.as_deref() == Some(f.legacy_delta_link.as_str())
        && db_sp.list_items()?.len() == 1
        && db_me.list_items()?.len() == f.legacy_items.len();

    let ok = version_ok && delta_ok && items_preserved && isolated;
    Ok((
        ok,
        format!(
            "v{DB_SCHEMA_VERSION}_ok={version_ok} preserved={} isolated={isolated}",
            me_items.len()
        ),
    ))
}

// ---------------------------------------------------------------------------
// 48. HTTP Range Download Crash-Resume (.part + 206 Partial Content + If-Match)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct RangeResumeFixture {
    path: String,
    total_bytes: usize,
    crash_after_bytes: u64,
}

fn eval_range_download_crash_resume(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: RangeResumeFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let guard = TempDirGuard::new("range-resume")?;
    let payload = make_deterministic_bytes(f.total_bytes, 42);
    server.put_file_direct(&f.path, payload.clone());

    let mut client = DiskSyncClient::open(fast_config(
        guard.path().to_path_buf(),
        "range-host",
        server.base_url(),
    ))?;

    // Attempt 1: interrupt download mid-stream!
    let rep1 = client.sync_once_with_options(SyncRunOptions {
        crash_after_download_bytes: Some(f.crash_after_bytes),
        ..SyncRunOptions::default()
    })?;

    let part_file = download_part_path(&guard.path().join(&f.path));
    let part_persisted = rep1.crashed
        && part_file.is_file()
        && fs::metadata(&part_file)?.len() == f.crash_after_bytes
        && !guard.path().join(&f.path).exists()
        && client.db().get_pending_download(&f.path)?.is_some();

    // Reopen client across process restart and resume via HTTP Range + If-Match!
    drop(client);
    let mut client_restarted = DiskSyncClient::open(fast_config(
        guard.path().to_path_buf(),
        "range-host",
        server.base_url(),
    ))?;
    let rep2 = client_restarted.sync_once()?;

    let final_bytes = fs::read(guard.path().join(&f.path))?;
    let ok = part_persisted
        && !rep2.crashed
        && rep2.downloads_resumed == 1
        && rep2.downloads_etag_restarted == 0
        && server.range_request_count() >= 1
        && !part_file.exists()
        && client_restarted
            .db()
            .get_pending_download(&f.path)?
            .is_none()
        && final_bytes == payload;

    Ok((
        ok,
        format!(
            "part_offset={} resumed={} range_reqs={} bytes={}",
            f.crash_after_bytes,
            rep2.downloads_resumed,
            server.range_request_count(),
            final_bytes.len()
        ),
    ))
}

// ---------------------------------------------------------------------------
// 49. Mid-Download Remote eTag Mutation -> 412 -> Clean Byte-0 Restart
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct RangeEtagMutationFixture {
    path: String,
    v1_bytes: usize,
    v2_bytes: usize,
    crash_after_bytes: u64,
}

fn eval_range_download_etag_mutation(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: RangeEtagMutationFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let guard = TempDirGuard::new("range-etag-mut")?;
    let v1 = make_deterministic_bytes(f.v1_bytes, 11);
    let v2 = make_deterministic_bytes(f.v2_bytes, 99);
    let item_v1 = server
        .put_file_direct(&f.path, v1)
        .ok_or("seed v1 failed")?;

    let mut cfg = HttpGraphConfig::with_base_url(server.base_url());
    cfg.retry_after_cap_ms = Some(10);
    let graph = HttpGraphClient::new(cfg)?;
    let dest = guard.path().join(&f.path);

    // 1. Start downloading v1 and interrupt mid-stream, leaving v1 prefix in `.part`.
    let first = graph.download_item_resumable(
        &item_v1.id,
        &dest,
        item_v1.quick_xor_hash(),
        item_v1.etag.as_deref(),
        Some(f.crash_after_bytes),
    );
    let interrupted = matches!(first, Err(CoreError::DownloadInterrupted { .. }));

    // 2. Remote file mutates to v2 (new eTag & new QuickXorHash!) BEFORE resume runs.
    let item_v2 = server
        .put_file_direct(&f.path, v2.clone())
        .ok_or("update v2 failed")?;

    // 3. Resume passing stale v1 eTag -> server returns 412 -> client discards `.part`,
    //    restarts cleanly from byte 0, fetches fresh v2 QuickXorHash, and writes pure v2 bytes!
    let resumed = graph.download_item_resumable(
        &item_v1.id,
        &dest,
        item_v1.quick_xor_hash(),
        item_v1.etag.as_deref(),
        None,
    )?;

    let on_disk = fs::read(&dest)?;
    let ok = interrupted
        && resumed.restarted_due_to_etag_change
        && resumed.resumed_from_offset == 0
        && server.etag_412_download_count() >= 1
        && on_disk == v2
        && resumed.quickxorhash == quickxorhash_base64(&v2)
        && resumed.etag == item_v2.etag;

    Ok((
        ok,
        format!(
            "412_count={} etag_restarted={} v2_len={} exact_match={}",
            server.etag_412_download_count(),
            resumed.restarted_due_to_etag_change,
            on_disk.len(),
            on_disk == v2
        ),
    ))
}

// ---------------------------------------------------------------------------
// 50. Deterministic Token-Bucket Bandwidth Pacing
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct VirtualBucketReq {
    at_ms: u64,
    bytes: u64,
    expected_wait_ms: u64,
}

#[derive(Debug, Deserialize)]
struct BandwidthPacingFixture {
    rate_bps: u64,
    burst_bytes: u64,
    virtual_requests: Vec<VirtualBucketReq>,
    live_upload_bytes: usize,
    live_download_bytes: usize,
    live_max_bps: u64,
}

fn eval_bandwidth_token_bucket_pacing(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: BandwidthPacingFixture = serde_json::from_value(fixture)?;

    // 1. Exact deterministic virtual-clock checks (zero timing flake!)
    let mut bucket = TokenBucket::new(f.rate_bps, Some(f.burst_bytes));
    let mut virtual_ok = true;
    for req in &f.virtual_requests {
        let wait = bucket.consume_at(req.bytes, req.at_ms.saturating_mul(1_000_000));
        if wait != Duration::from_millis(req.expected_wait_ms) {
            virtual_ok = false;
        }
    }

    // 2. Live HTTP upload + download pacing through HttpGraphClient rate limiters
    let server = LiveMockGraphServer::start()?;
    let guard = TempDirGuard::new("bw-live")?;
    let mut cfg = HttpGraphConfig::with_base_url(server.base_url());
    cfg.max_upload_bps = Some(f.live_max_bps);
    cfg.max_download_bps = Some(f.live_max_bps);
    let client = HttpGraphClient::new(cfg)?;

    let up_payload = make_deterministic_bytes(f.live_upload_bytes, 33);
    let item = client.simple_upload_bytes("bw/test.bin", &up_payload, None)?;
    let dl_dest = guard.path().join("downloaded.bin");
    let _ = client.download_item_to_file(&item.id, &dl_dest, item.quick_xor_hash())?;
    let stats = client.bandwidth_stats();

    let live_ok = stats.upload.total_bytes == f.live_upload_bytes as u64
        && stats.download.total_bytes == f.live_download_bytes as u64
        && fs::read(&dl_dest)? == up_payload;

    let ok = virtual_ok && live_ok;
    Ok((
        ok,
        format!(
            "virtual_ok={virtual_ok} upload_bytes={} download_bytes={}",
            stats.upload.total_bytes, stats.download.total_bytes
        ),
    ))
}

// ---------------------------------------------------------------------------
// 51. OAuth2 401 Single-Flight Refresh Across Concurrent Workers
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct OAuthSingleFlightFixture {
    expired_access_token: String,
    valid_refresh_token: String,
    refreshed_access_token: String,
    refreshed_refresh_token: String,
    concurrent_workers: usize,
    refresh_delay_ms: u64,
}

fn eval_oauth2_single_flight_refresh(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: OAuthSingleFlightFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let guard = TempDirGuard::new("oauth-sf")?;
    let cred_path = guard.path().join("creds.json");

    // Server expects refreshed token already (or rejects expired_access_token with 401!)
    server.configure_oauth(
        "server-active-already-rotated-before-client",
        &f.valid_refresh_token,
        &f.refreshed_access_token,
        &f.refreshed_refresh_token,
        f.refresh_delay_ms,
    );
    for i in 0..f.concurrent_workers {
        server.put_file_direct(
            &format!("docs/f_{i}.txt"),
            format!("payload-{i}").into_bytes(),
        );
    }

    let mut cfg = HttpGraphConfig::with_base_url(server.base_url());
    cfg.access_token = Some(f.expired_access_token.clone());
    cfg.refresh_token = Some(f.valid_refresh_token.clone());
    cfg.oauth2_refresh = Some(OAuth2RefreshConfig {
        token_endpoint: server.token_endpoint().to_string(),
        client_id: "onedrive-rs-test-client".to_string(),
        client_secret: None,
        scope: Some("Files.ReadWrite.All offline_access".to_string()),
        credentials_path: Some(cred_path.clone()),
    });

    let client = Arc::new(HttpGraphClient::new(cfg)?);

    // Launch `concurrent_workers` simultaneous requests with the expired token!
    let mut handles = Vec::new();
    for i in 0..f.concurrent_workers {
        let c = Arc::clone(&client);
        handles.push(thread::spawn(move || {
            c.get_item_by_path(&format!("docs/f_{i}.txt"))
        }));
    }

    let mut all_succeeded = true;
    for h in handles {
        match h.join() {
            Ok(Ok(_)) => {}
            _ => all_succeeded = false,
        }
    }

    let persisted = CredentialStore::load_token(&cred_path, true)?;
    let stats = client.token_stats();
    let retry_stats = client.retry_stats();

    // Critical invariant: even with 6 concurrent 401s, EXACTLY ONE refresh POST hit `/oauth2/v2.0/token`!
    let ok = all_succeeded
        && server.oauth_refresh_count() == 1
        && stats.refresh_count == 1
        && retry_stats.status_401_refreshes >= 1
        && persisted.access_token == f.refreshed_access_token
        && persisted.refresh_token.as_deref() == Some(f.refreshed_refresh_token.as_str());

    Ok((
        ok,
        format!(
            "workers={} server_refreshes={} coalesced={} retry_401={} persisted_0600=true",
            f.concurrent_workers,
            server.oauth_refresh_count(),
            stats.coalesced_waiters,
            retry_stats.status_401_refreshes
        ),
    ))
}

// ---------------------------------------------------------------------------
// 52. Zero-Token-Leak Redaction Invariant (Debug, Errors, SQLite Audit Log)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct OAuthZeroLeakFixture {
    access_token: String,
    refresh_token: String,
    client_secret: String,
}

fn eval_oauth2_zero_token_leak(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: OAuthZeroLeakFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let guard = TempDirGuard::new("zero-leak")?;
    server.configure_oauth(
        "different-valid-token",
        "different-refresh-token",
        "next-token",
        "next-refresh",
        0,
    );

    let tok = OAuth2Token::new(f.access_token.clone(), Some(f.refresh_token.clone()));
    let refresh_cfg = OAuth2RefreshConfig {
        token_endpoint: server.token_endpoint().to_string(),
        client_id: "client-id".into(),
        client_secret: Some(f.client_secret.clone()),
        scope: None,
        credentials_path: None,
    };

    let mut graph_cfg = HttpGraphConfig::with_base_url(server.base_url());
    graph_cfg.access_token = Some(f.access_token.clone());
    graph_cfg.refresh_token = Some(f.refresh_token.clone());
    graph_cfg.oauth2_refresh = Some(refresh_cfg.clone());
    let client = HttpGraphClient::new(graph_cfg.clone())?;

    // Collect Debug strings & real failed HTTP 401 / refresh error messages!
    let mut surfaces: Vec<String> = vec![
        format!("{tok:?}"),
        format!("{refresh_cfg:?}"),
        format!("{graph_cfg:?}"),
        format!("{client:?}"),
    ];
    if let Err(err) = client.fetch_delta_page(None) {
        surfaces.push(err.to_string());
        surfaces.push(format!("{err:?}"));
    }

    // Also attempt to write secret-containing text into SQLite sync_audit_log!
    let mut db = SyncDb::open(&guard.path().join("audit.db"))?;
    let tainted_msg = format!(
        "Authorization: Bearer {} access_token=\"{}\" refresh_token={} client_secret={}",
        f.access_token, f.access_token, f.refresh_token, f.client_secret
    );
    db.append_audit("auth_probe", None, None, &tainted_msg)?;
    for row in db.list_audit_log(0)? {
        surfaces.push(row.detail);
    }
    surfaces.push(redact_secrets(&tainted_msg));

    let secrets = [&f.access_token, &f.refresh_token, &f.client_secret];
    let zero_leaks = surfaces
        .iter()
        .all(|s| secrets.iter().all(|sec| !s.contains(sec.as_str())));

    Ok((
        zero_leaks,
        format!(
            "checked_surfaces={} zero_leaks={zero_leaks}",
            surfaces.len()
        ),
    ))
}

// ---------------------------------------------------------------------------
// 53. OAuth2 Credential Store 0600 Permissions Enforcement
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct CredStoreFixture {
    access_token: String,
    refresh_token: String,
    expires_at_unix_secs: u64,
}

fn eval_oauth2_credential_store_0600(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: CredStoreFixture = serde_json::from_value(fixture)?;
    let guard = TempDirGuard::new("cred-0600")?;
    let cred_path = guard.path().join("nested/credentials.json");

    let mut token = OAuth2Token::new(f.access_token.clone(), Some(f.refresh_token.clone()));
    token.expires_at_unix_secs = Some(f.expires_at_unix_secs);

    CredentialStore::save_token(&cred_path, &token)?;
    let loaded = CredentialStore::load_token(&cred_path, true)?;
    let roundtrip_ok = loaded == token;

    #[cfg(unix)]
    let (mode_is_0600, insecure_rejected) = {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::symlink_metadata(&cred_path)?.permissions().mode() & 0o777;
        fs::set_permissions(&cred_path, fs::Permissions::from_mode(0o644))?;
        let rej = matches!(
            CredentialStore::load_token(&cred_path, true),
            Err(CoreError::Auth { .. })
        );
        (mode == 0o600, rej)
    };
    #[cfg(not(unix))]
    let (mode_is_0600, insecure_rejected) = (true, true);

    let ok = roundtrip_ok && mode_is_0600 && insecure_rejected;
    Ok((
        ok,
        format!(
            "roundtrip={roundtrip_ok} mode_0600={mode_is_0600} insecure_0644_rejected={insecure_rejected}"
        ),
    ))
}

// ---------------------------------------------------------------------------
// 54. Bounded Concurrent Transfer Worker Pool Multi-File Sync
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct ConcurrentPoolFixture {
    file_count: usize,
    file_size_bytes: usize,
    max_concurrent_transfers: usize,
    max_upload_bps: u64,
    max_download_bps: u64,
}

fn eval_concurrent_transfer_pool_sync(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: ConcurrentPoolFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let guard = TempDirGuard::new("pool-sync")?;
    let dir_a = guard.path().join("client_a");
    let dir_b = guard.path().join("client_b");
    fs::create_dir_all(&dir_a)?;
    fs::create_dir_all(&dir_b)?;

    let mut expected = BTreeMap::new();
    for i in 0..f.file_count {
        let rel = format!("batch/file_{i:03}.bin");
        let bytes = make_deterministic_bytes(f.file_size_bytes, (i % 251) as u8);
        write_disk_file(&dir_a, &rel, &bytes)?;
        expected.insert(rel, bytes);
    }

    let mut cfg_a = fast_config(dir_a.clone(), "pool-a", server.base_url());
    cfg_a.graph_config.max_concurrent_transfers = f.max_concurrent_transfers;
    cfg_a.graph_config.max_upload_bps = Some(f.max_upload_bps);
    let mut client_a = DiskSyncClient::open(cfg_a)?;
    let rep_up = client_a.sync_once()?;

    let mut cfg_b = fast_config(dir_b.clone(), "pool-b", server.base_url());
    cfg_b.graph_config.max_concurrent_transfers = f.max_concurrent_transfers;
    cfg_b.graph_config.max_download_bps = Some(f.max_download_bps);
    let mut client_b = DiskSyncClient::open(cfg_b)?;
    let rep_down = client_b.sync_once()?;

    let mut all_match = true;
    for (rel, exp_bytes) in &expected {
        if fs::read(dir_b.join(rel))? != *exp_bytes {
            all_match = false;
        }
    }

    // Also verify TransferPool preserves strict deterministic output ordering!
    let pool = TransferPool::new(f.max_concurrent_transfers);
    let ordered: Vec<usize> = pool.execute((0..32usize).collect(), |x| x * 3 + 1);
    let order_ok: bool = ordered
        .iter()
        .enumerate()
        .all(|(idx, &val)| val == idx * 3 + 1);

    let ok = all_match
        && order_ok
        && rep_up.concurrent_transfers == f.file_count
        && rep_down.concurrent_transfers == f.file_count
        && server.active_files() == expected;

    Ok((
        ok,
        format!(
            "files={} up_concurrent={} down_concurrent={} order_ok={order_ok}",
            f.file_count, rep_up.concurrent_transfers, rep_down.concurrent_transfers
        ),
    ))
}

// ---------------------------------------------------------------------------
// 55. End-to-End CLI Binary: Multi-Drive SharePoint + Hydrate + LRU Dehydrate
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct CliFodMultiDriveFixture {
    site_id: String,
    drive_id: String,
    files: BTreeMap<String, String>,
    hydrate_path: String,
    max_cache_bytes: u64,
}

fn locate_cli_binary() -> Result<PathBuf, Box<dyn std::error::Error>> {
    let exe_name = if cfg!(windows) {
        "onedrive-rs.exe"
    } else {
        "onedrive-rs"
    };
    if let Ok(cur) = std::env::current_exe() {
        if let Some(dir) = cur.parent() {
            let sibling = dir.join(exe_name);
            if sibling.is_file() {
                return Ok(sibling);
            }
        }
    }
    for candidate in [
        PathBuf::from("target/release").join(exe_name),
        PathBuf::from("target/debug").join(exe_name),
    ] {
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    let status = Command::new("cargo")
        .args(["build", "-p", "onedrive_rs-cli"])
        .status()?;
    if !status.success() {
        return Err("failed to build onedrive_rs-cli binary".into());
    }
    Ok(PathBuf::from("target/debug").join(exe_name))
}

fn eval_cli_fod_multi_drive_live(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: CliFodMultiDriveFixture = serde_json::from_value(fixture)?;
    let bin = locate_cli_binary()?;
    let server = LiveMockGraphServer::start()?;
    let guard = TempDirGuard::new("cli-fod-sp")?;
    let local_root = guard.path().join("sp_local");
    let db_path = guard.path().join("cli_state.db");
    fs::create_dir_all(&local_root)?;

    server.create_drive(&f.drive_id, Some(&f.site_id), "CLI SharePoint Library");
    for (p, content) in &f.files {
        server.put_file_direct_in_drive(&f.drive_id, p, content.as_bytes().to_vec());
    }

    // 1. CLI sync with --files-on-demand + SharePoint --site-id + --drive-id
    let sync_out = Command::new(&bin)
        .args([
            "sync",
            "--local",
            local_root.to_str().ok_or("non-utf8 path")?,
            "--graph-url",
            server.base_url(),
            "--db",
            db_path.to_str().ok_or("non-utf8 db")?,
            "--site-id",
            &f.site_id,
            "--drive-id",
            &f.drive_id,
            "--files-on-demand",
            "--max-download-bps",
            "5242880",
            "--json",
        ])
        .output()?;
    if !sync_out.status.success() {
        return Ok((
            false,
            format!(
                "cli sync failed: {}",
                String::from_utf8_lossy(&sync_out.stderr)
            ),
        ));
    }
    let sync_json: serde_json::Value = serde_json::from_slice(&sync_out.stdout)?;
    let cloud_only_ok = sync_json["cloud_only_placeholders_created"].as_u64()
        == Some(f.files.len() as u64)
        && !local_root.join(&f.hydrate_path).exists();

    // 2. CLI hydrate <path>
    let hyd_out = Command::new(&bin)
        .args([
            "hydrate",
            &f.hydrate_path,
            "--local",
            local_root.to_str().ok_or("non-utf8 path")?,
            "--graph-url",
            server.base_url(),
            "--db",
            db_path.to_str().ok_or("non-utf8 db")?,
            "--site-id",
            &f.site_id,
            "--drive-id",
            &f.drive_id,
            "--json",
        ])
        .output()?;
    if !hyd_out.status.success() {
        return Ok((
            false,
            format!(
                "cli hydrate failed: {}",
                String::from_utf8_lossy(&hyd_out.stderr)
            ),
        ));
    }
    let expected_bytes = f
        .files
        .get(&f.hydrate_path)
        .map(|s| s.as_bytes())
        .unwrap_or(&[]);
    let hydrated_ok = fs::read(local_root.join(&f.hydrate_path))? == expected_bytes;

    // 3. CLI dehydrate --max-cache-bytes <N>
    let deh_out = Command::new(&bin)
        .args([
            "dehydrate",
            "--local",
            local_root.to_str().ok_or("non-utf8 path")?,
            "--db",
            db_path.to_str().ok_or("non-utf8 db")?,
            "--site-id",
            &f.site_id,
            "--drive-id",
            &f.drive_id,
            "--max-cache-bytes",
            &f.max_cache_bytes.to_string(),
            "--json",
        ])
        .output()?;
    if !deh_out.status.success() {
        return Ok((
            false,
            format!(
                "cli dehydrate failed: {}",
                String::from_utf8_lossy(&deh_out.stderr)
            ),
        ));
    }
    let deh_json: serde_json::Value = serde_json::from_slice(&deh_out.stdout)?;
    let dehydrated_ok = !local_root.join(&f.hydrate_path).exists()
        && deh_json["evicted_paths"]
            .as_array()
            .is_some_and(|a| a.len() == 1);

    let ok = cloud_only_ok && hydrated_ok && dehydrated_ok && server.delete_request_count() == 0;
    Ok((
        ok,
        format!("cloud_only={cloud_only_ok} hydrated={hydrated_ok} dehydrated={dehydrated_ok}"),
    ))
}

// ---------------------------------------------------------------------------
// 56. Interleaved Adversarial Crash & Race Stress Fixture
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct AdversarialStressFixture {
    rounds: usize,
    files_per_drive: usize,
}

fn eval_adversarial_crash_race_stress(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: AdversarialStressFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let guard = TempDirGuard::new("stress-56")?;
    let shared_db = guard.path().join("stress.db");
    let cred_path = guard.path().join("stress_creds.json");

    server.create_drive("b!sp-stress", Some("site-stress"), "Stress Library");
    server.configure_oauth(
        "tok-stress-init",
        "rt-stress-init",
        "tok-stress-rot",
        "rt-stress-rot",
        5,
    );

    let token_mgr = Arc::new(TokenManager::new(
        Some(OAuth2Token::new(
            "tok-stress-init",
            Some("rt-stress-init".into()),
        )),
        Some(OAuth2RefreshConfig {
            token_endpoint: server.token_endpoint().to_string(),
            client_id: "stress-client".into(),
            client_secret: None,
            scope: None,
            credentials_path: Some(cred_path.clone()),
        }),
    ));

    let root_me = guard.path().join("me_root");
    let root_sp = guard.path().join("sp_root");
    let mut mgr = MultiDriveManager::new(
        &shared_db,
        Arc::clone(&token_mgr),
        Some(50_000_000),
        Some(50_000_000),
    );

    let cfg_me = DiskSyncConfig::for_drive(
        &root_me,
        &shared_db,
        "stress-host",
        server.base_url(),
        DriveTarget::Me,
    );
    let cfg_sp = DiskSyncConfig::for_drive(
        &root_sp,
        &shared_db,
        "stress-host",
        server.base_url(),
        DriveTarget::SharePointDrive {
            site_id: "site-stress".into(),
            drive_id: "b!sp-stress".into(),
        },
    );
    let id_me = mgr.add_drive(cfg_me)?;
    let id_sp = mgr.add_drive(cfg_sp)?;

    let mut all_invariants_ok = true;
    for round in 0..f.rounds {
        // Seed / mutate remote files on both drives
        for i in 0..f.files_per_drive {
            let path = format!("data/item_{i}.bin");
            let me_bytes = make_deterministic_bytes(4096 + round * 128, (round + i) as u8);
            let sp_bytes = make_deterministic_bytes(3072 + round * 96, (round * 3 + i + 50) as u8);
            server.put_file_direct_in_drive("me", &path, me_bytes);
            server.put_file_direct_in_drive("b!sp-stress", &path, sp_bytes);
        }

        // Rotate server access token on odd rounds -> forces live 401 refresh!
        if round % 2 == 1 {
            server.expire_current_access_token(&format!("expired-force-{round}"));
        }

        // Inject a mid-download crash on SharePoint drive on round 2, then mutate eTag before resume!
        if round == 2 {
            if let Some(sp_client) = mgr.drive_mut(&id_sp) {
                let _ = sp_client.sync_once_with_options(SyncRunOptions {
                    crash_after_download_bytes: Some(1024),
                    ..SyncRunOptions::default()
                })?;
            }
            server.put_file_direct_in_drive(
                "b!sp-stress",
                "data/item_0.bin",
                make_deterministic_bytes(5000, 200),
            );
        }

        mgr.sync_all()?;

        // Pin item_0 on personal drive, make item_1 locally dirty, then run aggressive dehydrate_lru(0)!
        if let Some(me_client) = mgr.drive_mut(&id_me) {
            me_client.pin_file("data/item_0.bin")?;
            let dirty_payload = format!("dirty-round-{round}-must-survive").into_bytes();
            write_disk_file(&root_me, "data/item_1.bin", &dirty_payload)?;
            let deh = me_client.dehydrate_lru(0)?;
            if !deh
                .skipped_dirty_paths
                .contains(&"data/item_1.bin".to_string())
                || !deh
                    .skipped_pinned_paths
                    .contains(&"data/item_0.bin".to_string())
                || fs::read(root_me.join("data/item_1.bin"))? != dirty_payload
            {
                all_invariants_ok = false;
            }
        }

        // Converge dirty local edits cleanly to remote
        mgr.sync_all()?;
    }

    // Verify audit log leaked zero OAuth tokens across all rounds!
    let audit_db = SyncDb::open(&shared_db)?;
    let audit_clean = audit_db
        .list_audit_log(0)?
        .iter()
        .all(|row| !row.detail.contains("tok-stress") && !row.detail.contains("rt-stress"));

    let ok = all_invariants_ok && audit_clean && server.oauth_refresh_count() >= 1;
    Ok((
        ok,
        format!(
            "rounds={} oauth_refreshes={} audit_clean={audit_clean} invariants={all_invariants_ok}",
            f.rounds,
            server.oauth_refresh_count()
        ),
    ))
}
