use onedrive_rs_core::{
    quickxorhash_base64, quickxorhash_file, CoreError, DiskSyncClient, DiskSyncConfig,
    HttpGraphClient, HttpGraphConfig, PlaceholderState, SyncRunOptions, UPLOAD_CHUNK_ALIGNMENT,
};
use onedrive_rs_parity::LiveMockGraphServer;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

fn temp_workspace(label: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "onedrive-rs-live-test-{label}-{}-{id}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).expect("create temp workspace");
    path
}

fn write_file(root: &Path, rel: &str, bytes: &[u8]) {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(&full, bytes).expect("write file");
}

fn collect_real_files(root: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(root: &Path, cur: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        let mut entries: Vec<PathBuf> = fs::read_dir(cur)
            .expect("read_dir")
            .map(|e| e.expect("entry").path())
            .collect();
        entries.sort();
        for p in entries {
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            if name.starts_with(".onedrive-rs-state.db")
                || name.starts_with(".onedrive-rs-tmp-")
                || name == ".onedriveignore"
                || name == ".DS_Store"
                || name.starts_with("~$")
            {
                continue;
            }
            if p.is_dir() {
                walk(root, &p, out);
            } else if p.is_file() {
                let rel = p
                    .strip_prefix(root)
                    .expect("strip")
                    .to_string_lossy()
                    .replace('\\', "/");
                out.insert(rel, fs::read(&p).expect("read"));
            }
        }
    }
    let mut map = BTreeMap::new();
    walk(root, root, &mut map);
    map
}

fn make_client_config(root: PathBuf, host: &str, base_url: &str) -> DiskSyncConfig {
    let mut cfg = DiskSyncConfig::new(root, host, base_url);
    cfg.graph_config.initial_backoff_ms = 5;
    cfg.graph_config.max_backoff_ms = 50;
    cfg.graph_config.retry_after_cap_ms = Some(25);
    cfg.graph_config.simple_upload_max_bytes = 512 * 1024; // 512 KiB so >1 MiB tests exercise real 320 KiB chunks
    cfg.graph_config.upload_chunk_size = UPLOAD_CHUNK_ALIGNMENT; // 320 KiB
    cfg
}

#[test]
fn two_client_bidirectional_nested_unicode_binary_and_multichunk_sync() {
    let server = LiveMockGraphServer::start().expect("start mock server");
    server.set_delta_page_size(2); // Force multi-page @odata.nextLink pagination

    let ws = temp_workspace("bidir-unicode-chunked");
    let dir_a = ws.join("client_a");
    let dir_b = ws.join("client_b");

    let mut client_a = DiskSyncClient::open(make_client_config(
        dir_a.clone(),
        "host-a",
        server.base_url(),
    ))
    .expect("open client A");
    let mut client_b = DiskSyncClient::open(make_client_config(
        dir_b.clone(),
        "host-b",
        server.base_url(),
    ))
    .expect("open client B");

    assert_eq!(
        client_a.db().journal_mode().expect("wal").to_lowercase(),
        "wal"
    );
    assert_eq!(
        client_b.db().journal_mode().expect("wal").to_lowercase(),
        "wal"
    );

    // Client A creates nested dirs, Unicode filenames, full-spectrum binary data, and >1 MiB multi-chunk payload
    write_file(
        &dir_a,
        "projets/données/café_日本語_🚀.txt",
        "Bonjour 日本語 🌍".as_bytes(),
    );
    let binary_blob: Vec<u8> = (0..=255u8).cycle().take(4096).collect();
    write_file(&dir_a, "assets/blob.bin", &binary_blob);

    let large_payload: Vec<u8> = (0..1_150_000usize)
        .map(|i| ((i.wrapping_mul(37) + 19) & 0xFF) as u8)
        .collect();
    let expected_large_qxh = quickxorhash_base64(&large_payload);
    write_file(&dir_a, "media/large_video.bin", &large_payload);

    // Client B independently creates nested files
    write_file(
        &dir_b,
        "notes/meeting.md",
        b"# Standup Notes\n- Ship Pass 2",
    );
    write_file(&dir_b, "shared/étoile.txt", "étoile brillant".as_bytes());

    let rep_a1 = client_a.sync_once().expect("sync A1");
    assert!(!rep_a1.crashed);
    assert!(
        rep_a1.chunks_uploaded >= 4,
        "expected >=4 320 KiB chunks for 1.15 MiB file, got {}",
        rep_a1.chunks_uploaded
    );

    let rep_b1 = client_b.sync_once().expect("sync B1");
    assert!(
        rep_b1.delta_pages_fetched >= 2,
        "expected multi-page delta pagination"
    );
    assert!(!rep_b1.crashed);

    let rep_a2 = client_a.sync_once().expect("sync A2");
    assert!(!rep_a2.crashed);

    // Both disks and server must match byte-for-byte
    let files_a = collect_real_files(&dir_a);
    let files_b = collect_real_files(&dir_b);
    let files_srv = server.active_files();
    assert_eq!(files_a, files_srv);
    assert_eq!(files_b, files_srv);
    assert_eq!(files_a.len(), 5);
    assert_eq!(
        quickxorhash_file(&dir_b.join("media/large_video.bin")).expect("qxh B"),
        expected_large_qxh
    );

    // Next sync on both clients must be strictly idempotent
    assert!(client_a.sync_once().expect("idem A").plan.is_empty());
    assert!(client_b.sync_once().expect("idem B").plan.is_empty());

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn forced_crash_mid_chunked_upload_resumes_from_exact_offset_across_restart() {
    let server = LiveMockGraphServer::start().expect("start mock server");
    let ws = temp_workspace("crash-chunked-resume");
    let dir_a = ws.join("client_a");
    let dir_b = ws.join("client_b");

    // 1,350,000 bytes = 4 full 320 KiB chunks (1,310,720) + 1 final 39,280 byte chunk = 5 chunks total.
    let payload: Vec<u8> = (0..1_350_000usize)
        .map(|i| ((i.wrapping_mul(53) + 7) & 0xFF) as u8)
        .collect();
    let expected_qxh = quickxorhash_base64(&payload);
    write_file(&dir_a, "backups/archive.tar", &payload);

    // Phase 1: Start upload and crash after 2 chunks (655,360 bytes).
    {
        let mut client_a = DiskSyncClient::open(make_client_config(
            dir_a.clone(),
            "host-a",
            server.base_url(),
        ))
        .expect("open A before crash");
        let rep = client_a
            .sync_once_with_options(SyncRunOptions {
                crash_after_chunks: Some(2),
                ..SyncRunOptions::default()
            })
            .expect("sync with crash");
        assert!(rep.crashed, "expected simulated crash mid-upload");
        assert_eq!(rep.chunks_uploaded, 2);
        assert_eq!(server.chunk_put_count(), 2);

        let pending = client_a
            .db()
            .get_pending_upload("backups/archive.tar")
            .expect("query pending")
            .expect("pending session persisted in SQLite");
        assert_eq!(pending.next_offset, 2 * UPLOAD_CHUNK_ALIGNMENT);
        assert_eq!(pending.total_size, payload.len() as u64);
        assert_eq!(pending.quickxorhash, expected_qxh);
        assert!(
            server.active_files().is_empty(),
            "incomplete upload must not materialize file on server"
        );
    }
    // `client_a` and its SQLite connection are now completely dropped (simulated process restart).

    // Phase 2: Restart fresh DiskSyncClient, resume from exact chunk offset 2 (only 3 remaining chunks sent!).
    {
        let mut client_a = DiskSyncClient::open(make_client_config(
            dir_a.clone(),
            "host-a",
            server.base_url(),
        ))
        .expect("reopen A after crash");
        let rep = client_a.sync_once().expect("resumed sync");
        assert!(!rep.crashed);
        assert_eq!(
            rep.uploads_resumed, 1,
            "must resume persisted upload session"
        );
        assert_eq!(
            rep.chunks_uploaded, 3,
            "must only upload the 3 remaining chunks after offset 655,360"
        );
        assert_eq!(
            server.chunk_put_count(),
            5,
            "total chunks sent across crash+resume must equal exact 5 chunks"
        );
        assert!(
            client_a
                .db()
                .list_pending_uploads()
                .expect("pending")
                .is_empty(),
            "completed upload session must be cleared from SQLite"
        );
    }

    // Phase 3: Client B downloads from server and verifies exact QuickXorHash byte-for-byte.
    let mut client_b = DiskSyncClient::open(make_client_config(
        dir_b.clone(),
        "host-b",
        server.base_url(),
    ))
    .expect("open B");
    client_b.sync_once().expect("sync B");

    let downloaded = fs::read(dir_b.join("backups/archive.tar")).expect("read B");
    assert_eq!(downloaded, payload);
    assert_eq!(
        quickxorhash_file(&dir_b.join("backups/archive.tar")).expect("qxh"),
        expected_qxh
    );

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn two_client_concurrent_edit_edit_conflict_converges_zero_data_loss() {
    let server = LiveMockGraphServer::start().expect("start mock server");
    let ws = temp_workspace("edit-edit-conflict");
    let dir_a = ws.join("client_a");
    let dir_b = ws.join("client_b");

    let mut client_a = DiskSyncClient::open(make_client_config(
        dir_a.clone(),
        "host-a",
        server.base_url(),
    ))
    .expect("open A");
    let mut client_b = DiskSyncClient::open(make_client_config(
        dir_b.clone(),
        "host-b",
        server.base_url(),
    ))
    .expect("open B");

    // Establish shared baseline on both disks
    write_file(&dir_a, "docs/budget.txt", b"v1-baseline");
    client_a.sync_once().expect("A initial");
    client_b.sync_once().expect("B initial");
    assert_eq!(
        fs::read(dir_b.join("docs/budget.txt")).expect("read"),
        b"v1-baseline"
    );

    // Concurrent offline edits on BOTH real disks
    write_file(&dir_a, "docs/budget.txt", b"v2-edit-from-client-A");
    write_file(&dir_b, "docs/budget.txt", b"v2-edit-from-client-B");

    // Client A pushes first; Client B detects conflict, preserves BOTH copies, pushes conflict copy
    client_a.sync_once().expect("A push");
    client_b.sync_once().expect("B conflict sync");
    // Client A pulls Client B's preserved conflict copy
    client_a.sync_once().expect("A pull conflict copy");

    let files_a = collect_real_files(&dir_a);
    let files_b = collect_real_files(&dir_b);
    let files_srv = server.active_files();

    assert_eq!(files_a, files_srv);
    assert_eq!(files_b, files_srv);
    assert_eq!(
        files_a.len(),
        2,
        "must contain authoritative file + conflict copy"
    );

    let contents: BTreeSet<Vec<u8>> = files_a.values().cloned().collect();
    assert!(contents.contains(b"v2-edit-from-client-A".as_slice()));
    assert!(contents.contains(b"v2-edit-from-client-B".as_slice()));
    assert!(files_a.contains_key("docs/budget-host-b-conflict.txt"));

    // Idempotent after convergence
    assert!(client_a.sync_once().expect("idem A").plan.is_empty());
    assert!(client_b.sync_once().expect("idem B").plan.is_empty());

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn etag_412_precondition_failed_and_rate_limit_429_503_recovery() {
    let server = LiveMockGraphServer::start().expect("start mock server");
    let mut cfg = HttpGraphConfig::with_base_url(server.base_url());
    cfg.initial_backoff_ms = 5;
    cfg.max_backoff_ms = 20;
    cfg.retry_after_cap_ms = Some(15);
    let graph = HttpGraphClient::new(cfg).expect("create graph client");

    // Upload v1 and record its eTag
    let v1 = graph
        .simple_upload_bytes("spec.md", b"version-1", None)
        .expect("upload v1");
    let v1_etag = v1.etag.clone().expect("etag");

    // Update to v2 using valid If-Match eTag
    let v2 = graph
        .simple_upload_bytes("spec.md", b"version-2", Some(&v1_etag))
        .expect("upload v2");
    assert_ne!(v2.etag, Some(v1_etag.clone()));

    // Attempting to overwrite with stale v1_etag MUST fail with HTTP 412 Precondition Failed
    let stale_err = graph.simple_upload_bytes("spec.md", b"stale-write", Some(&v1_etag));
    assert!(
        matches!(stale_err, Err(CoreError::PreconditionFailed { .. })),
        "expected PreconditionFailed, got {stale_err:?}"
    );

    // Inject 429 (with Retry-After) + 503 + 429 and prove automatic exponential backoff recovery
    server.inject_http_errors(vec![
        (429, Some("1".into())),
        (503, None),
        (429, Some("0".into())),
    ]);
    let (acc, summary) = graph.fetch_all_delta(None).expect("delta after retries");
    assert!(!summary.delta_link.is_empty());
    assert_eq!(acc.to_tree_snapshot().len(), 1);

    let stats = graph.retry_stats();
    assert_eq!(stats.status_429_count, 2);
    assert_eq!(stats.status_503_count, 1);
    assert_eq!(stats.total_retries, 3);
}

#[test]
fn download_quickxorhash_corruption_rejected_without_clobbering_disk() {
    let server = LiveMockGraphServer::start().expect("start mock server");
    let ws = temp_workspace("download-corrupt");
    let dir_a = ws.join("client_a");
    let dir_b = ws.join("client_b");

    let mut client_a = DiskSyncClient::open(make_client_config(
        dir_a.clone(),
        "host-a",
        server.base_url(),
    ))
    .expect("open A");
    let mut client_b = DiskSyncClient::open(make_client_config(
        dir_b.clone(),
        "host-b",
        server.base_url(),
    ))
    .expect("open B");

    write_file(&dir_a, "important.bin", b"good-v1-content");
    client_a.sync_once().expect("A1");
    client_b.sync_once().expect("B1");

    // Client A updates file; server flips a byte on next download
    write_file(&dir_a, "important.bin", b"good-v2-content");
    client_a.sync_once().expect("A2");
    server.corrupt_next_download();

    let err = client_b.sync_once();
    assert!(
        matches!(err, Err(CoreError::HashMismatch { .. })),
        "expected HashMismatch on corrupted stream, got {err:?}"
    );
    // Original file on disk must remain intact (atomic temp file removed on error!)
    assert_eq!(
        fs::read(dir_b.join("important.bin")).expect("read intact"),
        b"good-v1-content"
    );
    assert!(!dir_b.join(".onedrive-rs-tmp-important.bin").exists());

    // Subsequent clean sync succeeds and downloads v2
    client_b.sync_once().expect("B2 retry");
    assert_eq!(
        fs::read(dir_b.join("important.bin")).expect("read v2"),
        b"good-v2-content"
    );

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn files_on_demand_placeholder_transitions_and_onedriveignore_filtering() {
    let server = LiveMockGraphServer::start().expect("start mock server");
    let ws = temp_workspace("placeholders-ignore");
    let dir_a = ws.join("client_a");
    let dir_b = ws.join("client_b");

    let mut client_a = DiskSyncClient::open(make_client_config(
        dir_a.clone(),
        "host-a",
        server.base_url(),
    ))
    .expect("open A");
    let mut client_b = DiskSyncClient::open(make_client_config(
        dir_b.clone(),
        "host-b",
        server.base_url(),
    ))
    .expect("open B");

    // `.onedriveignore` rules + Office locks + `.DS_Store`
    write_file(
        &dir_a,
        ".onedriveignore",
        b"# Ignore logs (except release.log) and build directory\n*.log\n!release.log\nbuild/\n",
    );
    write_file(&dir_a, "app.log", b"secret debug log");
    write_file(&dir_a, "release.log", b"must sync release log");
    write_file(&dir_a, "build/temp.o", b"object bytes");
    write_file(&dir_a, "~$lockfile.docx", b"office lock");
    write_file(&dir_a, ".DS_Store", b"macos finder");
    write_file(&dir_a, "archive/dataset.bin", b"dataset-v1-bytes");

    client_a.sync_once().expect("A1");
    client_b.sync_once().expect("B1");

    // Verify ignored files never reached server or Client B
    let srv_files = server.active_files();
    assert_eq!(srv_files.len(), 2);
    assert!(srv_files.contains_key("archive/dataset.bin"));
    assert!(srv_files.contains_key("release.log"));
    assert!(!srv_files.contains_key("app.log"));
    assert!(!srv_files.contains_key("build/temp.o"));
    assert!(!srv_files.contains_key("~$lockfile.docx"));
    assert!(!srv_files.contains_key(".DS_Store"));

    // Files On-Demand lifecycle on Client B:
    // 1. Hydrated -> Dehydrated
    client_b
        .dehydrate_file("archive/dataset.bin")
        .expect("dehydrate");
    assert!(!dir_b.join("archive/dataset.bin").exists());
    assert_eq!(
        client_b
            .db()
            .get_item_by_path("archive/dataset.bin")
            .expect("get")
            .expect("row")
            .placeholder_state,
        PlaceholderState::Dehydrated
    );

    // 2. Sync while Dehydrated MUST NOT delete the remote file!
    let rep_dehyd = client_b.sync_once().expect("sync while dehydrated");
    assert!(rep_dehyd.plan.is_empty());
    assert!(server.active_files().contains_key("archive/dataset.bin"));

    // 3. Remote update while Dehydrated refreshes SQLite metadata without hydrating bytes
    write_file(&dir_a, "archive/dataset.bin", b"dataset-v2-updated");
    client_a.sync_once().expect("A2");
    client_b.sync_once().expect("B2 meta refresh");
    assert!(!dir_b.join("archive/dataset.bin").exists());
    let tracked = client_b
        .db()
        .get_item_by_path("archive/dataset.bin")
        .expect("get")
        .expect("row");
    assert_eq!(tracked.placeholder_state, PlaceholderState::Dehydrated);
    assert_eq!(
        tracked.quickxorhash.as_deref(),
        Some(quickxorhash_base64(b"dataset-v2-updated").as_str())
    );

    // 4. Hydrate on demand downloads latest v2 bytes with QuickXorHash check
    let dl = client_b
        .hydrate_file("archive/dataset.bin")
        .expect("hydrate");
    assert_eq!(dl.bytes_written, b"dataset-v2-updated".len() as u64);
    assert_eq!(
        fs::read(dir_b.join("archive/dataset.bin")).expect("read"),
        b"dataset-v2-updated"
    );
    assert_eq!(
        client_b
            .db()
            .get_item_by_path("archive/dataset.bin")
            .expect("get")
            .expect("row")
            .placeholder_state,
        PlaceholderState::Hydrated
    );

    // 5. Pin -> refuses dehydration -> Unpin -> allows dehydration
    client_b.pin_file("archive/dataset.bin").expect("pin");
    let err = client_b.dehydrate_file("archive/dataset.bin");
    assert!(matches!(err, Err(CoreError::PlaceholderState { .. })));

    client_b.unpin_file("archive/dataset.bin").expect("unpin");
    client_b
        .dehydrate_file("archive/dataset.bin")
        .expect("dehydrate after unpin");
    assert!(!dir_b.join("archive/dataset.bin").exists());

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn two_client_rename_move_and_delete_propagate_via_live_http_delta() {
    let server = LiveMockGraphServer::start().expect("start mock server");
    let ws = temp_workspace("rename-move-delete");
    let dir_a = ws.join("client_a");
    let dir_b = ws.join("client_b");

    let mut client_a = DiskSyncClient::open(make_client_config(
        dir_a.clone(),
        "host-a",
        server.base_url(),
    ))
    .expect("open A");
    let mut client_b = DiskSyncClient::open(make_client_config(
        dir_b.clone(),
        "host-b",
        server.base_url(),
    ))
    .expect("open B");

    write_file(&dir_a, "docs/draft.txt", b"important-draft");
    client_a.sync_once().expect("A1");
    client_b.sync_once().expect("B1");

    let orig_id = client_a
        .db()
        .get_item_by_path("docs/draft.txt")
        .expect("get")
        .expect("row")
        .item_id;

    // Move across directories on Client A
    fs::create_dir_all(dir_a.join("published")).expect("mkdir");
    fs::rename(
        dir_a.join("docs/draft.txt"),
        dir_a.join("published/final.txt"),
    )
    .expect("move");

    client_a.sync_once().expect("A2 move");
    client_b.sync_once().expect("B2 move");

    assert!(!dir_b.join("docs/draft.txt").exists());
    assert_eq!(
        fs::read(dir_b.join("published/final.txt")).expect("read moved"),
        b"important-draft"
    );
    let moved_id = client_b
        .db()
        .get_item_by_path("published/final.txt")
        .expect("get")
        .expect("row")
        .item_id;
    assert_eq!(moved_id, orig_id, "PATCH move must preserve Graph item_id");

    // Delete on Client A -> tombstone propagates to Client B
    fs::remove_file(dir_a.join("published/final.txt")).expect("delete");
    client_a.sync_once().expect("A3 delete");
    client_b.sync_once().expect("B3 delete");

    assert!(!dir_b.join("published/final.txt").exists());
    assert!(client_b
        .db()
        .get_item_by_path("published/final.txt")
        .expect("get")
        .is_none());
    assert!(server.active_files().is_empty());

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn disk_sync_client_resolves_412_stale_etag_race_without_data_loss() {
    let server = LiveMockGraphServer::start().expect("start mock server");
    let ws = temp_workspace("412-race");
    let dir_a = ws.join("client_a");

    let mut client_a = DiskSyncClient::open(make_client_config(
        dir_a.clone(),
        "host-a",
        server.base_url(),
    ))
    .expect("open A");

    // Sync initial version
    write_file(&dir_a, "notes.txt", b"v1-shared");
    client_a.sync_once().expect("A1");

    // Simulate a concurrent server-side edit arriving after delta fetch by making tracked eTag stale
    // while keeping remote delta cursor already synced (server updates content directly and advances token,
    // and we mutate tracked eTag to an older value to force HTTP 412 on PUT).
    let mut tracked = client_a
        .db()
        .get_item_by_path("notes.txt")
        .expect("get")
        .expect("tracked");
    tracked.etag = Some("\"stale-etag-v0\"".into());
    client_a
        .db_mut()
        .upsert_item(&tracked)
        .expect("upsert stale etag");

    // Local edit triggers Upload with If-Match: "stale-etag-v0" -> server returns 412 Precondition Failed!
    write_file(&dir_a, "notes.txt", b"v2-local-race-edit");
    let rep = client_a.sync_once().expect("sync resolves 412");
    assert_eq!(rep.conflicts_412_resolved, 1);

    // Both the remote authoritative version and the local race edit must exist on disk & server!
    let srv = server.active_files();
    assert_eq!(
        srv.get("notes.txt").map(Vec::as_slice),
        Some(b"v1-shared".as_slice())
    );
    assert_eq!(
        srv.get("notes-host-a-conflict.txt").map(Vec::as_slice),
        Some(b"v2-local-race-edit".as_slice())
    );
    assert_eq!(
        fs::read(dir_a.join("notes.txt")).expect("read"),
        b"v1-shared"
    );
    assert_eq!(
        fs::read(dir_a.join("notes-host-a-conflict.txt")).expect("read conflict"),
        b"v2-local-race-edit"
    );

    let _ = fs::remove_dir_all(&ws);
}
