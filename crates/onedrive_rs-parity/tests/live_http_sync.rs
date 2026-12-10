use onedrive_rs_core::{
    is_file_executable, quickxorhash_base64, quickxorhash_file, run_watch_loop, CoreError,
    DeltaPage, DiskSyncClient, DiskSyncConfig, DriveItem, FileFacet, HashesFacet, HttpGraphClient,
    HttpGraphConfig, ItemReference, LocalSpecialKind, PlaceholderState, SyncList, SyncRunOptions,
    WatchConfig, WatchShutdownToken, UPLOAD_CHUNK_ALIGNMENT,
};
use onedrive_rs_parity::LiveMockGraphServer;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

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

#[test]
fn live_watch_daemon_coalesces_atomic_editor_save_and_polls_remote_changes() {
    let server = LiveMockGraphServer::start().expect("start mock server");
    let ws = temp_workspace("watch-daemon-live");
    let dir_a = ws.join("client_a");
    fs::create_dir_all(&dir_a).expect("mkdir");

    let mut client = DiskSyncClient::open(make_client_config(
        dir_a.clone(),
        "watch-host",
        server.base_url(),
    ))
    .expect("open watch client");

    let shutdown = WatchShutdownToken::new();
    let shutdown_bg = shutdown.clone();
    let watch_cfg = WatchConfig {
        debounce_ms: 80,
        poll_interval_ms: 120,
        use_poll_fallback: false,
        initial_sync: true,
        max_cycles: None,
    };

    let handle = thread::spawn(move || run_watch_loop(&mut client, watch_cfg, shutdown_bg));

    // Give watcher a brief moment to register inotify/FSEvents and complete initial sync.
    thread::sleep(Duration::from_millis(80));

    // Perform an atomic editor save: write temp file -> rename over doc.md (plus Office lock & .part noise).
    write_file(&dir_a, "notes/.doc.md.tmp", b"draft-in-progress");
    fs::write(dir_a.join("notes/.doc.md.tmp"), b"# Final Atomic Save\n").expect("update tmp");
    fs::rename(dir_a.join("notes/.doc.md.tmp"), dir_a.join("notes/doc.md")).expect("atomic rename");
    write_file(&dir_a, "notes/~$lock.docx", b"office lock noise");
    write_file(&dir_a, "notes/download.zip.part", b"partial download noise");

    // Also inject a remote file update on the server to verify continuous remote polling!
    server.put_file_direct("remote/announcement.txt", b"hello from cloud".to_vec());

    // Wait up to 3s for watch daemon to sync both directions.
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        let srv_has_doc = server
            .active_files()
            .get("notes/doc.md")
            .is_some_and(|b| b == b"# Final Atomic Save\n");
        let local_has_remote = dir_a.join("remote/announcement.txt").is_file();
        if srv_has_doc && local_has_remote {
            break;
        }
        thread::sleep(Duration::from_millis(30));
    }

    shutdown.trigger();
    let stats = handle
        .join()
        .expect("join watch thread")
        .expect("watch loop ok");

    assert!(stats.stopped_cleanly);
    assert!(stats.sync_cycles >= 2);

    // Server must have exact doc.md and ZERO `.tmp`, `~$`, or `.part` uploads!
    let srv_files = server.active_files();
    assert_eq!(
        srv_files.get("notes/doc.md").map(Vec::as_slice),
        Some(b"# Final Atomic Save\n".as_slice())
    );
    assert!(!srv_files.contains_key("notes/.doc.md.tmp"));
    assert!(!srv_files.contains_key("notes/~$lock.docx"));
    assert!(!srv_files.contains_key("notes/download.zip.part"));

    let uploaded_paths = server.put_request_paths();
    assert!(
        uploaded_paths.iter().all(|p| !p.ends_with(".tmp")),
        "atomic editor save must produce ZERO .tmp uploads, got {uploaded_paths:?}"
    );
    let doc_uploads = uploaded_paths
        .iter()
        .filter(|p| p.as_str() == "notes/doc.md")
        .count();
    assert_eq!(doc_uploads, 1, "expected exactly 1 clean upload of doc.md");
    assert_eq!(
        fs::read(dir_a.join("remote/announcement.txt")).expect("read remote"),
        b"hello from cloud"
    );

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn live_selective_sync_toggle_removes_local_without_remote_delete_and_re_enables_cleanly() {
    let server = LiveMockGraphServer::start().expect("start mock server");
    let ws = temp_workspace("selective-sync-toggle");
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

    // Seed Active + Archive folders on Client A and sync to server & Client B.
    write_file(&dir_a, "Projects/Active/spec.md", b"active spec");
    write_file(&dir_a, "Projects/Active/brochure.pdf", b"pdf bytes");
    write_file(&dir_a, "Projects/Archive/2024.txt", b"historical archive");
    client_a.sync_once().expect("A initial");
    client_b.sync_once().expect("B initial");
    assert_eq!(server.active_files().len(), 3);
    assert_eq!(server.delete_request_count(), 0);

    // Toggle Projects/Archive AND *.pdf OUT of Client A's `sync_list`.
    client_a.set_sync_list(SyncList::parse("/Projects/Active/*\n!*.pdf\n"));
    let rep_evict = client_a.sync_once().expect("A selective evict");
    assert!(
        rep_evict.selective_sync_evicted >= 2,
        "expected Archive + PDF evicted locally, got {}",
        rep_evict.selective_sync_evicted
    );

    // Local copies removed cleanly on Client A...
    assert!(dir_a.join("Projects/Active/spec.md").is_file());
    assert!(!dir_a.join("Projects/Active/brochure.pdf").exists());
    assert!(!dir_a.join("Projects/Archive/2024.txt").exists());
    assert!(!dir_a.join("Projects/Archive").exists());

    // ...with ZERO destructive DELETE requests sent to OneDrive!
    assert_eq!(
        server.delete_request_count(),
        0,
        "selective-sync deselection MUST NEVER send remote DELETEs"
    );
    assert_eq!(server.active_files().len(), 3);
    assert!(server
        .active_files()
        .contains_key("Projects/Archive/2024.txt"));
    assert!(server
        .active_files()
        .contains_key("Projects/Active/brochure.pdf"));

    // Client B sees zero deletions.
    assert!(client_b.sync_once().expect("B clean").plan.is_empty());
    assert!(dir_b.join("Projects/Archive/2024.txt").is_file());

    // Toggle Projects/Archive BACK into Client A's `sync_list` -> cleanly re-downloads!
    client_a.set_sync_list(SyncList::parse(
        "/Projects/Active/*\n/Projects/Archive/*\n!*.pdf\n",
    ));
    let _ = client_a.sync_once().expect("A re-include Archive");
    assert_eq!(
        fs::read(dir_a.join("Projects/Archive/2024.txt")).expect("restored archive"),
        b"historical archive"
    );
    assert!(!dir_a.join("Projects/Active/brochure.pdf").exists());

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn live_delta_410_gone_and_resync_required_preserve_dirty_edits_and_detect_deletions() {
    let server = LiveMockGraphServer::start().expect("start mock server");
    server.set_delta_page_size(2);
    let ws = temp_workspace("delta-410-recovery");
    let dir_a = ws.join("client_a");

    let mut client_a = DiskSyncClient::open(make_client_config(
        dir_a.clone(),
        "host-a",
        server.base_url(),
    ))
    .expect("open A");

    // Establish initial synced baseline.
    write_file(&dir_a, "clean_deleted_remote.txt", b"v1-unchanged");
    write_file(&dir_a, "deleted_remote_edited_local.txt", b"v1-shared");
    write_file(&dir_a, "both_edited.txt", b"v1-both");
    write_file(&dir_a, "untouched.txt", b"v1-keep");
    client_a.sync_once().expect("initial sync");

    // Out-of-band remote mutations + delta token expiry (HTTP 410 Gone)!
    assert!(server.delete_file_direct("clean_deleted_remote.txt"));
    assert!(server.delete_file_direct("deleted_remote_edited_local.txt"));
    server.put_file_direct("both_edited.txt", b"v2-remote-edit".to_vec());
    server.put_file_direct("new_remote.txt", b"v1-new-remote".to_vec());
    server.expire_all_delta_tokens();

    // Concurrent local dirty edits while client was offline.
    write_file(
        &dir_a,
        "deleted_remote_edited_local.txt",
        b"v2-local-dirty-must-survive",
    );
    write_file(&dir_a, "both_edited.txt", b"v2-local-edit");
    write_file(&dir_a, "new_local.txt", b"v1-new-local");

    let rep = client_a.sync_once().expect("410 Gone resync recovery");
    assert!(rep.resync_410_recovered, "expected 410 Gone full recovery");
    assert!(!rep.crashed);

    // 1. Silent remote deletion of unmodified local file cleanly deleted locally!
    assert!(!dir_a.join("clean_deleted_remote.txt").exists());
    // 2. Local dirty edit on silently deleted remote file SURVIVED and re-uploaded!
    assert_eq!(
        fs::read(dir_a.join("deleted_remote_edited_local.txt")).expect("read"),
        b"v2-local-dirty-must-survive"
    );
    assert_eq!(
        server
            .active_files()
            .get("deleted_remote_edited_local.txt")
            .map(Vec::as_slice),
        Some(b"v2-local-dirty-must-survive".as_slice())
    );
    // 3. Concurrent edit-edit preserved BOTH versions!
    assert_eq!(
        fs::read(dir_a.join("both_edited.txt")).expect("read"),
        b"v2-remote-edit"
    );
    assert_eq!(
        fs::read(dir_a.join("both_edited-host-a-conflict.txt")).expect("read conflict"),
        b"v2-local-edit"
    );
    // 4. New files on both sides synced cleanly.
    assert_eq!(
        fs::read(dir_a.join("new_remote.txt")).expect("read new remote"),
        b"v1-new-remote"
    );
    assert_eq!(
        server
            .active_files()
            .get("new_local.txt")
            .map(Vec::as_slice),
        Some(b"v1-new-local".as_slice())
    );

    // Also test JSON `error.code == "resyncRequired"` with HTTP 400 status.
    server.force_next_delta_resync_required(400);
    let rep2 = client_a.sync_once().expect("resyncRequired code recovery");
    assert!(rep2.resync_410_recovered);
    assert!(rep2.plan.is_empty());

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn live_malicious_graph_delta_payload_rejected_before_touching_disk() {
    let server = LiveMockGraphServer::start().expect("start mock server");
    let ws = temp_workspace("malicious-graph");
    let dir_a = ws.join("client_a");
    let mut client = DiskSyncClient::open(make_client_config(
        dir_a.clone(),
        "host-a",
        server.base_url(),
    ))
    .expect("open client");

    // Inject malicious path-traversal DriveItem over live HTTP delta!
    server.inject_raw_delta_page(DeltaPage {
        odata_context: None,
        odata_next_link: None,
        odata_delta_link: Some(format!("{}/me/drive/root/delta?token=1", server.base_url())),
        value: vec![DriveItem {
            id: "evil-1".into(),
            name: "../../pwned.txt".into(),
            etag: Some("\"e1\"".into()),
            ctag: None,
            size: Some(4),
            file: Some(FileFacet {
                mime_type: None,
                hashes: Some(HashesFacet {
                    quick_xor_hash: Some(quickxorhash_base64(b"evil")),
                    sha1_hash: None,
                    sha256_hash: None,
                }),
            }),
            folder: None,
            deleted: None,
            parent_reference: Some(ItemReference {
                drive_id: None,
                id: Some("root".into()),
                path: Some("/drive/root:".into()),
            }),
            last_modified_date_time: None,
            publication: None,
            retention_label: None,
        }],
    });

    let err = client.sync_once();
    assert!(
        matches!(err, Err(CoreError::SecurityViolation { .. })),
        "expected SecurityViolation on traversal payload, got {err:?}"
    );
    assert!(!ws.join("pwned.txt").exists());
    assert!(!dir_a.join("pwned.txt").exists());

    let _ = fs::remove_dir_all(&ws);
}

#[cfg(unix)]
#[test]
fn live_unix_symlink_escape_fifo_socket_safety_and_executable_bit_preservation() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::os::unix::net::UnixListener;
    use std::process::Command;

    let server = LiveMockGraphServer::start().expect("start mock server");
    let ws = temp_workspace("unix-security-exec");
    let dir_a = ws.join("client_a");
    let dir_b = ws.join("client_b");
    let outside = ws.join("outside_secrets");
    fs::create_dir_all(&dir_a).expect("mkdir a");
    fs::create_dir_all(&outside).expect("mkdir outside");
    fs::write(outside.join("passwords.txt"), b"SUPER_SECRET_DO_NOT_UPLOAD").expect("secret");

    // 1. Create escaping file symlink, escaping dir symlink, Unix socket, and named FIFO pipe in sync root!
    symlink(outside.join("passwords.txt"), dir_a.join("escape_file.txt")).expect("symlink file");
    symlink(&outside, dir_a.join("escape_dir")).expect("symlink dir");
    let _sock = UnixListener::bind(dir_a.join("daemon.sock")).expect("bind unix socket");
    let fifo_status = Command::new("mkfifo")
        .arg(dir_a.join("blocking.fifo"))
        .status()
        .expect("run mkfifo");
    assert!(fifo_status.success(), "mkfifo failed");

    // 2. Create a normal executable script (`chmod 0755`).
    write_file(&dir_a, "bin/deploy.sh", b"#!/bin/sh\necho v1\n");
    fs::set_permissions(
        dir_a.join("bin/deploy.sh"),
        fs::Permissions::from_mode(0o755),
    )
    .expect("chmod +x");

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

    // Sync MUST complete quickly without hanging on FIFO and without leaking escaping symlinks!
    let rep_a1 = client_a.sync_once().expect("sync A1");
    let skipped_kinds: BTreeSet<LocalSpecialKind> = rep_a1
        .skipped_special_entries
        .iter()
        .map(|s| s.kind)
        .collect();
    assert!(skipped_kinds.contains(&LocalSpecialKind::SymlinkEscape));
    assert!(skipped_kinds.contains(&LocalSpecialKind::Socket));
    assert!(skipped_kinds.contains(&LocalSpecialKind::Fifo));

    let srv_files = server.active_files();
    assert_eq!(srv_files.len(), 1);
    assert!(srv_files.contains_key("bin/deploy.sh"));
    assert!(!srv_files.contains_key("escape_file.txt"));
    assert!(!srv_files.contains_key("escape_dir/passwords.txt"));

    // Verify executable bit tracked in SQLite DB and preserved across remote download update + dehydrate/hydrate!
    let tracked = client_a
        .db()
        .get_item_by_path("bin/deploy.sh")
        .expect("get")
        .expect("tracked");
    assert!(tracked.is_executable);

    // Client B updates `bin/deploy.sh`; Client A downloads v2 atomically and MUST keep `+x`!
    client_b.sync_once().expect("B1");
    write_file(&dir_b, "bin/deploy.sh", b"#!/bin/sh\necho v2\n");
    client_b.sync_once().expect("B2");
    client_a.sync_once().expect("A2 download v2");
    assert_eq!(
        fs::read(dir_a.join("bin/deploy.sh")).expect("read v2"),
        b"#!/bin/sh\necho v2\n"
    );
    assert!(
        is_file_executable(&fs::symlink_metadata(dir_a.join("bin/deploy.sh")).expect("meta")),
        "executable bit must survive atomic remote update!"
    );

    // Dehydrate -> Hydrate must also preserve `+x`!
    client_a.dehydrate_file("bin/deploy.sh").expect("dehydrate");
    assert!(!dir_a.join("bin/deploy.sh").exists());
    client_a.hydrate_file("bin/deploy.sh").expect("hydrate");
    assert!(
        is_file_executable(&fs::symlink_metadata(dir_a.join("bin/deploy.sh")).expect("meta")),
        "executable bit must survive dehydrate -> hydrate!"
    );

    let _ = fs::remove_dir_all(&ws);
}
