use onedrive_rs_core::{
    download_part_path, quickxorhash_base64, CoreError, CredentialStore, DiskSyncClient,
    DiskSyncConfig, DriveTarget, HttpGraphClient, HttpGraphConfig, MultiDriveManager,
    OAuth2RefreshConfig, PlaceholderState, SyncDb, SyncList, SyncRunOptions, TokenManager,
};
use onedrive_rs_parity::LiveMockGraphServer;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;

fn temp_dir(label: &str) -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let idx = N.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "onedrive-rs-pass4-live-{label}-{}-{idx}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).expect("create temp dir");
    p
}

#[test]
fn live_fod_cloud_only_hydrate_and_safe_lru_dehydration() {
    let server = LiveMockGraphServer::start().expect("server");
    let root = temp_dir("fod-lru");

    server.put_file_direct("a/old.bin", vec![0x11; 4096]);
    server.put_file_direct("a/dirty.bin", vec![0x22; 4096]);
    server.put_file_direct("a/pinned.bin", vec![0x33; 4096]);
    server.put_file_direct("a/recent.bin", vec![0x44; 4096]);

    // 1. CloudOnly initial sync downloads 0 file bytes!
    let mut cfg = DiskSyncConfig::new(&root, "host-fod", server.base_url());
    cfg.files_on_demand = true;
    let mut client = DiskSyncClient::open(cfg).expect("open");
    let rep = client.sync_once().expect("sync cloud-only");
    assert_eq!(rep.cloud_only_placeholders_created, 4);
    assert!(!root.join("a/old.bin").exists());

    // 2. Hydrate all 4 files with QuickXorHash verification
    for p in ["a/old.bin", "a/dirty.bin", "a/pinned.bin", "a/recent.bin"] {
        client.hydrate_file(p).expect("hydrate");
        assert!(root.join(p).is_file());
    }

    // Set deterministic LRU order: dirty (100) < old (200) < pinned (300) < recent (400)
    client.touch_file_access("a/dirty.bin", 100).expect("touch");
    client.touch_file_access("a/old.bin", 200).expect("touch");
    client
        .touch_file_access("a/pinned.bin", 300)
        .expect("touch");
    client
        .touch_file_access("a/recent.bin", 400)
        .expect("touch");

    // Make `a/dirty.bin` locally modified and pin `a/pinned.bin` as AlwaysKeep!
    fs::write(root.join("a/dirty.bin"), b"precious-unsynced-edit").expect("dirty write");
    client.pin_file("a/pinned.bin").expect("pin");

    // 3. Aggressive LRU dehydration down to 4096 bytes:
    //    - `a/dirty.bin` MUST be skipped (locally dirty!)
    //    - `a/pinned.bin` MUST be skipped (AlwaysKeep!)
    //    - `a/old.bin` and `a/recent.bin` are clean and evicted in LRU order (`old` first, then `recent` since pinned+dirty still occupy >4096 bytes)
    let deh = client.dehydrate_lru(4096).expect("dehydrate lru");
    assert_eq!(deh.skipped_dirty_paths, vec!["a/dirty.bin"]);
    assert_eq!(deh.skipped_pinned_paths, vec!["a/pinned.bin"]);
    assert_eq!(deh.evicted_paths, vec!["a/old.bin", "a/recent.bin"]);
    assert_eq!(
        fs::read(root.join("a/dirty.bin")).expect("read dirty"),
        b"precious-unsynced-edit"
    );
    assert!(root.join("a/pinned.bin").is_file());
    assert!(!root.join("a/old.bin").exists());
    assert_eq!(
        client
            .db()
            .get_item_by_path("a/old.bin")
            .expect("get")
            .expect("row")
            .placeholder_state,
        PlaceholderState::CLOUD_ONLY
    );

    // Subsequent sync uploads dirty edit and does NOT delete dehydrated placeholders remotely!
    client.sync_once().expect("sync after dehydrate");
    assert_eq!(server.delete_request_count(), 0);
    assert_eq!(
        server.active_files().get("a/dirty.bin").map(Vec::as_slice),
        Some(b"precious-unsynced-edit".as_slice())
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn live_multi_drive_personal_and_sharepoint_libraries_in_single_wal_db() {
    let server = LiveMockGraphServer::start().expect("server");
    let root = temp_dir("multi-drive-sp");
    let shared_db = root.join("all_drives.db");

    server.create_drive("b!sp-docs", Some("contoso,site-1"), "Documents");
    server.create_drive("b!sp-eng", Some("contoso,site-1"), "Engineering");

    server.put_file_direct_in_drive("me", "shared.txt", b"personal-me".to_vec());
    server.put_file_direct_in_drive("b!sp-docs", "shared.txt", b"sp-docs-content".to_vec());
    server.put_file_direct_in_drive("b!sp-eng", "shared.txt", b"sp-eng-content".to_vec());
    server.put_file_direct_in_drive("b!sp-eng", "Archive/skip.txt", b"excluded".to_vec());

    // Discover SharePoint drives
    let graph = HttpGraphClient::new(HttpGraphConfig::with_base_url(server.base_url()))
        .expect("graph client");
    let site_drives = graph.list_site_drives("contoso,site-1").expect("list");
    assert_eq!(site_drives.len(), 2);

    let mut mgr = MultiDriveManager::new(
        &shared_db,
        Arc::new(TokenManager::new(None, None)),
        None,
        None,
    );
    let root_me = root.join("me");
    let root_docs = root.join("sp_docs");
    let root_eng = root.join("sp_eng");

    mgr.add_drive(DiskSyncConfig::for_drive(
        &root_me,
        &shared_db,
        "host",
        server.base_url(),
        DriveTarget::Me,
    ))
    .expect("add me");
    mgr.add_drive(DiskSyncConfig::for_drive(
        &root_docs,
        &shared_db,
        "host",
        server.base_url(),
        DriveTarget::SharePointDrive {
            site_id: "contoso,site-1".into(),
            drive_id: "b!sp-docs".into(),
        },
    ))
    .expect("add docs");

    let mut eng_cfg = DiskSyncConfig::for_drive(
        &root_eng,
        &shared_db,
        "host",
        server.base_url(),
        DriveTarget::SharePointDrive {
            site_id: "contoso,site-1".into(),
            drive_id: "b!sp-eng".into(),
        },
    );
    eng_cfg.sync_config.sync_list = SyncList::parse("/shared.txt\n");
    mgr.add_drive(eng_cfg).expect("add eng");

    let reports = mgr.sync_all().expect("sync all");
    assert_eq!(reports.len(), 3);
    assert_eq!(
        fs::read(root_me.join("shared.txt")).expect("me"),
        b"personal-me"
    );
    assert_eq!(
        fs::read(root_docs.join("shared.txt")).expect("docs"),
        b"sp-docs-content"
    );
    assert_eq!(
        fs::read(root_eng.join("shared.txt")).expect("eng"),
        b"sp-eng-content"
    );
    assert!(!root_eng.join("Archive/skip.txt").exists());

    let db = SyncDb::open(&shared_db).expect("reopen shared db");
    assert_eq!(db.list_drives().expect("drives").len(), 3);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn live_range_download_resume_and_etag_mutation_clean_restart() {
    let server = LiveMockGraphServer::start().expect("server");
    let root = temp_dir("range-dl");

    let v1: Vec<u8> = (0..120_000usize).map(|i| (i % 251) as u8).collect();
    let v2: Vec<u8> = (0..135_000usize)
        .map(|i| ((i * 7 + 3) % 251) as u8)
        .collect();

    // Case A: Clean HTTP Range resume with matching eTag -> 206 Partial Content
    server.put_file_direct("iso/clean.bin", v1.clone());
    let mut client =
        DiskSyncClient::open(DiskSyncConfig::new(&root, "host", server.base_url())).expect("open");
    let rep1 = client
        .sync_once_with_options(SyncRunOptions {
            crash_after_download_bytes: Some(40_960),
            ..SyncRunOptions::default()
        })
        .expect("crash 1");
    assert!(rep1.crashed);
    let part = download_part_path(&root.join("iso/clean.bin"));
    assert_eq!(fs::metadata(&part).expect("part").len(), 40_960);

    let rep2 = client.sync_once().expect("resume");
    assert!(!rep2.crashed);
    assert_eq!(rep2.downloads_resumed, 1);
    assert_eq!(rep2.downloads_etag_restarted, 0);
    assert_eq!(fs::read(root.join("iso/clean.bin")).expect("final"), v1);
    assert!(!part.exists());

    // Case B: Mid-download eTag mutation -> 412 Precondition Failed -> clean byte-0 restart!
    let item_v1 = server
        .put_file_direct("iso/mutating.bin", v1)
        .expect("seed v1");
    let dest_mut = root.join("iso/mutating.bin");
    let err = client.graph().download_item_resumable(
        &item_v1.id,
        &dest_mut,
        item_v1.quick_xor_hash(),
        item_v1.etag.as_deref(),
        Some(32_768),
    );
    assert!(matches!(err, Err(CoreError::DownloadInterrupted { .. })));

    // Mutate remote file to v2 BEFORE resume!
    let item_v2 = server
        .put_file_direct("iso/mutating.bin", v2.clone())
        .expect("seed v2");
    let res = client
        .graph()
        .download_item_resumable(
            &item_v1.id,
            &dest_mut,
            item_v1.quick_xor_hash(),
            item_v1.etag.as_deref(),
            None,
        )
        .expect("restart cleanly on 412");

    assert!(res.restarted_due_to_etag_change);
    assert_eq!(res.resumed_from_offset, 0);
    assert_eq!(res.etag, item_v2.etag);
    assert_eq!(res.quickxorhash, quickxorhash_base64(&v2));
    assert_eq!(fs::read(&dest_mut).expect("read v2"), v2);
    assert!(server.etag_412_download_count() >= 1);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn live_oauth2_concurrent_401_single_flight_refresh_and_zero_leak() {
    let server = LiveMockGraphServer::start().expect("server");
    let root = temp_dir("oauth-live");
    let cred_path = root.join("creds.json");

    let expired_at = "secret-expired-access-token-000";
    let init_rt = "secret-refresh-token-000";
    let fresh_at = "secret-fresh-access-token-999";
    let fresh_rt = "secret-fresh-refresh-token-999";

    server.configure_oauth("already-expired-on-server", init_rt, fresh_at, fresh_rt, 30);
    for i in 0..8 {
        server.put_file_direct(
            &format!("team/doc_{i}.txt"),
            format!("body-{i}").into_bytes(),
        );
    }

    let mut cfg = HttpGraphConfig::with_base_url(server.base_url());
    cfg.access_token = Some(expired_at.into());
    cfg.refresh_token = Some(init_rt.into());
    cfg.oauth2_refresh = Some(OAuth2RefreshConfig {
        token_endpoint: server.token_endpoint().to_string(),
        client_id: "test-cli".into(),
        client_secret: Some("top-secret-client-secret".into()),
        scope: Some("Files.ReadWrite.All offline_access".into()),
        credentials_path: Some(cred_path.clone()),
    });

    let client = Arc::new(HttpGraphClient::new(cfg).expect("client"));
    let mut handles = Vec::new();
    for i in 0..8 {
        let c = Arc::clone(&client);
        handles.push(thread::spawn(move || {
            c.get_item_by_path(&format!("team/doc_{i}.txt"))
        }));
    }
    for h in handles {
        h.join().expect("join").expect("graph call after refresh");
    }

    // Exactly ONE refresh request despite 8 concurrent 401s!
    assert_eq!(server.oauth_refresh_count(), 1);
    assert_eq!(client.token_stats().refresh_count, 1);

    // Persisted credential file has 0600 permissions and fresh tokens!
    let saved = CredentialStore::load_token(&cred_path, true).expect("load 0600 creds");
    assert_eq!(saved.access_token, fresh_at);
    assert_eq!(saved.refresh_token.as_deref(), Some(fresh_rt));

    // Debug output NEVER leaks any token or client secret!
    let dbg = format!("{client:?}");
    for secret in [
        expired_at,
        init_rt,
        fresh_at,
        fresh_rt,
        "top-secret-client-secret",
    ] {
        assert!(!dbg.contains(secret), "secret leaked in Debug output!");
    }

    let _ = fs::remove_dir_all(&root);
}
