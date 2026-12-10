use onedrive_rs_core::{
    quickxorhash_base64, sha256_file, CoreError, DiskSyncClient, DiskSyncConfig, MigrationOptions,
    SharePointLibraryBinding, SharePointOrgBinder, SyncStorageMode, TokenManager,
    UPLOAD_CHUNK_ALIGNMENT,
};
use onedrive_rs_parity::LiveMockGraphServer;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let idx = N.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "onedrive-rs-pass9-live-{label}-{}-{idx}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).expect("create temp dir");
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write_file(root: &Path, rel: &str, bytes: &[u8]) {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).expect("mkdir");
    }
    fs::write(full, bytes).expect("write");
}

fn fast_config(root: PathBuf, host: &str, base_url: &str) -> DiskSyncConfig {
    let mut cfg = DiskSyncConfig::new(root, host, base_url);
    cfg.graph_config.initial_backoff_ms = 2;
    cfg.graph_config.max_backoff_ms = 15;
    cfg.graph_config.retry_after_cap_ms = Some(10);
    cfg.graph_config.simple_upload_max_bytes = 256 * 1024;
    cfg.graph_config.upload_chunk_size = UPLOAD_CHUNK_ALIGNMENT;
    cfg
}

#[test]
fn live_semantic_merge_json_csv_markdown_zero_conflict_spam() {
    let server = LiveMockGraphServer::start().expect("start mock");
    let guard = TempDirGuard::new("semantic-merge");

    // Seed baseline files on server
    let base_json = br#"{"theme":"light","retries":3,"owner":"team"}"#;
    let base_csv = b"id,name,status,owner\n1,\"Acme, Inc\",open,alice\n2,Beta,open,bob\n";
    let base_md = b"# Roadmap\n\n## Q1\nAlpha\n\n## Q2\nBeta\n";
    server.put_file_direct("cfg/app.json", base_json.to_vec());
    server.put_file_direct("data/clients.csv", base_csv.to_vec());
    server.put_file_direct("docs/roadmap.md", base_md.to_vec());

    let mut cfg_a = fast_config(guard.path().join("client-a"), "host-a", server.base_url());
    cfg_a.semantic_merge = true;
    let mut cfg_b = fast_config(guard.path().join("client-b"), "host-b", server.base_url());
    cfg_b.semantic_merge = true;

    let mut a = DiskSyncClient::open(cfg_a).expect("open a");
    let mut b = DiskSyncClient::open(cfg_b).expect("open b");
    a.sync_once().expect("initial a");
    b.sync_once().expect("initial b");

    // Client A edits one half of each file and pushes
    write_file(
        a.root_dir(),
        "cfg/app.json",
        br#"{"theme":"dark","retries":3,"owner":"team"}"#,
    );
    write_file(
        a.root_dir(),
        "data/clients.csv",
        b"id,name,status,owner\n1,\"Acme, Inc\",closed,alice\n2,Beta,open,bob\n3,Gamma,new,alice\n",
    );
    write_file(
        a.root_dir(),
        "docs/roadmap.md",
        b"# Roadmap\n\n## Q1\nAlpha (shipped)\n\n## Q2\nBeta\n",
    );
    a.sync_once().expect("a push");

    // Client B concurrently edits non-overlapping parts before syncing!
    write_file(
        b.root_dir(),
        "cfg/app.json",
        br#"{"theme":"light","retries":7,"owner":"team"}"#,
    );
    write_file(
        b.root_dir(),
        "data/clients.csv",
        b"id,name,status,owner\n1,\"Acme, Inc\",open,charlie\n2,Beta,done,bob\n",
    );
    write_file(
        b.root_dir(),
        "docs/roadmap.md",
        b"# Roadmap\n\n## Q1\nAlpha\n\n## Q2\nBeta (approved)\n",
    );
    let rep_b = b.sync_once().expect("b semantic merge sync");
    assert_eq!(
        rep_b.semantic_merges, 3,
        "all 3 files should auto-merge cleanly"
    );
    assert!(b.list_conflicts().expect("conflicts").is_empty());

    // Client A pulls merged result -> exact convergence, ZERO conflict files!
    a.sync_once().expect("a pull");
    let server_files = server.active_files();
    assert_eq!(
        server_files.len(),
        3,
        "zero conflict copies created: {server_files:?}"
    );
    let merged_json: serde_json::Value =
        serde_json::from_slice(&server_files["cfg/app.json"]).expect("json");
    assert_eq!(merged_json["theme"], "dark");
    assert_eq!(merged_json["retries"], 7);
    let merged_csv = String::from_utf8(server_files["data/clients.csv"].clone()).expect("csv");
    assert!(merged_csv.contains("1,\"Acme, Inc\",closed,charlie"));
    assert!(merged_csv.contains("2,Beta,done,bob"));
    assert!(merged_csv.contains("3,Gamma,new,alice"));
    let merged_md = String::from_utf8(server_files["docs/roadmap.md"].clone()).expect("md");
    assert!(merged_md.contains("Alpha (shipped)"));
    assert!(merged_md.contains("Beta (approved)"));
}

#[test]
fn live_office_lock_deferral_then_clean_sync_on_unlock() {
    let server = LiveMockGraphServer::start().expect("start mock");
    let guard = TempDirGuard::new("office-lock");
    server.put_file_direct("docs/QuarterlyReport.docx", b"v1-docx".to_vec());

    let mut cfg = fast_config(guard.path().join("client"), "laptop", server.base_url());
    cfg.defer_office_locks = true;
    let mut client = DiskSyncClient::open(cfg).expect("open");
    client.sync_once().expect("initial sync");

    // Simulate Word actively editing `QuarterlyReport.docx` with lock `~$arterlyReport.docx`
    write_file(
        client.root_dir(),
        "docs/QuarterlyReport.docx",
        b"v2-half-saved-docx",
    );
    write_file(
        client.root_dir(),
        "docs/~$arterlyReport.docx",
        b"word-lock-owner",
    );
    write_file(client.root_dir(), "docs/~WRL0001.tmp", b"word-temp");

    let rep1 = client.sync_once().expect("sync while locked");
    assert_eq!(rep1.office_lock_deferrals, 1);
    assert_eq!(
        rep1.office_deferred_paths,
        vec!["docs/QuarterlyReport.docx"]
    );
    assert_eq!(
        server.active_files()["docs/QuarterlyReport.docx"],
        b"v1-docx"
    );
    assert!(!server
        .active_files()
        .contains_key("docs/~$arterlyReport.docx"));
    assert!(!server.active_files().contains_key("docs/~WRL0001.tmp"));

    // Word closes and removes lock -> next sync uploads cleanly!
    fs::remove_file(client.root_dir().join("docs/~$arterlyReport.docx")).expect("rm lock");
    fs::remove_file(client.root_dir().join("docs/~WRL0001.tmp")).expect("rm tmp");
    write_file(
        client.root_dir(),
        "docs/QuarterlyReport.docx",
        b"v2-final-docx",
    );

    let rep2 = client.sync_once().expect("sync after unlock");
    assert_eq!(rep2.office_lock_deferrals, 0);
    assert_eq!(
        server.active_files()["docs/QuarterlyReport.docx"],
        b"v2-final-docx"
    );
}

#[test]
fn live_migrate_mode_mirror_ondemand_crash_recovery_and_sharepoint_governance() {
    let server = LiveMockGraphServer::start().expect("start mock");
    let guard = TempDirGuard::new("migrate-and-sp");

    // Part A: Live Mirror <-> On-Demand migration with FastCDC CAS + crash recovery
    server.put_file_direct("Pinned/spec.md", b"pinned-spec-bytes".to_vec());
    server.put_file_direct("Media/clip.bin", vec![0xAB_u8; 64 * 1024]);
    let mut cfg = fast_config(guard.path().join("fod-root"), "ws", server.base_url());
    cfg.cas_dir = Some(guard.path().join("cas"));
    let mut client = DiskSyncClient::open(cfg).expect("open");
    client.sync_once().expect("initial mirror sync");

    let mut to_fod = MigrationOptions::new(SyncStorageMode::OnDemand);
    to_fod.pin_paths = vec!["Pinned".into()];
    to_fod.fail_after_files = Some(1);
    let interrupted = client.migrate_mode(&to_fod).expect_err("simulated crash");
    assert!(matches!(
        interrupted,
        CoreError::MigrationInterrupted { .. }
    ));

    let mut resume_fod = MigrationOptions::new(SyncStorageMode::OnDemand);
    resume_fod.pin_paths = vec!["Pinned".into()];
    let r_fod = client
        .migrate_mode(&resume_fod)
        .expect("resume to on-demand");
    assert!(r_fod.resumed_from_crash);
    assert!(client.root_dir().join("Pinned/spec.md").is_file());
    assert!(!client.root_dir().join("Media/clip.bin").exists());

    let r_mirror = client
        .migrate_mode(&MigrationOptions::new(SyncStorageMode::Mirror))
        .expect("back to mirror");
    assert_eq!(r_mirror.files_hydrated_from_cas, 1);
    assert_eq!(
        fs::read(client.root_dir().join("Media/clip.bin")).expect("read"),
        vec![0xAB_u8; 64 * 1024]
    );
    assert_eq!(
        quickxorhash_base64(&vec![0xAB_u8; 64 * 1024]),
        client
            .db()
            .get_item_by_path("Media/clip.bin")
            .expect("item")
            .expect("some")
            .quickxorhash
            .expect("qxh")
    );
    assert!(!sha256_file(&client.root_dir().join("Media/clip.bin"))
        .expect("sha")
        .is_empty());

    // Part B: SharePoint multi-library binding + Check-Out lock + Retention Label guard!
    server.create_drive("drv-legal", Some("site-legal"), "Legal");
    server.create_drive("drv-eng", Some("site-eng"), "Engineering");
    server.put_file_direct_in_drive("drv-legal", "contracts/nda.pdf", b"nda-immutable".to_vec());
    server.apply_retention_label_in_drive(
        "drv-legal",
        "contracts/nda.pdf",
        "Legal-Hold-7Years",
        false,
        Some(false),
        Some(true),
        Some("doNotDelete"),
    );
    server.put_file_direct_in_drive("drv-eng", "arch/design.docx", b"design-v1".to_vec());
    server.check_out_item_in_drive("drv-eng", "arch/design.docx", "alice@contoso.com", "Alice");

    let sp_db = guard.path().join("sp-org.db");
    let binder = SharePointOrgBinder::new(&sp_db);
    let mut b_legal = SharePointLibraryBinding::new(
        "contoso",
        "site-legal",
        "drv-legal",
        "Legal",
        guard.path().join("sp/legal"),
    );
    b_legal.current_user_id = Some("bob@contoso.com".into());
    let mut b_eng = SharePointLibraryBinding::new(
        "contoso",
        "site-eng",
        "drv-eng",
        "Engineering",
        guard.path().join("sp/eng"),
    );
    b_eng.current_user_id = Some("bob@contoso.com".into());
    binder.bind_library(&b_legal).expect("bind legal");
    binder.bind_library(&b_eng).expect("bind eng");

    let tm = Arc::new(TokenManager::new(None, None));
    let r1 = binder
        .sync_org_libraries(
            "contoso",
            server.base_url(),
            "bob-pc",
            Arc::clone(&tm),
            None,
            true,
            true,
        )
        .expect("initial org sync");
    assert_eq!(r1.libraries_synced, 2);

    // Bob tries to delete retention-locked contract AND overwrite Alice's checked-out spec!
    fs::remove_file(guard.path().join("sp/legal/contracts/nda.pdf")).expect("rm local nda");
    write_file(
        &guard.path().join("sp/eng"),
        "arch/design.docx",
        b"bob-attempted-overwrite",
    );

    let r2 = binder
        .sync_org_libraries(
            "contoso",
            server.base_url(),
            "bob-pc",
            Arc::clone(&tm),
            None,
            true,
            true,
        )
        .expect("governed org sync");
    assert_eq!(r2.total_retention_locked, 1);
    assert_eq!(r2.total_checked_out_blocked, 1);
    assert_eq!(server.delete_request_count_in_drive("drv-legal"), 0);
    assert_eq!(
        server.active_files_in_drive("drv-legal")["contracts/nda.pdf"],
        b"nda-immutable"
    );
    assert_eq!(
        server.active_files_in_drive("drv-eng")["arch/design.docx"],
        b"design-v1"
    );
}
