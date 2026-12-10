use onedrive_rs_core::{
    is_odc1_ciphertext, parse_prometheus_text, CoreError, DiskSyncClient, DiskSyncConfig,
    DriveTarget, MetricsHttpServer, SyncRunOptions, ThrottleConfig, VaultInitOptions,
    UPLOAD_CHUNK_ALIGNMENT, VAULT_SESSION_KEY_FILENAME,
};
use onedrive_rs_parity::LiveMockGraphServer;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let idx = N.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "onedrive-rs-pass10-live-{label}-{}-{idx}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).expect("mkdir");
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write_file(root: &Path, rel: &str, bytes: &[u8]) {
    let p = root.join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).expect("mkdir parent");
    }
    fs::write(p, bytes).expect("write");
}

fn fast_cfg(root: PathBuf, host: &str, url: &str) -> DiskSyncConfig {
    let mut cfg = DiskSyncConfig::new(root, host, url);
    cfg.graph_config.initial_backoff_ms = 2;
    cfg.graph_config.max_backoff_ms = 15;
    cfg.graph_config.retry_after_cap_ms = Some(10);
    cfg.graph_config.simple_upload_max_bytes = 256 * 1024;
    cfg.graph_config.upload_chunk_size = UPLOAD_CHUNK_ALIGNMENT;
    cfg
}

#[test]
fn live_two_client_zero_knowledge_personal_vault_autolock_and_unlock() {
    let server = LiveMockGraphServer::start().expect("server");
    let tmp = TempDir::new("zk-vault");
    let root_a = tmp.path().join("client-a");
    let root_b = tmp.path().join("client-b");
    let cas_a = tmp.path().join("cas-a");
    let salt = [0x5Cu8; 32];

    let mut cfg_a = fast_cfg(root_a.clone(), "client-a", server.base_url());
    cfg_a.cas_dir = Some(cas_a.clone());
    let mut client_a = DiskSyncClient::open(cfg_a).expect("open a");

    let t0 = 10_000_000_000_000i64;
    client_a
        .init_personal_vault(
            VaultInitOptions {
                folders: vec!["Personal Vault".into()],
                auto_lock_secs: 120,
                chunk_size: 16 * 1024,
                dedup_mode: true,
                kdf_iterations: 64,
                start_locked: false,
                salt_override: Some(salt),
                session_key_path: Some(root_a.join(VAULT_SESSION_KEY_FILENAME)),
                ..VaultInitOptions::default()
            },
            "shared-passphrase-2026",
            t0,
        )
        .expect("init a");

    let secret_bytes = b"TOP_SECRET_PASSPORT_NUMBER_99112233_PLAINTEXT";
    write_file(&root_a, "Personal Vault/Passport Scan.txt", secret_bytes);
    write_file(&root_a, "Public/notes.txt", b"public plaintext note");

    client_a
        .sync_once_at(SyncRunOptions::default(), t0 + 1_000_000_000)
        .expect("sync a unlocked");

    // Verify server holds ZERO plaintext filenames or bytes inside Personal Vault, while Public is plaintext.
    let remote_files = server.active_files();
    assert_eq!(
        remote_files.get("Public/notes.txt").map(Vec::as_slice),
        Some(b"public plaintext note".as_slice())
    );
    let vault_entries: Vec<(&String, &Vec<u8>)> = remote_files
        .iter()
        .filter(|(p, _)| p.starts_with("Personal Vault/"))
        .collect();
    assert_eq!(vault_entries.len(), 1);
    let (enc_path, enc_bytes) = vault_entries[0];
    assert!(enc_path.starts_with("Personal Vault/odc1_"));
    assert!(!enc_path.contains("Passport"));
    assert!(is_odc1_ciphertext(enc_bytes));
    assert!(!enc_bytes.windows(10).any(|w| w == b"TOP_SECRET"));

    // After 121 seconds of inactivity, Client A auto-locks and refuses sync!
    let locked_err = client_a.sync_once_at(SyncRunOptions::default(), t0 + 122_000_000_000);
    assert!(matches!(locked_err, Err(CoreError::VaultLocked { .. })));

    // Client B opens with same vault config (initially locked), refuses sync until unlocked, then converges bit-exact!
    let mut client_b =
        DiskSyncClient::open(fast_cfg(root_b.clone(), "client-b", server.base_url()))
            .expect("open b");
    client_b
        .init_personal_vault(
            VaultInitOptions {
                folders: vec!["Personal Vault".into()],
                auto_lock_secs: 120,
                chunk_size: 16 * 1024,
                dedup_mode: true,
                kdf_iterations: 64,
                start_locked: true,
                salt_override: Some(salt),
                session_key_path: Some(root_b.join(VAULT_SESSION_KEY_FILENAME)),
                ..VaultInitOptions::default()
            },
            "shared-passphrase-2026",
            t0,
        )
        .expect("init b locked");

    assert!(matches!(
        client_b.sync_once_at(SyncRunOptions::default(), t0 + 2_000_000_000),
        Err(CoreError::VaultLocked { .. })
    ));
    assert!(client_b
        .unlock_personal_vault("wrong-passphrase", t0 + 3_000_000_000)
        .is_err());

    client_b
        .unlock_personal_vault("shared-passphrase-2026", t0 + 4_000_000_000)
        .expect("unlock b");
    client_b
        .sync_once_at(SyncRunOptions::default(), t0 + 5_000_000_000)
        .expect("sync b");

    assert_eq!(
        fs::read(root_b.join("Personal Vault/Passport Scan.txt")).expect("read b"),
        secret_bytes
    );
    assert_eq!(
        fs::read(root_b.join("Public/notes.txt")).expect("read pub b"),
        b"public plaintext note"
    );

    // Client A unlocks and verifies vault integrity cleanly.
    client_a
        .unlock_personal_vault("shared-passphrase-2026", t0 + 130_000_000_000)
        .expect("unlock a");
    let vrep = client_a
        .verify_personal_vault(t0 + 131_000_000_000)
        .expect("verify a");
    assert!(vrep.ok);
    assert_eq!(vrep.files_checked, 1);
    assert_eq!(vrep.files_valid, 1);
    assert_eq!(vrep.cas_blobs_checked, 1);
    assert_eq!(vrep.cas_blobs_valid, 1);
}

#[test]
fn live_throttle_pause_resume_persists_across_restart() {
    let server = LiveMockGraphServer::start().expect("server");
    let tmp = TempDir::new("throttle-restart");
    let root = tmp.path().join("sync");
    let t0 = 5_000_000_000_000i64;

    {
        let mut client = DiskSyncClient::open(fast_cfg(root.clone(), "host", server.base_url()))
            .expect("open 1");
        client
            .configure_throttle(
                ThrottleConfig::from_schedule_spec("mon-fri@09:00-18:00=256K/1M;default=unlimited")
                    .expect("sched"),
                t0,
            )
            .expect("cfg throttle");
        client
            .pause_sync(Some("metered_lte".into()), None, t0 + 1_000_000_000)
            .expect("pause");
    }

    // Simulated daemon restart: reopen fresh DiskSyncClient from same SQLite WAL DB!
    write_file(&root, "pending.txt", b"must not upload while paused");
    let mut client2 =
        DiskSyncClient::open(fast_cfg(root.clone(), "host", server.base_url())).expect("open 2");
    let err = client2.sync_once_at(SyncRunOptions::default(), t0 + 2_000_000_000);
    assert!(matches!(err, Err(CoreError::SyncPaused { .. })));
    assert!(server.active_files().is_empty());

    // Resume persists and next sync succeeds cleanly.
    client2.resume_sync(t0 + 3_000_000_000).expect("resume");
    client2
        .sync_once_at(SyncRunOptions::default(), t0 + 4_000_000_000)
        .expect("sync after resume");
    assert_eq!(
        server.active_files().get("pending.txt").map(Vec::as_slice),
        Some(b"must not upload while paused".as_slice())
    );
}

#[test]
fn live_prometheus_http_metrics_exposes_all_pass10_counters_accurately() {
    let server = LiveMockGraphServer::start().expect("server");
    let tmp = TempDir::new("prom-live");
    let root_a = tmp.path().join("a");
    let root_b = tmp.path().join("b");
    let cas_dir = tmp.path().join("cas");

    // 1. Upload identical files + semantic merge + retention lock + vault error on Client A.
    let mut cfg_a = fast_cfg(root_a.clone(), "host-a", server.base_url());
    cfg_a.cas_dir = Some(cas_dir.clone());
    cfg_a.semantic_merge = true;
    cfg_a.graph_config.drive_target = DriveTarget::Me;
    let mut client_a = DiskSyncClient::open(cfg_a).expect("open a");

    let mut cfg_b = fast_cfg(root_b.clone(), "host-b", server.base_url());
    cfg_b.semantic_merge = true;
    let mut client_b = DiskSyncClient::open(cfg_b).expect("open b");

    let dup_payload = vec![0x33u8; 4096];
    let base_json = br#"{"a": 1, "b": 2}"#;
    write_file(&root_a, "dup1.bin", &dup_payload);
    write_file(&root_a, "dup2.bin", &dup_payload);
    write_file(&root_a, "config.json", base_json);
    write_file(&root_a, "legal.txt", b"retention-protected");
    client_a.sync_once().expect("sync a1");
    client_b.sync_once().expect("sync b1");

    // Non-overlapping concurrent JSON edits -> semantic auto-merge!
    write_file(&root_a, "config.json", br#"{"a": 10, "b": 2}"#);
    write_file(&root_b, "config.json", br#"{"a": 1, "b": 20}"#);
    client_b.sync_once().expect("sync b2");

    // Apply SharePoint Retention Label to legal.txt and try to delete it locally on Client A.
    server.apply_retention_label_in_drive(
        "me",
        "legal.txt",
        "LegalHold-7Y",
        false,
        Some(false),
        Some(true),
        Some("hold"),
    );
    fs::remove_file(root_a.join("legal.txt")).expect("del local");
    let rep_a2 = client_a.sync_once().expect("sync a2");
    assert_eq!(rep_a2.semantic_merges, 1);
    assert_eq!(rep_a2.retention_locked_paths, vec!["legal.txt".to_string()]);

    // Trigger 1 sync error via locked Personal Vault.
    let t_now = onedrive_rs_core::current_time_ns();
    client_a
        .init_personal_vault(
            VaultInitOptions {
                folders: vec!["Personal Vault".into()],
                kdf_iterations: 32,
                start_locked: true,
                ..VaultInitOptions::default()
            },
            "secret-metrics-pass",
            t_now,
        )
        .expect("init locked");
    assert!(client_a.sync_once().is_err());

    // Start live HTTP `/metrics` exporter backed by SQLite WAL + CAS and scrape over TCP!
    let db_path = root_a.join(".onedrive-rs-state.db");
    let metrics_srv =
        MetricsHttpServer::start_with_cas("127.0.0.1:0", db_path, Some(cas_dir)).expect("srv");

    let mut stream = TcpStream::connect(metrics_srv.addr()).expect("tcp connect");
    stream
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .expect("write req");
    let mut raw_resp = String::new();
    stream.read_to_string(&mut raw_resp).expect("read resp");
    metrics_srv.shutdown();

    assert!(raw_resp.starts_with("HTTP/1.1 200 OK"));
    let body = raw_resp
        .split_once("\r\n\r\n")
        .map(|(_, b)| b)
        .expect("http body");
    let parsed = parse_prometheus_text(body).expect("strict prometheus 0.0.4 grammar");

    assert!(
        parsed
            .get_for_drive("onedrive_sync_bytes_uploaded_total", "me")
            .unwrap_or(0.0)
            >= (4096.0 * 2.0)
    );
    assert_eq!(
        parsed.get_for_drive("onedrive_sync_conflicts_auto_merged_total", "me"),
        Some(1.0)
    );
    assert_eq!(
        parsed.get_for_drive("onedrive_sharepoint_retention_blocked_total", "me"),
        Some(1.0)
    );
    let dedup_ratio = parsed
        .get_unlabeled("onedrive_cas_dedup_ratio")
        .expect("dedup ratio");
    assert!(
        dedup_ratio > 0.45 && dedup_ratio < 0.55,
        "expected ~0.50 CAS dedup ratio from two identical 4KiB blobs, got {dedup_ratio}"
    );
    assert_eq!(
        parsed.get_for_drive("onedrive_sync_errors_total", "me"),
        Some(1.0)
    );
    assert_eq!(
        parsed.get_for_drive("onedrive_vault_locked", "me"),
        Some(1.0)
    );
}
