use onedrive_rs_core::{
    export_compliance_audit, parse_csv_rfc4180, query_compliance_audit, quickxorhash_base64,
    record_compliance_event_at, verify_audit_chain, AuditExportFormat, AuditQueryFilter,
    ChainTamperKind, ComplianceAction, ContentAddressedStore, DiskSyncClient, DiskSyncConfig,
    LanPeerEndpoint, LanPeerServer, LanPeerServerConfig, LanWorkspaceKey, SyncDb, VaultInitOptions,
    UPLOAD_CHUNK_ALIGNMENT,
};
use onedrive_rs_parity::LiveMockGraphServer;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

fn tmp_dir(label: &str) -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let i = N.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "onedrive-rs-pass11-live-{label}-{}-{i}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).expect("mkdir");
    p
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

fn write_file(root: &Path, rel: &str, bytes: &[u8]) {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).expect("mkdir parent");
    }
    fs::write(full, bytes).expect("write file");
}

#[test]
fn live_two_client_lan_fastcdc_wan_offload_and_audit_chain() {
    let server = LiveMockGraphServer::start().expect("mock graph");
    let dir = tmp_dir("two-client-lan");
    let root_a = dir.join("client-a");
    let cas_a_dir = dir.join("cas-a");
    let root_b = dir.join("client-b");
    let cas_b_dir = dir.join("cas-b");

    // Client A uploads a 400 KiB binary file and publishes FastCDC chunks to its CAS.
    let mut cfg_a = fast_cfg(root_a.clone(), "host-a", server.base_url());
    cfg_a.cas_dir = Some(cas_a_dir.clone());
    cfg_a.enable_lan_fastcdc_publish = true;
    let mut client_a = DiskSyncClient::open(cfg_a).expect("open a");

    let mut blob = vec![0u8; 400 * 1024];
    for (idx, b) in blob.iter_mut().enumerate() {
        *b = ((idx.wrapping_mul(29) ^ (idx >> 5)) & 0xFF) as u8;
    }
    write_file(&root_a, "media/video.bin", &blob);
    client_a.sync_once().expect("sync a");

    // Start Client A's authenticated LAN peer server backed by Client A's CAS!
    let psk = LanWorkspaceKey::from_passphrase("corp-office", "lan-shared-secret").expect("psk");
    let cas_a = Arc::new(
        ContentAddressedStore::open(&cas_a_dir, root_a.join(".onedrive-rs-state.db"))
            .expect("open cas a"),
    );
    let lan_srv = LanPeerServer::start(
        LanPeerServerConfig::new("127.0.0.1:0", "corp-office", psk.clone()),
        cas_a,
    )
    .expect("start lan srv");
    let lan_addr = lan_srv.addr().to_string();

    // Count Graph HTTP `/content` downloads BEFORE Client B syncs!
    let content_downloads_before = server.content_get_count();

    // Client B syncs with Client A configured as its authenticated LAN peer!
    let mut cfg_b = fast_cfg(root_b.clone(), "host-b", server.base_url());
    cfg_b.cas_dir = Some(cas_b_dir);
    cfg_b.lan_peer = Some(LanPeerEndpoint::new(&lan_addr, "corp-office", psk));
    let mut client_b = DiskSyncClient::open(cfg_b).expect("open b");
    let rep_b = client_b.sync_once().expect("sync b");

    let content_downloads_after = server.content_get_count();
    let srv_stats = lan_srv.shutdown();

    // 100% WAN offload: ZERO `/content` downloads from Microsoft Graph!
    assert_eq!(content_downloads_after, content_downloads_before);
    assert_eq!(rep_b.lan_peer_pulls, 1);
    assert_eq!(rep_b.lan_peer_bytes_offloaded, blob.len() as u64);
    assert_eq!(
        fs::read(root_b.join("media/video.bin")).expect("read b"),
        blob
    );
    assert_eq!(
        quickxorhash_base64(&fs::read(root_b.join("media/video.bin")).expect("read")),
        quickxorhash_base64(&blob)
    );
    assert!(srv_stats.chunks_served >= 1);
    assert!(srv_stats.auth_succeeded >= 1);

    // Client B's hash-chained compliance audit log recorded `lan_peer_pull` and verifies 100%!
    let lan_events = query_compliance_audit(
        client_b.db(),
        &AuditQueryFilter {
            actions: vec!["lan_peer_pull".into()],
            ..AuditQueryFilter::default()
        },
    )
    .expect("query");
    assert_eq!(lan_events.len(), 1);
    assert_eq!(lan_events[0].path, "media/video.bin");
    assert!(verify_audit_chain(client_b.db()).expect("verify b").valid);
    assert!(verify_audit_chain(client_a.db()).expect("verify a").valid);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn live_governance_events_record_into_hash_chained_audit_and_detect_tamper() {
    let server = LiveMockGraphServer::start().expect("mock graph");
    let dir = tmp_dir("gov-audit");
    let root = dir.join("sync");
    let mut cfg = fast_cfg(root.clone(), "host-gov", server.base_url());
    cfg.defer_office_locks = true;
    cfg.current_user_id = Some("alice@contoso.com".into());
    let mut client = DiskSyncClient::open(cfg).expect("open");

    // 1. Upload + Office lock deferral + Vault lock
    write_file(&root, "docs/spec.docx", b"draft spec");
    write_file(&root, "docs/~$spec.docx", b"lock");
    write_file(&root, "docs/ready.txt", b"ready");
    let r1 = client.sync_once().expect("sync 1");
    assert_eq!(r1.office_lock_deferrals, 1);

    // 2. Initialize & lock Personal Vault -> logs `vault_locked`!
    client
        .init_personal_vault(
            VaultInitOptions {
                folders: vec!["Personal Vault".into()],
                kdf_iterations: 32,
                ..VaultInitOptions::default()
            },
            "vault-pass",
            1_700_000_000_000_000_000,
        )
        .expect("init vault");
    client
        .lock_personal_vault("compliance_lock", 1_700_000_005_000_000_000)
        .expect("lock vault");

    // 3. Record formula-injection test path and verify safe CSV export + clean chain.
    record_compliance_event_at(
        client.db_mut(),
        Some("me"),
        1_700_000_010_000_000_000,
        "=CMD|' /C calc'!A0",
        ComplianceAction::RetentionDeleteBlocked,
        "+malicious/path.csv",
        "qxh-1",
        "@SUM(1+1)",
    )
    .expect("append");

    let all = query_compliance_audit(client.db(), &AuditQueryFilter::default()).expect("query");
    let actions: std::collections::BTreeSet<&str> = all.iter().map(|e| e.action.as_str()).collect();
    assert!(actions.contains("upload"));
    assert!(actions.contains("office_lock_deferred"));
    assert!(actions.contains("vault_locked"));
    assert!(actions.contains("retention_delete_blocked"));

    let csv = export_compliance_audit(&all, AuditExportFormat::Csv).expect("csv");
    let table = parse_csv_rfc4180(&csv).expect("parse csv");
    assert_eq!(table.rows.len(), all.len());
    for row in &table.rows {
        for cell in &row[2..] {
            assert!(
                !matches!(
                    cell.chars().next(),
                    Some('=' | '+' | '-' | '@' | '\t' | '\r' | '|')
                ),
                "formula trigger unescaped: {cell:?}"
            );
        }
    }

    assert!(verify_audit_chain(client.db()).expect("verify clean").valid);
    let db_path = root.join(".onedrive-rs-state.db");
    drop(client);

    // 4. Directly tamper with a row in SQLite and verify detection!
    {
        let conn = rusqlite::Connection::open(&db_path).expect("raw sqlite");
        conn.execute(
            "UPDATE compliance_audit_chain SET actor = 'mallory' WHERE seq = 1",
            [],
        )
        .expect("tamper");
    }
    let db2 = SyncDb::open(&db_path).expect("reopen");
    let rep = verify_audit_chain(&db2).expect("verify tampered");
    assert!(!rep.valid);
    assert!(rep
        .violations
        .iter()
        .any(|v| v.seq == 1 && v.kind == ChainTamperKind::EntryHashMismatch));

    let _ = fs::remove_dir_all(&dir);
}
