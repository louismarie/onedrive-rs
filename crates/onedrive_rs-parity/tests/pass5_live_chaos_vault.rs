use onedrive_rs_core::{
    collect_status_report, render_prometheus_metrics, ConflictResolutionStrategy, CoreError,
    DiskSyncClient, DiskSyncConfig, MetricsHttpServer, SyncRunOptions, VaultKey, VaultKeyRing,
    UPLOAD_CHUNK_ALIGNMENT,
};
use onedrive_rs_parity::LiveMockGraphServer;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let idx = N.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "onedrive-rs-pass5-live-{label}-{}-{idx}",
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

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write_file(root: &Path, rel: &str, bytes: &[u8]) {
    let full = root.join(rel);
    if let Some(p) = full.parent() {
        fs::create_dir_all(p).expect("mkdir parent");
    }
    fs::write(full, bytes).expect("write file");
}

fn fast_cfg(root: PathBuf, host: &str, base_url: &str) -> DiskSyncConfig {
    let mut cfg = DiskSyncConfig::new(root, host, base_url);
    cfg.graph_config.initial_backoff_ms = 2;
    cfg.graph_config.max_backoff_ms = 15;
    cfg.graph_config.retry_after_cap_ms = Some(10);
    cfg.graph_config.simple_upload_max_bytes = 256 * 1024;
    cfg.graph_config.upload_chunk_size = UPLOAD_CHUNK_ALIGNMENT;
    cfg
}

fn collect_disk(root: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(root: &Path, cur: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        let mut entries: Vec<PathBuf> = fs::read_dir(cur)
            .expect("read_dir")
            .filter_map(|e| e.ok().map(|x| x.path()))
            .collect();
        entries.sort();
        for p in entries {
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            if name.starts_with(".onedrive-rs-state.db")
                || name.starts_with(".onedrive-rs-tmp-")
                || name.ends_with(".part")
            {
                continue;
            }
            let meta = fs::symlink_metadata(&p).expect("meta");
            if meta.is_dir() {
                walk(root, &p, out);
            } else if meta.is_file() {
                let rel = p
                    .strip_prefix(root)
                    .expect("strip")
                    .to_string_lossy()
                    .replace('\\', "/");
                out.insert(rel, fs::read(&p).expect("read"));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

#[test]
fn three_client_real_disk_chaos_convergence_zero_data_loss() {
    let server = LiveMockGraphServer::start().expect("server");
    server.set_delta_page_size(3);
    let g = TempDirGuard::new("3client-chaos");
    let dir_a = g.path().join("client-a");
    let dir_b = g.path().join("client-b");
    let dir_c = g.path().join("client-c");

    let mut client_a =
        DiskSyncClient::open(fast_cfg(dir_a.clone(), "host-a", server.base_url())).expect("a");
    let mut client_b =
        DiskSyncClient::open(fast_cfg(dir_b.clone(), "host-b", server.base_url())).expect("b");
    let mut client_c =
        DiskSyncClient::open(fast_cfg(dir_c.clone(), "host-c", server.base_url())).expect("c");

    // Round 1: Initial seed from Client A (including a multi-chunk >400 KiB binary file!)
    let big_blob: Vec<u8> = (0..420_000usize)
        .map(|i| ((i * 37 + 5) & 0xFF) as u8)
        .collect();
    write_file(&dir_a, "shared/spec.md", b"spec-v1-base");
    write_file(&dir_a, "shared/notes.txt", b"notes-v1-base");
    write_file(&dir_a, "shared/move_me.txt", b"movable-payload-v1");
    write_file(&dir_a, "shared/delete_race.txt", b"delete-race-v1");
    write_file(&dir_a, "shared/obsolete.txt", b"will-be-deleted");
    write_file(&dir_a, "assets/large.bin", &big_blob);

    // Inject mid-chunk crash on Client A, then reopen & resume cleanly!
    let crash_rep = client_a
        .sync_once_with_options(SyncRunOptions {
            crash_after_chunks: Some(1),
            ..SyncRunOptions::default()
        })
        .expect("crash sync");
    assert!(crash_rep.crashed);
    drop(client_a);

    // Reopen Client A after crash and finish upload cleanly under 429 Retry-After throttling!
    server.inject_http_errors(vec![(429, Some("1".into())), (503, None)]);
    let mut client_a = DiskSyncClient::open(fast_cfg(dir_a.clone(), "host-a", server.base_url()))
        .expect("reopen a");
    let resume_rep = client_a.sync_once().expect("resume a");
    assert!(resume_rep.uploads_resumed >= 1);

    // Client B and Client C pull initial state (with Client C experiencing a mid-download crash & Range resume!)
    client_b.sync_once().expect("b init");
    let c_crash = client_c
        .sync_once_with_options(SyncRunOptions {
            crash_after_download_bytes: Some(100_000),
            ..SyncRunOptions::default()
        })
        .expect("c dl crash");
    assert!(c_crash.crashed);
    let c_resume = client_c.sync_once().expect("c dl resume");
    assert!(c_resume.downloads_resumed >= 1);

    // Verify all 3 clients start identical
    assert_eq!(collect_disk(&dir_a), collect_disk(&dir_b));
    assert_eq!(collect_disk(&dir_b), collect_disk(&dir_c));

    // Round 2: 3-Way Concurrent Chaos!
    // - A, B, AND C all concurrently edit `shared/spec.md` (3-way edit-edit-edit conflict + 412 race!)
    write_file(&dir_a, "shared/spec.md", b"spec-edit-by-client-A");
    write_file(&dir_b, "shared/spec.md", b"spec-edit-by-client-B");
    write_file(&dir_c, "shared/spec.md", b"spec-edit-by-client-C");

    // - A renames `shared/notes.txt` -> `shared/notes_renamed.txt`
    fs::rename(
        dir_a.join("shared/notes.txt"),
        dir_a.join("shared/notes_renamed.txt"),
    )
    .expect("rename a");

    // - B moves `shared/move_me.txt` -> `archive/moved_by_b.txt`
    fs::create_dir_all(dir_b.join("archive")).expect("mkdir archive");
    fs::rename(
        dir_b.join("shared/move_me.txt"),
        dir_b.join("archive/moved_by_b.txt"),
    )
    .expect("move b");

    // - Edit-vs-Delete race: A deletes `shared/delete_race.txt` while C edits `shared/delete_race.txt`!
    fs::remove_file(dir_a.join("shared/delete_race.txt")).expect("del a");
    write_file(&dir_c, "shared/delete_race.txt", b"client-C-surviving-edit");

    // - Clean delete: B deletes `shared/obsolete.txt`
    fs::remove_file(dir_b.join("shared/obsolete.txt")).expect("del b");

    // - C adds brand new file + unicode path
    write_file(&dir_c, "team/résumé_c.txt", b"created-by-client-C");

    // Client A syncs with a mid-sync crash after 2 actions!
    let a_partial = client_a
        .sync_once_with_options(SyncRunOptions {
            crash_after_actions: Some(2),
            ..SyncRunOptions::default()
        })
        .expect("a partial");
    assert!(a_partial.crashed);

    // Expire all delta tokens -> force HTTP 410 Gone recovery on B and C!
    server.expire_all_delta_tokens();
    server.inject_http_errors(vec![(429, Some("1".into()))]);

    let b_rep = client_b.sync_once().expect("b chaos sync");
    assert!(b_rep.resync_410_recovered);

    // Force another 410 resyncRequired on C + 429 retry
    server.force_next_delta_resync_required(410);
    server.inject_http_errors(vec![(429, Some("1".into()))]);
    let c_rep = client_c.sync_once().expect("c chaos sync");
    assert!(c_rep.resync_410_recovered);

    // Finish A's recovery + converge all 3 clients cleanly!
    client_a.sync_once().expect("a recover");
    for _ in 0..3 {
        client_a.sync_once().expect("conv a");
        client_b.sync_once().expect("conv b");
        client_c.sync_once().expect("conv c");
    }

    // Verify ALL 3 clients converged to IDENTICAL state matching the server!
    let disk_a = collect_disk(&dir_a);
    let disk_b = collect_disk(&dir_b);
    let disk_c = collect_disk(&dir_c);
    let remote = server.active_files();

    assert_eq!(disk_a, disk_b, "Client A and Client B diverged!");
    assert_eq!(disk_b, disk_c, "Client B and Client C diverged!");
    assert_eq!(disk_c, remote, "Clients and Server diverged!");

    // Verify ZERO silent data loss: ALL 3 concurrent edits to spec.md + surviving edit-delete + rename + move + new file + big binary MUST exist!
    let all_blobs: BTreeSet<Vec<u8>> = remote.values().cloned().collect();
    assert!(all_blobs.contains(b"spec-edit-by-client-A".as_slice()));
    assert!(all_blobs.contains(b"spec-edit-by-client-B".as_slice()));
    assert!(all_blobs.contains(b"spec-edit-by-client-C".as_slice()));
    assert!(all_blobs.contains(b"client-C-surviving-edit".as_slice()));
    assert!(all_blobs.contains(b"created-by-client-C".as_slice()));
    assert!(all_blobs.contains(&big_blob));
    assert_eq!(
        remote.get("shared/notes_renamed.txt").map(Vec::as_slice),
        Some(b"notes-v1-base".as_slice())
    );
    assert_eq!(
        remote.get("archive/moved_by_b.txt").map(Vec::as_slice),
        Some(b"movable-payload-v1".as_slice())
    );
    assert!(!remote.contains_key("shared/obsolete.txt"));

    // Verify strict idempotency across all 3 clients!
    assert!(client_a.sync_once().expect("idem a").plan.is_empty());
    assert!(client_b.sync_once().expect("idem b").plan.is_empty());
    assert!(client_c.sync_once().expect("idem c").plan.is_empty());
}

#[test]
fn conflict_resolution_strategies_and_zero_knowledge_vault_and_metrics_live() {
    let server = LiveMockGraphServer::start().expect("server");
    let g = TempDirGuard::new("vault-resolve-metrics");
    let dir_a = g.path().join("vault-a");
    let dir_b = g.path().join("vault-b");

    let key_v1 =
        VaultKey::from_hex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
            .expect("k1");
    let key_v2 =
        VaultKey::from_hex("fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210")
            .expect("k2");

    let mut client_a = DiskSyncClient::open(
        fast_cfg(dir_a.clone(), "host-a", server.base_url())
            .with_vault(VaultKeyRing::new(key_v1.clone(), Some("Vault".into()))),
    )
    .expect("open a");
    let mut client_b = DiskSyncClient::open(
        fast_cfg(dir_b.clone(), "host-b", server.base_url())
            .with_vault(VaultKeyRing::new(key_v1.clone(), Some("Vault".into()))),
    )
    .expect("open b");

    // Client A writes a plaintext file outside Vault AND a secret file inside Vault!
    write_file(&dir_a, "Public/hello.txt", b"public-plaintext");
    write_file(
        &dir_a,
        "Vault/Payroll/salaries_2026.csv",
        b"alice,180000\nbob,175000\n",
    );
    client_a.sync_once().expect("a upload");

    // Verify zero-knowledge property on the server:
    // Remote server sees Public/hello.txt in plaintext, but NEVER sees "Payroll", "salaries_2026", or "alice"!
    let remote_files = server.active_files();
    assert_eq!(
        remote_files.get("Public/hello.txt").map(Vec::as_slice),
        Some(b"public-plaintext".as_slice())
    );
    let vault_remote_entry = remote_files
        .iter()
        .find(|(p, _)| p.starts_with("Vault/"))
        .expect("encrypted vault file on server");
    assert!(!vault_remote_entry.0.contains("Payroll"));
    assert!(!vault_remote_entry.0.contains("salaries"));
    assert!(vault_remote_entry.1.starts_with(b"ODV1"));
    assert!(
        !String::from_utf8_lossy(vault_remote_entry.1).contains("alice"),
        "plaintext leaked to server!"
    );

    // Client B syncs and decrypts seamlessly!
    client_b.sync_once().expect("b sync");
    assert_eq!(
        fs::read(dir_b.join("Vault/Payroll/salaries_2026.csv")).expect("read b"),
        b"alice,180000\nbob,175000\n"
    );

    // Tamper test: attacker flips 1 byte in stored ciphertext on server & recomputes QXH!
    let orig_enc_path = vault_remote_entry.0.clone();
    let orig_ct = vault_remote_entry.1.clone();
    let mut tampered_ct = orig_ct.clone();
    let last_idx = tampered_ct.len() - 1;
    tampered_ct[last_idx] ^= 0x01;
    server.put_file_direct(&orig_enc_path, tampered_ct);

    let tamper_err = client_b.sync_once().expect_err("tamper must be rejected");
    assert!(
        matches!(tamper_err, CoreError::VaultCrypto(_)),
        "expected VaultCrypto error, got {tamper_err:?}"
    );
    // Local disk file on Client B MUST remain untouched (original clean plaintext)!
    assert_eq!(
        fs::read(dir_b.join("Vault/Payroll/salaries_2026.csv")).expect("intact b"),
        b"alice,180000\nbob,175000\n"
    );

    // Restore clean ciphertext & test key rotation!
    server.put_file_direct(&orig_enc_path, orig_ct);
    let rot = client_a.rotate_vault_key(key_v2.clone()).expect("rotate");
    assert_eq!(rot.files_reencrypted, 1);
    assert_eq!(rot.old_remote_objects_deleted, 1);

    // Client B adds key_v2 to keyring and syncs cleanly!
    let mut ring_b = VaultKeyRing::new(key_v2, Some("Vault".into()));
    ring_b.add_legacy_key(key_v1);
    client_b.set_vault_keyring(Some(ring_b));
    client_b.sync_once().expect("b post-rotate sync");
    assert_eq!(
        fs::read(dir_b.join("Vault/Payroll/salaries_2026.csv")).expect("post-rotate b"),
        b"alice,180000\nbob,175000\n"
    );

    // Trigger edit-edit conflict on Public/hello.txt and resolve via KeepLocal!
    write_file(&dir_a, "Public/hello.txt", b"local-A-wins");
    write_file(&dir_b, "Public/hello.txt", b"remote-B-version");
    client_b.sync_once().expect("b push");
    client_a.sync_once().expect("a conflict");
    let active = client_a.list_conflicts().expect("conflicts");
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].original_path, "Public/hello.txt");

    let resolved = client_a
        .resolve_conflict("Public/hello.txt", ConflictResolutionStrategy::KeepLocal)
        .expect("resolve keep-local");
    assert_eq!(resolved.strategy, ConflictResolutionStrategy::KeepLocal);
    assert!(client_a.list_conflicts().expect("cleared").is_empty());
    assert_eq!(
        fs::read(dir_a.join("Public/hello.txt")).expect("kept local"),
        b"local-A-wins"
    );
    client_b.sync_once().expect("b converge after resolve");
    assert_eq!(
        fs::read(dir_b.join("Public/hello.txt")).expect("b converged"),
        b"local-A-wins"
    );

    // Live Prometheus HTTP /metrics & /healthz server check!
    let db_path = dir_a.join(".onedrive-rs-state.db");
    let metrics_srv = MetricsHttpServer::start("127.0.0.1:0", db_path).expect("metrics srv");
    let mut stream = TcpStream::connect(metrics_srv.addr()).expect("connect metrics");
    stream
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .expect("req");
    let mut resp = String::new();
    stream.read_to_string(&mut resp).expect("resp");
    assert!(resp.starts_with("HTTP/1.1 200 OK"));
    assert!(resp.contains("text/plain; version=0.0.4"));
    assert!(resp.contains("onedrive_rs_tracked_files{drive_id=\"me\"}"));
    assert!(resp.contains("onedrive_rs_conflicts_resolved_total{drive_id=\"me\"} 1"));
    metrics_srv.shutdown();

    let status = collect_status_report(client_a.db()).expect("status");
    let rendered = render_prometheus_metrics(&status);
    assert!(rendered.contains("onedrive_rs_up 1"));
}
