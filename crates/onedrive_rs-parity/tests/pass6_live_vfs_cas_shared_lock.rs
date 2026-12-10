use onedrive_rs_core::{
    DiskSyncClient, DiskSyncConfig, DriveTarget, MultiDriveManager, OpenFlags, PlaceholderState,
    PosixErrno, TokenManager, VaultKey, VaultKeyRing, VfsConfig, VfsProjection, VFS_ROOT_INO,
};
use onedrive_rs_parity::LiveMockGraphServer;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let id = N.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "onedrive-rs-pass6-live-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).expect("create dir");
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

#[test]
fn live_vfs_mount_simulation_full_http_graph_roundtrip() {
    let server = LiveMockGraphServer::start().expect("server");
    server.put_file_direct(
        "cloud/hello.txt",
        b"Hello from live Microsoft Graph!".to_vec(),
    );

    let dir = TempDir::new("vfs-live-rt");
    let vfs = VfsProjection::mount(VfsConfig::new(
        dir.path().join("vfs.db"),
        dir.path().join("cache"),
        server.base_url(),
    ))
    .expect("mount");

    let sync_rep = vfs.sync_metadata().expect("sync metadata");
    assert!(sync_rep.items_projected >= 2);
    assert_eq!(server.content_get_count(), 0);

    // Transparent on-demand read hydration + range slice
    let hello = vfs.resolve_path("cloud/hello.txt").expect("resolve");
    assert_eq!(hello.placeholder_state, PlaceholderState::CLOUD_ONLY);
    let fh = vfs.open(hello.ino, OpenFlags::READ).expect("open");
    assert_eq!(
        vfs.read(hello.ino, fh, 11, 20).expect("slice"),
        b"live Microsoft Graph"
    );
    assert_eq!(server.content_get_count(), 1);
    assert_eq!(
        vfs.read(hello.ino, fh, 0, 100).expect("cached"),
        b"Hello from live Microsoft Graph!"
    );
    assert_eq!(server.content_get_count(), 1);
    vfs.release(hello.ino, fh).expect("release");

    // Create + write + rename + flush -> Graph -> second DiskSyncClient
    let sub = vfs.mkdir(VFS_ROOT_INO, "work", 0o755).expect("mkdir");
    let (draft, wfh) = vfs.create(sub.ino, "draft.md", 0o644).expect("create");
    vfs.write(draft.ino, wfh, 0, b"pass6-vfs-writeback")
        .expect("write");
    vfs.fsync(draft.ino, wfh).expect("fsync");
    vfs.release(draft.ino, wfh).expect("release");
    vfs.rename(sub.ino, "draft.md", sub.ino, "final.md")
        .expect("rename");

    let flush = vfs.flush_upload_queue().expect("flush");
    assert!(flush.uploaded >= 1);
    assert_eq!(
        server
            .active_files()
            .get("work/final.md")
            .map(Vec::as_slice),
        Some(b"pass6-vfs-writeback".as_slice())
    );

    let peer_dir = dir.path().join("peer");
    let mut peer = DiskSyncClient::open(DiskSyncConfig::new(&peer_dir, "peer", server.base_url()))
        .expect("peer");
    peer.sync_once().expect("peer sync");
    assert_eq!(
        fs::read(peer_dir.join("work/final.md")).expect("peer read"),
        b"pass6-vfs-writeback"
    );
}

#[test]
fn live_vfs_encrypted_vault_and_shared_with_me_ro_rw() {
    let server = LiveMockGraphServer::start().expect("server");
    server.create_drive("drive-alice", None, "Alice");
    server.create_drive("drive-bob", None, "Bob");
    server.put_file_direct_in_drive("drive-alice", "ro_spec.txt", b"alice-ro".to_vec());
    server.put_file_direct_in_drive("drive-bob", "rw_notes.txt", b"bob-rw-v1".to_vec());
    server.share_item_with_me("drive-alice", "ro_spec.txt", true, "Alice");
    server.share_item_with_me("drive-bob", "rw_notes.txt", false, "Bob");

    let key =
        VaultKey::from_hex("11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff")
            .expect("key");
    let ring = VaultKeyRing::new(key, Some("Vault".to_string()));

    let dir = TempDir::new("vfs-vault-shared");
    let cfg = VfsConfig::new(
        dir.path().join("vfs.db"),
        dir.path().join("cache"),
        server.base_url(),
    )
    .with_vault(ring);
    let vfs = VfsProjection::mount(cfg).expect("mount");
    let mounts = vfs.mount_shared_with_me().expect("mount shared");
    assert_eq!(mounts.len(), 2);

    // Read-only shared item blocks write with EACCES
    let ro = vfs
        .resolve_path("SharedWithMe/ro_spec.txt")
        .expect("ro resolve");
    assert_eq!(
        vfs.open(ro.ino, OpenFlags::RDWR).err().map(|e| e.errno),
        Some(PosixErrno::Eacces)
    );
    let rfh = vfs.open(ro.ino, OpenFlags::READ).expect("ro read open");
    assert_eq!(vfs.read(ro.ino, rfh, 0, 64).expect("ro read"), b"alice-ro");
    vfs.release(ro.ino, rfh).expect("release");

    // Read-write shared item writes back to Bob's drive!
    let rw = vfs
        .resolve_path("SharedWithMe/rw_notes.txt")
        .expect("rw resolve");
    let wfh = vfs
        .open(rw.ino, OpenFlags::RDWR.union(OpenFlags::TRUNC))
        .expect("rw open");
    vfs.write(rw.ino, wfh, 0, b"bob-rw-v2-from-vfs")
        .expect("rw write");
    vfs.flush(rw.ino, wfh).expect("flush");
    vfs.release(rw.ino, wfh).expect("release");

    // Encrypted vault file created through VFS
    let vdir = vfs
        .mkdir(VFS_ROOT_INO, "Vault", 0o755)
        .expect("mkdir vault");
    let (vfile, vfh) = vfs
        .create(vdir.ino, "secret.txt", 0o644)
        .expect("create secret");
    vfs.write(vfile.ino, vfh, 0, b"vault-plaintext-secret")
        .expect("write secret");
    vfs.flush(vfile.ino, vfh).expect("flush secret");
    vfs.release(vfile.ino, vfh).expect("release secret");

    vfs.flush_upload_queue().expect("flush queue");
    assert_eq!(
        server
            .active_files_in_drive("drive-bob")
            .get("rw_notes.txt")
            .map(Vec::as_slice),
        Some(b"bob-rw-v2-from-vfs".as_slice())
    );
    assert!(server
        .active_files()
        .values()
        .all(|v| v.starts_with(b"ODV1")));
}

#[test]
fn live_cas_cross_drive_savings_over_50pct_and_cow_gc() {
    let server = LiveMockGraphServer::start().expect("server");
    server.create_drive("sp-1", Some("site-1"), "SP1");
    server.create_drive("sp-2", Some("site-1"), "SP2");

    for i in 0..6 {
        let data = vec![(i as u8).wrapping_mul(37); 8192];
        let p = format!("docs/shared_{i}.bin");
        server.put_file_direct_in_drive("me", &p, data.clone());
        server.put_file_direct_in_drive("sp-1", &p, data.clone());
        server.put_file_direct_in_drive("sp-2", &p, data);
    }

    let dir = TempDir::new("cas-3drive");
    let db_path = dir.path().join("multi.db");
    let cas_dir = dir.path().join("cas");
    let tm = Arc::new(TokenManager::new(None, None));
    let mut mgr = MultiDriveManager::new(&db_path, tm, None, None)
        .with_cas_dir(&cas_dir)
        .expect("cas");
    mgr.add_drive(DiskSyncConfig::for_drive(
        dir.path().join("me"),
        &db_path,
        "h",
        server.base_url(),
        DriveTarget::Me,
    ))
    .expect("me");
    mgr.add_drive(DiskSyncConfig::for_drive(
        dir.path().join("sp1"),
        &db_path,
        "h",
        server.base_url(),
        DriveTarget::SharePointDrive {
            site_id: "site-1".into(),
            drive_id: "sp-1".into(),
        },
    ))
    .expect("sp1");
    mgr.add_drive(DiskSyncConfig::for_drive(
        dir.path().join("sp2"),
        &db_path,
        "h",
        server.base_url(),
        DriveTarget::SharePointDrive {
            site_id: "site-1".into(),
            drive_id: "sp-2".into(),
        },
    ))
    .expect("sp2");

    mgr.sync_all().expect("sync all");
    let cas = mgr.cas_store().expect("cas");
    let stats = cas.stats().expect("stats");
    assert_eq!(stats.unique_blobs, 6);
    assert_eq!(stats.logical_refs, 18);
    assert!(
        stats.dedup_savings_pct > 60.0,
        "expected >60% savings across 3 identical drives, got {:.1}%",
        stats.dedup_savings_pct
    );

    // Copy-on-write edit on "me" leaves sp-1 and sp-2 intact
    cas.copy_on_write_edit("me", "docs/shared_0.bin", b"cow-updated")
        .expect("cow");
    let sp1_key = cas
        .lookup_ref("site:site-1:drive:sp-1", "docs/shared_0.bin")
        .expect("lookup")
        .expect("sp1 key");
    assert_eq!(cas.get_bytes(&sp1_key).expect("sp1 bytes"), vec![0u8; 8192]);
}

#[test]
fn live_office_423_locked_deferral_and_unlock_recovery() {
    let server = LiveMockGraphServer::start().expect("server");
    server.put_file_direct("budget.xlsx", b"v1-budget".to_vec());

    let dir = TempDir::new("lock-live");
    let root = dir.path().join("me");
    let mut client = DiskSyncClient::open(DiskSyncConfig::new(&root, "laptop", server.base_url()))
        .expect("open");
    client.sync_once().expect("seed");

    server.lock_item("budget.xlsx", Some(5));
    fs::write(root.join("budget.xlsx"), b"v2-edited-while-locked").expect("write");

    let rep1 = client.sync_once().expect("sync while locked");
    assert_eq!(rep1.deferred_423_locked, 1);
    assert!(client.list_conflicts().expect("conflicts").is_empty());
    assert_eq!(client.list_locked_items().expect("locked").len(), 1);
    assert_eq!(
        fs::read(root.join("budget.xlsx")).expect("local intact"),
        b"v2-edited-while-locked"
    );

    // Release Office lock -> clean convergence with 0 conflict copies!
    server.unlock_item("budget.xlsx");
    let retry = client.retry_locked_items().expect("retry");
    assert_eq!(retry.recovered, 1);
    assert!(client.list_locked_items().expect("empty").is_empty());
    assert!(client.list_conflicts().expect("no conflicts").is_empty());
    assert_eq!(
        server.active_files().get("budget.xlsx").map(Vec::as_slice),
        Some(b"v2-edited-while-locked".as_slice())
    );
}
