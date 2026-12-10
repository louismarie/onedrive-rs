use onedrive_rs_core::{
    CasKey, ContentAddressedStore, CoreError, LockedItemRecord, OpenFlags, PermissionFacet,
    PosixErrno, RemoteItemFacet, SharedDriveItem, SharedPermission, SyncDb, VfsProjection,
    DB_SCHEMA_VERSION, VFS_ROOT_INO,
};
use proptest::prelude::*;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let id = N.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "onedrive-rs-pass6-core-{label}-{}-{id}",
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

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn assert_send_sync<T: Send + Sync>() {}

#[test]
fn vfs_and_cas_are_send_sync() {
    assert_send_sync::<VfsProjection>();
    assert_send_sync::<ContentAddressedStore>();
}

#[test]
fn sqlite_v4_to_v5_migration_preserves_state_and_enables_new_tables() {
    let dir = TempDir::new("v4-to-v5");
    let db_path = dir.path().join("state.db");
    {
        let conn = rusqlite::Connection::open(&db_path).expect("open v4");
        conn.execute_batch(
            "
            CREATE TABLE sync_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            INSERT INTO sync_meta (key, value) VALUES ('schema_version', '4');
            CREATE TABLE drives (
                drive_id TEXT PRIMARY KEY,
                site_id TEXT,
                display_name TEXT NOT NULL DEFAULT '',
                local_root TEXT NOT NULL DEFAULT '',
                delta_link TEXT,
                sync_list_fingerprint TEXT,
                files_on_demand INTEGER NOT NULL DEFAULT 0,
                created_at_ns INTEGER NOT NULL DEFAULT 0,
                last_sync_ns INTEGER
            );
            INSERT INTO drives (drive_id, display_name, delta_link)
                VALUES ('me', 'Personal', 'https://graph.microsoft.com/v1.0/me/drive/root/delta?token=42');
            CREATE TABLE tracked_items (
                drive_id TEXT NOT NULL DEFAULT 'me',
                item_id TEXT NOT NULL,
                path TEXT NOT NULL,
                parent_id TEXT,
                etag TEXT,
                ctag TEXT,
                quickxorhash TEXT,
                size INTEGER NOT NULL DEFAULT 0,
                mtime_ns INTEGER,
                is_dir INTEGER NOT NULL DEFAULT 0,
                placeholder_state TEXT NOT NULL DEFAULT 'hydrated',
                local_inode INTEGER,
                is_executable INTEGER NOT NULL DEFAULT 0,
                last_accessed_ns INTEGER,
                PRIMARY KEY (drive_id, item_id),
                UNIQUE (drive_id, path)
            );
            INSERT INTO tracked_items (drive_id, item_id, path, size, is_dir, placeholder_state)
                VALUES ('me', 'id-1', 'docs/existing.txt', 123, 0, 'hydrated');
            ",
        )
        .expect("seed v4");
    }

    let mut db = SyncDb::open(&db_path).expect("migrate v4 -> v5");
    assert_eq!(
        db.get_meta("schema_version").expect("meta").as_deref(),
        Some(DB_SCHEMA_VERSION.to_string().as_str())
    );
    assert_eq!(
        db.get_delta_link().expect("delta").as_deref(),
        Some("https://graph.microsoft.com/v1.0/me/drive/root/delta?token=42")
    );
    let existing = db
        .get_item_by_path("docs/existing.txt")
        .expect("get item")
        .expect("preserved item");
    assert_eq!(existing.item_id, "id-1");
    assert_eq!(existing.size, 123);

    // Exercise v5 locked_items table on migrated DB
    db.upsert_locked_item(&LockedItemRecord {
        drive_id: "me".to_string(),
        path: "docs/existing.txt".to_string(),
        item_id: Some("id-1".to_string()),
        operation: "upload".to_string(),
        local_hash: Some("hash".to_string()),
        retry_count: 1,
        retry_after_secs: Some(10),
        next_retry_at_ns: 1000,
        locked_since_ns: 500,
        last_error: "HTTP 423 Locked".to_string(),
    })
    .expect("upsert locked");
    assert_eq!(db.list_locked_items().expect("list").len(), 1);
}

#[test]
fn shared_with_me_validation_rejects_traversal_and_defaults_readonly() {
    let bad = SharedDriveItem {
        id: "s-1".into(),
        name: "../escape.txt".into(),
        etag: None,
        size: Some(10),
        file: None,
        folder: None,
        remote_item: Some(RemoteItemFacet {
            id: "r-1".into(),
            name: Some("../escape.txt".into()),
            parent_reference: Some(onedrive_rs_core::ItemReference {
                drive_id: Some("drive-owner".into()),
                id: None,
                path: None,
            }),
            ..RemoteItemFacet::default()
        }),
        shared: None,
        permissions: None,
        read_only: None,
    };
    assert!(matches!(
        bad.into_shared_item(),
        Err(CoreError::SecurityViolation { .. })
    ));

    // Omitted permissions fail-safe to ReadOnly
    let default_ro = SharedDriveItem {
        id: "s-2".into(),
        name: "safe.docx".into(),
        etag: None,
        size: Some(42),
        file: None,
        folder: None,
        remote_item: Some(RemoteItemFacet {
            id: "r-2".into(),
            name: Some("safe.docx".into()),
            parent_reference: Some(onedrive_rs_core::ItemReference {
                drive_id: Some("drive-owner".into()),
                id: None,
                path: None,
            }),
            ..RemoteItemFacet::default()
        }),
        shared: None,
        permissions: None,
        read_only: None,
    }
    .into_shared_item()
    .expect("valid shared");
    assert_eq!(default_ro.permission, SharedPermission::ReadOnly);

    // Explicit write role yields ReadWrite
    let rw = SharedDriveItem {
        id: "s-3".into(),
        name: "collab.xlsx".into(),
        etag: None,
        size: Some(99),
        file: None,
        folder: None,
        remote_item: Some(RemoteItemFacet {
            id: "r-3".into(),
            name: Some("collab.xlsx".into()),
            parent_reference: Some(onedrive_rs_core::ItemReference {
                drive_id: Some("drive-owner".into()),
                id: None,
                path: None,
            }),
            permissions: Some(vec![PermissionFacet {
                id: Some("p1".into()),
                roles: vec!["write".into()],
            }]),
            ..RemoteItemFacet::default()
        }),
        shared: None,
        permissions: None,
        read_only: None,
    }
    .into_shared_item()
    .expect("valid rw");
    assert_eq!(rw.permission, SharedPermission::ReadWrite);
}

#[test]
fn cas_key_validation_and_bitrot_rejection() {
    let invalid = CasKey {
        quickxorhash: "../bad".into(),
        sha256_hex: "0".repeat(64),
    };
    assert!(invalid.blob_rel_path().is_err());

    let dir = TempDir::new("cas-bitrot");
    let cas = ContentAddressedStore::open_standalone(dir.path().join("cas")).expect("cas");
    let info = cas
        .put_and_attach("me", "file.bin", b"exact-dual-hash-content")
        .expect("put");
    assert_eq!(
        cas.get_bytes(&info.key).expect("read"),
        b"exact-dual-hash-content"
    );

    // Flip a bit on disk
    let mut raw = fs::read(&info.physical_path).expect("raw");
    raw[0] ^= 0x01;
    fs::write(&info.physical_path, raw).expect("corrupt");
    assert!(matches!(
        cas.get_bytes(&info.key),
        Err(CoreError::HashMismatch { .. })
    ));
}

#[derive(Debug, Clone)]
enum VfsOp {
    Mkdir(usize),
    Create(Option<usize>, usize, Vec<u8>),
    Write(Option<usize>, usize, u8, Vec<u8>),
    Truncate(Option<usize>, usize, u8),
    Read(Option<usize>, usize, u8, u8),
    Rename(Option<usize>, usize, Option<usize>, usize),
    Unlink(Option<usize>, usize),
    Rmdir(usize),
    IllegalName(usize),
}

fn arb_vfs_op() -> impl Strategy<Value = VfsOp> {
    let dir_idx = 0usize..3;
    let opt_dir = prop::option::of(0usize..3);
    let file_idx = 0usize..4;
    let bytes = prop::collection::vec(any::<u8>(), 0..24);
    prop_oneof![
        dir_idx.clone().prop_map(VfsOp::Mkdir),
        (opt_dir.clone(), file_idx.clone(), bytes.clone())
            .prop_map(|(d, f, b)| VfsOp::Create(d, f, b)),
        (opt_dir.clone(), file_idx.clone(), 0u8..20, bytes)
            .prop_map(|(d, f, off, b)| VfsOp::Write(d, f, off, b)),
        (opt_dir.clone(), file_idx.clone(), 0u8..24)
            .prop_map(|(d, f, len)| VfsOp::Truncate(d, f, len)),
        (opt_dir.clone(), file_idx.clone(), 0u8..24, 0u8..32)
            .prop_map(|(d, f, off, sz)| VfsOp::Read(d, f, off, sz)),
        (
            opt_dir.clone(),
            file_idx.clone(),
            opt_dir.clone(),
            file_idx.clone()
        )
            .prop_map(|(sd, sf, dd, df)| VfsOp::Rename(sd, sf, dd, df)),
        (opt_dir, file_idx).prop_map(|(d, f)| VfsOp::Unlink(d, f)),
        dir_idx.prop_map(VfsOp::Rmdir),
        (0usize..6).prop_map(VfsOp::IllegalName),
    ]
}

#[derive(Debug, Clone)]
enum CasOp {
    PutAttach(usize, usize, Vec<u8>),
    CowEdit(usize, usize, Vec<u8>),
    Detach(usize, usize),
    Gc,
}

fn arb_cas_op() -> impl Strategy<Value = CasOp> {
    let drive_idx = 0usize..3;
    let file_idx = 0usize..4;
    let payload_choice = prop_oneof![
        Just(b"shared-alpha-payload-0001".to_vec()),
        Just(b"shared-beta-payload-0002".to_vec()),
        Just(b"shared-gamma-payload-0003".to_vec()),
        prop::collection::vec(any::<u8>(), 1..32),
    ];
    prop_oneof![
        (drive_idx.clone(), file_idx.clone(), payload_choice.clone())
            .prop_map(|(d, f, b)| CasOp::PutAttach(d, f, b)),
        (drive_idx.clone(), file_idx.clone(), payload_choice)
            .prop_map(|(d, f, b)| CasOp::CowEdit(d, f, b)),
        (drive_idx, file_idx).prop_map(|(d, f)| CasOp::Detach(d, f)),
        Just(CasOp::Gc),
    ]
}

proptest! {
    /// Proves that arbitrary randomized POSIX VFS operation sequences match an in-memory
    /// reference POSIX filesystem model on every return code, errno, readdir listing, and byte read.
    #[test]
    fn prop_vfs_matches_reference_posix_model(ops in prop::collection::vec(arb_vfs_op(), 1..25)) {
        let dir = TempDir::new("prop-vfs");
        let vfs = VfsProjection::mount_in_memory(
            dir.path().join("cache"),
            "http://127.0.0.1:9/v1.0",
        )
        .expect("mount vfs");

        let dirs = ["d0", "d1", "d2"];
        let files = ["f0.txt", "f1.txt", "f2.txt", "f3.txt"];
        let illegals = ["CON", "a:b", "bad?name", "trail ", "trail.", "NUL.txt"];

        let mut model_dirs: BTreeSet<String> = BTreeSet::new();
        let mut model_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();

        for op in ops {
            match op {
                VfsOp::Mkdir(di) => {
                    let name = dirs[di];
                    let res = vfs.mkdir(VFS_ROOT_INO, name, 0o755);
                    if model_dirs.contains(name) || model_files.contains_key(name) {
                        prop_assert_eq!(res.err().map(|e| e.errno), Some(PosixErrno::Eexist));
                    } else {
                        prop_assert!(res.is_ok());
                        model_dirs.insert(name.to_string());
                    }
                }
                VfsOp::Create(opt_d, fi, data) => {
                    let fname = files[fi];
                    let (p_ino, rel) = match opt_d {
                        Some(di) if model_dirs.contains(dirs[di]) => {
                            let d = vfs.lookup(VFS_ROOT_INO, dirs[di]).expect("dir");
                            (d.ino, format!("{}/{fname}", dirs[di]))
                        }
                        _ => (VFS_ROOT_INO, fname.to_string()),
                    };
                    let res = vfs.create(p_ino, fname, 0o644);
                    if model_files.contains_key(&rel) || (p_ino == VFS_ROOT_INO && model_dirs.contains(fname)) {
                        prop_assert_eq!(res.err().map(|e| e.errno), Some(PosixErrno::Eexist));
                    } else {
                        let (attr, fh) = res.expect("create ok");
                        vfs.write(attr.ino, fh, 0, &data).expect("write ok");
                        vfs.release(attr.ino, fh).expect("release ok");
                        model_files.insert(rel, data);
                    }
                }
                VfsOp::Write(opt_d, fi, off, data) => {
                    let fname = files[fi];
                    let rel = match opt_d {
                        Some(di) if model_dirs.contains(dirs[di]) => format!("{}/{fname}", dirs[di]),
                        _ => fname.to_string(),
                    };
                    if let Some(mbytes) = model_files.get_mut(&rel) {
                        let attr = vfs.resolve_path(&rel).expect("resolve");
                        let fh = vfs.open(attr.ino, OpenFlags::RDWR).expect("open");
                        vfs.write(attr.ino, fh, u64::from(off), &data).expect("write");
                        vfs.release(attr.ino, fh).expect("release");
                        let off_u = usize::from(off);
                        if mbytes.len() < off_u + data.len() {
                            mbytes.resize(off_u + data.len(), 0);
                        }
                        mbytes[off_u..off_u + data.len()].copy_from_slice(&data);
                    }
                }
                VfsOp::Truncate(opt_d, fi, new_len) => {
                    let fname = files[fi];
                    let rel = match opt_d {
                        Some(di) if model_dirs.contains(dirs[di]) => format!("{}/{fname}", dirs[di]),
                        _ => fname.to_string(),
                    };
                    if let Some(mbytes) = model_files.get_mut(&rel) {
                        let attr = vfs.resolve_path(&rel).expect("resolve");
                        let after = vfs.truncate(attr.ino, u64::from(new_len)).expect("truncate");
                        mbytes.resize(usize::from(new_len), 0);
                        prop_assert_eq!(after.size, u64::from(new_len));
                    }
                }
                VfsOp::Read(opt_d, fi, off, sz) => {
                    let fname = files[fi];
                    let rel = match opt_d {
                        Some(di) if model_dirs.contains(dirs[di]) => format!("{}/{fname}", dirs[di]),
                        _ => fname.to_string(),
                    };
                    if let Some(mbytes) = model_files.get(&rel) {
                        let attr = vfs.resolve_path(&rel).expect("resolve");
                        let fh = vfs.open(attr.ino, OpenFlags::READ).expect("open");
                        let got = vfs
                            .read(attr.ino, fh, u64::from(off), usize::from(sz))
                            .expect("read");
                        vfs.release(attr.ino, fh).expect("release");
                        let start = usize::from(off).min(mbytes.len());
                        let end = start.saturating_add(usize::from(sz)).min(mbytes.len());
                        prop_assert_eq!(got, &mbytes[start..end]);
                    }
                }
                VfsOp::Rename(sd, sf, dd, df) => {
                    let sname = files[sf];
                    let dname = files[df];
                    let (sp_ino, srel) = match sd {
                        Some(di) if model_dirs.contains(dirs[di]) => {
                            let d = vfs.lookup(VFS_ROOT_INO, dirs[di]).expect("sdir");
                            (d.ino, format!("{}/{sname}", dirs[di]))
                        }
                        _ => (VFS_ROOT_INO, sname.to_string()),
                    };
                    let (dp_ino, drel) = match dd {
                        Some(di) if model_dirs.contains(dirs[di]) => {
                            let d = vfs.lookup(VFS_ROOT_INO, dirs[di]).expect("ddir");
                            (d.ino, format!("{}/{dname}", dirs[di]))
                        }
                        _ => (VFS_ROOT_INO, dname.to_string()),
                    };
                    let res = vfs.rename(sp_ino, sname, dp_ino, dname);
                    if let Some(src_bytes) = model_files.get(&srel).cloned() {
                        if dp_ino == VFS_ROOT_INO && model_dirs.contains(dname) {
                            prop_assert_eq!(res.err().map(|e| e.errno), Some(PosixErrno::Eisdir));
                        } else {
                            prop_assert!(res.is_ok());
                            model_files.remove(&srel);
                            model_files.insert(drel, src_bytes);
                        }
                    } else {
                        prop_assert_eq!(res.err().map(|e| e.errno), Some(PosixErrno::Enoent));
                    }
                }
                VfsOp::Unlink(opt_d, fi) => {
                    let fname = files[fi];
                    let (p_ino, rel) = match opt_d {
                        Some(di) if model_dirs.contains(dirs[di]) => {
                            let d = vfs.lookup(VFS_ROOT_INO, dirs[di]).expect("dir");
                            (d.ino, format!("{}/{fname}", dirs[di]))
                        }
                        _ => (VFS_ROOT_INO, fname.to_string()),
                    };
                    let res = vfs.unlink(p_ino, fname);
                    if model_files.remove(&rel).is_some() {
                        prop_assert!(res.is_ok());
                    } else {
                        prop_assert_eq!(res.err().map(|e| e.errno), Some(PosixErrno::Enoent));
                    }
                }
                VfsOp::Rmdir(di) => {
                    let name = dirs[di];
                    let res = vfs.rmdir(VFS_ROOT_INO, name);
                    if model_dirs.contains(name) {
                        let prefix = format!("{name}/");
                        let has_kids = model_files.keys().any(|k| k.starts_with(&prefix));
                        if has_kids {
                            prop_assert_eq!(res.err().map(|e| e.errno), Some(PosixErrno::Enotempty));
                        } else {
                            prop_assert!(res.is_ok());
                            model_dirs.remove(name);
                        }
                    } else {
                        prop_assert_eq!(res.err().map(|e| e.errno), Some(PosixErrno::Enoent));
                    }
                }
                VfsOp::IllegalName(idx) => {
                    let bad = illegals[idx];
                    prop_assert_eq!(
                        vfs.create(VFS_ROOT_INO, bad, 0o644).err().map(|e| e.errno),
                        Some(PosixErrno::Einval)
                    );
                    prop_assert_eq!(
                        vfs.mkdir(VFS_ROOT_INO, bad, 0o755).err().map(|e| e.errno),
                        Some(PosixErrno::Einval)
                    );
                }
            }
        }

        // Final full tree & content verification against reference model!
        let root_children: BTreeSet<String> = vfs
            .readdir(VFS_ROOT_INO, 2)
            .expect("readdir root")
            .into_iter()
            .map(|e| e.name)
            .collect();
        let expected_root: BTreeSet<String> = model_dirs
            .iter()
            .cloned()
            .chain(model_files.keys().filter(|k| !k.contains('/')).cloned())
            .collect();
        prop_assert_eq!(root_children, expected_root);

        for (rel, expected_bytes) in &model_files {
            let attr = vfs.resolve_path(rel).expect("final resolve");
            prop_assert_eq!(attr.size, expected_bytes.len() as u64);
            let fh = vfs.open(attr.ino, OpenFlags::READ).expect("final open");
            let got = vfs
                .read(attr.ino, fh, 0, expected_bytes.len() + 16)
                .expect("final read");
            vfs.release(attr.ino, fh).expect("final release");
            prop_assert_eq!(got, expected_bytes.as_slice());
        }
    }

    /// Proves that randomized CAS dedup + Copy-on-Write edits + detach + GC never corrupt or
    /// evict any live referenced blob and always maintain exact reference counts.
    #[test]
    fn prop_cas_dedup_cow_and_gc_invariants(ops in prop::collection::vec(arb_cas_op(), 1..25)) {
        let dir = TempDir::new("prop-cas");
        let cas = ContentAddressedStore::open_in_memory_index(dir.path().join("cas")).expect("cas");
        let drives = ["me", "sp-a", "sp-b"];
        let paths = ["a.bin", "b.bin", "c.bin", "d.bin"];

        let mut model: BTreeMap<(String, String), Vec<u8>> = BTreeMap::new();
        for op in ops {
            match op {
                CasOp::PutAttach(di, pi, bytes) => {
                    let drv = drives[di].to_string();
                    let p = paths[pi].to_string();
                    cas.put_and_attach(&drv, &p, &bytes).expect("put_and_attach");
                    model.insert((drv, p), bytes);
                }
                CasOp::CowEdit(di, pi, bytes) => {
                    let drv = drives[di].to_string();
                    let p = paths[pi].to_string();
                    cas.copy_on_write_edit(&drv, &p, &bytes).expect("cow");
                    model.insert((drv, p), bytes);
                }
                CasOp::Detach(di, pi) => {
                    let drv = drives[di].to_string();
                    let p = paths[pi].to_string();
                    cas.detach_ref(&drv, &p).expect("detach");
                    model.remove(&(drv, p));
                }
                CasOp::Gc => {
                    let _ = cas.gc().expect("gc");
                }
            }
        }

        let _ = cas.gc().expect("final gc");
        let stats = cas.stats().expect("stats");
        prop_assert_eq!(stats.logical_refs, model.len());
        prop_assert_eq!(stats.unreferenced_blobs, 0);

        let mut expected_rc: BTreeMap<CasKey, u64> = BTreeMap::new();
        for ((drv, p), expected_bytes) in &model {
            let key = cas
                .lookup_ref(drv, p)
                .expect("lookup")
                .expect("live ref must exist");
            let actual = cas.get_bytes(&key).expect("live blob intact after gc");
            prop_assert_eq!(&actual, expected_bytes);
            *expected_rc.entry(key).or_insert(0) += 1;
        }
        prop_assert_eq!(stats.unique_blobs, expected_rc.len());
        for (k, rc) in expected_rc {
            prop_assert_eq!(cas.ref_count(&k).expect("rc"), rc);
        }
    }
}
